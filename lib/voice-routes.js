/**
 * 语音输入 · HTTP 路由（独立模块）
 *
 * ## 两条路由
 *
 * ```
 * GET  /api/phone/v1/voice/capabilities   → { ok, available, provider, batch, stream }
 * POST /api/phone/v1/voice/transcribe     → { ok, text, lang } / { ok:false, error }
 * ```
 *
 * ## 为什么不在这个文件里开 server
 *
 * 本插件只有 index.js 里那一个 http server，路由是一个大 `if (path === …)` 链。
 * 这里不抢路由权，只交一个 `{ matches, handle }`，由主工程在链里插一行：
 *
 * ```js
 * const voiceRoutes = createVoiceRoutes({ ctx, guard, sendJson, log: voiceLog })
 * // …createServer 内，health 之后：
 * if (voiceRoutes.matches(path)) {
 *   await voiceRoutes.handle(req, res, url)
 *   return
 * }
 * ```
 *
 * ## 鉴权选择
 *
 * capabilities 与 transcribe **都走 guard**（与项目「未登记的路由 fail-closed」一致），
 * 不做免鉴权例外：唯一的 BASE 路由是 /health，语音没有理由再开一个口子。
 * 代价是主工程需要在 permissions.js 的 ROUTE_PERMISSIONS 里登记这两条：
 *
 * ```
 * 'GET  /api/phone/v1/voice/capabilities': PERMISSIONS.VIEW,
 * 'POST /api/phone/v1/voice/transcribe':   PERMISSIONS.INPUT,
 * ```
 *
 * ## 请求体两种形状
 *
 * 1. JSON：`{ "audio": "<base64 WAV>", "mimeType": "audio/wav", "lang": "auto" }`
 * 2. 裸字节：`Content-Type: audio/wav`，body 就是 WAV
 */

import { createVoiceApi } from './voice.js'

/** 音频硬上限：10MB */
const MAX_AUDIO_BYTES = 10 * 1024 * 1024
/** WAV 头与分块补齐的余量 */
const WAV_SLACK_BYTES = 4096
/** JSON 主路上限：base64 放大 4/3，另加字段名余量 */
const MAX_JSON_BYTES = Math.ceil((MAX_AUDIO_BYTES * 4) / 3) + 4096
/** 规范 WAV 头 44 字节：只有头没有数据 = 空音频 */
const WAV_HEADER_BYTES = 44

const WAV_MIME_TYPES = new Set(['audio/wav', 'audio/x-wav', 'audio/wave', 'audio/vnd.wave'])

/** 错误码 → HTTP 状态（没列到的按 502，绝不回 200） */
function statusOf(code) {
  switch (code) {
    case 'empty-audio':
    case 'invalid-audio':
    case 'invalid-json':
      return 400
    case 'audio-too-large':
      return 413
    case 'unsupported-audio-format':
      return 415
    case 'voice-provider-unavailable':
      return 503
    default:
      return 502
  }
}

/** Content-Type 只取主类型，忽略 charset 等参数 */
function mimeOf(value) {
  if (typeof value !== 'string') return ''
  return value.split(';')[0].trim().toLowerCase()
}

/**
 * 解 base64 音频。
 *
 * 带 `data:` 前缀（调试工具常见）也认；解不出来返回 null，让上层回明确的错误码。
 */
function decodeBase64Audio(value) {
  if (typeof value !== 'string' || !value) return null
  const comma = value.indexOf(',')
  const raw = value.startsWith('data:') && comma >= 0 ? value.slice(comma + 1) : value
  const compact = raw.replace(/\s+/g, '')
  if (!compact || compact.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) return null
  const buffer = Buffer.from(compact, 'base64')
  return buffer.length > 0 ? buffer : null
}

/** 读请求体，超限直接 reject（code = audio-too-large） */
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    req.on('data', (chunk) => {
      size += chunk.length
      if (size > limit) {
        const error = new Error('音频超过 10MB')
        error.code = 'audio-too-large'
        reject(error)
        // 停止继续收，避免把内存吃满
        try {
          req.destroy()
        } catch {
          /* 连接可能已断 */
        }
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => resolve(Buffer.concat(chunks)))
    req.on('error', (error) => reject(error))
  })
}

/**
 * 造语音路由。
 *
 * @param {object} options
 * @param {object} options.ctx 插件上下文（用来拿宿主 speechToText）
 * @param {(req: object, res: object, method: string, path: string) => boolean} [options.guard]
 *   项目的统一鉴权 + 权限校验；不传则不鉴权（仅测试用）
 * @param {(res: object, status: number, body: object) => void} options.sendJson 项目的 JSON 回包函数
 * @param {string} [options.prefix] 路由前缀，默认 /api/phone/v1
 * @param {(msg: string, ...rest: any[]) => void} [options.log]
 * @param {object} [options.voice] 复用已有的 voice api（默认自己建）
 */
export function createVoiceRoutes(options = {}) {
  const {
    ctx,
    guard,
    sendJson,
    prefix = '/api/phone/v1',
    log = () => {},
    voice,
  } = options

  if (typeof sendJson !== 'function') {
    throw new Error('createVoiceRoutes: 必须传 sendJson')
  }

  const api = voice || createVoiceApi(ctx, log)
  const capabilitiesPath = `${prefix}/voice/capabilities`
  const transcribePath = `${prefix}/voice/transcribe`

  function matches(path) {
    return path === capabilitiesPath || path === transcribePath
  }

  function fail(res, code, message) {
    sendJson(res, statusOf(code), { ok: false, error: { code, message } })
  }

  async function handleCapabilities(req, res) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(res, 405, { ok: false, error: { code: 'method-not-allowed' } })
      return
    }
    sendJson(res, 200, await api.capabilities())
  }

  async function handleTranscribe(req, res) {
    if (req.method !== 'POST') {
      sendJson(res, 405, { ok: false, error: { code: 'method-not-allowed' } })
      return
    }

    const isJson = mimeOf(req.headers && req.headers['content-type']) === 'application/json'
    let body
    try {
      body = await readBody(req, isJson ? MAX_JSON_BYTES : MAX_AUDIO_BYTES + WAV_SLACK_BYTES)
    } catch (error) {
      const code = (error && error.code) || 'voice-failed'
      fail(res, code, String((error && error.message) || error))
      return
    }

    let audio = null
    let lang = 'auto'

    if (isJson) {
      let parsed = null
      try {
        parsed = JSON.parse(body.toString('utf8') || '{}')
      } catch {
        fail(res, 'invalid-json', '请求体不是合法 JSON')
        return
      }
      if (!parsed || typeof parsed !== 'object') {
        fail(res, 'invalid-json', '请求体不是合法 JSON')
        return
      }
      const mimeType = parsed.mimeType === undefined ? 'audio/wav' : mimeOf(String(parsed.mimeType))
      if (!WAV_MIME_TYPES.has(mimeType)) {
        fail(res, 'unsupported-audio-format', '只支持 audio/wav')
        return
      }
      audio = decodeBase64Audio(parsed.audio)
      if (!audio) {
        fail(res, 'invalid-audio', 'body.audio 不是有效的 base64')
        return
      }
      if (typeof parsed.lang === 'string' && parsed.lang) lang = parsed.lang
    } else {
      const mimeType = mimeOf(req.headers && req.headers['content-type'])
      if (!WAV_MIME_TYPES.has(mimeType)) {
        fail(res, 'unsupported-audio-format', '只支持 audio/wav')
        return
      }
      audio = body
    }

    if (audio.length > MAX_AUDIO_BYTES) {
      fail(res, 'audio-too-large', '音频超过 10MB')
      return
    }
    if (audio.length <= WAV_HEADER_BYTES) {
      fail(res, 'empty-audio', '没有收到音频数据')
      return
    }

    const result = await api.transcribe({ audio, mimeType: 'audio/wav', lang })
    if (result && result.ok) {
      sendJson(res, 200, result)
    } else {
      const error = (result && result.error) || {}
      fail(res, error.code || 'voice-failed', error.message || '语音识别失败')
    }
  }

  /**
   * 处理一条语音请求。返回 `true` 表示这条请求已被本模块处理（调用方直接 return）。
   */
  async function handle(req, res, url) {
    const path = url && url.pathname ? url.pathname : ''
    if (!matches(path)) return false

    if (typeof guard === 'function' && !guard(req, res, req.method, path)) {
      // guard 已经写好 401/403 响应
      return true
    }

    if (path === capabilitiesPath) {
      await handleCapabilities(req, res)
    } else {
      await handleTranscribe(req, res)
    }
    return true
  }

  return { matches, handle, api, capabilitiesPath, transcribePath }
}
