/**
 * 灵机 · 加密路由包装
 *
 * 把「鉴权 → 验签 → 防重放 → 解封 → 业务 → 封响应」串成一条链。
 *
 * 设计取舍（照原版 guarded.js）：
 *   - 鉴权在最前：决定用哪把密钥验签
 *   - 鉴权失败回**明文**：App 要能在解不开信封时读懂
 *   - 权限失败也回明文 403：登录了但缺权限，和「没登录」是两种处置
 *   - 业务 handler 拿到的永远是明文 JSON，不知道信封存在
 *   - 封响应劫的是 res.end，不是 res.json（宿主写响应走 writeHead + end）
 *
 * 兼容：没带 `X-Dsh-Proto: 2` 的请求走明文（老客户端 / 局域网直连）。
 */

import { openEnvelope, sealEnvelope, verifySignature, canonicalString, upAad, downAad, ReplayGuard, unb64url } from './e2ee.js'

const PROTO_HEADER = 'x-dsh-proto'
const SIG_HEADER = 'x-dsh-sig'
const TS_HEADER = 'x-dsh-ts'
const NONCE_HEADER = 'x-dsh-nonce'

/** 请求体上限（加密信封是 base64，比明文大约 1/3） */
const MAX_BODY_BYTES = 8 * 1024 * 1024

export function isProto2(req) {
  const v = req.headers[PROTO_HEADER]
  return String(Array.isArray(v) ? v[0] : v || '') === '2'
}

export function readRawBody(req, limit = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    req.on('data', (chunk) => {
      size += chunk.length
      if (size > limit) {
        reject(new Error('body too large'))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => resolve(Buffer.concat(chunks)))
    req.on('error', reject)
  })
}

/**
 * 创建一个加密包装器。
 *
 * @param {object} deps
 * @param {(req) => object|null} deps.keysFor  从请求取该设备的会话密钥（null = 明文放行）
 * @param {(status, body, res) => void} deps.sendJson
 */
export function createEncryptedRoute({ keysFor, sendJson }) {
  const replay = new ReplayGuard()

  /**
   * 包一个 handler。
   *
   * handler 签名：`async (req, res, ctx)`，其中 `req.body` 已是明文对象。
   */
  return function wrap(handler) {
    return async function wrapped(req, res, ctx) {
      // 明文路径：老客户端 / 局域网直连 / health 这类 BASE 路由
      if (!isProto2(req)) {
        return handler(req, res, ctx)
      }

      const keys = keysFor(req)
      if (!keys) {
        // 带了 v2 头但没有密钥 —— 说明这台设备没配对过或凭据是旧的
        return sendJson(401, {
          ok: false,
          error: { code: 'credential-unknown', message: '这台设备的凭据是旧版本留下的，请重新扫码配对' },
        }, res)
      }

      // ── 验签 ──
      const ts = Number(req.headers[TS_HEADER] || 0)
      const nonce = String(req.headers[NONCE_HEADER] || '')
      const sig = String(req.headers[SIG_HEADER] || '')

      let rawBody
      try {
        rawBody = await readRawBody(req)
      } catch {
        return sendJson(413, { ok: false, error: { code: 'e2ee-bad-envelope', message: '请求体过大' } }, res)
      }

      const url = new URL(req.url, 'http://localhost')
      const pathname = url.pathname
      const query = url.search || ''

      // 重放检测：先 peek（不写入），验签通过后才 commit。
      // 之前直接写入导致未通过 HMAC 的请求也能污染 nonce 表。
      const rp = replay.peek(ts, nonce)
      if (!rp.ok) {
        return sendJson(400, {
          ok: false,
          error: {
            code: rp.reason === 'replay' ? 'e2ee-replay' : 'e2ee-stale',
            message: rp.reason === 'replay' ? '这个请求重复了' : '请求时间偏差过大，请校准手机时间',
          },
        }, res)
      }

      const canonical = canonicalString({
        method: req.method,
        path: pathname,
        query,
        ts,
        nonce,
        bodyBytes: rawBody,
      })

      if (!verifySignature(keys.sig, canonical, sig)) {
        return sendJson(401, {
          ok: false,
          error: { code: 'e2ee-bad-signature', message: '请求签名不对，可能被改过' },
        }, res)
      }

      // 验签通过，这才记账。commit 返回 false = 表满且清理不掉，
      // 此时不能放行 —— 否则防重放整体失效而外面看不出来。
      if (!replay.commit(nonce)) {
        return sendJson(503, {
          ok: false,
          error: { code: 'e2ee-guard-full', message: '重放表已满，请稍后重试' },
        }, res)
      }

      // ── 解封请求体 ──
      let envelope
      try {
        envelope = JSON.parse(rawBody.toString('utf8') || '{}')
      } catch {
        return sendJson(400, { ok: false, error: { code: 'e2ee-bad-envelope', message: '信封不是合法 JSON' } }, res)
      }

      let plain
      try {
        // openEnvelope 返回的已经是解析好的对象，不要再 JSON.parse
        plain = openEnvelope(keys.up, envelope, upAad(req.method, pathname))
      } catch (e) {
        return sendJson(400, {
          ok: false,
          error: { code: 'e2ee-bad-envelope', message: '信封解不开：' + String(e?.message || e) },
        }, res)
      }
      req.body = plain ?? {}

      // ── 执行业务，封响应 ──
      const originalEnd = res.end.bind(res)
      const originalWriteHead = res.writeHead.bind(res)
      let status = 200

      res.writeHead = (code, headers, ...rest) => {
        status = Number(code) || 200
        // **把 Content-Length 删掉**：加密后长度会变，交给 Node 按实际字节算（chunked）。
        // 保留旧的 Content-Length 会让响应被截断，客户端拿到半个 JSON —— 这个坑很隐蔽。
        let nextHeaders = headers
        if (headers && typeof headers === 'object') {
          const cleaned = { ...headers }
          delete cleaned['Content-Length']
          delete cleaned['content-length']
          nextHeaders = cleaned
        }
        return originalWriteHead(code, nextHeaders, ...rest)
      }

      res.end = (chunk, ...rest) => {
        res.end = originalEnd
        res.writeHead = originalWriteHead

        let payload = chunk
        if (typeof chunk === 'string' || Buffer.isBuffer(chunk)) {
          const text = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : chunk
          try {
            const parsed = JSON.parse(text)
            const env = sealEnvelope(keys.down, parsed, downAad(req.method, pathname, ts, nonce))
            payload = JSON.stringify(env)
          } catch {
            /* 不是 JSON 就原样发（文件流等） */
          }
        }
        return originalEnd(payload, ...rest)
      }

      try {
        await handler(req, res, ctx)
      } catch (error) {
        sendJson(500, {
          ok: false,
          error: { code: 'internal', message: String(error?.message || error) },
        }, res)
      }
    }
  }
}
