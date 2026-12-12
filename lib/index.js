/**
 * DSH 手机端 · 宿主插件
 *
 * 关键设计：自己开一个固定端口 51888，不依赖 DSH 主端口（主端口每次重启都会变）。
 *
 * 数据结构（实测）：listSessions() 返回 [{ header, live, persisted, formatStatus }]
 *   - header.id / header.createdAt / header.cwd / header.parentSession / header.origin
 */

import http from 'node:http'
import crypto from 'node:crypto'
import fs from 'node:fs'
/**
 * Promise 版 fs。
 *
 * **为什么要单独拿一份**：上面 `fs` 是回调 API，`await fsp.readFile()` 在 Node 24
 * 会直接抛 `ERR_INVALID_ARG_TYPE`（"cb" 必须是函数）—— 不是「读不到」，是代码错。
 * 之前归档清单就这么一直被静默当成空集合，A5 的根因在这里。
 */
const fsp = fs.promises
import os from 'node:os'
import path from 'node:path'
import { CredentialStore, permissionFor, hasPermission, permissionsForTier, TIERS } from './permissions.js'
import { startTunnel, stopTunnel, tunnelStatus } from './tunnel.js'
import { createGateway } from './gateway.js'
import { createVoiceRoutes } from './voice-routes.js'

export const name = 'dsh-mobile-host'
// sessionController 必须声明：之前没写在这里，于是 ctx.get('sessionController')
// 永远返回 null，停止功能的整条代码路径一次都没跑成功过
// （手机端报「这个宿主不支持停止」就是这个原因）。
// typertGateway 必须声明：0.2.0 起宿主 RPC 全走它（apiProxy 已删除）。
// 不 inject 的话 ctx.get('typertGateway') 可能拿不到。
export const inject = [
  'sessionQuery',
  'agents',
  'sessions',
  'llm',
  'sessionController',
  'typertGateway',
]

const PREFIX = '/api/phone/v1'
/**
 * 历史遗留的不安全默认令牌。
 *
 * 这个字符串曾经是内置默认值 —— 意味着任何拿到源码或 APK 的人都能连上。
 * 现在只用来**检测**用户是否还在用它（是则拒绝启用 legacy 分支），绝不再当默认值。
 */
const LEGACY_INSECURE_TOKEN = 'dsh-phone-local'

/** 挂起的审批请求：approvalId → { card, createdAt, resolve } */
const pendingApprovals = new Map()
let approvalSeq = 0

/**
 * 审批卡的有效期。
 *
 * 超时的卡不能再显示 —— 用户点「允许」时那一轮早就结束了，
 * 点了也只会得到「找不到这条审批」，白白让人以为操作失败。
 * 取 10 分钟：够用户从口袋里掏出手机点一下，又不至于让一堆死卡堆在列表里。
 */
const APPROVAL_TTL_MS = 10 * 60 * 1000

/** 清掉过期的审批卡，返回清掉的条数 */
function sweepExpiredApprovals(now = Date.now()) {
  let removed = 0
  for (const [id, entry] of pendingApprovals) {
    if (now - (entry.createdAt || 0) > APPROVAL_TTL_MS) {
      pendingApprovals.delete(id)
      removed += 1
      // 让挂起的 resolve 收尾，避免宿主那边一直等
      try {
        entry.resolve?.('cancelled')
      } catch {
        /* 忽略 */
      }
    }
  }
  return removed
}

function sendJson(res, status, body) {
  const text = JSON.stringify(body)
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(text),
    'Cache-Control': 'no-store',
    // 不发 CORS 通配符：手机 App 的 WebView 不需要它，浏览器才是威胁
    'X-Content-Type-Options': 'nosniff',
  })
  res.end(text)
}

export function apply(ctx, config = {}) {
  // ── 令牌策略 ──
  //
  // 绝不内置默认令牌。`dsh-phone-local` 这个字符串曾经写在源码和 APK 里，
  // 意味着同一网络下任何人拿到它就能自我签发 full 权限设备，而且那台设备会持久化。
  //
  // 现在只有两条路：
  //   ① 用户显式配置了 config.token（且不是那个旧默认值）→ 用它当 legacy 全权设备
  //   ② 否则只认设备凭据库（必须走 /devices/issue 配对）
  const configuredToken = typeof config?.token === 'string' ? config.token.trim() : ''
  const legacyEnabled = configuredToken !== '' && configuredToken !== LEGACY_INSECURE_TOKEN
  const legacyToken = legacyEnabled ? configuredToken : ''
  if (!legacyEnabled) {
    ctx?.logger?.info?.(
      'dsh-mobile-host: 未配置 config.token，仅接受设备凭据（请用 /api/phone/v1/devices/issue 配对）',
    )
  }

  // 实例号：**进程启动时随机生成**，不用 DSH_HOME 的哈希。
  // 之前用 FNV-1a(DSH_HOME || 'dsh')，导致所有默认部署的 instanceId 完全相同 ——
  // 那是个全网指纹，不是实例区分符。
  const instanceId = config?.instanceId && typeof config.instanceId === 'string'
    ? config.instanceId
    : crypto.randomBytes(8).toString('hex')

  const PORT = Number(config?.port || process.env.LINGJI_PORT || 51888)

  // 设备凭据库落在 DSH 家目录旁边，跟插件数据放一起
  const dataDir = process.env.LINGJI_DATA_DIR || path.join(os.homedir(), '.dsh', 'lingji')
  const store = new CredentialStore(path.join(dataDir, 'devices.json'))

  // 文件访问白名单：config.fileRoots 没配就用进程 cwd
  setAllowedFileRoots(config?.fileRoots)
  if (allowedFileRoots.length === 1) {
    ctx?.logger?.info?.('dsh-mobile-host: 文件访问限定在 ' + allowedFileRoots[0] +
      '（可用 config.fileRoots 加更多目录）')
  }

  // ── 隧道：插件自己拉起 frpc 并保活 ──
  //
  // 默认**自动探测**：如果 cloud/frpc.exe 和 frpc.toml 就在默认位置，
  // 直接启用，不需要用户配任何东西 —— 用户的核心诉求是「出门也能连，
  // 而且不要我每次都去点」。
  //
  // 显式配了 config.tunnel 就按配置走；显式 enabled:false 就不启动。
  const tunnelCfg = (() => {
    const explicit = config?.tunnel
    if (explicit && typeof explicit === 'object') {
      return explicit
    }
    // 没配就自动找默认位置
    const autoExe = path.join(
      process.env.LINGJI_CLOUD_DIR ||
        'D:/DSH-Workspace/dsh-mobile-app/cloud',
      'frpc.exe',
    )
    const autoToml = autoExe.replace(/frpc\.exe$/, 'frpc.toml')
    try {
      if (fs.existsSync(autoExe) && fs.existsSync(autoToml)) {
        return { enabled: true, frpcPath: autoExe, configPath: autoToml }
      }
    } catch {
      /* 忽略 */
    }
    return { enabled: false }
  })()

  const tunnelLog = (msg) => ctx?.logger?.info?.('dsh-mobile-host[tunnel]: ' + msg)
  if (tunnelCfg.enabled) {
    const r = startTunnel({ tunnel: tunnelCfg }, tunnelLog)
    if (r.ok) tunnelLog('自动启动成功 pid=' + r.pid)
    else tunnelLog('启动失败: ' + (r.reason || '') + ' ' + (r.message || ''))
  }

  // DSH 关闭时一起收掉 frpc，避免留下孤儿进程
  try {
    ctx?.on?.('dispose', () => stopTunnel(tunnelLog))
  } catch {
    /* 忽略 */
  }

  /**
   * 鉴权：返回带 reason 的结果，让手机知道「为什么被拒」。
   *
   * 两条路：
   *   ① 显式配置的令牌 → 视为全权设备（仅当用户真的配了）
   *   ② 设备凭据 → 查库，按记录里的 permissions 判
   */
  function authOutcome(req) {
    const header = req.headers['authorization'] || ''
    const value = header.startsWith('Bearer ') ? header.slice(7) : ''

    // ① 显式配置的令牌
    if (legacyToken && value && value === legacyToken) {
      return {
        ok: true,
        record: {
          id: 'legacy',
          name: '本机令牌',
          tier: 'full',
          permissions: permissionsForTier('full'),
        },
      }
    }

    // ② 设备凭据
    if (!value) return { ok: false, reason: 'unauthorized' }
    return store.lookup(value)
  }

  // ── 注册审批监听器：把电脑端的审批请求转成手机能看到的卡 ──
  // approval/request 是 waterfall：返回 outcome 即为作答，调用 next() 交给下一个
  ctx.effect?.(() => {
    const dispose = ctx.on?.('approval/request', async (payload, next) => {
      // **没有能审批的设备就立即放行**。
      //
      // 之前这里判的是 `pendingApprovals.size > 500`（已有挂起卡的数量），
      // 结果手机没开、没配对、锁屏时，这个 waterfall 依然拦住每一笔审批，
      // 等满 5 分钟才 next() —— 用户坐在电脑前点「允许」，DSH 那边要等 5 分钟。
      if (!store.anyApprover()) return next?.()
      // 挂起太多说明积压了，同样让路（正常不该超过 50 张）
      if (pendingApprovals.size > 50) return next?.()

      // 顺手清掉过期的，避免死卡占位
      sweepExpiredApprovals()

      const id = 'apr-' + Date.now().toString(36) + '-' + ++approvalSeq
      const sessionId =
        payload?.agent?.session?.id || payload?.agent?.id || payload?.sessionId || ''

      const card = {
        approvalId: id,
        sessionId,
        toolName: payload?.toolName || payload?.tool || '',
        reason: payload?.reason || '',
        displayReason: payload?.displayReason || '',
        callId: payload?.callId || '',
        createdAt: Date.now(),
      }

      const entry = { card, createdAt: Date.now(), resolve: null }
      pendingApprovals.set(id, entry)

      // 等手机端回答。
      // **超时时间必须与 APPROVAL_TTL_MS 一致**：之前卡片展示 10 分钟、底层 Promise
      // 5 分钟就 cancelled，于是第 5~10 分钟手机上还能看到卡、还能点，
      // 点了返回 ok:true 但实际结果是 cancelled。
      const outcome = await new Promise((resolve) => {
        const timer = setTimeout(() => {
          if (pendingApprovals.has(id)) {
            pendingApprovals.delete(id)
            resolve('cancelled')
          }
        }, APPROVAL_TTL_MS)
        timer.unref?.()

        entry.resolve = (result) => {
          clearTimeout(timer)
          resolve(result)
        }
      })

      pendingApprovals.delete(id)

      if (outcome === 'allowed' || outcome === 'allowed-once') return { outcome: 'allowed' }
      if (outcome === 'rejected') return { outcome: 'rejected' }
      return next ? next() : { outcome: 'unavailable' }
    })

    return () => {
      try {
        dispose?.()
      } catch {
        /* 忽略 */
      }
    }
  })

  /**
   * 统一鉴权 + 权限校验。
   *
   * 每个路由开头的 `if (!authorized(req))` 换成这个，一次做完三件事：
   *   ① 鉴权（谁）
   *   ② 权限（能不能做这件事）
   *   ③ 把凭据记录挂到 req 上（后续 handler 要读）
   *
   * 返回 true = 放行；false = 已写好响应，调用方直接 return。
   */
  const guard = (req, res, method, pathname) => {
    const outcome = authOutcome(req)
    if (!outcome.ok) {
      const reason = outcome.reason || 'unauthorized'
      if (reason === 'revoked') {
        sendJson(res, 401, { ok: false, error: { code: 'device-revoked', message: '这台设备已被解除绑定，请重新扫码' } })
      } else if (reason === 'expired') {
        sendJson(res, 401, { ok: false, error: { code: 'device-expired', message: '这台设备的授权已过期，请重新扫码' } })
      } else if (reason === 'credential-unknown') {
        sendJson(res, 401, { ok: false, error: { code: 'credential-unknown', message: '电脑上没有这台设备的凭据，请重新扫码配对' } })
      } else {
        sendJson(res, 401, { ok: false, error: { code: 'unauthorized', message: '缺少或无效的令牌' } })
      }
      return false
    }

    // 权限：没登记的路由 fail-closed
    const need = permissionFor(method, pathname)
    if (need === 'unknown') {
      sendJson(res, 403, {
        ok: false,
        error: { code: 'permission-unclassified', message: '这条接口没有登记所需权限，暂不放行' },
      })
      return false
    }
    if (need && !hasPermission(outcome.record, need)) {
      sendJson(res, 403, {
        ok: false,
        error: {
          code: 'permission-denied',
          message: '这台手机没有这个操作的权限',
          required: need,
          granted: outcome.record?.permissions || [],
        },
      })
      return false
    }

    req.__record = outcome.record
    return true
  }

  // 语音路由（voice-routes.js 交付的独立模块；guard/sendJson 复用主链的）
  const voiceRoutes = createVoiceRoutes({ ctx, guard, sendJson, log: console.log })

  /**
   * 双插件共存检测（A3）。
   *
   * 2026-12-12 全部接口故障的根因：原版 `dsh-mobile-plugin` 和本插件
   * 同时启用，两边抢同一批路由/同一个端口，表现是「一会儿 200 一会儿超时」。
   *
   * 判定依据（宁可少报，不要误伤）：
   *   ① 本进程已加载原版插件模块（require.cache 里有它的路径）→ 它确实在跑
   *   ② 原版插件包在 profile 的 node_modules 里 → 只是装着，不一定启用
   *
   * 只有 ① 才算「同时启用」；② 单独只记一条提示。
   */
  function detectDuplicatePlugin() {
    const result = { detected: false, name: 'dsh-mobile-plugin', installed: false, loaded: false, hint: '' }
    try {
      const loadedKey = Object.keys(require.cache).find((k) => {
        const norm = k.replace(/\\/g, '/')
        return norm.includes('/dsh-mobile-plugin/') && !norm.includes('/dsh-mobile-host/')
      })
      result.loaded = Boolean(loadedKey)
    } catch {
      /* 忽略 */
    }
    try {
      const probe = path.join(
        os.homedir(), '.dsh', 'profiles', 'desktop', 'node_modules', 'dsh-mobile-plugin',
      )
      result.installed = fs.existsSync(probe)
    } catch {
      /* 忽略 */
    }
    if (result.loaded) {
      result.detected = true
      result.hint = '检测到 dsh-mobile-plugin 同时启用，请停用后重启 DSH'
    }
    return result
  }

  const duplicatePlugin = detectDuplicatePlugin()
  if (duplicatePlugin.detected) {
    ctx?.logger?.warn?.('dsh-mobile-host: ' + duplicatePlugin.hint)
  }

  const server = http.createServer(async (req, res) => {
    // URL 解析必须在 try 里：畸形 request-target（`GET http://[ HTTP/1.1`）会让
    // `new URL()` 抛 ERR_INVALID_URL，而这是 async 监听器 —— 未处理的 rejection
    // 在 Node 24 默认会让整个进程退出。攻击者不需要任何令牌就能触发。
    let url
    let path
    try {
      url = new URL(req.url, 'http://localhost')
      path = url.pathname
    } catch {
      try {
        res.writeHead(400, { 'Content-Type': 'text/plain' })
        res.end('bad request target')
      } catch {
        /* 连接可能已断 */
      }
      return
    }

    try {
      // **调试路由默认关闭**：/debug/create 会真的建会话并注入消息，
      // /debug/resume 会真的调 agents.resume —— 这些是破坏性接口，
      // 不该在生产环境暴露。config.debug === true 才开。
      //
      // **但只读探针豁免**：/debug/apiproxy 只是列一下 ctx 上有哪些服务，
      // 不改任何状态。之前一刀切把探针也挡了，结果排查时看不到任何信息
      // （网关到底在不在都不知道）。
      const READONLY_DEBUG = ['apiproxy']
      const isReadonlyDebug = READONLY_DEBUG.some(
        (k) => path === PREFIX + '/debug/' + k,
      )
      if (
        path.startsWith(PREFIX + '/debug/') &&
        !isReadonlyDebug &&
        config?.debug !== true
      ) {
        return sendJson(res, 404, { ok: false, error: { code: 'not-found' } })
      }

      // health 是 BASE 路由：不鉴权也能调（手机要先用它探活）
      if (path === `${PREFIX}/health`) {
        // 只认 GET/HEAD：之前任意方法都能调，等于给了一个免鉴权的万能探针
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          return sendJson(res, 405, { ok: false, error: { code: 'method-not-allowed' } })
        }
        // **不报服务名、不报可预测的 instanceId**。
        // 之前这里回 `service: 'dsh-mobile-host'`（全网指纹，能被批量扫描定位）
        // 和 `instanceId: FNV-1a(DSH_HOME || 'dsh')`（所有默认部署值相同）。
        return sendJson(res, 200, {
          ok: true,
          apiVersion: '1',
          instanceId: instanceId,
          serverTime: Date.now(),
          // A3：双插件共存告警（App / 日志都能看见，不用翻代码猜）
          duplicatePlugin: duplicatePlugin.detected ? duplicatePlugin : { detected: false },
          duplicatePluginInstalled: duplicatePlugin.installed,
          // A5：归档清单状态（读不到时在这里暴露，而不是静默当没归档）
          archive: archivedStatus(),
        })
      }

      // ── 语音（独立模块 voice-routes.js 交付，这里插一行分发）──
      if (voiceRoutes.matches(path)) {
        await voiceRoutes.handle(req, res, url)
        return
      }

      if (path === `${PREFIX}/sessions`) {
        if (!guard(req, res, req.method, path)) return
        const result = await listSessions(ctx)
        return sendJson(res, 200, result)
      }

      // ── 全文搜索 ──
      //
      // 抽屉里的搜索原来只匹配标题和 80 字预览，用户搜「加湿器方案」这种
      // 对话内容里的词就搜不到。这里跨会话搜正文。
      //
      // 性能：每个会话要 readSession（300ms+），所以：
      //   - 只搜**已缓存**的会话先返回，未缓存的并发读
      //   - 限制最多扫 30 个会话，避免一次请求拖垮
      //   - 结果里带匹配位置的前后文，手机能直接显示
      if (path === `${PREFIX}/search`) {
        if (!guard(req, res, req.method, path)) return
        const q = (url.searchParams.get('q') || '').trim()
        if (!q) return sendJson(res, 400, { ok: false, error: { code: 'empty-query' } })

        const result = await searchSessions(ctx, q)
        return sendJson(res, 200, result)
      }

      // ── 隧道状态（手机用来显示「公网已连接」）──
      //
      // 手机 App 靠这个知道：frpc 有没有在跑、跑了多久、重连过几次。
      // 没这个接口的话，用户看到「连不上」根本分不清是插件挂了还是隧道挂了。
      if (path === `${PREFIX}/tunnel`) {
        if (!guard(req, res, req.method, path)) return
        return sendJson(res, 200, {
          ok: true,
          tunnel: tunnelStatus({ tunnel: tunnelCfg }),
        })
      }

      // ── 隧道：手动重启（App 里放个「刷新」用）──
      if (path === `${PREFIX}/tunnel/restart`) {
        if (!guard(req, res, req.method, path)) return
        stopTunnel(tunnelLog)
        const r = startTunnel({ tunnel: tunnelCfg }, tunnelLog)
        return sendJson(res, 200, {
          ok: r.ok,
          result: r,
          tunnel: tunnelStatus({ tunnel: tunnelCfg }),
        })
      }

      if (path === `${PREFIX}/debug/title`) {
        if (!guard(req, res, req.method, path)) return
        const result = await probeTitle(ctx)
        return sendJson(res, 200, result)
      }

      if (path === `${PREFIX}/session`) {
        if (!guard(req, res, req.method, path)) return
        const id = url.searchParams.get('id') || ''
        if (!id) return sendJson(res, 400, { ok: false, error: { code: 'missing-id' } })
        const limitParam = url.searchParams.get('limit')
        const beforeSeqParam = url.searchParams.get('beforeSeq')
        const result = await readMessages(ctx, id, {
          limit: limitParam === null ? undefined : Number(limitParam),
          beforeSeq: beforeSeqParam === null ? undefined : Number(beforeSeqParam),
        })
        return sendJson(res, 200, result)
      }

      if (path === `${PREFIX}/send`) {
        if (!guard(req, res, req.method, path)) return
        let body = {}
        try {
          body = await readBody(req)
        } catch (e) {
          return sendJson(res, 400, { ok: false, error: { code: 'bad-body', message: String(e?.message || e) } })
        }
        let result
        try {
          result = await sendMessage(ctx, body)
        } catch (e) {
          return sendJson(res, 500, {
            ok: false,
            error: { code: 'send-threw', message: String(e?.message || e), stack: String(e?.stack || '').slice(0, 500) },
          })
        }
        return sendJson(res, result.ok ? 200 : 400, result)
      }

      if (path === `${PREFIX}/session/stream`) {
        if (!guard(req, res, req.method, path)) return

        const id = url.searchParams.get('id') || ''
        const since = Number(url.searchParams.get('since') || 0)
        if (!id) return sendJson(res, 400, { ok: false, error: { code: 'missing-id' } })

        // SSE：每次有变化就推一帧
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no',
        })
        res.write(': connected\n\n')

        let lastSeq = since
        let closed = false
        let timer = null

        const cleanup = () => {
          closed = true
          if (timer) clearInterval(timer)
          try {
            res.end()
          } catch {
            /* 忽略 */
          }
        }

        req.on('close', cleanup)
        req.on('error', cleanup)

        const tick = async () => {
          if (closed) return
          try {
            // **流式轮询必须 fresh**。
            //
            // 这里踩过一个坑：readMessages 默认吃 15 秒缓存，
            // 而 SSE 每 700ms 调一次 —— 15 秒内一直读到同一份缓存快照，
            // 新消息永远不出现（表现成「发了消息手机不同步」）。
            // 实测：send 返回 200 accepted，SSE 心跳正常刷，
            // 但消息帧 0 个，就是这个原因。
            const result = await readMessages(ctx, id, { limit: 0, fresh: true })
            if (!result.ok) return

            const fresh = result.messages.filter((m) => (m.seq ?? 0) > lastSeq)
            if (fresh.length === 0) {
              // 心跳
              try {
                res.write(': ping\n\n')
              } catch {
                cleanup()
              }
              return
            }

            lastSeq = fresh[fresh.length - 1].seq
            const payload = JSON.stringify({ ok: true, messages: fresh, lastSeq })
            try {
              res.write(`data: ${payload}\n\n`)
            } catch {
              cleanup()
            }
          } catch {
            /* 单次失败忽略，下轮再试 */
          }
        }

        // 立刻推一次，然后每 700ms 检查
        await tick()
        timer = setInterval(tick, 700)

        // 最长连 30 分钟，防止僵尸连接
        setTimeout(() => {
          if (!closed) cleanup()
        }, 30 * 60 * 1000)

        return
      }

      // ── 清理空会话 ──
      if (path === `${PREFIX}/session/cleanup`) {
        if (!guard(req, res, req.method, path)) return
        const result = await cleanupEmptySessions(ctx)
        return sendJson(res, 200, result)
      }

      // ── 调试：新会话创建诊断 ──
      if (path === `${PREFIX}/debug/create`) {
        if (!guard(req, res, req.method, path)) return
        const out = { ok: true, steps: [] }
        const agents = safeGet(ctx, 'agents')

        try {
          out.steps.push({ step: 'agents', available: Boolean(agents), hasCreate: typeof agents?.create === 'function' })

          // 试建一个（必须给唯一 id）
          const probeId = 'probe-' + Date.now().toString(36)
          const handle = await agents.create({ sessionId: probeId })
          out.steps.push({
            step: 'create',
            ok: true,
            sessionId: probeId,
            handleKeys: handle ? Object.keys(handle).slice(0, 20) : [],
          })

          const agent = handle?.agent || handle
          out.steps.push({
            step: 'agent',
            hasAgent: Boolean(agent),
            agentKeys: agent ? Object.keys(agent).slice(0, 25) : [],
            hasFollowup: typeof agent?.followup === 'function',
            hasSteer: typeof agent?.steer === 'function',
            id: agent?.id,
            sessionId: agent?.session?.id,
            status: agent?.status,
          })

          // 试发消息并检查
          if (agent && typeof agent.followup === 'function') {
            try {
              const r = await agent.followup({
                content: [{ type: 'text', text: '诊断消息 ' + Date.now() }],
                source: { kind: 'user' },
              })
              out.steps.push({ step: 'followup', ok: true, result: String(r ?? 'undefined').slice(0, 200) })
            } catch (e) {
              out.steps.push({ step: 'followup', error: String(e?.message || e) })
            }
          }
        } catch (e) {
          out.steps.push({ step: 'error', message: String(e?.message || e), stack: String(e?.stack || '').slice(0, 400) })
        }

        // ⑤ 真调一次网关 session.create（?test=create）
        //
        // 这是决定性证据：能建 → A 方案通；报错 → 看清 descriptor 要什么形状。
        if (url.searchParams.get('test') === 'create') {
          const gwTest = createGateway(ctx)
          const t0 = Date.now()
          const r = await gwTest.sessionCreate({})
          out.gatewayCreateTest = {
            elapsedMs: Date.now() - t0,
            ok: r.ok,
            sessionId: r.sessionId || null,
            error: r.error || null,
          }
        }

        // ⑥ 真调一次 session.list（?test=list）
        if (url.searchParams.get('test') === 'list') {
          const gwTest = createGateway(ctx)
          const r = await gwTest.sessionList()
          out.gatewayListTest = {
            ok: r.ok,
            error: r.error || null,
            valuePreview: r.ok ? JSON.stringify(r.value).slice(0, 400) : null,
          }
        }

        return sendJson(res, 200, out)
      }

      // ── 设备管理：列出所有已配对设备 ──
      if (path === `${PREFIX}/devices`) {
        if (!guard(req, res, req.method, path)) return
        return sendJson(res, 200, {
          ok: true,
          count: store.list().length,
          devices: store.list(),
          tiers: Object.keys(TIERS),
          hasApprover: store.anyApprover(),
        })
      }

      // ── 设备管理：签发新设备凭据 ──
      //
      // **只在回环地址上允许签发**。
      //
      // 这个接口是 BASE 路由（首次配对时还没有令牌，必须免鉴权），
      // 但走 frp 隧道时公网也能打到它 —— 那就变成「谁都能给自己签一个 full 令牌」。
      // 所以加一道来源校验：只接受本机直连（127.0.0.1 / ::1）。
      // 用户在本机跑一次 curl 即可，公网打不进来。
      if (path === `${PREFIX}/devices/issue`) {
        const remote = String(req.socket?.remoteAddress || '')
        const isLoopback =
          remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1'
        if (!isLoopback) {
          return sendJson(res, 403, {
            ok: false,
            error: {
              code: 'loopback-only',
              message: '签发令牌只能在电脑本机操作（防公网滥用）',
            },
          })
        }
        const body = await readBody(req)
        const name = typeof body?.name === 'string' ? body.name : ''
        const tier = typeof body?.tier === 'string' && TIERS[body.tier] ? body.tier : 'approve'
        const issued = store.issue({ name, tier })
        return sendJson(res, 200, {
          ok: true,
          deviceId: issued.record.id,
          tier: issued.record.tier,
          permissions: issued.record.permissions,
          // 明文只此一次可见
          token: issued.token,
        })
      }

      // ── 设备管理：配对码换令牌（A7）──
      //
      // 唯一一条「没有令牌也能签发令牌」的接口，所以校验必须严：
      // 码 5 分钟有效、最多试 5 次、用后即失效；失败一律同一个 403。
      //
      // **tier 固定 full（2026-12-12 用户拍板）**：
      // 配对的是一台自己的手机，只有 approve 档会缺 input —— 能看会话但发不了
      // 消息，新用户直接卡死。也**不接受客户端传 tier**，避免公网调用方自选提权。
      if (path === `${PREFIX}/devices/pair`) {
        const body = await readBody(req)
        const outcome = await checkPairCode(body?.code)
        if (outcome !== 'ok') {
          return sendJson(res, 403, {
            ok: false,
            error: { code: 'pair-failed', message: '配对码无效或已过期，请在电脑端重新获取' },
          })
        }
        const name = typeof body?.name === 'string' ? body.name.slice(0, 40) : ''
        const issued = store.issue({ name: name || '手机（配对码）', tier: 'full' })
        ctx?.logger?.info?.(
          'dsh-mobile-host: 配对码签发 ' + issued.record.id + ' tier=' + issued.record.tier,
        )
        return sendJson(res, 200, {
          ok: true,
          deviceId: issued.record.id,
          tier: issued.record.tier,
          permissions: issued.record.permissions,
          // 明文只此一次可见
          token: issued.token,
        })
      }

      // ── 设备管理：查看当前配对码（只允许回环）──
      //
      // 码本身是「凭据」，绝不能给局域网看，否则等于把签发权公开。
      if (path === `${PREFIX}/devices/pairing-code`) {
        const remote = String(req.socket?.remoteAddress || '')
        const isLoopback =
          remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1'
        if (!isLoopback) {
          return sendJson(res, 403, {
            ok: false,
            error: { code: 'loopback-only', message: '配对码只能在电脑本机查看' },
          })
        }
        return sendJson(res, 200, { ok: true, ...(await pairingInfo()) })
      }

      // ── 设备管理：吊销 ──
      if (path === `${PREFIX}/devices/revoke`) {
        if (!guard(req, res, req.method, path)) return
        const body = await readBody(req)
        const deviceId = typeof body?.deviceId === 'string' ? body.deviceId : ''
        if (!deviceId) return sendJson(res, 400, { ok: false, error: { code: 'missing-device-id' } })
        const done = store.revoke(deviceId)
        return sendJson(res, 200, { ok: done, deviceId })
      }

      // ── 设备管理：升降档 ──
      if (path === `${PREFIX}/devices/tier`) {
        if (!guard(req, res, req.method, path)) return
        const body = await readBody(req)
        const deviceId = typeof body?.deviceId === 'string' ? body.deviceId : ''
        const tier = typeof body?.tier === 'string' ? body.tier : ''
        if (!deviceId || !TIERS[tier]) {
          return sendJson(res, 400, { ok: false, error: { code: 'bad-request' } })
        }
        const done = store.setTier(deviceId, tier)
        return sendJson(res, 200, { ok: done, deviceId, tier })
      }

      // ── 新建会话 ──
      if (path === `${PREFIX}/session/new`) {
        if (!guard(req, res, req.method, path)) return
        const body = await readBody(req)
        // A4：同一 requestId 只建一次会话，重投返回第一次的结果
        const requestId = typeof body?.requestId === 'string' ? body.requestId.trim() : ''
        const result = await runIdempotent(requestId, () => createSession(ctx, body))
        return sendJson(res, result.ok ? 200 : 400, result)
      }

      // ── 模型：列出所有渠道与模型 ──
      if (path === `${PREFIX}/models`) {
        if (!guard(req, res, req.method, path)) return
        const result = await listModels(ctx)
        return sendJson(res, 200, result)
      }

      // ── 模型：切换某会话的模型 ──
      if (path === `${PREFIX}/model/select`) {
        if (!guard(req, res, req.method, path)) return
        const body = await readBody(req)
        const result = await selectModel(ctx, body)
        return sendJson(res, result.ok ? 200 : 400, result)
      }

      // ── 会话图片：按附件 id 取字节 ──
      //
      // 会话里图片存的是 `attachmentId: "sha256:<64位hex>"`，真实文件在
      // `<dshHome>/attachments/v1/objects/<前两位>/<完整64位hex>`。
      // **只认这个形状**：路径完全由我们按哈希拼出来，不接受用户传路径 ——
      // 这样天然没有路径穿越风险。
      if (path === `${PREFIX}/session/attachment`) {
        if (!guard(req, res, req.method, path)) return
        const id = url.searchParams.get('id') || ''
        const result = await readAttachment(id)
        if (!result.ok) {
          return sendJson(res, 404, { ok: false, error: { code: result.code || 'not-found' } })
        }
        res.writeHead(200, {
          'Content-Type': result.mediaType,
          'Content-Length': result.buf.length,
          'Cache-Control': 'public, max-age=86400',
          'X-Content-Type-Options': 'nosniff',
        })
        return res.end(result.buf)
      }

      // ── 会话：取消归档 ──
      if (path === `${PREFIX}/session/unarchive`) {
        if (!guard(req, res, req.method, path)) return
        let b = {}
        try { b = await readBody(req) } catch {
          return sendJson(res, 400, { ok: false, error: { code: 'bad-body' } })
        }
        const sid = typeof b?.sessionId === 'string' ? b.sessionId : ''
        if (!sid) return sendJson(res, 400, { ok: false, error: { code: 'missing-session-id' } })
        const gw = createGateway(ctx)
        const r = await gw.sessionUnarchive(sid)
        sessionListCache = { at: 0, body: null }
        return sendJson(res, r.ok ? 200 : 400, { ok: r.ok, error: r.error || null })
      }

      // ── 会话：置顶 / 取消置顶 ──
      if (path === `${PREFIX}/session/pin` || path === `${PREFIX}/session/unpin`) {
        if (!guard(req, res, req.method, path)) return
        let b = {}
        try { b = await readBody(req) } catch {
          return sendJson(res, 400, { ok: false, error: { code: 'bad-body' } })
        }
        const sid = typeof b?.sessionId === 'string' ? b.sessionId : ''
        if (!sid) return sendJson(res, 400, { ok: false, error: { code: 'missing-session-id' } })
        const gw = createGateway(ctx)
        const r = await gw.sessionPin(sid, path.endsWith('/pin'))
        sessionListCache = { at: 0, body: null }
        return sendJson(res, r.ok ? 200 : 400, { ok: r.ok, error: r.error || null })
      }

      // ── 会话：分叉 ──
      if (path === `${PREFIX}/session/fork`) {
        if (!guard(req, res, req.method, path)) return
        let b = {}
        try { b = await readBody(req) } catch {
          return sendJson(res, 400, { ok: false, error: { code: 'bad-body' } })
        }
        const sid = typeof b?.sessionId === 'string' ? b.sessionId : ''
        if (!sid) return sendJson(res, 400, { ok: false, error: { code: 'missing-session-id' } })
        const atSeq = Number.isSafeInteger(b?.atSeq) && b.atSeq >= 0 ? b.atSeq : undefined
        const gw = createGateway(ctx)
        const r = await gw.sessionFork(sid, atSeq)
        sessionListCache = { at: 0, body: null }
        return sendJson(res, r.ok ? 200 : 400, { ok: r.ok, value: r.value || null, error: r.error || null })
      }

      // ── 会话：重命名 ──
      //
      // **走网关 session.rename**（原版 endpoints.js:61），不是手改 projcache 文件。
      //
      // 之前我改文件：接口返回 200，但 DSH 内存里还是旧标题，
      // 必须重启 DSH 才生效（响应里那句 "可能需要重启" 就是我在将就）。
      // 网关这条会同时更新内存和磁盘，立刻生效。
      if (path === `${PREFIX}/session/rename`) {
        if (!guard(req, res, req.method, path)) return
        let rb = {}
        try {
          rb = await readBody(req)
        } catch {
          return sendJson(res, 400, { ok: false, error: { code: 'bad-body' } })
        }
        const rid = typeof rb?.sessionId === 'string' ? rb.sessionId : ''
        const rtitle = typeof rb?.title === 'string' ? rb.title.trim().slice(0, 80) : ''
        if (!rid || !rtitle) {
          return sendJson(res, 400, { ok: false, error: { code: 'bad-request' } })
        }

        // ① 网关（正解，立刻生效）
        const gwRename = createGateway(ctx, (m) => ctx?.logger?.info?.('dsh-mobile-host[gw]: ' + m))
        if (gwRename.available()) {
          const g = await gwRename.sessionRename(rid, rtitle)
          if (g.ok) {
            sessionListCache = { at: 0, body: null }
            messagesCacheClear(rid)
            return sendJson(res, 200, { ok: true, sessionId: rid, title: rtitle, via: 'gateway' })
          }
          ctx?.logger?.warn?.(
            'dsh-mobile-host: 网关重命名失败，退回改文件: ' + (g.error?.message || ''),
          )
        }

        // ② 兜底：改 projcache（需重启 DSH 生效）
        const r = await renameSession(rid, rtitle)
        if (r.ok) sessionListCache = { at: 0, body: null }
        return sendJson(res, r.ok ? 200 : 400, { ...r, via: 'projcache' })
      }

      // ── 会话：归档（DSH 的「删除」就是归档）──
      //
      // DSH 没有物理删除，archive 之后会话从列表消失，电脑上还能在「已归档」找回。
      if (path === `${PREFIX}/session/archive`) {
        if (!guard(req, res, req.method, path)) return
        let ab = {}
        try {
          ab = await readBody(req)
        } catch {
          return sendJson(res, 400, { ok: false, error: { code: 'bad-body' } })
        }
        const asid = typeof ab?.sessionId === 'string' ? ab.sessionId : ''
        if (!asid) return sendJson(res, 400, { ok: false, error: { code: 'missing-session-id' } })

        // ① 网关正解：workspace.archiveSession
        //
        // 原版 endpoints.js:96 —— 归档不在 session 命名空间，在 workspace 里。
        // 我之前找 `sessions.archive` 找不到就说「宿主没有 archive 接口」，是找错了地方。
        const gwArchive = createGateway(ctx, (m) => ctx?.logger?.info?.('dsh-mobile-host[gw]: ' + m))
        if (gwArchive.available()) {
          const r = await gwArchive.sessionArchive(asid)
          if (r.ok) {
            sessionListCache = { at: 0, body: null }
            // **把宿主回执里的全量归档清单落盘**
            //
            // 宿主回的是完整的 { archivedSessionIds: [...] }（每次都全量），
            // 所以直接覆盖本地缓存即可 —— 不需要自己维护增删。
            const v = r.value
            const ids = (v && Array.isArray(v.archivedSessionIds))
              ? v.archivedSessionIds.filter((x) => typeof x === 'string')
              : null
            if (ids) {
              await saveArchivedSet(ids, (m) => ctx?.logger?.info?.(m))
              ctx?.logger?.info?.(
                'dsh-mobile-host: 归档 ' + asid + '，宿主回 ' + ids.length + ' 条归档',
              )
            } else {
              // 回执形状不对：至少把这一条加到本地
              const cur = await loadArchivedSet()
              cur.add(asid)
              await saveArchivedSet([...cur], (m) => ctx?.logger?.info?.(m))
            }
            return sendJson(res, 200, {
              ok: true,
              archived: true,
              via: r.via || 'gateway',
              archivedCount: ids ? ids.length : null,
            })
          }
          ctx?.logger?.warn?.(
            'dsh-mobile-host: 网关归档失败，试旧路: ' + (r.error?.message || ''),
          )
        }

        // ② 旧路：宿主自带的 archive（如果有）
        const sessSvc = safeGet(ctx, 'sessions')
        if (sessSvc && typeof sessSvc.archive === 'function') {
          try {
            await sessSvc.archive(asid)
            sessionListCache = { at: 0, body: null }
            return sendJson(res, 200, { ok: true, archived: true, via: 'sessions.archive' })
          } catch {
            /* 试下一种 */
          }
        }
        const ctrl = safeGet(ctx, 'sessionController')
        if (ctrl && typeof ctrl.archive === 'function') {
          try {
            await ctrl.archive(asid)
            sessionListCache = { at: 0, body: null }
            return sendJson(res, 200, { ok: true, archived: true, via: 'controller.archive' })
          } catch {
            /* 继续 */
          }
        }
        return sendJson(res, 500, {
          ok: false,
          error: {
            code: 'archive-unavailable',
            hint: '网关与宿主都没能归档，可在电脑端右键归档',
          },
        })
      }

      // ── 会话运行状态：手机输入框上方那行「正在处理，用时 4 分 9 秒」 ──
      if (path === `${PREFIX}/session/running`) {
        if (!guard(req, res, req.method, path)) return
        const id = url.searchParams.get('id') || ''
        if (!id) return sendJson(res, 400, { ok: false, error: { code: 'missing-id' } })
        const result = await readRunningState(ctx, id)
        return sendJson(res, 200, result)
      }

      // ── 停止当前回合 ──
      if (path === `${PREFIX}/session/stop`) {
        if (!guard(req, res, req.method, path)) return
        const body = await readBody(req)
        const id = typeof body?.sessionId === 'string' ? body.sessionId : ''
        if (!id) return sendJson(res, 400, { ok: false, error: { code: 'missing-id' } })
        const result = await stopSession(ctx, id)
        return sendJson(res, result.ok ? 200 : 400, result)
      }

      // ── 审批：拉取待处理的卡片 ──
      if (path === `${PREFIX}/approvals`) {
        if (!guard(req, res, req.method, path)) return
        // 每次拉取前先清掉过期的，避免用户看到一堆点不动的死卡
        sweepExpiredApprovals()
        const cards = [...pendingApprovals.values()].map((v) => v.card)
        return sendJson(res, 200, { ok: true, count: cards.length, items: cards })
      }

      // ── 审批：作答 ──
      if (path === `${PREFIX}/approval/respond`) {
        if (!guard(req, res, req.method, path)) return
        const body = await readBody(req)
        const id = typeof body?.approvalId === 'string' ? body.approvalId : ''
        const outcome = body?.outcome === 'allowed' ? 'allowed' : 'rejected'
        if (!id) return sendJson(res, 400, { ok: false, error: { code: 'missing-approval-id' } })

        const entry = pendingApprovals.get(id)
        if (!entry) {
          return sendJson(res, 404, { ok: false, error: { code: 'approval-not-found', hint: '这张卡已经处理过了' } })
        }
        if (typeof entry.resolve !== 'function') {
          return sendJson(res, 409, { ok: false, error: { code: 'approval-not-ready' } })
        }
        entry.resolve(outcome)
        return sendJson(res, 200, { ok: true, approvalId: id, outcome })
      }

      // ── 文件：可访问的根目录（手机打开文件页时用来定位初始位置）──
      if (path === `${PREFIX}/roots`) {
        if (!guard(req, res, req.method, path)) return
        return sendJson(res, 200, { ok: true, roots: allowedFileRoots.slice() })
      }

      // ── 文件：列目录 ──
      if (path === `${PREFIX}/files`) {
        if (!guard(req, res, req.method, path)) return
        // 每次请求前把「会话的工作区目录」加进白名单。
        // 否则用户从会话里点「文件」会被挡成 path outside allowed roots。
        await expandFileRootsFromSessions(ctx)
        const target = url.searchParams.get('path') || allowedFileRoots[0] || process.cwd()
        const result = await listDir(target)
        return sendJson(res, 200, result)
      }


      // ── 文件：读文本 ──
      if (path === `${PREFIX}/file`) {
        if (!guard(req, res, req.method, path)) return
        const target = url.searchParams.get('path') || ''
        const result = await readFileText(target)
        return sendJson(res, result.ok ? 200 : 400, result)
      }

      // ── 会话：导出（对应原版「下载日志 /export」）──
      //
      // 把整条会话的派生消息导成一个 Markdown 文本，手机存到下载目录。
      // 原版导出的是 ZIP，这里先做 Markdown —— 手机看/转存都方便，
      // 而且不引入压缩库依赖。
      if (path === `${PREFIX}/session/export`) {
        if (!guard(req, res, req.method, path)) return
        const id = url.searchParams.get('id') || ''
        if (!id) return sendJson(res, 400, { ok: false, error: { code: 'missing-id' } })

        try {
          const result = await readMessages(ctx, id, { limit: 0 })
          if (!result.ok) return sendJson(res, 400, result)

          const lines = []
          lines.push('# ' + (result.messages.find((m) => m.role === 'user')?.text?.slice(0, 40) || '会话'))
          lines.push('')
          lines.push('> 导出时间：' + new Date().toLocaleString('zh-CN'))
          lines.push('> 会话 ID：' + id)
          lines.push('> 消息数：' + result.messages.length)
          lines.push('')
          lines.push('---')
          lines.push('')

          for (const m of result.messages) {
            if (m.role === 'user') {
              lines.push('## 我')
              lines.push('')
              lines.push(m.text)
            } else if (m.role === 'assistant') {
              lines.push('## 灵机')
              lines.push('')
              lines.push(m.text)
              if (m.usage) {
                lines.push('')
                lines.push(
                  `_tokens: in ${m.usage.inputTokens} / out ${m.usage.outputTokens}_`,
                )
              }
            } else if (m.role === 'tool') {
              lines.push('')
              lines.push(`- \`${m.text}\`${m.detail ? ' ' + m.detail : ''}${m.failed ? ' ❌' : ''}`)
            }
            lines.push('')
          }

          return sendJson(res, 200, {
            ok: true,
            filename: id + '.md',
            content: lines.join('\n'),
            messageCount: result.messages.length,
          })
        } catch (e) {
          return sendJson(res, 500, {
            ok: false,
            error: { code: 'export-failed', message: String(e?.message || e) },
          })
        }
      }

      // ── 会话：上下文洞察（对应原版「上下文洞察」）──
      //
      // 从 projcache 里读 contextBreakdown / contextPressure / sessionStats，
      // 给手机显示「上下文用了多少、还能撑多久、跑了多少轮」。
      // 这些数据一直存在，只是从来没暴露给手机。
      if (path === `${PREFIX}/session/insight`) {
        if (!guard(req, res, req.method, path)) return
        const id = url.searchParams.get('id') || ''
        if (!id) return sendJson(res, 400, { ok: false, error: { code: 'missing-id' } })
        const insight = await readInsight(id)
        return sendJson(res, insight.ok ? 200 : 400, insight)
      }

      // ── 文件：上传（拍照 / 选文件）──
      //
      // 手机把文件字节 POST 上来，落到工作区下的 .lingji-uploads/，
      // 返回绝对路径，之后就能像普通文件一样读、也能作为消息附件。
      //
      // 单独走一条路由是因为 readBody 有 512KB 上限（给 JSON 用的），
      // 图片动辄几 MB，必须用独立的流式接收。
      if (path === `${PREFIX}/upload`) {
        if (!guard(req, res, req.method, path)) return

        const filename = url.searchParams.get('name') || ''
        const destDir =
          url.searchParams.get('dir') ||
          path.join(allowedFileRoots[0] || process.cwd(), '.lingji-uploads')

        const result = await saveUpload(req, destDir, filename)
        return sendJson(res, result.ok ? 200 : 400, result)
      }

      // ── 调试：探测宿主提供哪些服务和停止相关方法 ──
      //
      // 停止功能一直失败（stop-unavailable），需要知道宿主到底有什么。
      // 这个接口把 ctx 上的服务名、以及每个服务对象上的方法列出来，
      // 手机/浏览器打开就能看到，不用猜。
      if (path === `${PREFIX}/debug/services`) {
        if (!guard(req, res, req.method, path)) return
        const out = { ok: true, services: {} }

        const names = [
          'agents', 'sessions', 'sessionController', 'sessionQuery', 'llm',
          'agentDefaultModel', 'approval', 'config', 'logger',
        ]
        for (const n of names) {
          const svc = safeGet(ctx, n)
          if (!svc) {
            out.services[n] = { present: false }
            continue
          }
          const methods = []
          let obj = svc
          let depth = 0
          // 连同原型链上的方法一起列（类实例的方法通常在 prototype 上）
          while (obj && depth < 3) {
            for (const k of Object.getOwnPropertyNames(obj)) {
              if (k === 'constructor') continue
              try {
                if (typeof svc[k] === 'function' || typeof obj[k] === 'function') {
                  if (!methods.includes(k)) methods.push(k)
                }
              } catch {
                /* 取属性可能抛 */
              }
            }
            obj = Object.getPrototypeOf(obj)
            depth += 1
          }
          out.services[n] = {
            present: true,
            ownKeys: Object.keys(svc).slice(0, 30),
            methods: methods.filter((m) => /stop|abort|interrupt|cancel|halt|kill|end|finish/i.test(m)),
            allMethodCount: methods.length,
          }
        }
        return sendJson(res, 200, out)
      }

      // ── 调试：探测 agent 上的停止方法 ──
      if (path === `${PREFIX}/debug/agent-methods`) {
        if (!guard(req, res, req.method, path)) return
        const sid = url.searchParams.get('id') || ''
        const agents = safeGet(ctx, 'agents')
        const out = { ok: true, sessionId: sid, steps: [] }
        try {
          const handle = agents && typeof agents.get === 'function' ? agents.get(sid) : null
          out.steps.push({ step: 'agents.get', found: Boolean(handle) })
          const agent = handle?.agent || handle
          if (agent) {
            const methods = []
            let o = agent
            let d = 0
            while (o && d < 3) {
              for (const k of Object.getOwnPropertyNames(o)) {
                if (k === 'constructor') continue
                try {
                  if (typeof agent[k] === 'function' && !methods.includes(k)) methods.push(k)
                } catch {
                  /* 忽略 */
                }
              }
              o = Object.getPrototypeOf(o)
              d += 1
            }
            out.steps.push({ step: 'agent.methods', all: methods })
            out.steps.push({
              step: 'agent.stopCandidates',
              hit: methods.filter((m) => /stop|abort|interrupt|cancel|halt|kill|end/i.test(m)),
            })
            out.steps.push({ step: 'agent.keys', keys: Object.keys(agent).slice(0, 40) })
          }
        } catch (e) {
          out.steps.push({ step: 'error', message: String(e?.message || e) })
        }
        return sendJson(res, 200, out)
      }

      // ── 调试：看审批监听器是否注册成功 ──
      if (path === `${PREFIX}/debug/approval`) {
        if (!guard(req, res, req.method, path)) return
        return sendJson(res, 200, {
          ok: true,
          hasOn: typeof ctx.on === 'function',
          pendingCount: pendingApprovals.size,
          pending: [...pendingApprovals.values()].map((v) => v.card),
        })
      }

      if (path === `${PREFIX}/debug/resume`) {
        if (!guard(req, res, req.method, path)) return
        const id = url.searchParams.get('id') || ''
        const out = { ok: true, id, steps: [] }

        const sessions = safeGet(ctx, 'sessions')
        const agents = safeGet(ctx, 'agents')
        out.hasSessions = Boolean(sessions)
        out.hasAgents = Boolean(agents)
        out.sessionsMethods = sessions ? Object.getOwnPropertyNames(Object.getPrototypeOf(sessions)).slice(0, 40) : []
        out.agentsMethods = agents ? Object.getOwnPropertyNames(Object.getPrototypeOf(agents)).slice(0, 40) : []

        // 1) prepare 带不同参数
        if (sessions && typeof sessions.prepare === 'function') {
          for (const [label, arg] of [
            ['string', id],
            ['object', { sessionId: id }],
          ]) {
            try {
              const r = await sessions.prepare(arg)
              out.steps.push({
                step: 'prepare:' + label,
                ok: true,
                type: typeof r,
                keys: r && typeof r === 'object' ? Object.keys(r).slice(0, 20) : [],
              })
            } catch (e) {
              out.steps.push({ step: 'prepare:' + label, error: String(e?.message || e) })
            }
          }
        }

        // 2) get 看有没有
        try {
          const h0 = agents?.get?.(id)
          out.steps.push({ step: 'agents.get', found: Boolean(h0) })
        } catch (e) {
          out.steps.push({ step: 'agents.get', error: String(e?.message || e) })
        }

        // 3) resume 带不同参数
        if (agents && typeof agents.resume === 'function') {
          for (const [label, arg] of [
            ['string', id],
            ['object', { sessionId: id }],
            ['object-id', { id }],
          ]) {
            try {
              const r = await agents.resume(arg)
              out.steps.push({
                step: 'resume:' + label,
                ok: true,
                type: typeof r,
                keys: r && typeof r === 'object' ? Object.keys(r).slice(0, 20) : [],
              })
            } catch (e) {
              out.steps.push({ step: 'resume:' + label, error: String(e?.message || e) })
            }
          }
        }

        // 4) resume 用正确的键名（resumeSessionId）
        if (agents && typeof agents.resume === 'function') {
          for (const [label, arg] of [
            ['resumeSessionId', { resumeSessionId: id }],
            ['resumeSessionId+agentOptions', { resumeSessionId: id, agentOptions: {} }],
            ['resumeSessionId+setup', { resumeSessionId: id, setup: () => {} }],
          ]) {
            try {
              const r = await agents.resume(arg)
              out.steps.push({
                step: label,
                ok: true,
                type: typeof r,
                keys: r && typeof r === 'object' ? Object.keys(r).slice(0, 20) : [],
                hasAgent: Boolean(r?.agent),
                hasFollowup: typeof (r?.agent || r)?.followup === 'function',
              })
            } catch (e) {
              out.steps.push({ step: label, error: String(e?.message || e) })
            }
          }
        }

        return sendJson(res, 200, out)
      }

      if (path === `${PREFIX}/debug/send`) {
        if (!guard(req, res, req.method, path)) return
        const id = url.searchParams.get('id') || ''
        const out = { ok: true, steps: [] }

        const agents = safeGet(ctx, 'agents')
        out.hasAgents = Boolean(agents)
        out.agentMethods = agents ? ['get', 'list', 'resume'].filter((m) => typeof agents[m] === 'function') : []

        // 1) get
        try {
          const h0 = agents?.get?.(id)
          out.steps.push({ step: 'get', result: h0 ? 'found' : 'null', keys: h0 ? Object.keys(h0).slice(0, 15) : [] })
          if (h0) {
            const a = h0.agent || h0
            out.steps.push({
              step: 'agent',
              methods: ['followup', 'steer', 'inject', 'cancel'].filter((m) => typeof a?.[m] === 'function'),
              keys: a ? Object.keys(a).slice(0, 20) : [],
            })
          }
        } catch (e) {
          out.steps.push({ step: 'get', error: String(e?.message || e) })
        }

        // 2) resume
        if (typeof agents?.resume === 'function') {
          try {
            const r = await agents.resume({ sessionId: id })
            out.steps.push({
              step: 'resume',
              ok: true,
              keys: r ? Object.keys(r).slice(0, 20) : [],
              type: typeof r,
            })
            const rh = r?.handle || r
            const ra = rh?.agent || rh
            out.steps.push({
              step: 'resumed-agent',
              methods: ['followup', 'steer', 'inject'].filter((m) => typeof ra?.[m] === 'function'),
            })
          } catch (e) {
            out.steps.push({ step: 'resume', error: String(e?.message || e) })
          }
        }

        return sendJson(res, 200, out)
      }

      if (path === `${PREFIX}/debug/agents`) {
        if (!guard(req, res, req.method, path)) return
        const result = await probeAgents(ctx)
        return sendJson(res, 200, result)
      }
      // ── 诊断：apiProxy 是否可用 ──
      //
      // **这是关键探测**。原版插件不碰 ctx.agents，它走 ctx.get('apiProxy')
      // 里的 sessions.create / prompt / cancel / rename。
      // 如果这条能走通，我就把整个会话层换过去（建会话、停止、归档全都能修）。
      if (path === `${PREFIX}/debug/apiproxy`) {
        if (!guard(req, res, req.method, path)) return

        const out = { ok: true, steps: [] }
        const get = (k) => {
          try { return typeof ctx?.get === 'function' ? ctx.get(k) : null } catch { return null }
        }

        // ① ctx 上有没有 apiProxy
        const proxy = get('apiProxy')
        out.steps.push({
          step: 'ctx.get(apiProxy)',
          available: Boolean(proxy),
          type: proxy ? typeof proxy : 'null',
          keys: proxy ? Object.keys(proxy).slice(0, 40) : [],
        })

        // ② proxy.sessions 有哪些方法
        if (proxy?.sessions) {
          out.steps.push({
            step: 'apiProxy.sessions',
            keys: Object.keys(proxy.sessions),
            methods: Object.keys(proxy.sessions).filter(
              (k) => typeof proxy.sessions[k] === 'function',
            ),
          })
        }

        // ③ 其他关键服务
        for (const svc of ['events', 'workspace', 'llm', 'host']) {
          if (proxy?.[svc]) {
            out.steps.push({
              step: 'apiProxy.' + svc,
              keys: Object.keys(proxy[svc]).slice(0, 20),
            })
          }
        }

        // ③.5 **typertGateway —— 最关键的一项**
        // 原版 impl.js:212 明说：0.2.0 删了 apiProxy，宿主 RPC 全走 typertGateway。
        const tgw = get('typertGateway')
        out.steps.push({
          step: 'ctx.get(typertGateway)',
          available: Boolean(tgw),
          type: tgw ? typeof tgw : 'null',
          hasInvoke: tgw ? typeof tgw.invoke === 'function' : false,
          keys: tgw ? Object.keys(tgw).slice(0, 30) : [],
        })

        // ④ 现有 inject 的服务（对照用）
        for (const svc of ['agents', 'sessions', 'sessionQuery', 'sessionController']) {
          const v = get(svc)
          out.steps.push({
            step: 'ctx.get(' + svc + ')',
            available: Boolean(v),
            keys: v ? Object.keys(v).filter((k) => typeof v[k] === 'function').slice(0, 15) : [],
          })
        }

        return sendJson(res, 200, out)
      }
      if (path === `${PREFIX}/debug/message`) {
        if (!guard(req, res, req.method, path)) return
        const id = url.searchParams.get('id') || ''
        const result = await probeMessages(ctx, id)
        return sendJson(res, 200, result)
      }

      sendJson(res, 404, { ok: false, error: { code: 'not-found', path } })
    } catch (error) {
      ctx.logger?.warn?.(`[mobile-host] ${path} 失败: ${error?.message || error}`)
      if (!res.headersSent) sendJson(res, 500, { ok: false, error: String(error?.message || error) })
    }
  })

  server.on('error', (err) => {
    ctx.logger?.warn?.(`[mobile-host] 端口 ${PORT} 监听失败: ${err?.message || err}`)
  })

  server.listen(PORT, '0.0.0.0', () => {
    ctx.logger?.info?.(`[mobile-host] 已监听 http://0.0.0.0:${PORT}`)

    // A1 预热：启动就把会话列表算一遍，手机第一次开抽屉也是热的
    // （不然冷启那一下就是 3 秒白屏）
    const warm = setTimeout(() => {
      refreshSessionListInBackground(ctx).catch(() => {})
    }, 500)
    warm.unref?.()

    // A7：启动就备好一枚配对码，电脑端/设置页随时能显示
    const pair = setTimeout(() => {
      ensurePairCode().catch(() => {})
    }, 200)
    pair.unref?.()

    // A1 保活：每 30 秒后台刷一次，缓存不会烂透 → 抽屉永远是毫秒级
    const keepAlive = setInterval(() => {
      refreshSessionListInBackground(ctx).catch(() => {})
    }, SESSION_LIST_KEEPALIVE_MS)
    keepAlive.unref?.()
  })

  ctx.effect?.(() => () => {
    try {
      server.close()
    } catch {
      /* 忽略 */
    }
  })
}

// ── 业务实现 ──────────────────────────────────────────

/**
 * 带超时的 await：超时后抛 `timeout` 错误，由调用方兜底。
 *
 * 为什么需要：`sessionQuery` 的每个方法都是宿主 RPC，某个会话的日志损坏 /
 * 磁盘卡住时，那一个调用会一直挂着 —— 串在列表里就是「整页白屏」。
 * 列表这种「聚合 13 份数据」的接口，必须每一份都有独立上限。
 */
function withTimeout(promise, ms, label = '') {
  if (!(ms > 0)) return promise
  let timer = null
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('timeout' + (label ? ':' + label : ''))), ms)
    timer.unref?.()
  })
  return Promise.race([promise, timeout]).finally(() => {
    if (timer) clearTimeout(timer)
  })
}

/**
 * 幂等执行（A4）。
 *
 * 场景：手机在弱网下重投 `POST /session/new`，之前会建出两个会话。
 * 同一 `requestId` 只跑一次，后续请求直接拿**第一次的结果**（同一个 Promise）。
 *
 * 失败的请求不进缓存（抛错即删），这样用户重试仍是有效的。
 */
const IDEMPOTENCY_TTL_MS = 10 * 60 * 1000
const IDEMPOTENCY_MAX = 200
const idempotencyStore = new Map()

function runIdempotent(key, fn) {
  if (!key) return fn()

  const now = Date.now()
  const hit = idempotencyStore.get(key)
  if (hit && now - hit.at < IDEMPOTENCY_TTL_MS) return hit.promise

  const promise = (async () => {
    try {
      return await fn()
    } catch (e) {
      idempotencyStore.delete(key)
      throw e
    }
  })()

  if (idempotencyStore.size >= IDEMPOTENCY_MAX) {
    const oldest = idempotencyStore.keys().next().value
    idempotencyStore.delete(oldest)
  }
  idempotencyStore.set(key, { at: now, promise })
  return promise
}

/**
 * 会话列表缓存。
 *
 * 实测：13 个会话的列表要 2.5 秒（每个都要 readSession 读 6.5MB 压缩日志）。
 * 手机每次打开 App、每次从聊天页返回都拉一次 —— 不缓存完全没法用。
 *
 * 三级策略（A1）：
 *   ① 10 秒内：直接返回缓存（0ms）
 *   ② 10~60 秒：**先返回旧数据**，后台刷新（stale-while-revalidate）
 *      —— 抽屉打开永远是毫秒级，新会话最多晚 10 秒出现
 *   ③ 超过 60 秒 / 首次：同步构建
 */
const SESSION_LIST_TTL_MS = 10000
/**
 * 过期但仍可用的窗口（stale-while-revalidate）。
 *
 * 原来 60 秒：用户离开 App 一分钟再回来就是一次 2 秒冷启（线上实测 1981ms）。
 * 放宽到 5 分钟后，抽屉打开永远是毫秒级，后台刷新负责追新。
 */
const SESSION_LIST_STALE_MS = 300000
/** 后台保活刷新间隔：让缓存基本不会「烂透」到要同步构建 */
const SESSION_LIST_KEEPALIVE_MS = 30000
/** 宿主 listSessions 的硬上限：超了就返回已有缓存，不让手机空转 */
const LIST_SESSIONS_TIMEOUT_MS = 1500
/** 批量读标题的上限：超了就没标题（列表仍可用） */
const TITLES_TIMEOUT_MS = 1200
/** 单个会话「是否为空」判定的上限 */
const EMPTY_CHECK_TIMEOUT_MS = 800
/** 单条预览的上限 */
const PREVIEW_TIMEOUT_MS = 700
/** 首条用户消息预览的上限（A8） */
const FIRST_PREVIEW_TIMEOUT_MS = 1200
/** 首条消息摘要最多取多少字（题目要求 20~24） */
const FIRST_PREVIEW_MAX = 24
/** 每轮后台预热最多补多少条 */
const FIRST_PREVIEW_BATCH = 20
/** 后台预热的并发上限（一次读 20 份大日志会把磁盘打满） */
const FIRST_PREVIEW_CONCURRENCY = 4

/**
 * 首条用户消息摘要缓存（A8）：sessionId → { text, at }
 *
 * 背景：手机上 13 个会话 title 全空、preview 也只有一条，抽屉里只能显示成
 * 「DSH-Workspace · #cb110e」——短 ID 对用户毫无意义。
 *
 * 三条硬约束：
 *   · **不许伪造**：读不到 / 确实没有消息 → 留空，由 App 回退「工作区 · 相对时间」
 *   · **不许拿会话短 ID 当标题**
 *   · **绝不进 /sessions 关键路径**：全部后台算，冷启不许被打回秒级（A1 的红线）
 */
const firstPreviewCache = new Map()
const firstPreviewPending = new Set()
let sessionListCache = { at: 0, body: null }
let sessionListRefresh = null

/** 后台刷新（同一时刻只跑一个，避免雪崩） */
function refreshSessionListInBackground(ctx) {
  if (sessionListRefresh) return sessionListRefresh
  sessionListRefresh = (async () => {
    try {
      const body = await buildSessionList(ctx)
      if (body?.ok) sessionListCache = { at: Date.now(), body }
    } catch (e) {
      ctx?.logger?.warn?.('dsh-mobile-host: 会话列表后台刷新失败: ' + String(e?.message || e))
    } finally {
      sessionListRefresh = null
    }
  })()
  return sessionListRefresh
}

async function listSessions(ctx) {
  const now = Date.now()
  const age = now - (sessionListCache.at || 0)
  if (sessionListCache.body && age < SESSION_LIST_TTL_MS) {
    return sessionListCache.body
  }
  // 过期但还没烂透：立刻返回旧的，后台刷新
  if (sessionListCache.body && age < SESSION_LIST_STALE_MS) {
    refreshSessionListInBackground(ctx)
    return sessionListCache.body
  }
  const body = await buildSessionList(ctx)
  if (body.ok) sessionListCache = { at: now, body }
  return body
}

/**
 * 已归档会话 ID 集合（本地文件）。
 *
 * 为什么不用宿主的 `workspace.list`：当前 DSH 版本没有这个方法
 * （实测 "workspace/list: no active Remote method exports this endpoint"），
 * 但 `workspace.archiveSession` 存在且回执带全量 `archivedSessionIds`。
 *
 * 所以归档时把那份全量清单存下来，列表时按它过滤。
 * 每次归档都会覆盖成最新全量，缓存自愈不会漂移。
 */
const ARCHIVED_FILE = (() => {
  try {
    const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
    return path.join(home, 'lingji', 'archived-sessions.json')
  } catch {
    return null
  }
})()

let archivedCache = null
let archivedCacheAt = 0
/** 上次读归档清单的结果状态：{ ok, code } —— 让 /sessions 能把「读不到」说清楚 */
let archivedState = { ok: true, code: '' }

/**
 * 读归档清单。
 *
 * A5：**不允许静默当「没归档」**。区分三种情况：
 *   · 文件不存在（首次安装，正常）→ ok:true，空集合
 *   · 文件坏掉（JSON 解析失败）→ ok:false, code:'archived-store-corrupt'
 *   · 读失败（权限 / 磁盘）→ ok:false, code:'archived-store-unreadable'
 *
 * 坏掉/读失败时仍然按空集合继续跑（列表不能被归档文件拖死），
 * 但状态会带进 `/sessions` 的 `archive` 字段，App 和日志都能看见。
 */
async function loadArchivedSet() {
  const now = Date.now()
  if (archivedCache && now - archivedCacheAt < 5000) return archivedCache

  const set = new Set()
  let state = { ok: true, code: '' }
  if (!ARCHIVED_FILE) {
    state = { ok: false, code: 'archived-store-missing-path' }
  } else {
    try {
      const txt = await fsp.readFile(ARCHIVED_FILE, 'utf8')
      const arr = JSON.parse(txt)
      if (!Array.isArray(arr)) {
        state = { ok: false, code: 'archived-store-corrupt' }
      } else {
        for (const id of arr) if (typeof id === 'string') set.add(id)
      }
    } catch (e) {
      if (e?.code === 'ENOENT') {
        // 首次安装 / 从没归档过：正常
        state = { ok: true, code: '' }
      } else if (e instanceof SyntaxError) {
        state = { ok: false, code: 'archived-store-corrupt' }
      } else {
        state = { ok: false, code: 'archived-store-unreadable' }
      }
    }
  }

  archivedState = state
  archivedCache = set
  archivedCacheAt = now
  return set
}

/** 归档清单当前状态（供 /sessions 与 /health 使用） */
function archivedStatus() {
  return {
    ok: archivedState.ok,
    code: archivedState.code,
    size: archivedCache ? archivedCache.size : 0,
    path: ARCHIVED_FILE || '',
  }
}

/**
 * 归档成功后，用回执里的全量清单覆盖本地缓存。
 *
 * A5：写盘用「临时文件 + rename」原子替换，避免断电/崩溃写出半个 JSON
 * 之后被当成 `archived-store-corrupt`。
 */
async function saveArchivedSet(ids, log = () => {}) {
  archivedCache = null
  archivedCacheAt = 0
  archivedState = { ok: true, code: '' }
  try {
    if (!ARCHIVED_FILE) return
    await fsp.mkdir(path.dirname(ARCHIVED_FILE), { recursive: true })
    const tmp = ARCHIVED_FILE + '.tmp'
    await fsp.writeFile(tmp, JSON.stringify(ids, null, 0), 'utf8')
    await fsp.rename(tmp, ARCHIVED_FILE)
  } catch (e) {
    log('dsh-mobile-host: 写归档缓存失败: ' + String(e?.message || e))
  }
}

/**
 * 判空会话（无 user/message 且事件极少）。
 *
 * 并发 + 每条独立超时：某个会话日志卡住只影响它自己，
 * 超时一律「当作非空保留」—— 宁可列表留一个空壳，也不吞掉正常会话。
 */
async function computeEmptySet(ctx, visible) {
  const emptySet = new Set()
  const q = safeGet(ctx, 'sessionQuery')
  if (!q || typeof q.listEvents !== 'function') return emptySet

  const targets = visible.slice(0, 30)
  const results = await Promise.all(
    targets.map(async (item) => {
      try {
        const evs = await withTimeout(
          Promise.resolve(q.listEvents(item.id)),
          EMPTY_CHECK_TIMEOUT_MS,
          'listEvents',
        )
        const arr = evs || []
        const hasUser = arr.some((e) => String(e?.type || '') === 'user/message')
        return (!hasUser && arr.length < 8) ? item.id : null
      } catch {
        return null
      }
    }),
  )
  for (const id of results) if (id) emptySet.add(id)
  return emptySet
}

// ── 配对码（A7）──────────────────────────────────────────
//
// 背景：`POST /devices/issue` 只允许回环地址（防公网自签令牌），于是手机
// 走 Wi-Fi / 公网连上后根本拿不到令牌 —— 抽屉永远空。
//
// 这里提供一条**带配对码**的签发路径：
//   · 电脑端（或 App 设置页）从回环地址取 6 位码
//   · 手机带码调 `POST /devices/pair`，校验通过即签发 `lj_` 令牌
//
// 安全约束（一条都不许放宽）：
//   · 码 5 分钟有效
//   · 最多试 5 次，超了直接作废（防爆破）
//   · 用后立即失效
//   · 所有失败一律返回同一个 403，不泄漏「码是否存在 / 错在哪」
const PAIR_CODE_TTL_MS = 5 * 60 * 1000
const PAIR_MAX_ATTEMPTS = 5
const PAIRING_FILE = (() => {
  try {
    const dir = process.env.LINGJI_DATA_DIR ||
      path.join(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'), 'lingji')
    return path.join(dir, 'pairing.json')
  } catch {
    return null
  }
})()

/** 内存里的当前配对码状态：{ code, createdAt, expiresAt, attempts } */
let pairState = null

/** 生成 6 位数字码（crypto，不用 Math.random） */
function newPairCode() {
  return String(crypto.randomInt(0, 1000000)).padStart(6, '0')
}

/** 新建一枚码并落盘（覆盖旧的） */
async function issuePairCode() {
  const now = Date.now()
  pairState = {
    code: newPairCode(),
    createdAt: now,
    expiresAt: now + PAIR_CODE_TTL_MS,
    attempts: 0,
  }
  try {
    if (PAIRING_FILE) {
      await fsp.mkdir(path.dirname(PAIRING_FILE), { recursive: true })
      const tmp = PAIRING_FILE + '.tmp'
      await fsp.writeFile(tmp, JSON.stringify(pairState), 'utf8')
      await fsp.rename(tmp, PAIRING_FILE)
    }
  } catch {
    /* 落盘失败不影响内存态：内存里的码仍然可用 */
  }
  return pairState
}

/** 取当前有效的码；过期或不存在就换一枚新的 */
async function ensurePairCode() {
  const now = Date.now()
  if (!pairState) {
    // 先试着读盘：DSH 重启后码不该立刻变（用户屏幕上的码可能还没过期）
    try {
      if (PAIRING_FILE) {
        const txt = await fsp.readFile(PAIRING_FILE, 'utf8')
        const parsed = JSON.parse(txt)
        if (parsed && typeof parsed.code === 'string' && parsed.expiresAt > now &&
          (parsed.attempts || 0) < PAIR_MAX_ATTEMPTS) {
          pairState = parsed
          return pairState
        }
      }
    } catch {
      /* 没有 / 坏了：直接发新的 */
    }
    return issuePairCode()
  }
  if (pairState.expiresAt <= now || (pairState.attempts || 0) >= PAIR_MAX_ATTEMPTS) {
    return issuePairCode()
  }
  return pairState
}

/**
 * 校验配对码。
 *
 * @returns {'ok'|'bad'|'expired'|'locked'} 只有 'ok' 会签发令牌
 */
async function checkPairCode(input) {
  const code = String(input || '').replace(/\D/g, '')
  if (code.length !== 6) return 'bad'

  const state = await ensurePairCode()
  const now = Date.now()
  if (state.expiresAt <= now) return 'expired'
  if ((state.attempts || 0) >= PAIR_MAX_ATTEMPTS) return 'locked'

  // 定长比较，避免时序侧信道
  const a = Buffer.from(code)
  const b = Buffer.from(state.code)
  const same = a.length === b.length && crypto.timingSafeEqual(a, b)

  if (!same) {
    state.attempts = (state.attempts || 0) + 1
    if (state.attempts >= PAIR_MAX_ATTEMPTS) {
      // 试满即作废：换新码，旧码再怎么试也没用
      await issuePairCode()
      return 'locked'
    }
    try {
      if (PAIRING_FILE) await fsp.writeFile(PAIRING_FILE, JSON.stringify(state), 'utf8')
    } catch {
      /* 忽略 */
    }
    return 'bad'
  }

  // 用后即失效
  pairState = null
  try {
    if (PAIRING_FILE) await fsp.unlink(PAIRING_FILE)
  } catch {
    /* 文件可能已不存在 */
  }
  return 'ok'
}

/** 当前码的展示信息（只给回环地址用） */
async function pairingInfo() {
  const state = await ensurePairCode()
  return {
    code: state.code,
    expiresAt: state.expiresAt,
    ttlMs: Math.max(0, state.expiresAt - Date.now()),
    attemptsLeft: Math.max(0, PAIR_MAX_ATTEMPTS - (state.attempts || 0)),
    maxAttempts: PAIR_MAX_ATTEMPTS,
  }
}

/**
 * 读某会话的「第一条用户消息」，裁成 24 字摘要。
 *
 * @returns 摘要文本；读不到 / 没有用户消息 → 空串（**不伪造**）
 */
async function readFirstUserPreview(ctx, id) {
  const q = safeGet(ctx, 'sessionQuery')
  if (!q || typeof q.readSession !== 'function') return ''

  const events = await withTimeout(
    Promise.resolve(q.readSession(id)),
    FIRST_PREVIEW_TIMEOUT_MS,
    'first-preview',
  )

  for (const ev of events || []) {
    if (String(ev?.type || '') !== 'user/message') continue
    // extractText 已处理 content blocks / 纯字符串两种形态
    const text = String(extractText(ev) || '').replace(/\s+/g, ' ').trim()
    if (!text) continue
    return text.length > FIRST_PREVIEW_MAX ? text.slice(0, FIRST_PREVIEW_MAX) + '…' : text
  }
  return ''
}

/**
 * 后台补首条消息摘要。
 *
 * **不 await**：调用方（buildSessionList）拿到列表就返回，
 * 摘要算好后直接写进缓存里的同一批 item，下次请求自然带上。
 */
function warmFirstPreviews(ctx, items) {
  const targets = items
    .filter((it) => !it.preview && !firstPreviewCache.has(it.id) && !firstPreviewPending.has(it.id))
    .slice(0, FIRST_PREVIEW_BATCH)
  if (targets.length === 0) return

  for (const it of targets) firstPreviewPending.add(it.id)

  // 分批跑，避免同时读 20 份大日志
  ;(async () => {
    for (let i = 0; i < targets.length; i += FIRST_PREVIEW_CONCURRENCY) {
      const chunk = targets.slice(i, i + FIRST_PREVIEW_CONCURRENCY)
      await Promise.all(chunk.map(async (it) => {
        try {
          const text = await readFirstUserPreview(ctx, it.id)
          // 读不到也缓存空串：避免每轮预热都去重读同一份坏日志
          firstPreviewCache.set(it.id, { text, at: Date.now() })
          if (text) it.preview = text
        } catch {
          /* 超时/读失败：留空，不伪造 */
        } finally {
          firstPreviewPending.delete(it.id)
        }
      }))
    }
  })().catch(() => {})
}

async function buildSessionList(ctx) {
  const query = ctx.sessionQuery
  if (!query || typeof query.listSessions !== 'function') {
    return { ok: false, error: { code: 'session-query-unavailable' } }
  }

  // 宿主 RPC 也要有上限：listSessions 自己挂住时不能让整个抽屉跟着挂
  const list = (await withTimeout(
    Promise.resolve(query.listSessions()),
    LIST_SESSIONS_TIMEOUT_MS,
    'listSessions',
  )) || []
  const collected = []

  for (const row of list) {
    const header = row.header || row
    const id = header.id
    if (!id) continue
    collected.push({
      id,
      createdAt: header.createdAt || 0,
      cwd: header.cwd || '',
      origin: header.origin || '',
      parentId: header.parentSession || null,
      live: Boolean(row.live),
      persisted: Boolean(row.persisted),
    })
  }

  // 先算出「要上手机的会话」（不依赖标题），这样标题和空会话判定可以**并发**跑
  const items = collected.map((c) => ({
    id: c.id,
    title: '',
    createdAt: c.createdAt,
    updatedAt: c.createdAt,
    cwd: c.cwd,
    live: c.live,
    persisted: c.persisted,
    parentId: c.parentId,
  }))

  // 子代理会话不上手机
  const visible = items.filter((_, i) => collected[i].origin !== 'subagent')
  visible.sort((a, b) => b.createdAt - a.createdAt)

  const [titleMap, emptySet] = await Promise.all([
    withTimeout(
      batchTitles(query, collected.map((c) => c.id)),
      TITLES_TIMEOUT_MS,
      'titles',
    ).catch(() => new Map()),
    computeEmptySet(ctx, visible),
  ])
  for (const item of visible) item.title = titleMap.get(item.id) || ''

  // 预热：判断哪些是空会话（无用户消息），空的从列表里去掉
  //
  // **并行做，且限制并发**：之前是串行 for 循环，13 个会话就是 13 × 200ms = 2.6 秒。
  // 并行后总耗时约等于最慢那一个。
  const filtered0 = visible.filter((it) => !emptySet.has(it.id))

  // ── 剔除已归档 ──
  //
  // **归档状态存在本地文件**，原因：
  //   · `sessionQuery.listSessions()` 列的是磁盘上所有会话，不看归档标记
  //   · `workspace.list` 在当前 DSH 上**不存在**
  //     （实测报 "no active Remote method exports this endpoint"）
  //   · 但 `workspace.archiveSession` **存在**，回执里带完整
  //     `{ archivedSessionIds: [...] }` —— 每次归档都给一份全量清单
  //
  // 所以：归档时把回执清单落盘，列表时按它过滤。
  // 归档接口每次返回全量，本地缓存会自愈（不会漂移）。
  const archivedSet = await loadArchivedSet()
  const filtered = filtered0.filter((it) => !archivedSet.has(it.id))
  const archivedDebug = { size: archivedSet.size }
  const archiveStatusInfo = archivedStatus()

  // 给最前面 N 条补上「最后一条消息」的预览（只取前 6 条，避免大量读盘）
  const previewLimit = Math.min(filtered.length, 6)
  await Promise.all(
    filtered.slice(0, previewLimit).map(async (item) => {
      try {
        // 只要最后一条，给一小页就够（不拉全量）
        // **单条上限 700ms**：某个会话日志烂掉时，预览缺失无所谓，列表不能等它
        const result = await withTimeout(
          readMessages(ctx, item.id, { limit: 8 }),
          PREVIEW_TIMEOUT_MS,
          'preview',
        )
        if (!result.ok || !result.messages.length) return
        // 倒着找最后一条有内容的
        for (let i = result.messages.length - 1; i >= 0; i--) {
          const m = result.messages[i]
          if (m.role !== 'tool' && m.text) {
            item.preview = m.text.replace(/\s+/g, ' ').slice(0, 80)
            item.previewRole = m.role
            if (m.time) item.updatedAt = m.time
            break
          }
        }
      } catch {
        /* 单条失败忽略 */
      }
    }),
  )

  // 加上预览和时间后重排（最新消息在前）
  filtered.sort((a, b) => (b.updatedAt || b.createdAt) - (a.updatedAt || a.createdAt))

  // ── A8：preview 回退 ──
  //
  // 上一段只给前 6 条补了「最后一条消息」，其余全空。这里补「第一条用户消息」：
  //   · 先贴缓存里已算好的（预热 / 上一轮后台算的）
  //   · 剩下的丢后台继续算 —— **绝不 await**，否则冷启会被拉回秒级（A1 红线）
  for (const item of filtered) {
    if (item.preview) continue
    const hit = firstPreviewCache.get(item.id)
    if (hit && hit.text) item.preview = hit.text
  }
  warmFirstPreviews(ctx, filtered)

  return {
    ok: true,
    count: filtered.length,
    items: filtered,
    __archiveDebug: archivedDebug,
    // A5：归档清单读不到时走这里，不再静默当「没归档」
    archive: archiveStatusInfo,
  }
}

/** 批量取标题 */
async function batchTitles(query, ids) {
  const map = new Map()
  if (!ids?.length) return map

  try {
    if (typeof query.readTitleSnapshots === 'function') {
      const snaps = await query.readTitleSnapshots(ids)
      for (const snap of snaps || []) {
        const id = snap?.sessionId || snap?.id
        if (!id) continue

        // 实测结构：{ sessionId, status, value: { session, title: { title, source, ... } } }
        const v = snap?.value
        const raw =
          v?.title?.title ?? // ← 真正的位置
          v?.title ??
          snap?.title?.title ??
          snap?.title

        if (typeof raw === 'string' && raw.trim()) {
          map.set(id, raw.trim().replace(/\s+/g, ' ').slice(0, 80))
        }
      }
    }
  } catch {
    /* 忽略 */
  }

  return map
}

/**
 * 读会话消息：用 readSession 拿完整日志（含正文），再裁成手机要的形状。
 *
 * 实测事件形状（readSession 返回）：
 *   { sessionId, seq, type, time, surface, ... }  ← 顶层是元数据
 *   正文在各种嵌套字段里，需要逐个探。
 */
// 消息派生结果缓存：sessionId → { key, at, messages }
// key 用「事件总数 + 最后一帧 seq」当指纹，事件没变就直接返上次算好的
const messageCache = new Map()

/** 清掉某个会话的消息缓存（建会话/发送后要失效） */
function messagesCacheClear(sessionId) {
  messageCache.delete(sessionId)
}
const MESSAGE_CACHE_MAX = 20
/**
 * 缓存有效期。
 *
 * 读盘成本实测：一个 681KB 的会话文件，JSON.parse 就要 95ms，
 * 加上派生和序列化，一次完整读取约 300ms。
 *
 * 而手机反复进出同一会话、向上翻页、SSE 每 700ms 轮询，都会触发这个成本。
 * 15 秒缓存能覆盖这些重复访问，又不会让新消息延迟太久（流式推送另有增量机制）。
 */
const MESSAGE_CACHE_TTL_MS = 15000

async function readMessages(ctx, sessionId, options = {}) {
  const query = ctx.sessionQuery
  if (!query || typeof query.readSession !== 'function') {
    return { ok: false, error: { code: 'read-session-unavailable' } }
  }

  // ── 先看有没有新鲜缓存（短 TTL），避免每次都读盘 ──
  //
  // 关键：读一个会话要 300ms（底层是 6.5MB 的 zstd 压缩日志，每次都要解压）。
  // 而手机反复进出、快速翻页、SSE 每 700ms 轮询都会触发 —— 不缓存的话完全没法用。
  const now = Date.now()
  const hit = messageCache.get(sessionId)
  const ttl = options.fresh ? 0 : MESSAGE_CACHE_TTL_MS
  // partial 缓存只够「要尾部」，翻页/全量必须重新读
  const needFull = options.beforeSeq !== undefined || (options.limit !== undefined && Number(options.limit) <= 0)
  const usable = hit && (!hit.partial || !needFull)
  if (usable && now - hit.at < ttl) {
    // 命中时刷新时间（真 LRU：频繁访问的会话不会因为「上次构建得早」被淘汰）
    hit.at = now
    messageCache.delete(sessionId)
    messageCache.set(sessionId, hit)
    return paginateMessages(hit.messages, sessionId, options)
  }

  const raw = await query.readSession(sessionId)
  const events = Array.isArray(raw) ? raw : raw?.events || raw?.items || []

  // 指纹：事件条数 + 末帧 seq。事件追加时一定变，清空/重写也变
  const lastSeq = events.length > 0 ? (events[events.length - 1]?.seq ?? 0) : 0
  const fingerprint = events.length + ':' + lastSeq

  // ── 增量派生：只要最后一页时，不必派生全部事件 ──
  //
  // 实测：681KB 的会话文件，一次全量派生要 300ms。
  // 而手机打开会话只要最后 60 条 —— 从后往前派生，够了就停，
  // 能把大会话的首屏时间压到几十毫秒。
  // 翻页（beforeSeq 指向更早）或 limit=0（全量）时才走完整路径。
  const wantTail = options.limit !== undefined && Number(options.limit) > 0 &&
    options.beforeSeq === undefined

  let merged = null
  if (hit && hit.key === fingerprint) {
    merged = hit.messages
    // 刷新时间戳并重排（真 LRU）
    messageCache.delete(sessionId)
    messageCache.set(sessionId, { key: fingerprint, at: now, messages: merged })
  }

  if (!merged) {
    const messages = []

    // ── 增量派生：只要尾部时从后往前扫 ──
    //
    // 全量派生 1369 条要 300ms，但手机首屏只要最后 60 条。
    // 从后往前收集，够 2 倍余量（防工具合并后不够）就停，能省掉 90% 的工作。
    // 代价：跳过的事件不做 system-injected 过滤，但那些都在会话开头，
    // 只要尾部的场景根本碰不到。
    const tailTarget = wantTail ? Number(options.limit) * 2 : 0
    let scanEvents = events
    if (wantTail && events.length > tailTarget * 2) {
      // 从末尾往上找够足够的「消息类」事件
      let count = 0
      let startIdx = events.length
      for (let i = events.length - 1; i >= 0; i--) {
        const t = String(events[i]?.type || '')
        if (t === 'user/message' || t === 'assistant/message' || t === 'tool/call' || t === 'tool/result') {
          count++
          if (count >= tailTarget) { startIdx = i; break }
        }
      }
      // 多留 20 条余量，避免工具合并在边界上断掉
      scanEvents = events.slice(Math.max(0, startIdx - 20))
    }

    for (const ev of scanEvents) {
      const type = String(ev?.type || ev?.eventType || '')

      if (type === 'user/message') {
        const text = extractText(ev)
        if (!text) continue
        // 过滤系统注入的提示（workspace instructions / system-reminder）
        if (isSystemInjected(text)) continue
        const item = { role: 'user', text, time: ev.time || 0, seq: ev.seq ?? 0 }
        const imgs = extractImageIds(ev)
        if (imgs.length > 0) item.images = imgs
        messages.push(item)
        continue
      }

      if (type === 'assistant/message') {
        const text = extractText(ev)
        if (!text) continue
        const item = {
          role: 'assistant',
          text,
          time: ev.time || 0,
          seq: ev.seq ?? 0,
        }
        const imgs = extractImageIds(ev)
        if (imgs.length > 0) item.images = imgs
        // 轮号：App 用它把同一轮的过程清单归到一起
        const turn = ev?.data?.turn
        if (typeof turn === 'number') item.turn = turn
        // token 用量：电脑版底部那行「12 轮 · 67 步 · 159 tok/s」
        const usage = ev?.data?.usage
        if (usage && typeof usage === 'object') {
          const u = {}
          if (typeof usage.inputTokens === 'number') u.inputTokens = usage.inputTokens
          if (typeof usage.outputTokens === 'number') u.outputTokens = usage.outputTokens
          if (typeof usage.cachedTokens === 'number') u.cachedTokens = usage.cachedTokens
          if (Object.keys(u).length > 0) item.usage = u
        }
        messages.push(item)
        continue
      }

      if (type === 'tool/call') {
        const name = pickToolName(ev)
        if (!name) continue
        // A6 wire-cut：**只下发工具身份**（name + seq + time），
        // 参数摘要一律不下发 —— 参数里常有整段代码/路径/命令，体积大且没必要。
        // 失败/耗时仍由下面的 tool/result 分支合并上来（那是状态，不是正文）。
        messages.push({ role: 'tool', text: name, time: ev.time || 0, seq: ev.seq ?? 0 })
        continue
      }

      if (type === 'tool/result') {
        // 结果不单独显示，但把「成功/失败」和耗时并到上一条工具调用上
        const state = toolResultState(ev)
        if (state) {
          for (let i = messages.length - 1; i >= 0; i--) {
            if (messages[i].role === 'tool') {
              if (state.ok === false) messages[i].failed = true
              if (state.durationMs) messages[i].durationMs = state.durationMs
              break
            }
          }
        }
        continue
      }
    }

    messages.sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))

    // 连续的工具调用合并成一条
    //
    // **收集整个对象而不是只收 text**：`failed`（红点）、`durationMs`（耗时）
    // 是 tool/call 和 tool/result 两个分支辛苦算出来的，只搬 text 会全丢。
    // 注意：`detail`（工具参数摘要）按 A6 wire-cut 已经不下发，这里不再搬。
    merged = []
    let pendingTools = []
    const flushTools = (tail) => {
      if (pendingTools.length === 0) return
      const first = pendingTools[0]
      const last = pendingTools[pendingTools.length - 1]
      const item = {
        role: 'tool',
        text: pendingTools.length === 1
          ? first.text
          : first.text + ' 等 ' + pendingTools.length + ' 项',
        time: tail ? tail.time : last.time,
        seq: tail ? tail.seq : (last.seq ?? 0),
      }
      // 参数摘要属于 wire-cut 裁剪范围（A6），这里不再下发
      // 任一失败就标红
      if (pendingTools.some((t) => t.failed)) item.failed = true
      // 耗时累加（一批工具的总耗时更有意义）
      const totalMs = pendingTools.reduce((sum, t) => sum + (t.durationMs || 0), 0)
      if (totalMs > 0) item.durationMs = totalMs
      // 单次调用的轮号
      if (first.turn !== undefined) item.turn = first.turn

      merged.push(item)
      pendingTools = []
    }

    for (const m of messages) {
      if (m.role === 'tool') {
        pendingTools.push(m)
        continue
      }
      flushTools({ time: m.time, seq: (m.seq ?? 0) - 1 })
      merged.push(m)
    }
    flushTools(null)

    // 同一轮的多段 assistant 文本合并成一条（消除「文字块 + 工具行 + 文字块」割裂）
    merged = mergeAssistantTurns(merged)


    // 存缓存。
    //
    // 增量派生只拿到尾部几十条，所以要标记 `partial: true` ——
    // 下次只要尾部时可以直接命中；但要翻页（需要完整历史）时必须重新读。
    if (messageCache.size >= MESSAGE_CACHE_MAX) {
      const oldest = messageCache.keys().next().value
      messageCache.delete(oldest)
    }
    messageCache.set(sessionId, {
      key: fingerprint,
      at: Date.now(),
      messages: merged,
      partial: wantTail,
    })
  }

  return paginateMessages(merged, sessionId, options)
}

/**
 * 搜索会话 —— **只匹配标题和工作区名，不读正文**。
 *
 * ## 为什么改
 *
 * 之前跨会话搜正文：每个会话要 readMessages（6.5MB 压缩日志，300ms+），
 * 扫 25 个会话要好几秒，结果还是一堆片段噪音。
 *
 * H哥 的原话：「搜索可以不用命中会话内容，命中某个任务就好。
 * 内容那种上下文量大就很难做。」
 *
 * 所以现在：标题 + 工作区名 + 预览文本，**纯内存匹配，毫秒级**。
 *
 * ## 结果形状
 *
 * 每个命中的会话返回一条，带匹配位置的片段（用于高亮）。
 * 前端不需要区分「命中几条」——它就是要找到那个会话。
 */
async function searchSessions(ctx, keyword) {
  const list = await listSessions(ctx)
  if (!list.ok) return list

  const kw = keyword.toLowerCase().trim()
  if (!kw) {
    return { ok: true, query: keyword, scanned: 0, total: list.count, count: 0, results: [] }
  }

  const results = []

  for (const item of list.items) {
    const title = String(item.title || '')
    const cwd = String(item.cwd || '')
    const preview = String(item.preview || '')
    const wsName = cwd ? cwd.replace(/\\/g, '/').split('/').filter(Boolean).pop() || cwd : ''

    // 命中优先级：标题 > 工作区名 > 预览
    let where = ''
    let hitText = ''
    if (title.toLowerCase().includes(kw)) {
      where = 'title'
      hitText = title
    } else if (wsName.toLowerCase().includes(kw)) {
      where = 'workspace'
      hitText = wsName
    } else if (preview.toLowerCase().includes(kw)) {
      where = 'preview'
      hitText = preview
    }
    if (!where) continue

    results.push({
      sessionId: item.id,
      title: title || '未命名会话',
      cwd,
      workspace: wsName,
      live: Boolean(item.live),
      updatedAt: item.updatedAt || item.createdAt || 0,
      hitCount: 1,
      matchedIn: where,
      hits: [
        {
          seq: 0,
          role: 'summary',
          // 用 \u0001 标记命中位置，手机端据此高亮
          snippet: buildSnippet(hitText, kw),
          time: item.updatedAt || item.createdAt || 0,
        },
      ],
    })
  }

  // 标题命中的排前面，然后按更新时间
  results.sort((a, b) => {
    const rank = (x) => (x.matchedIn === 'title' ? 0 : x.matchedIn === 'workspace' ? 1 : 2)
    const d = rank(a) - rank(b)
    return d !== 0 ? d : (b.updatedAt - a.updatedAt)
  })

  return {
    ok: true,
    query: keyword,
    scanned: list.items.length,
    total: list.count,
    count: results.length,
    results,
  }
}

/** 截一段带命中标记的片段（服务端用 \u0001 包住命中词） */
function buildSnippet(text, kw) {
  const lower = text.toLowerCase()
  const i = lower.indexOf(kw)
  if (i < 0) return text.slice(0, 80)
  const start = Math.max(0, i - 20)
  const end = Math.min(text.length, i + kw.length + 40)
  return (
    (start > 0 ? '…' : '') +
    text.slice(start, i) +
    '\u0001' +
    text.slice(i, i + kw.length) +
    '\u0001' +
    text.slice(i + kw.length, end) +
    (end < text.length ? '…' : '')
  )
}

/**
 * 同一轮的多段 assistant 文本合并成一条。
 *
 * ## 为什么在派生层做
 *
 * 一轮回复里 AI 会「说一段 → 调工具 → 再说一段」。电脑端是一个气泡，
 * 我们之前每段生成一条消息，手机上就是「文字块1 / 工具行 / 文字块2」，
 * 视觉被切碎（H哥 2026-12-11 截图确认）。
 *
 * ## 规则
 *
 * - 只在 `turn` 是数字且相同、且中间没有 user 消息时合并（工具行不打断合并）；
 * - `text` 用 `'\n\n'` 连接；`seq` 取**最后一段**（分页/排序才对）；
 * - `usage` 各数值字段累加；`time` 取**第一段**（轮次开始时间）；
 * - 图片 id 去重合并；`turn` 保留；
 * - 合并结果落在**最后一段的位置**，紧随其后的工具行排在气泡后面 ——
 *   保证 `seq` 仍然递增，`paginateMessages` 的 beforeSeq 切页不会错位。
 *
 * 不改底层事件日志，只影响派生输出。
 */
function mergeAssistantTurns(list) {
  const collapsed = []
  let bundle = null

  const flush = () => {
    if (!bundle) return
    // 气泡 + 这一轮挂在它后面的工具行，按 seq 排好再落位 ——
    // 合并后 seq 变成「最后一段」的值，直接 push 会破坏递增，分页会错位
    const group = [bundle.item, ...bundle.tail]
    group.sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
    for (const m of group) collapsed.push(m)
    bundle = null
  }

  for (const m of list) {
    if (m.role === 'assistant' && typeof m.turn === 'number') {
      if (bundle && bundle.turn === m.turn) {
        const item = bundle.item
        item.text = item.text + '\n\n' + m.text
        // 分页靠 seq，必须取最后一段
        item.seq = m.seq ?? item.seq
        if (m.usage) {
          const usage = Object.assign({}, item.usage || {})
          for (const [k, v] of Object.entries(m.usage)) {
            if (typeof v === 'number') usage[k] = (usage[k] || 0) + v
          }
          item.usage = usage
        }
        if (Array.isArray(m.images) && m.images.length > 0) {
          const imgs = Array.isArray(item.images) ? item.images.slice() : []
          for (const id of m.images) if (!imgs.includes(id)) imgs.push(id)
          item.images = imgs
        }
        continue
      }
      flush()
      bundle = { turn: m.turn, item: m, tail: [] }
      continue
    }

    // user 消息打断合并：先把这一轮落位，再推 user
    if (m.role === 'user') {
      flush()
      collapsed.push(m)
      continue
    }

    // 工具行：挂到当前轮后面，等这一轮结束一起落位
    if (bundle) {
      bundle.tail.push(m)
      continue
    }
    collapsed.push(m)
  }
  flush()

  return collapsed
}

/** 分页：把完整消息列表切成一页返回 */
function paginateMessages(merged, sessionId, options = {}) {
  const total = merged.length

  // 解析 limit：`limit=abc` 会得到 NaN，`NaN <= 0` 是 false 于是静默走到全量返回，
  // 客户端还以为 hasMore=false 再也翻不了页。这里统一收口。
  const rawLimit = options.limit
  let limit
  if (rawLimit === undefined || rawLimit === null || rawLimit === '') {
    limit = 60
  } else {
    const n = Number(rawLimit)
    limit = Number.isFinite(n) && n > 0 ? Math.min(Math.floor(n), 500) : 60
  }
  // limit=0 显式表示全量（给调试用）
  if (rawLimit !== undefined && rawLimit !== null && Number(rawLimit) === 0) {
    return { ok: true, sessionId, count: total, total, messages: merged, hasMore: false }
  }

  // 解析 beforeSeq：NaN 一律当没传
  let beforeSeq = null
  if (options.beforeSeq !== undefined && options.beforeSeq !== null && options.beforeSeq !== '') {
    const n = Number(options.beforeSeq)
    if (Number.isFinite(n) && n > 0) beforeSeq = n
  }

  let end = total
  if (beforeSeq !== null) {
    end = merged.findIndex((m) => (m.seq ?? 0) >= beforeSeq)
    if (end < 0) end = total
  }

  const start = Math.max(0, end - limit)
  const page = merged.slice(start, end)

  return {
    ok: true,
    sessionId,
    count: page.length,
    total,
    messages: page,
    hasMore: start > 0,
    nextBeforeSeq: page.length > 0 ? (page[0].seq ?? 0) : null,
  }
}

/**
 * 从事件的 content 块里提取图片附件 id。
 *
 * 原版协议：图片块是 `{ type:'image', attachment:{ attachmentId:'sha256:<hex>' } }`，
 * 或者内联 `{ type:'image', data:'<base64>' }`。我们只收前者 ——
 * 内联 base64 一张图就几 MB，会把整个会话响应撑爆。
 */
function extractImageIds(ev) {
  const data = ev?.data || ev?.payload || ev
  const content = data?.message?.content ?? data?.content
  if (!Array.isArray(content)) return []

  const ids = []
  for (const b of content) {
    if (!b || typeof b !== 'object' || b.type !== 'image') continue
    const id = b.attachment?.attachmentId || b.attachmentId
    if (typeof id === 'string' && /^sha256:[0-9a-f]{64}$/.test(id) && !ids.includes(id)) {
      ids.push(id)
    }
  }
  return ids
}

/**
 * 敏感字段黑名单。
 *
 * 兜底逻辑会取「第一个字符串字段」，而工具参数里可能就有 apiKey / token / password
 * —— 那些一旦发到手机，就等于把凭据抄在屏幕上。宁可这一行摘要空着，也不能漏。
 */
/**
 * 工具结果的成功/失败 + 耗时 */
function toolResultState(ev) {
  const data = ev?.data || ev?.payload || ev
  const message = data?.message
  const out = {}

  // 失败判定：message.isError 或 data.error
  if (message && message.isError === true) out.ok = false
  if (data?.error) out.ok = false
  if (out.ok !== false) out.ok = true

  // 耗时：起止时间都在事件里就用它们算
  const start = data?.startTime ?? data?.startedAt
  const end = ev?.time ?? data?.endTime ?? data?.endedAt
  if (typeof start === 'number' && typeof end === 'number' && end > start) {
    out.durationMs = end - start
  }
  return out
}

/** 判断是不是系统注入的提示，不该显示成用户消息 */
function isSystemInjected(text) {
  const head = text.slice(0, 300)
  return (
    head.includes('<system-reminder>') ||
    head.includes('Instructions from:') ||
    head.includes('The following information describes your current session') ||
    head.startsWith('<') && head.includes('workspace') ||
    // DSH 每次请求都会往用户消息里塞一段元信息（时间/时区/间隔）。
    // 手机上看到这段英文就非常突兀（截图里整块紫色气泡全是英文），
    // 而且对用户零价值 —— 直接过滤掉。
    head.includes('Time sampled while preparing turn') ||
    head.includes('Elapsed since the preceding') ||
    head.includes('Browser time zone for this request') ||
    // 模型切换提示（也是注入的，不该当用户消息）
    /^\[model changed:/m.test(head) ||
    head.includes('This is an automatically generated checkpoint') ||
    head.includes('compacted-summary')
  )
}

/** 工具名：从 data 里取 */
function pickToolName(ev) {
  const data = ev?.data || ev?.payload || ev
  const candidates = [
    data?.name,
    data?.tool,
    data?.toolName,
    data?.tool?.name,
    data?.call?.name,
    data?.request?.name,
    ev?.name,
  ]
  for (const c of candidates) {
    if (typeof c === 'string' && c.trim()) return c.trim()
  }
  return ''
}

/**
 * 从事件里抠出纯文本。
 *
 * 两种形状（实测）：
 *   用户：{ data: { content: [{type:"text",text:"..."}], role:"user" } }
 *   助手：{ data: { turn, step, message: { role:"assistant", content:[{type:"text"...},{type:"reasoning"...}] } } }
 */
function extractText(ev) {
  const data = ev?.data || ev?.payload || ev
  // 助手把内容放在 data.message.content，用户直接放 data.content
  const content = data?.message?.content ?? data?.content ?? data?.text ?? data?.body
  if (content == null) return ''

  if (typeof content === 'string') return content.trim()

  if (Array.isArray(content)) {
    const parts = []
    let imageCount = 0
    let reasoningChars = 0
    for (const b of content) {
      if (!b) continue
      if (typeof b === 'string') {
        parts.push(b)
        continue
      }
      if (b.type === 'text' && typeof b.text === 'string') {
        parts.push(b.text)
        continue
      }
      if (b.type === 'image') {
        imageCount += 1
        continue
      }
      // 思考块：只记字数，不搬正文（太长且用户不需要）
      if (b.type === 'reasoning' && typeof b.text === 'string') {
        reasoningChars += b.text.length
      }
    }
    let text = parts.join('\n').trim()
    if (imageCount > 0) text = (text ? text + '\n' : '') + '[图片 x' + imageCount + ']'
    // 只有「这一整条消息只有思考、没有任何正文」时才给个占位。
    // 而且不显示字数 —— 原版（wire-cut.js）是整块丢弃的，
    // 显示「[思考 1 字]」纯属噪音。
    if (!text && reasoningChars > 0) return ''
    return text
  }

  if (typeof content === 'object') {
    for (const k of ['text', 'value', 'body']) {
      const v = content[k]
      if (typeof v === 'string' && v.trim()) return v.trim()
    }
  }

  return ''
}

/**
 * 查模型真实的推理档位。
 *
 * ## 为什么需要
 *
 * `llm.listModels()` 不返回档位信息（`m.reasoning` 是 undefined），
 * 所以 App 之前只能硬编码，导致：
 *   · DeepSeek-V4.1-Flash 实际只有 3 档（low/high/max），我们却给了 4 档
 *   · Hy4 flash 只有 2 档（off/high），给了 4 档直接报错
 *
 * ## 数据从哪来
 *
 * 原版插件带一份公开模型参数快照（`model-meta-table.cjs`，由脚本生成），
 * 用「小写 + 只留字母数字」折叠后精确匹配。我们直接复用同一份表
 * —— 别人的成果，能模仿就模仿。
 *
 * 匹配不上就返回空数组（App 会退到保守的默认档位）。
 */
let modelMetaCache
function loadModelMeta() {
  if (modelMetaCache !== undefined) return modelMetaCache
  modelMetaCache = null
  try {
    // 原版插件装在同一个 profile 里，可以直接 require 它的表
    const pluginLib = path.join(
      os.homedir(), '.dsh', 'profiles', 'desktop', 'node_modules',
      'dsh-mobile-plugin', 'lib', 'mobile', 'model-meta-table.cjs',
    )
    if (fs.existsSync(pluginLib)) {
      modelMetaCache = require(pluginLib)
    }
  } catch {
    modelMetaCache = null
  }
  return modelMetaCache
}

/** 折叠模型名：小写、只留字母数字（与原版 foldKey 一致） */
function foldModelKey(value) {
  if (typeof value !== 'string') return ''
  const flat = value.trim().toLowerCase()
  const cut = flat.lastIndexOf('/')
  const bare = cut < 0 ? flat : flat.slice(cut + 1)
  return bare.replace(/[^\p{L}\p{N}]+/gu, '')
}

/**
 * 查模型的公开参数快照（原版 model-meta-table.cjs）。
 *
 * 一次查出四样 App 用得上的东西：
 *   reasoningEfforts / contextWindow / maxTokens / supportsImages
 *
 * 之前只查档位，现在顺手把另外三项也填了 —— 同一张表，不多花钱。
 *
 * @param {string} modelName 模型名或 id
 * @returns {{reasoningEfforts:string[], contextWindow:number, maxTokens:number, supportsImages:boolean|null}}
 */
function lookupModelMetaLite(modelName) {
  const empty = { reasoningEfforts: [], contextWindow: 0, maxTokens: 0, supportsImages: null }
  const table = loadModelMeta()
  if (!table || !table.ROWS) return empty
  const key = foldModelKey(modelName)
  if (!key) return empty

  const row = table.ROWS[key]
  if (!row) return empty

  const LEVELS = ['off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max']
  return {
    reasoningEfforts: Array.isArray(row.r) ? row.r.filter((l) => LEVELS.includes(l)) : [],
    contextWindow: Number.isInteger(row.c) && row.c > 0 ? row.c : 0,
    maxTokens: Number.isInteger(row.m) && row.m > 0 ? row.m : 0,
    supportsImages: row.i === 1 ? true : (row.i === 0 ? false : null),
  }
}

/**
 * 模型列表缓存（A2）。
 *
 * 实测：19 个渠道**串行** listModels，每个 ~35ms 宿主 RPC，合计 ~700ms ——
 * 这就是「不管返回多大都是 700ms」的底噪：跟数据量无关，纯粹是串行往返。
 *
 * 两道处理：
 *   ① 渠道并发查（Promise.all），总耗时 ≈ 最慢那一个；
 *   ② 结果缓存 30 秒（渠道/模型列表很少变），命中直接 0ms。
 */
const MODELS_CACHE_TTL_MS = 30000
/** 单个渠道 listModels 的上限：某个渠道卡住不能拖住整个选择器 */
const MODELS_PROVIDER_TIMEOUT_MS = 1200
let modelsCache = { at: 0, body: null }

/** 清模型缓存（切换模型 / 挂了新渠道后由调用方触发） */
function modelsCacheClear() {
  modelsCache = { at: 0, body: null }
}

/** 列出所有渠道与模型（手机端模型选择器用） */
async function listModels(ctx) {
  try {
    const cached = modelsCache.body
    if (cached && Date.now() - modelsCache.at < MODELS_CACHE_TTL_MS) return cached

    const llm = safeGet(ctx, 'llm')
    if (!llm || typeof llm.listProviders !== 'function') {
      return { ok: false, error: { code: 'llm-unavailable' } }
    }

    const providers = llm.listProviders() || []

    // **并发**查每个渠道的模型：串行 19 次是 700ms 的根因
    const out = await Promise.all(
      providers.map(async (provider) => {
        const entry = {
          id: provider.id,
          name: provider.name || provider.id,
          models: [],
        }
        try {
          const models = await withTimeout(
            Promise.resolve(llm.listModels(provider.id)),
            MODELS_PROVIDER_TIMEOUT_MS,
            'listModels:' + provider.id,
          )
          entry.models = (models || []).map((m) => {
          // ── 推理档位 ──
          //
          // **DSH 的 llm.listModels 不返回档位**（m.reasoning 是 undefined），
          // 所以之前 `reasoningEfforts` 永远是空数组 —— App 只能自己瞎猜，
          // 硬编成 Low/Medium/High/Max 四档，而 Medium 有些模型根本不支持。
          //
          // 原版的做法（lib/mobile/model-meta.js）：查一份公开参数快照，
          // 用模型名折叠后匹配，拿到它真实的 reasoning 数组。
          //   DeepSeek-V4.1-Flash → ["low", "high", "max"]     ← 正好三档
          //   Hy4 flash           → ["off", "high"]            ← 只有两档
          //
          // 这里照抄：先看宿主给的（可能有），没有就查快照。
          // 宿主返回的模型信息通常不带这些参数，用公开快照补齐。
          // 先信任宿主给的值，缺失才用查表结果兜底。
          const meta = lookupModelMetaLite(m.name || m.id)
          const efforts = (m.reasoning?.efforts || []).map((e) => e.id)
          return {
            id: m.id,
            name: m.name || m.id,
            contextWindow: m.contextWindow || meta.contextWindow,
            maxTokens: m.maxTokens || meta.maxTokens,
            supportsImages: m.supportsImages === undefined
              ? (meta.supportsImages === null ? false : meta.supportsImages)
              : Boolean(m.supportsImages),
            reasoningEfforts: efforts.length > 0 ? efforts : meta.reasoningEfforts,
            badge: typeof m.badge === 'string' ? m.badge : (m.badge?.text || ''),
          }
          })
        } catch {
          /* 单个渠道失败不影响整体 */
        }
        return entry
      }),
    )

    const body = { ok: true, count: out.length, providers: out }
    modelsCache = { at: Date.now(), body }
    return body
  } catch (e) {
    return { ok: false, error: { code: 'list-models-failed', message: String(e?.message || e) } }
  }
}

/** 切换某会话的模型 */
async function selectModel(ctx, body) {
  const sessionId = typeof body?.sessionId === 'string' ? body.sessionId : ''
  const provider = typeof body?.provider === 'string' ? body.provider : ''
  const model = typeof body?.model === 'string' ? body.model : ''
  const reasoningEffort = typeof body?.reasoningEffort === 'string' && body.reasoningEffort
    ? body.reasoningEffort
    : undefined

  if (!sessionId || !provider || !model) {
    return { ok: false, error: { code: 'bad-request', message: '需要 sessionId / provider / model' } }
  }

  const controller = safeGet(ctx, 'sessionController')
  if (!controller || typeof controller.resolveAgent !== 'function') {
    return { ok: false, error: { code: 'controller-unavailable', hint: '宿主没有会话控制器' } }
  }

  try {
    const resolved = await controller.resolveAgent(sessionId)
    if (resolved?.error) {
      return { ok: false, error: { code: 'resolve-failed', message: String(resolved.error.message || resolved.error) } }
    }
    const agent = resolved?.agent
    if (!agent?.model || typeof agent.model.select !== 'function') {
      return { ok: false, error: { code: 'no-model-ability', hint: '这条会话不能切换模型' } }
    }

    const selected = { provider, model }
    if (reasoningEffort) selected.reasoningEffort = reasoningEffort

    agent.model.select(selected)
    return { ok: true, selected }
  } catch (e) {
    return { ok: false, error: { code: 'select-failed', message: String(e?.message || e) } }
  }
}

/** 新建会话并发送第一条消息 */
/**
 * 建会话 + 发第一条消息。
 *
 * ## 为什么改成走网关
 *
 * 之前用 `ctx.agents.create({ sessionId })`：磁盘上只写了一个**会话头**，
 * 没有 cwd、没有 agentPreset、也没有第一条消息 —— 实测解压 .zstd 只有 1 行：
 *
 *   {"type":"session","version":4,"id":"sess-xxx","isSeeded":false,"delegationDepth":0}
 *
 * 正常会话是：
 *
 *   {"type":"session", ..., "cwd":"D:\\DSH-Workspace", "agentPreset":"standard"}
 *   {"type":"user/message", ...}
 *
 * 于是电脑端点进去报 `seed user/message at index 9 message must have role "user"`，
 * 而我还傻乎乎地看到「事件数 > 0」就返回 sent:true —— **假阳性**。
 *
 * 原版插件一次都没用过 ctx.agents，它全部走：
 *   ctx.get('typertGateway').invoke({ namespace:'session', method:'create', args:{request} })
 * 这条路上 DSH 才会把会话正式登记、写全字段。
 *
 * ## 三级降级
 *
 *   ① 网关 session.create + session.prompt（正解）
 *   ② agents.create + agent.followup（旧路，仅当网关不可用时）
 *   ③ 都失败 → 如实报错，不谎报成功
 */
async function createSession(ctx, body) {
  const text = typeof body?.text === 'string' ? body.text.trim() : ''
  const cwdInput = typeof body?.cwd === 'string' && body.cwd ? body.cwd : undefined
  const agentPreset = typeof body?.agentPreset === 'string' ? body.agentPreset : undefined

  // 工作区：手机不传就用宿主当前工作区
  let effectiveCwd = cwdInput
  if (!effectiveCwd) {
    const sess = safeGet(ctx, 'sessions')
    const cur = safeCall(() => sess?.current?.())
    if (cur && typeof cur.cwd === 'string' && cur.cwd) effectiveCwd = cur.cwd
  }

  const gw = createGateway(ctx, (m) => ctx?.logger?.info?.('dsh-mobile-host[gw]: ' + m))
  let gwError = null
  let gatewayFailed = false

  // 先记录探测结果（不管走不走得通，都要留证据）
  const gwProbe = gw.probe()
  ctx?.logger?.info?.(
    'dsh-mobile-host: 网关探测 present=' + gwProbe.present +
    ' hasInvoke=' + gwProbe.hasInvoke +
    ' keys=' + gwProbe.keys.join(','),
  )

  // ── ① 走网关 ──
  if (gw.available()) {
    const created = await gw.sessionCreate({
      cwd: effectiveCwd,
      agentPreset,
    })
    if (created.ok) {
      const sessionId = created.sessionId

      // 发第一条消息
      let sent = false
      let sendError = ''
      if (text) {
        const r = await gw.sessionPrompt(sessionId, text, 'queue')
        if (r.ok) {
          sent = true
        } else {
          sendError = r.error?.message || 'prompt failed'
        }
      }

      // **真实校验**：不是看「事件数 > 0」（会话头也算一条），
      // 而是确认真的存在 user/message 类型的事件。
      if (sent) {
        const real = await verifyUserMessage(ctx, sessionId)
        if (!real) {
          sent = false
          sendError = sendError || '消息未落盘（没有 user/message 事件）'
        }
      }

      sessionListCache = { at: 0, body: null }
      messagesCacheClear(sessionId)
      return {
        ok: true,
        sessionId,
        sent,
        via: 'gateway',
        ...(sendError ? { sendError } : {}),
      }
    }
    // 网关失败：**把原因带到响应里**，不能静默降级
    // （之前只写日志，结果响应看着像成功，实际走的是旧路）
    gwError = {
      code: created.error?.code || 'unknown',
      message: created.error?.message || '',
      argsSent: created.error?.argsSent || '',
    }
    ctx?.logger?.warn?.(
      'dsh-mobile-host: 网关建会话失败，降级到 agents.create: ' +
        (created.error?.message || ''),
    )
    gatewayFailed = true
  }

  // ── ② 旧路：agents.create + followup ──
  const agents = safeGet(ctx, 'agents')
  if (!agents || typeof agents.create !== 'function') {
    return {
      ok: false,
      error: {
        code: 'no-create-path',
        hint: '网关不可用，且宿主没有 agents.create',
      },
    }
  }

  try {
    const sessionId = 'sess-' + crypto.randomUUID()

    let agentOptions = {}
    const dl = safeGet(ctx, 'agentDefaultModel')
    if (dl && typeof dl.current === 'function') {
      const cur = dl.current()
      if (cur?.provider && cur?.model) {
        agentOptions = { provider: cur.provider, model: cur.model }
      }
    }

    const createArgs = { sessionId, agentOptions }
    if (effectiveCwd) createArgs.cwd = effectiveCwd

    const handle = await agents.create(createArgs)
    const agent = handle?.agent || handle
    if (!agent) return { ok: false, error: { code: 'create-no-agent' } }

    const realSessionId =
      handle?.sessionId || handle?.id || agent?.sessionId ||
      agent?.session?.id || agent?.id || sessionId

    await new Promise((r) => setTimeout(r, 400))

    let sent = false
    let sendError = ''
    if (text && typeof agent.followup === 'function') {
      try {
        await agent.followup({
          content: [{ type: 'text', text }],
          source: { kind: 'user' },
        })
        await new Promise((r) => setTimeout(r, 400))
        // 同样要真校验，不能看事件数
        sent = await verifyUserMessage(ctx, realSessionId)
        if (!sent) sendError = 'followup 没有写出 user/message'
      } catch (e) {
        sendError = String(e?.message || e)
      }
    }

    sessionListCache = { at: 0, body: null }
    messagesCacheClear(realSessionId)
    return {
      ok: true,
      sessionId: realSessionId,
      requestedSessionId: sessionId,
      sent,
      via: 'agents',
      ...(sendError ? { sendError } : {}),
      ...(gatewayFailed ? { gatewayFailed: true, gwError } : {}),
    }
  } catch (e) {
    return {
      ok: false,
      error: { code: 'create-failed', message: String(e?.message || e) },
    }
  }
}

/**
 * 真校验：这个会话里到底有没有 user/message 事件。
 *
 * 之前的判断是 `listEvents().length > 0` —— 但 `session` 头那一条也算，
 * 所以永远为真，于是「建会话成功但没消息」被报成 `sent: true`。
 *
 * 现在改成**轮询等待**：消息是异步落盘的，prompt 返回后要过一会儿才写进
 * .jsonl.zstd。立刻查必然查不到，会把成功报成失败（今天实测 4 秒后才出现）。
 *
 * @param {number} maxWaitMs 最多等多久（默认 5 秒，每 400ms 查一次）
 */
async function verifyUserMessage(ctx, sessionId, maxWaitMs = 5000) {
  const q = safeGet(ctx, 'sessionQuery')
  if (!q || typeof q.listEvents !== 'function') {
    // 拿不到 sessionQuery 时无法校验，但不能因此判失败
    return null
  }

  const deadline = Date.now() + maxWaitMs
  while (Date.now() < deadline) {
    try {
      const evs = await q.listEvents(sessionId)
      if (Array.isArray(evs) && evs.some((e) => String(e?.type || '') === 'user/message')) {
        return true
      }
    } catch {
      /* 单次失败不算结论，继续等 */
    }
    await new Promise((r) => setTimeout(r, 400))
  }
  return false
}
async function cleanupEmptySessions(ctx) {
  const query = safeGet(ctx, 'sessionQuery')
  if (!query || typeof query.listSessions !== 'function') {
    return { ok: false, error: { code: 'session-query-unavailable' } }
  }

  const list = (await query.listSessions()) || []
  const removed = []
  const kept = []

  for (const row of list) {
    const header = row.header || row
    const id = header.id
    if (!id) continue
    if (header.origin === 'subagent') continue

    let empty = false
    try {
      if (typeof query.listEvents === 'function') {
        const evs = await query.listEvents(id)
        // 没有 user/message 且总事件很少 → 视为空
        const hasUser = (evs || []).some((e) => String(e?.type || '') === 'user/message')
        if (!hasUser && (evs || []).length < 8) empty = true
      }
    } catch {
      /* 读不到就跳过 */
    }

    if (empty) {
      removed.push(id)
    } else {
      kept.push(id)
    }
  }

  // 删除：调 sessions 服务的删除能力（如果有）
  const sessions = safeGet(ctx, 'sessions')
  let deleted = 0
  let deleteError = ''

  for (const id of removed) {
    try {
      if (sessions && typeof sessions.remove === 'function') {
        await sessions.remove(id)
        deleted += 1
      } else if (sessions && typeof sessions.delete === 'function') {
        await sessions.delete(id)
        deleted += 1
      }
    } catch (e) {
      deleteError = String(e?.message || e)
    }
  }

  return {
    ok: true,
    total: list.length,
    emptyFound: removed.length,
    emptyIds: removed.slice(0, 20),
    deleted,
    deleteError: deleteError || undefined,
    hasRemove: Boolean(sessions && (sessions.remove || sessions.delete)),
    keptCount: kept.length,
  }
}

/**
 * 会话当前的运行状态 —— 手机输入框上方那一行。
 *
 * 从最近的事件推断：
 *   - 最后一帧是 user/message 且之后没有 assistant 回复 → 正在处理
 *   - 有 assistant/chunk 且没有 assistant/message → 正在输出
 *   - 有 tool/call 但没 tool/result → 正在执行工具
 *   - 最后一帧是 assistant/message 或 tool/result → 空闲
 *
 * 返回：
 *   { ok, running, phase, elapsedMs, stepCount, toolName, currentFile }
 */
/**
 * 读取会话图片附件。
 *
 * 只接受 `sha256:<64位小写hex>`，路径由哈希拼出来 —— 天然无路径穿越。
 * 图片上限 8MB，超过就拒（防一次请求拖垮内存）。
 */
async function readAttachment(attachmentId) {
  const m = /^sha256:([0-9a-f]{64})$/.exec(String(attachmentId || ''))
  if (!m) return { ok: false, code: 'bad-attachment-id' }

  const hex = m[1]
  const fs = await import('node:fs/promises')
  const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
  const file = path.join(home, 'attachments', 'v1', 'objects', hex.slice(0, 2), hex)

  try {
    const st = await fsp.stat(file)
    if (!st.isFile() || st.size > 8 * 1024 * 1024) {
      return { ok: false, code: st.size > 8 * 1024 * 1024 ? 'too-large' : 'not-a-file' }
    }
    const buf = await fsp.readFile(file)

    // 嗅探图片类型（不信任扩展名，因为文件根本没有扩展名）
    let mediaType = 'image/png'
    if (buf.length >= 3 && buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF) mediaType = 'image/jpeg'
    else if (buf.length >= 6 && buf.subarray(0, 3).toString() === 'GIF') mediaType = 'image/gif'
    else if (buf.length >= 12 && buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP') mediaType = 'image/webp'

    return { ok: true, buf, mediaType }
  } catch (e) {
    return { ok: false, code: 'not-found' }
  }
}

async function readRunningState(ctx, sessionId) {
  const query = safeGet(ctx, 'sessionQuery')
  if (!query || typeof query.readSession !== 'function') {
    return { ok: false, error: { code: 'read-session-unavailable' } }
  }

  try {
    const raw = await query.readSession(sessionId)
    const events = Array.isArray(raw) ? raw : raw?.events || raw?.items || []
    if (events.length === 0) {
      return { ok: true, running: false, phase: 'idle', elapsedMs: 0, stepCount: 0 }
    }

    // 从后往前找关键帧
    let lastUser = null
    let lastAssistant = null
    let lastToolCall = null
    let lastToolResult = null
    let lastChunk = null
    let stepCount = 0

    for (let i = events.length - 1; i >= 0 && i > events.length - 400; i--) {
      const ev = events[i]
      const type = String(ev?.type || '')
      const t = ev?.time || 0

      if (type === 'user/message' && !lastUser) lastUser = { time: t, seq: ev.seq }
      else if (type === 'assistant/message' && !lastAssistant) lastAssistant = { time: t, seq: ev.seq }
      else if (type === 'tool/call' && !lastToolCall) lastToolCall = { time: t, seq: ev.seq, name: pickToolName(ev) }
      else if (type === 'tool/result' && !lastToolResult) lastToolResult = { time: t, seq: ev.seq }
      else if (type === 'assistant/chunk' && !lastChunk) lastChunk = { time: t, seq: ev.seq }

      // 统计本轮步数（从最后一条用户消息往前数 tool/call）
      if (type === 'tool/call') stepCount += 1
      if (type === 'user/message' && lastUser && ev.seq === lastUser.seq) break
    }

    const lastEventTime = events[events.length - 1]?.time || 0
    const now = Date.now()

    // 判定阶段
    let running = false
    let phase = 'idle'
    let startedAt = 0
    let toolName = ''

    if (lastUser && (!lastAssistant || (lastAssistant.seq ?? 0) < (lastUser.seq ?? 0))) {
      // 用户发了消息但还没有 assistant 回复
      running = true
      startedAt = lastUser.time

      // 有工具调用且没有对应结果 → 正在跑工具
      if (lastToolCall && (!lastToolResult || (lastToolResult.seq ?? 0) < (lastToolCall.seq ?? 0))) {
        phase = 'tool'
        toolName = lastToolCall.name || ''
        // **startedAt 保持 lastUser.time**，不要改成 lastToolCall.time。
        //
        // 之前这里写 `startedAt = lastToolCall.time`，于是每跑完一个工具
        // 用时就归零重算 —— 一轮跑了 5 分钟，界面永远显示「19 秒」
        // （H哥 反馈「其实同步你运行了好一会，但这上面就19S」）。
        // 用时应该表达「这一轮总共跑了多久」，不是「这一步跑了多久」。
      } else if (lastChunk && lastChunk.seq > (lastToolResult?.seq ?? 0)) {
        phase = 'thinking'
      } else {
        phase = 'working'
      }
    } else if (lastToolCall && (!lastToolResult || (lastToolResult.seq ?? 0) < (lastToolCall.seq ?? 0))) {
      // 有未完成的工具调用（没有新的用户消息时）
      running = true
      phase = 'tool'
      toolName = lastToolCall.name || ''
      startedAt = lastToolCall.time
    }

    // 超过 5 分钟没新事件就当停了（防止卡死状态一直显示）
    const idleFor = now - lastEventTime
    if (running && idleFor > 5 * 60 * 1000) {
      running = false
      phase = 'idle'
    }

    const elapsedMs = running && startedAt > 0 ? Math.max(0, now - startedAt) : 0

    // ── 待处理消息数 ──
    //
    // 这是解决「发了消息手机不同步」疑惑的关键信息。
    // DSH 的 followup 是队列语义：会话运行中新消息进 inbox，
    // 要等当前这轮跑完才真正写进事件流。那段时间手机看不到新内容，
    // 用户会以为「没同步」——实际是「在排队」。
    // 把队列长度显示出来，用户就知道「我的消息没丢，在等」。
    const pending = await readPendingCount(ctx, sessionId)

    return {
      ok: true,
      running,
      phase,
      elapsedMs,
      stepCount: running ? stepCount : 0,
      toolName,
      lastEventAt: lastEventTime,
      /** 排队等下一轮的消息数（queue 模式） */
      pendingTurns: pending.turns,
      /** 打断当前步骤的消息数（steer 模式） */
      pendingSteps: pending.steps,
      pendingTotal: pending.turns + pending.steps,
    }
  } catch (e) {
    return { ok: false, error: { code: 'running-state-failed', message: String(e?.message || e) } }
  }
}

/**
 * 读「待处理消息数」。
 *
 * **inbox 不在 readSession 的返回里** —— readSession 给的是事件数组，
 * 而 inbox 是会话的投影状态，存在
 *   `<dshHome>/storages/session_projcache/sessions/<id>.json`
 * 的 `record.rows.inbox.val` 下面：
 *   { "next-turn": [...], "next-step": [...] }
 *
 *   next-turn = 排队等下一轮（followup / queue）
 *   next-step = 打断当前步骤插队（steer）
 *
 * 形状可能变，所以每层都做防御：读不到就当 0，绝不抛错。
 */
async function readPendingCount(ctx, sessionId) {
  try {
    const fs = await import('node:fs/promises')
    const path = await import('node:path')
    const os = await import('node:os')

    const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
    const file = path.join(
      home, 'storages', 'session_projcache', 'sessions', `${sessionId}.json`,
    )

    const txt = await fsp.readFile(file, 'utf8')
    const obj = JSON.parse(txt)
    const inbox =
      obj?.record?.rows?.inbox?.val ??
      obj?.rows?.inbox?.val ??
      null
    if (!inbox || typeof inbox !== 'object') return { turns: 0, steps: 0 }

    const asCount = (v) => (Array.isArray(v) ? v.length : 0)
    return {
      turns: asCount(inbox['next-turn']),
      steps: asCount(inbox['next-step']),
    }
  } catch {
    return { turns: 0, steps: 0 }
  }
}

/** 停止当前回合 */
async function stopSession(ctx, sessionId) {
  const agents = safeGet(ctx, 'agents')
  const sessions = safeGet(ctx, 'sessions')
  const controller = safeGet(ctx, 'sessionController')

  // 试过哪些途径，失败时回给手机，方便排查（而不是只说「不支持停止」）
  const tried = []

  // ① controller.resolveAgent → agent.stop（最常见的正确途径）
  try {
    if (controller && typeof controller.resolveAgent === 'function') {
      tried.push('controller.resolveAgent')
      const resolved = await controller.resolveAgent(sessionId)
      const agent = resolved?.agent

      // DSH 的 agent 上停止方法可能叫 stop / interrupt / abort / cancel，全试一遍
      for (const method of ['stop', 'interrupt', 'abort', 'cancel', 'halt']) {
        if (agent && typeof agent[method] === 'function') {
          await agent[method]()
          return { ok: true, stopped: true, via: 'agent.' + method }
        }
      }

      // 也可能是 agent.runs / agent.current 上挂的控制器
      const run = agent?.currentRun || agent?.run || agent?.activeRun
      for (const method of ['stop', 'abort', 'cancel']) {
        if (run && typeof run[method] === 'function') {
          await run[method]()
          return { ok: true, stopped: true, via: 'run.' + method }
        }
      }

      // 记录 agent 上到底有什么方法，写日志便于以后排查
      if (agent) {
        const keys = Object.keys(agent).filter((k) => typeof agent[k] === 'function')
        ctx?.logger?.info?.(
          'dsh-mobile-host: stop 探测 —— agent 方法: ' + keys.slice(0, 30).join(','),
        )
      }
    } else {
      tried.push('controller 不可用')
    }
  } catch (e) {
    tried.push('resolveAgent 失败: ' + String(e?.message || e).slice(0, 60))
  }

  // ② agents 服务上的停止
  for (const svc of [agents, sessions, controller]) {
    if (!svc) continue
    for (const method of ['stop', 'interrupt', 'abort']) {
      if (typeof svc[method] === 'function') {
        try {
          await svc[method](sessionId)
          return { ok: true, stopped: true, via: 'service.' + method }
        } catch (e) {
          tried.push('service.' + method + ': ' + String(e?.message || e).slice(0, 40))
        }
      }
    }
  }

  return {
    ok: false,
    error: {
      code: 'stop-unavailable',
      hint: '试过 ' + tried.length + ' 种途径都没成功。可以先用「停止」以外的办法：直接关掉电脑端那一轮。',
      tried,
    },
  }
}

/**
 * 接收上传的文件，落到目标目录，返回绝对路径。
 *
 * 单独写而不用 readBody：readBody 会整个读进内存再 JSON.parse，
 * 那是给 JSON 请求体用的（512KB 上限）。图片/视频动辄几 MB，
 * 必须流式落盘。
 *
 * 安全要点：
 *   - 文件名只取 basename，防 `../../` 穿越
 *   - 只保留「字母数字点横线下划线」，中文按原样保留（Windows 支持）
 *   - 上限 32MB（够一张 4K 照片，又不至于被大文件拖垮内存）
 *   - 落盘目录必须先建好
 */
function saveUpload(req, destDir, rawName) {
  return new Promise(async (resolve) => {
    const MAX = 32 * 1024 * 1024

    // 清洗文件名
    const base = path.basename(String(rawName || '').replace(/\\/g, '/')) || ''
    const safeName = base
      .replace(/[<>:"/\\|?*\x00-\x1f]/g, '')
      .replace(/^\.+/, '')
      .slice(0, 120)
    if (!safeName) {
      req.destroy()
      return resolve({ ok: false, error: { code: 'bad-filename' } })
    }

    const targetDir = path.resolve(destDir)

    // 目录必须在白名单内（复用同一套校验：assertInsideRoots 会抛 outside-roots）
    try {
      await assertInsideRoots(targetDir)
    } catch (e) {
      req.destroy()
      return resolve({
        ok: false,
        error: { code: 'forbidden-dir', message: String(e?.message || e) },
      })
    }

    try {
      fs.mkdirSync(targetDir, { recursive: true })
    } catch (e) {
      req.destroy()
      return resolve({ ok: false, error: { code: 'mkdir-failed', message: String(e?.message || e) } })
    }

    // 同名文件不覆盖：加时间戳后缀
    let finalName = safeName
    let full = path.join(targetDir, finalName)
    if (fs.existsSync(full)) {
      const ext = path.extname(safeName)
      const stem = path.basename(safeName, ext)
      finalName = `${stem}-${Date.now()}${ext}`
      full = path.join(targetDir, finalName)
    }

    let size = 0
    let aborted = false
    const out = fs.createWriteStream(full)

    req.on('data', (chunk) => {
      if (aborted) return
      size += chunk.length
      if (size > MAX) {
        aborted = true
        out.destroy()
        try {
          fs.unlinkSync(full)
        } catch {}
        req.destroy()
        resolve({ ok: false, error: { code: 'too-large', limitMb: 32 } })
      }
    })

    req.pipe(out)

    out.on('finish', () => {
      if (aborted) return
      resolve({
        ok: true,
        path: full,
        name: finalName,
        size,
        // 给手机显示用的相对路径
        relative: path.relative(allowedFileRoots[0] || process.cwd(), full),
      })
    })

    out.on('error', (e) => {
      if (aborted) return
      aborted = true
      resolve({ ok: false, error: { code: 'write-failed', message: String(e?.message || e) } })
    })

    req.on('error', (e) => {
      if (aborted) return
      aborted = true
      out.destroy()
      resolve({ ok: false, error: { code: 'recv-failed', message: String(e?.message || e) } })
    })
  })
}

/**
 * 会话的上下文洞察。
 *
 * 数据源：`<dshHome>/storages/session_projcache/sessions/<id>.json`
 * 里的三块（实测结构）：
 *
 *   contextBreakdown.val =
 *     { systemTokens, toolsTokens, messageTokens, surfaceTokens }
 *   contextPressure.val  =
 *     { surfaceTokens, contextWindow, pressureTokens }
 *   sessionStats.val     =
 *     { turns, steps, llmMs, toolMs, decodeTokens }
 *
 * 手机拿到这些就能显示「上下文 35%、还剩 64 万 token、跑了 158 轮」——
 * 原版有这块，我们一直没做。
 */
async function readInsight(sessionId) {
  try {
    const fs = await import('node:fs/promises')
    const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
    const file = path.join(
      home, 'storages', 'session_projcache', 'sessions', `${sessionId}.json`,
    )
    const obj = JSON.parse(await fsp.readFile(file, 'utf8'))
    const rows = obj?.record?.rows || {}

    const breakdown = rows?.contextBreakdown?.val || {}
    const pressure = rows?.contextPressure?.val || {}
    const stats = rows?.sessionStats?.val || {}

    const used = Number(pressure.surfaceTokens || breakdown.surfaceTokens || 0)
    const windowSize = Number(pressure.contextWindow || 0)
    const percent = windowSize > 0 ? Math.round((used / windowSize) * 100) : 0

    return {
      ok: true,
      sessionId,
      context: {
        usedTokens: used,
        windowTokens: windowSize,
        percent,
        // 明细分项
        systemTokens: Number(breakdown.systemTokens || 0),
        toolsTokens: Number(breakdown.toolsTokens || 0),
        messageTokens: Number(breakdown.messageTokens || 0),
      },
      stats: {
        turns: Number(stats.turns || 0),
        steps: Number(stats.steps || 0),
        decodeTokens: Number(stats.decodeTokens || 0),
        llmMs: Number(stats.llmMs || 0),
        toolMs: Number(stats.toolMs || 0),
      },
    }
  } catch (e) {
    return { ok: false, error: { code: 'insight-unavailable', message: String(e?.message || e) } }
  }
}

/**
 * 重命名会话。
 *
 * DSH 没有改名 API，标题存在 projcache 的 `record.rows.title.val` 里。
 * 直接改这个 JSON 文件 —— 有风险（DSH 可能在内存里缓存了旧值），
 * 所以改完要等 DSH 下次读盘才生效。
 *
 * 返回里带 `note`，手机可以提示「可能需要重启 DSH 才显示」。
 */
async function renameSession(sessionId, title) {
  try {
    const fs = await import('node:fs/promises')
    const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
    const file = path.join(
      home, 'storages', 'session_projcache', 'sessions', `${sessionId}.json`,
    )

    const txt = await fsp.readFile(file, 'utf8')
    const obj = JSON.parse(txt)
    if (!obj?.record?.rows) {
      return { ok: false, error: { code: 'bad-structure' } }
    }

    // 备份原文件（改坏了还能找回）
    await fsp.writeFile(file + '.bak', txt, 'utf8')

    // title.val 的结构可能是字符串或 { value: '...' }
    const old = obj.record.rows.title
    if (old && typeof old === 'object' && 'val' in old) {
      if (typeof old.val === 'string') old.val = title
      else if (old.val && typeof old.val === 'object') old.val = { ...old.val, value: title }
      else old.val = title
    } else {
      obj.record.rows.title = { ver: 1, seq: 0, val: title }
    }

    await fsp.writeFile(file, JSON.stringify(obj), 'utf8')
    return { ok: true, sessionId, title, note: '可能需要重启 DSH 才在列表里显示' }
  } catch (e) {
    return { ok: false, error: { code: 'rename-failed', message: String(e?.message || e) } }
  }
}

/** 列目录 */
/**
 * 文件访问根目录白名单。
 *
 * 之前 `path.resolve` 只做规范化、不做限制，于是 `GET /file?path=C:\Users\H\.dsh\config.json`
 * 能读出明文、`/files?path=C:\` 能遍历整个盘 —— 而 `files.read` 是 readonly 档就有的权限。
 *
 * 白名单在 apply() 里按 config.fileRoots 初始化；没配就用进程 cwd。
 */
let allowedFileRoots = []

function setAllowedFileRoots(roots) {
  allowedFileRoots = (Array.isArray(roots) ? roots : [])
    .filter((r) => typeof r === 'string' && r.trim())
    .map((r) => path.resolve(r))
  if (allowedFileRoots.length === 0) allowedFileRoots = [process.cwd()]
}

/**
 * 把「所有会话的工作区目录」加进文件白名单。
 *
 * 之前白名单只有 `process.cwd()`（= `~/.dsh/profiles/desktop`），
 * 而 App 打开文件页写死请求 `D:\DSH-Workspace` —— 直接报
 * `path outside allowed roots`（H哥 反馈「文件点开没啥用，反而报错」）。
 *
 * 用户实际关心的是「我这些会话在哪些目录里」，所以从会话列表里
 * 收集所有非空 cwd 加进去，才是符合直觉的白名单。
 */
async function expandFileRootsFromSessions(ctx) {
  try {
    const q = safeGet(ctx, 'sessionQuery')
    if (!q || typeof q.listSessions !== 'function') return
    const list = (await q.listSessions()) || []
    const set = new Set(allowedFileRoots.map((r) => path.resolve(r)))
    for (const row of list) {
      const header = row.header || row
      const cwd = typeof header.cwd === 'string' ? header.cwd.trim() : ''
      if (!cwd) continue
      try {
        set.add(path.resolve(cwd))
      } catch {
        /* 非法路径跳过 */
      }
    }
    allowedFileRoots = [...set]
  } catch {
    /* 拿不到就保持原样 */
  }
}

/**
 * 校验路径在白名单内，返回真实路径。
 * 用 realpath 解析符号链接，避免 `ln -s /etc root/evil` 这种绕过。
 */
/**
 * 敏感文件名规则。
 *
 * listDir 会跳过点文件，但 
eadFileText 之前没有任何对应检查 ——
 * 于是 .credentials.yaml、.workbuddy-device.json 这些「列表里看不见」的文件
 * 只要知道路径就能直接读。两处必须用同一份规则。
 *
 * 注意 .env 不再放行：那里面通常就是密钥。
 */
const SENSITIVE_NAME_RE = /(^\.|\.pem$|\.key$|\.pfx$|\.p12$|credential|secret|token|password|\.env)/i

function isSensitivePath(p) {
  const base = path.basename(p)
  return SENSITIVE_NAME_RE.test(base)
}

async function assertInsideRoots(targetPath) {
  // 拒绝 UNC 路径（\\\\host\\share）：它绕过盘符白名单做网络侧信道
  if (/^(\\\\\\\\|\/\/)/.test(String(targetPath))) {
    const e = new Error('path outside allowed roots')
    e.code = 'outside-roots'
    throw e
  }
  const fs = await import('node:fs/promises')
  const resolved = path.resolve(targetPath)

  let real
  try {
    real = await fsp.realpath(resolved)
  } catch {
    // 文件不存在时 realpath 会抛，退回到规范化路径做前缀判断
    real = resolved
  }

  const inside = allowedFileRoots.some((root) => {
    const r = root.endsWith(path.sep) ? root.slice(0, -1) : root
    return real === r || real.startsWith(r + path.sep)
  })
  if (!inside) {
    const err = new Error('path outside allowed roots')
    err.code = 'outside-roots'
    throw err
  }
  return real
}

async function listDir(targetPath) {
  try {
    const fs = await import('node:fs/promises')
    const path = await import('node:path')

    const resolved = await assertInsideRoots(targetPath)
    const entries = await fsp.readdir(resolved, { withFileTypes: true })

    const items = []
    for (const e of entries) {
      // 敏感文件统一拦截（点文件、密钥、凭据）—— 与 readFileText 用同一份规则
      if (isSensitivePath(e.name)) continue
      const full = path.join(resolved, e.name)
      let size = 0
      let mtime = 0
      try {
        const stat = await fsp.stat(full)
        size = stat.size
        // 必须取整：JSON 数字若带小数，Kotlin 的 Long 解析会失败
        mtime = Math.floor(stat.mtimeMs)
      } catch {
        /* 忽略 */
      }
      items.push({
        name: e.name,
        isDir: e.isDirectory(),
        size,
        mtime,
      })
    }

    // 目录在前，然后按名字
    items.sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1
      return a.name.localeCompare(b.name)
    })

    const parent = path.dirname(resolved)

    return {
      ok: true,
      path: resolved,
      parent: parent === resolved ? null : parent,
      count: items.length,
      items,
    }
  } catch (e) {
    return { ok: false, error: { code: 'list-failed', message: String(e?.message || e) } }
  }
}

/** 读文本文件（限制 512KB） */
async function readFileText(targetPath) {
  try {
    if (!targetPath) return { ok: false, error: { code: 'missing-path' } }
    const fs = await import('node:fs/promises')
    const path = await import('node:path')

    const resolved = await assertInsideRoots(targetPath)
    // 敏感文件不给读：listDir 里看不见的，readFileText 也不能绕过去
    if (isSensitivePath(resolved)) {
      return { ok: false, error: { code: 'forbidden', hint: '这个文件不允许在手机上查看' } }
    }
    const stat = await fsp.stat(resolved)
    if (!stat.isFile()) return { ok: false, error: { code: 'not-a-file' } }
    if (stat.size > 512 * 1024) {
      return { ok: false, error: { code: 'too-large', size: stat.size, hint: '文件超过 512KB，暂不支持预览' } }
    }

    const buf = await fsp.readFile(resolved)
    // 简单判断二进制
    const sample = buf.subarray(0, 2048)
    if (sample.includes(0)) {
      return { ok: false, error: { code: 'binary-file', hint: '这是二进制文件，无法按文本显示' } }
    }

    const text = buf.toString('utf8')
    const ext = path.extname(resolved).replace('.', '').toLowerCase()

    return {
      ok: true,
      path: resolved,
      size: stat.size,
      ext,
      text,
      truncated: false,
    }
  } catch (e) {
    return { ok: false, error: { code: 'read-failed', message: String(e?.message || e) } }
  }
}

/** 读请求体 JSON */
function readBody(req, limit = 1024 * 512, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    req.on('data', (c) => {
      size += c.length
      if (size > limit) {
        reject(new Error('body too large'))
        req.destroy()
        return
      }
      chunks.push(c)
    })
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      if (!raw) return resolve({})
      try {
        resolve(JSON.parse(raw))
      } catch {
        reject(new Error('invalid json'))
      }
    })
    req.on('error', reject)
  })
}

/**
 * 发消息：走 DSH 的 agents 服务。
 *
 * 三级兜底：
 *   1. ctx.agents.get(id) → 拿运行中的 agent → followup
 *   2. 会话不活跃 → ctx.agents.resume(id) → followup
 *   3. 都不行 → 报出 agent 的可用方法，便于排查
 */
async function sendMessage(ctx, body) {
  const sessionId = typeof body?.sessionId === 'string' ? body.sessionId : ''
  const text = typeof body?.text === 'string' ? body.text.trim() : ''
  const mode = body?.mode === 'steer' ? 'steer' : 'queue'

  if (!sessionId) return { ok: false, error: { code: 'missing-session-id' } }
  if (!text) return { ok: false, error: { code: 'empty-text' } }

  const agents = safeGet(ctx, 'agents')
  if (!agents) {
    return { ok: false, error: { code: 'agents-unavailable', hint: 'ctx.agents 取不到' } }
  }
  if (typeof agents.get !== 'function') {
    return { ok: false, error: { code: 'agents-no-get', keys: Object.keys(agents) } }
  }

  const handle = safeCall(() => agents.get(sessionId))
  if (!handle) {
    // 会话休眠：resume 的参数键是 resumeSessionId（与 sessionId 互斥）
    if (typeof agents.resume === 'function') {
      const attempts = [
        { resumeSessionId: sessionId },
        { resumeSessionId: sessionId, agentOptions: {} },
        { resumeSessionId: sessionId, setup: () => {} },
      ]
      let lastErr = ''
      for (const arg of attempts) {
        try {
          const resumed = await agents.resume(arg)
          const rAgent = resumed?.agent || resumed
          if (rAgent && typeof rAgent.followup === 'function') {
            await rAgent.followup({ content: [{ type: 'text', text }], source: { kind: 'user' } })
            return { ok: true, accepted: true, mode: 'queue', resumed: true }
          }
          lastErr = 'resume 返回的对象没有 followup'
        } catch (e) {
          lastErr = String(e?.message || e)
        }
      }
      return {
        ok: false,
        error: {
          code: 'resume-failed',
          message: lastErr,
          hint: '这个会话当前没在运行。先在电脑上打开它，或换一个正在进行的会话试试',
        },
      }
    }
    return {
      ok: false,
      error: {
        code: 'session-not-live',
        hint: '这个会话当前没在运行。先在电脑上打开它，或换一个正在进行的会话试试',
      },
    }
  }

  // handle 可能是 { agent, ... } 也可能直接是 agent
  const agent = handle.agent || handle
  if (!agent) return { ok: false, error: { code: 'no-agent-in-handle' } }

  const payload = { content: [{ type: 'text', text }], source: { kind: 'user' } }

  if (mode === 'steer' && typeof agent.steer === 'function') {
    try {
      await agent.steer(payload)
      return { ok: true, accepted: true, mode: 'steer' }
    } catch (e) {
      return { ok: false, error: { code: 'steer-failed', message: String(e?.message || e) } }
    }
  }

  if (typeof agent.followup === 'function') {
    try {
      await agent.followup(payload)
      return { ok: true, accepted: true, mode: 'queue' }
    } catch (e) {
      const msg = String(e?.message || e)
      // 「已有待处理消息」不算失败，只是队列占着
      if (msg.includes('already pending')) {
        return { ok: false, error: { code: 'busy', message: '这条会话正在处理上一条消息，请稍后再试' } }
      }
      return { ok: false, error: { code: 'followup-failed', message: msg } }
    }
  }

  return {
    ok: false,
    error: {
      code: 'no-send-method',
      agentKeys: Object.keys(agent).slice(0, 30),
      handleKeys: Object.keys(handle).slice(0, 20),
    },
  }
}

/** 安全地从 ctx 取服务，取不到或抛错都返回 null */
function safeGet(ctx, key) {
  try {
    if (!ctx || typeof ctx.get !== 'function') return null
    return ctx.get(key) ?? null
  } catch {
    return null
  }
}

function safeCall(fn) {
  try {
    return fn()
  } catch {
    return null
  }
}

/** 探查 agents 服务（每一步都单独 try，绝不整体抛错） */
async function probeAgents(ctx) {
  const out = { ok: true, services: {}, errors: [] }

  const keys = ['agents', 'sessions', 'session', 'agent']
  for (const key of keys) {
    try {
      const svc = safeGet(ctx, key)
      if (!svc) {
        out.services[key] = null
        continue
      }

      const info = { keys: [], methods: [] }

      // 自有属性名
      try {
        info.keys = Object.keys(svc).slice(0, 40)
      } catch (e) {
        info.keysError = String(e?.message || e)
      }

      // 原型链上的方法
      try {
        const names = new Set()
        let proto = Object.getPrototypeOf(svc)
        let depth = 0
        while (proto && proto !== Object.prototype && depth < 5) {
          for (const name of Object.getOwnPropertyNames(proto)) {
            if (name === 'constructor') continue
            names.add(name)
          }
          proto = Object.getPrototypeOf(proto)
          depth += 1
        }
        info.methods = [...names].slice(0, 60)
      } catch (e) {
        info.methodsError = String(e?.message || e)
      }

      out.services[key] = info
    } catch (e) {
      out.errors.push(key + ': ' + String(e?.message || e))
      out.services[key] = { error: String(e?.message || e) }
    }
  }

  // 活跃 agent 列表
  try {
    const agents = safeGet(ctx, 'agents')
    if (agents && typeof agents.list === 'function') {
      const list = agents.list()
      out.liveAgents = Array.isArray(list)
        ? list.slice(0, 10).map((a) => {
            try {
              return a?.id || a?.session?.id || String(a)
            } catch {
              return '(unreadable)'
            }
          })
        : 'not-array'
      out.liveAgentCount = Array.isArray(list) ? list.length : -1
    } else {
      out.liveAgents = 'no-list-method'
    }
  } catch (e) {
    out.liveAgentsError = String(e?.message || e)
  }

  return out
}

/** 探查消息事件的真实结构（把完整 JSON 打出来，一次看清） */
async function probeMessages(ctx, sessionId) {
  const query = ctx.sessionQuery
  const raw = await query.readSession(sessionId)
  const events = Array.isArray(raw) ? raw : raw?.events || raw?.items || []

  const find = (type) => events.find((e) => String(e?.type || '') === type)

  const dump = (ev) => {
    if (!ev) return null
    return {
      keys: Object.keys(ev),
      json: JSON.stringify(ev).slice(0, 2000),
    }
  }

  return {
    ok: true,
    total: events.length,
    userMessage: dump(find('user/message')),
    assistantMessage: dump(find('assistant/message')),
    toolCall: dump(find('tool/call')),
  }
}

/** 一次性探明标题从哪来 */
async function probeTitle(ctx) {

  probes.hasReadTitleSnapshots = typeof query.readTitleSnapshots === 'function'
  if (typeof query.readTitleSnapshots === 'function') {
    try {
      probes.titleSnapshots = await query.readTitleSnapshots(ids)
    } catch (e) {
      probes.titleSnapshotsError = String(e?.message || e)
    }
  }

  if (ids[0] && typeof query.listEvents === 'function') {
    try {
      const evs = await query.listEvents(ids[0])
      probes.eventCount = evs?.length || 0
      probes.eventTypes = [...new Set((evs || []).map((e) => e.type || e.eventType))].slice(0, 30)
      probes.firstEvents = (evs || []).slice(0, 3).map((e) => ({
        type: e.type || e.eventType,
        keys: Object.keys(e),
        sample: JSON.stringify(e).slice(0, 400),
      }))
    } catch (e) {
      probes.listEventsError = String(e?.message || e)
    }
  }

  return { ok: true, ids, probes }
}

function hashHex(text) {
  let h = 0x811c9dc5
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i)
    h = Math.imul(h, 0x01000193) >>> 0
  }
  return h.toString(16).padStart(8, '0')
}