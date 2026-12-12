/**
 * 直连 DSH 的 typertGateway —— 走官方 RPC，不走内部对象。
 *
 * ## 为什么必须这样做
 *
 * 之前我用 `ctx.agents.create({ sessionId })` 建会话：磁盘上只写了一个**会话头**，
 * 没有 cwd、没有 agentPreset、也没有第一条消息。实测解压 .zstd 只有 1 行：
 *
 *   {"type":"session","version":4,"id":"sess-xxx","isSeeded":false,"delegationDepth":0}
 *
 * 正常会话是：
 *
 *   {"type":"session", ..., "cwd":"D:\\DSH-Workspace", "agentPreset":"standard"}
 *   {"type":"user/message", ...}
 *
 * 于是电脑端点进去报 `seed user/message at index 9 message must have role "user"`。
 *
 * 原版插件一次都没用过 ctx.agents，它全部走 typertGateway。这条路上
 * DSH 才会把会话正式登记、写全字段。
 *
 * ## 调用链（照原版 transport.js:171-226 逐行对齐）
 *
 *   请求对象必须补齐成宿主认得的样子：
 *
 *     { namespace, method, args, signal?, peer? }
 *                                  ↑       ↑
 *                                  |       └─ peerOf(ctx)：ctx.get('connection').browserPeer
 *                                  └─ AbortSignal（宿主会读它，不给就报
 *                                     "Cannot read properties of undefined (reading 'signal')"）
 *
 *   然后 `gateway.invoke(request)`。
 *
 * ## 关键教训
 *
 * 我第一次只传了 `{ namespace, method, args }`，报 `reading 'signal'`。
 * **这就是「先研究别人的实现再写」这条规范存在的原因** —— 我少抄了 5 行。
 */

/**
 * 补齐到「当前宿主认得」的请求形状。
 * 与 `dsh-mobile-plugin/lib/mobile/host-bridge/transport.js:171` 一致。
 */
function hostRequest(ctx, namespace, method, args, signal) {
  const request = { namespace, method, args }
  if (signal) request.signal = signal
  const peer = peerOf(ctx)
  if (peer) request.peer = peer
  return request
}

/** 宿主的 peer 对象（浏览器/设备身份）。取不到就用最小替身。 */
function peerOf(ctx) {
  try {
    const connection = typeof ctx?.get === 'function' ? ctx.get('connection') : null
    const peer = connection && connection.browserPeer
    if (peer && typeof peer === 'object') return peer
  } catch {
    /* 取不到就走下面的替身 */
  }

  // **替身**：0.2.1 起网关派发前会 `assertPeerLive(request.peer)`，
  // 它会对 peer 读 `.signal`。peer 为 undefined 时抛
  // `Cannot read properties of undefined (reading 'signal')`
  // （见原版 transport.js:151-155 的注释）。
  //
  // 我插件里没有 connection 服务，所以取不到真 peer。
  // 这里给一个最小替身：带一个已经 abort 不会发生的 signal，
  // 让 assertPeerLive 能通过（它只关心有没有这个对象、有没有 signal）。
  return {
    signal: new AbortController().signal,
    // 有些宿主还会读这些：都给了，减少再报错的可能
    id: 'mobile-host',
    kind: 'local',
  }
}

/**
 * 创建网关客户端。
 *
 * @param {object} ctx 插件上下文
 * @param {() => void} log 日志出口
 */
export function createGateway(ctx, log = () => {}) {
  const gatewayOf = () => {
    try {
      return (typeof ctx?.get === 'function' && ctx.get('typertGateway')) || null
    } catch {
      return null
    }
  }

  /** 探测详情：测试时能看清到底是「服务不在」还是「没 invoke 方法」 */
  function probe() {
    const gw = gatewayOf()
    const peer = peerOf(ctx)
    return {
      present: Boolean(gw),
      type: gw ? typeof gw : 'null',
      hasInvoke: gw ? typeof gw.invoke === 'function' : false,
      keys: gw ? Object.keys(gw).slice(0, 25) : [],
      hasPeer: Boolean(peer),
    }
  }

  /**
   * 调一次网关。
   *
   * **注意 request 形状**：必须有 signal（宿主会读）。
   * 返回 `{ ok: true, value }` 或 `{ ok: false, error }`，不抛。
   */
  async function invoke(namespace, method, args) {
    const gateway = gatewayOf()
    if (!gateway) {
      return {
        ok: false,
        error: {
          code: 'gateway-unavailable',
          message: '宿主没有 typertGateway（可能是旧版 DSH）',
        },
      }
    }
    if (typeof gateway.invoke !== 'function') {
      return {
        ok: false,
        error: {
          code: 'gateway-no-invoke',
          message: 'typertGateway 上没有 invoke 方法',
          keys: Object.keys(gateway).slice(0, 20),
        },
      }
    }

    // **必须传 signal** —— 宿主内部会读它，不给会抛 reading 'signal'
    const abort = new AbortController()
    // 30 秒超时，避免宿主卡住时把手机请求一起拖死
    const timer = setTimeout(() => abort.abort(), 30000)

    const request = hostRequest(ctx, namespace, method, args, abort.signal)

    try {
      // 网关直接返回业务值本体（不返回信封），与原版 transport.js:211 一致
      const value = await gateway.invoke(request)
      return { ok: true, value }
    } catch (error) {
      return {
        ok: false,
        error: {
          code: error?.code || 'host-call-failed',
          message: String(error?.message || error),
          namespace,
          method,
          argsSent: JSON.stringify(args).slice(0, 300),
          // **完整错误对象**：boundary validation 的细节通常在这里
          // （details / path / expected 等），不吐出来就只能瞎猜 shape
          errorDetails: (() => {
            try {
              return JSON.parse(
                JSON.stringify(error, Object.getOwnPropertyNames(error || {})),
              )
            } catch {
              return String(error)
            }
          })(),
        },
      }
    } finally {
      clearTimeout(timer)
    }
  }

  // ── 会话相关（照原版 endpoints.js 的形状）──

  /** 建会话。**不传 sessionId**，id 由宿主生成返回。 */
  async function sessionCreate(payload = {}) {
    const req = {}
    if (typeof payload.cwd === 'string' && payload.cwd) req.cwd = payload.cwd
    if (typeof payload.workspaceId === 'string' && payload.workspaceId) req.workspaceId = payload.workspaceId
    if (typeof payload.agentPreset === 'string' && payload.agentPreset) req.agentPreset = payload.agentPreset

    const r = await invoke('session', 'create', { request: req })
    if (!r.ok) return r

    // 网关返回的可能直接就是 { sessionId } 或包了信封，两种都认
    const v = r.value
    const sessionId =
      (typeof v?.sessionId === 'string' && v.sessionId) ||
      (typeof v?.value?.sessionId === 'string' && v.value.sessionId) ||
      ''
    if (!sessionId) {
      return {
        ok: false,
        error: {
          code: 'create-no-session-id',
          value: JSON.stringify(v).slice(0, 300),
        },
      }
    }
    return { ok: true, sessionId, raw: v }
  }

  /** 停止当前回合。这是「停止」按钮的正解（不是 agents.stop）。 */
  async function sessionCancel(sessionId) {
    return invoke('session', 'cancel', { request: { sessionId } })
  }

  /** 重命名。这是「重命名」的正解（替代我之前手改 projcache）。 */
  async function sessionRename(sessionId, title) {
    return invoke('session', 'rename', { request: { sessionId, title } })
  }

  /**
   * 发消息。
   *
   * mode: 'queue'（排队等这轮完）或 'steer'（打断立即插入）
   * requestId 必填，用于幂等（重投不会重复发）。
   */
  async function sessionPrompt(sessionId, content, mode = 'queue') {
    // requestId 格式照原版 transport.js:124-126：
    //   \\-randomUUID-\\
    // 我原来用时间戳+随机串，和宿主的期望不一致。
    const requestId = 'mobile-prompt-randomUUID-' + crypto.randomUUID()

    // **content 必须是数组，不是字符串**。
    //
    // 宿主 descriptor 是 `content: Array<{type:'text', text:string} | 附件ref>`。
    // 我一开始传的是裸字符串，报：
    //   session/prompt: wire field "request" failed boundary validation
    // 原版 session-send.js 一直是 `[{ type: 'text', text }]`。
    const parts = typeof content === 'string'
      ? [{ type: 'text', text: content }]
      : Array.isArray(content)
        ? content
        : [{ type: 'text', text: String(content ?? '') }]

    return invoke('session', 'prompt', {
      request: {
        sessionId,
        content: parts,
        mode: mode === 'steer' ? 'steer' : 'queue',
        requestId,
      },
    })
  }

  /**
   * 归档会话。
   *
   * **不在 session 命名空间，在 workspace 里**（原版 endpoints.js:96）：
   *   'workspace.archiveSession': inv('workspace', 'archiveSession')
   *
   * 我之前说「DSH 没有 archive API」是错的 —— 有，只是不在我以为的地方。
   */
  async function sessionArchive(sessionId) {
    // 参数形状：原版 workspaces.js:36 是
    //   ctx.apiProxy.workspace[method]({ rpcId, method, payload })
    // 即 payload 直接是 { sessionId }，**不套 request 层**。
    // 而 endpoints.js 里 'workspace.archiveSession': inv('workspace','archiveSession')
    // 的 inv 默认会包成 { request: payload } —— 两种都试，先试不带包层。
    const direct = await invoke('workspace', 'archiveSession', { sessionId })
    if (direct.ok) {
      // 把宿主回执带回去：原版注释说宿主回 { archivedSessionIds }，
      // 空数组就说明它根本没归档（可能 sessionId 不属于任何 workspace）。
      return { ok: true, via: 'direct', value: direct.value }
    }
    // 退回带 request 包层
    return invoke('workspace', 'archiveSession', { request: { sessionId } })
  }

  /** 取消归档 */
  async function sessionUnarchive(sessionId) {
    return invoke('workspace', 'unarchiveSession', { request: { sessionId } })
  }

  /**
   * 置顶 / 取消置顶会话。
   *
   * 原版 endpoints.js:98-99：
   *   workspace.pinSession / workspace.unpinSession
   * 参数同 archiveSession：先试直接 { sessionId }，再试 { request:{sessionId} }。
   */
  async function sessionPin(sessionId, pinned = true) {
    const method = pinned ? 'pinSession' : 'unpinSession'
    const direct = await invoke('workspace', method, { sessionId })
    if (direct.ok) return { ok: true, via: 'direct', value: direct.value }
    return invoke('workspace', method, { request: { sessionId } })
  }

  /**
   * 分叉会话。
   *
   * 原版 endpoints.js:74：
   *   'sessions.fork': inv('session','fork',(p)=>({ request: pick(p,['sessionId','atSeq']) }))
   * 宿主只接 sessionId / atSeq，increaseTitle 已删除。
   */
  async function sessionFork(sessionId, atSeq) {
    const request = { sessionId }
    if (Number.isSafeInteger(atSeq) && atSeq >= 0) request.atSeq = atSeq
    return invoke('session', 'fork', { request })
  }

  /** 会话列表（注意键名是 `_request`，不是 `request`） */
  async function sessionList() {
    return invoke('session', 'list', { _request: {} })
  }

  return {
    available: () => Boolean(gatewayOf()),
    probe,
    invoke,
    sessionCreate,
    sessionCancel,
    sessionRename,
    sessionPrompt,
    sessionList,
    sessionArchive,
    sessionUnarchive,
    sessionPin,
    sessionFork,
  }
}
