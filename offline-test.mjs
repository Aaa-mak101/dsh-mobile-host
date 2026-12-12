/**
 * 离线单元测试：把插件的发送逻辑单独跑一遍，
 * 用假的 ctx 验证代码本身是否正确（不依赖 DSH 重启）。
 */
import { apply } from './lib/index.js'

// ── 假的 ctx ──────────────────────────────────────────
const fakeAgent = {
  followup: async (payload) => {
    console.log('[fake] followup 收到:', JSON.stringify(payload).slice(0, 120))
  },
  steer: async (payload) => {
    console.log('[fake] steer 收到:', JSON.stringify(payload).slice(0, 120))
  },
}

const fakeCtx = {
  logger: { info: (m) => console.log('[ctx.info]', m), warn: (m) => console.log('[ctx.warn]', m) },
  get(key) {
    if (key === 'agents') {
      return {
        get: (id) => (id === 'live-session' ? { agent: fakeAgent } : null),
        list: () => [{ id: 'live-session' }],
        resume: async () => ({ agent: fakeAgent }),
      }
    }
    if (key === 'sessions') {
      return {
        prepare: async (arg) => {
          console.log('[fake] sessions.prepare 收到:', typeof arg === 'string' ? arg : JSON.stringify(arg))
          return { session: { id: typeof arg === 'string' ? arg : arg.sessionId } }
        },
      }
    }
    if (key === 'sessionQuery') {
      return {
        listSessions: async () => [],
        readSession: async () => [],
        readTitleSnapshots: async () => [],
      }
    }
    return null
  },
  effect: (fn) => {
    // 不用真的注册清理
  },
}

// ── 启动插件 ──────────────────────────────────────────
console.log('=== 启动插件（假 ctx） ===')
try {
  apply(fakeCtx, {})
  console.log('apply() 执行成功')
} catch (e) {
  console.log('apply() 抛错:', e.message, '\n', e.stack)
  process.exit(1)
}

// 等一下让 server.listen 完成
await new Promise((r) => setTimeout(r, 600))

// ── 测试发送 ──────────────────────────────────────────
const TOKEN = 'dsh-phone-local'

async function post(path, body) {
  const res = await fetch('http://127.0.0.1:' + (process.env.LINGJI_TEST_PORT || 51996) + path, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer ' + TOKEN,
    },
    body: JSON.stringify(body),
  })
  const text = await res.text()
  return { status: res.status, text }
}

async function get(path) {
  const res = await fetch('http://127.0.0.1:' + (process.env.LINGJI_TEST_PORT || 51996) + path, {
    headers: { Authorization: 'Bearer ' + TOKEN },
  })
  return { status: res.status, text: await res.text() }
}

console.log('\n=== 1. 健康检查 ===')
console.log(await get('/api/phone/v1/health'))

console.log('\n=== 2. debug/agents ===')
console.log(await get('/api/phone/v1/debug/agents'))

console.log('\n=== 3. 发送到一个"活的"会话 ===')
console.log(await post('/api/phone/v1/send', { sessionId: 'live-session', text: '离线测试消息' }))

console.log('\n=== 4. 发送到不存在的会话 ===')
console.log(await post('/api/phone/v1/send', { sessionId: 'nope', text: 'x' }))

console.log('\n=== 5. 空文本 ===')
console.log(await post('/api/phone/v1/send', { sessionId: 'live-session', text: '' }))

process.exit(0)
