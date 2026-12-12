/**
 * 加密路由集成测试。
 *
 * 起一个真 HTTP 服务器，用真加密请求打过去，
 * 验证：明文兼容 / 加密往返 / 签名错 / 重放 / 时间戳 / 篡改。
 */

import http from 'node:http'
import crypto from 'node:crypto'
import { createEncryptedRoute } from 'file:///D:/DSH-Workspace/dsh-mobile-app/dsh-mobile-host/lib/encrypted-route.js'
import {
  deriveSessionKeys,
  sealEnvelope,
  openEnvelope,
  upAad,
  downAad,
  canonicalString,
  sign,
  b64url,
} from 'file:///D:/DSH-Workspace/dsh-mobile-app/dsh-mobile-host/lib/e2ee.js'

let pass = 0
let fail = 0
function check(name, cond, extra = '') {
  if (cond) {
    console.log('  ✅', name)
    pass++
  } else {
    console.log('  ❌', name, extra)
    fail++
  }
}

// 测试用设备密钥
const deviceKey = crypto.randomBytes(32)
const keys = deriveSessionKeys(deviceKey)

function sendJson(status, body, res) {
  const text = JSON.stringify(body)
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(text),
  })
  res.end(text)
}

const wrap = createEncryptedRoute({
  keysFor: (req) => {
    const h = req.headers['authorization'] || ''
    return h === 'Bearer good' ? keys : null
  },
  sendJson,
})

const handler = async (req, res) => {
  const url = new URL(req.url, 'http://localhost')
  if (url.pathname === '/echo') {
    return sendJson(200, { ok: true, got: req.body ?? null }, res)
  }
  if (url.pathname === '/plain') {
    return sendJson(200, { ok: true, plain: true }, res)
  }
  return sendJson(404, { ok: false, error: { code: 'not-found' } }, res)
}

const server = http.createServer(async (req, res) => {
  try {
    await wrap(handler)(req, res, {})
  } catch (e) {
    if (!res.headersSent) sendJson(500, { ok: false, error: { message: String(e) } }, res)
  }
})

await new Promise((r) => server.listen(0, '127.0.0.1', r))
const port = server.address().port
const base = `http://127.0.0.1:${port}`
console.log('服务器启动于', base)

/** 发一个加密请求 */
async function encRequest(pathname, body, opts = {}) {
  const method = opts.method || 'POST'
  const ts = opts.ts ?? Date.now()
  const nonce = opts.nonce ?? crypto.randomBytes(12).toString('hex')
  const aad = upAad(method, pathname)

  const envelope = sealEnvelope(keys.up, body, aad)
  const rawBody = Buffer.from(JSON.stringify(envelope), 'utf8')

  const canonical = canonicalString({
    method,
    path: pathname,
    query: opts.query || '',
    ts,
    nonce,
    bodyBytes: rawBody,
  })
  const sig = opts.badSig ? 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' : sign(keys.sig, canonical)

  const res = await fetch(base + pathname + (opts.query || ''), {
    method,
    headers: {
      'Content-Type': 'application/json',
      Authorization: opts.auth ?? 'Bearer good',
      'X-Dsh-Proto': '2',
      'X-Dsh-Sig': sig,
      'X-Dsh-Ts': String(ts),
      'X-Dsh-Nonce': nonce,
    },
    body: rawBody,
  })

  const text = await res.text()
  return { status: res.status, text, nonce, ts }
}

console.log('\n=== 1. 明文兼容（老客户端）===')
{
  const r = await fetch(base + '/plain', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })
  const d = await r.json()
  check('明文请求通', r.status === 200 && d.plain === true, JSON.stringify(d))
}

console.log('\n=== 2. 加密往返 ===')
{
  const r = await encRequest('/echo', { text: '灵机一动', n: 42 })
  check('状态 200', r.status === 200, r.text.slice(0, 100))

  console.log('  原始响应前 100 字:', r.text.slice(0, 100))
  const env = JSON.parse(r.text)
  console.log('  env.v =', env.v, '| env.d 长度 =', String(env.d || '').length)
  check('响应是信封', env.v === 2 && typeof env.d === 'string')

  const plain = openEnvelope(keys.down, env, downAad('POST', '/echo', r.ts, r.nonce))
  check('响应能解开', plain.ok === true)
  check('请求体被正确解出', plain.got?.text === '灵机一动' && plain.got?.n === 42)
}

console.log('\n=== 3. 无密钥被拒 ===')
{
  const r = await encRequest('/echo', { a: 1 }, { auth: 'Bearer bad' })
  check('401', r.status === 401)
  const d = JSON.parse(r.text)
  check('错误码正确', d.error?.code === 'credential-unknown')
}

console.log('\n=== 4. 签名错误被拒 ===')
{
  const r = await encRequest('/echo', { a: 1 }, { badSig: true })
  check('401', r.status === 401)
  const d = JSON.parse(r.text)
  check('错误码正确', d.error?.code === 'e2ee-bad-signature')
}

console.log('\n=== 5. 重放被拒 ===')
{
  const nonce = 'fixed-nonce-for-replay-test'
  const r1 = await encRequest('/echo', { a: 1 }, { nonce })
  check('第一次成功', r1.status === 200)

  const r2 = await encRequest('/echo', { a: 1 }, { nonce })
  check('第二次被拒', r2.status === 400)
  const d = JSON.parse(r2.text)
  check('错误码是 replay', d.error?.code === 'e2ee-replay')
}

console.log('\n=== 6. 过期时间戳被拒 ===')
{
  const old = Date.now() - 20 * 60 * 1000
  const r = await encRequest('/echo', { a: 1 }, { ts: old })
  check('400', r.status === 400)
  const d = JSON.parse(r.text)
  check('错误码是 stale', d.error?.code === 'e2ee-stale')
}

console.log('\n=== 7. 篡改信封被拒 ===')
{
  // 手工构造一个坏信封
  const ts = Date.now()
  const nonce = crypto.randomBytes(12).toString('hex')
  const badEnvelope = { v: 2, n: b64url(crypto.randomBytes(12)), d: b64url(crypto.randomBytes(64)) }
  const rawBody = Buffer.from(JSON.stringify(badEnvelope), 'utf8')
  const canonical = canonicalString({
    method: 'POST', path: '/echo', query: '', ts, nonce, bodyBytes: rawBody,
  })
  const sig = sign(keys.sig, canonical)

  const res = await fetch(base + '/echo', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer good',
      'X-Dsh-Proto': '2',
      'X-Dsh-Sig': sig,
      'X-Dsh-Ts': String(ts),
      'X-Dsh-Nonce': nonce,
    },
    body: rawBody,
  })
  check('400', res.status === 400)
  const d = await res.json()
  check('错误码是 bad-envelope', d.error?.code === 'e2ee-bad-envelope')
}

console.log('\n=== 8. 404 也能正确加密 ===')
{
  const r = await encRequest('/nope', { a: 1 })
  check('404', r.status === 404)
  const env = JSON.parse(r.text)
  const plain = openEnvelope(keys.down, env, downAad('POST', '/nope', r.ts, r.nonce))
  check('404 响应也是加密的', plain.error?.code === 'not-found')
}

server.close()
console.log(`\n========================================`)
console.log(`  通过 ${pass}，失败 ${fail}`)
console.log(`========================================`)
process.exit(fail > 0 ? 1 : 0)
