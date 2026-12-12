/**
 * 链路加密离线测试。
 *
 * 验证 8 件事：
 *   1. 基本往返
 *   2. 上下行密钥不同
 *   3. 篡改密文必被发现
 *   4. AAD 不对必被拒（密文不能挪用）
 *   5. 签名正确性
 *   6. 重放检测
 *   7. 时间窗
 *   8. 跨语言一致性（用固定的测试向量，App 侧必须算出同样结果）
 */

import {
  deriveSessionKeys,
  derivePairKey,
  seal,
  open,
  sealEnvelope,
  openEnvelope,
  upAad,
  downAad,
  canonicalString,
  sign,
  verifySignature,
  ReplayGuard,
  b64url,
} from 'file:///D:/DSH-Workspace/dsh-mobile-app/dsh-mobile-host/lib/e2ee.js'
import crypto from 'node:crypto'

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

console.log('=== 1. 基本往返 ===')
{
  const key = crypto.randomBytes(32)
  const plain = '灵机一动，万事有解'
  const sealed = seal(key, Buffer.from(plain), 'test-aad')
  const opened = open(key, sealed, 'test-aad').toString('utf8')
  check('中文往返一致', opened === plain)
}

console.log('\n=== 2. 上下行密钥不同 ===')
{
  const deviceKey = crypto.randomBytes(32)
  const k = deriveSessionKeys(deviceKey)
  check('up ≠ down', !k.up.equals(k.down))
  check('up ≠ sig', !k.up.equals(k.sig))
  check('down ≠ sig', !k.down.equals(k.sig))
  check('长度都是 32', k.up.length === 32 && k.down.length === 32 && k.sig.length === 32)
}

console.log('\n=== 3. 篡改检测 ===')
{
  const key = crypto.randomBytes(32)
  const sealed = seal(key, Buffer.from('原始内容'), 'aad')
  // 改中间一个字节
  const tampered = Buffer.from(sealed)
  tampered[20] = tampered[20] ^ 0xff
  let threw = false
  try {
    open(key, tampered, 'aad')
  } catch {
    threw = true
  }
  check('篡改密文被拒', threw)

  // 截断
  let threw2 = false
  try {
    open(key, sealed.subarray(0, 10), 'aad')
  } catch {
    threw2 = true
  }
  check('截断密文被拒', threw2)
}

console.log('\n=== 4. AAD 绑定（密文不能挪用） ===')
{
  const key = crypto.randomBytes(32)
  const sealed = seal(key, Buffer.from('转账 100 元'), upAad('POST', '/send'))

  // 用另一个路径的 AAD 解，必须失败
  let threw = false
  try {
    open(key, sealed, upAad('POST', '/approval/respond'))
  } catch {
    threw = true
  }
  check('换路由解不开', threw)

  // 用正确 AAD 能解
  const ok = open(key, sealed, upAad('POST', '/send')).toString('utf8')
  check('正确 AAD 能解', ok === '转账 100 元')
}

console.log('\n=== 5. 签名 ===')
{
  const deviceKey = crypto.randomBytes(32)
  const { sig } = deriveSessionKeys(deviceKey)

  const canonical = canonicalString({
    method: 'POST',
    path: '/api/phone/v1/send',
    query: '?a=1&b=2',
    ts: 1796688000000,
    nonce: 'abc123',
    bodyBytes: Buffer.from('{"text":"hi"}'),
  })
  const s = sign(sig, canonical)
  check('签名可验证', verifySignature(sig, canonical, s))

  // 改一个字
  const tampered = canonical.replace('?a=1&b=2', '?a=1&b=3')
  check('改 query 验签失败', !verifySignature(sig, tampered, s))

  // 改方法
  const tampered2 = canonical.replace('POST', 'GET')
  check('改方法验签失败', !verifySignature(sig, tampered2, s))

  // 乱码签名
  check('乱码签名被拒', !verifySignature(sig, canonical, 'not-a-signature'))
}

console.log('\n=== 6. 信封往返 ===')
{
  const key = crypto.randomBytes(32)
  const payload = { ok: true, messages: [{ role: 'user', text: '你好' }], count: 1 }
  const env = sealEnvelope(key, payload, downAad('GET', '/sessions', 123, 'n1'))
  check('信封有 v/n/d', env.v === 2 && typeof env.n === 'string' && typeof env.d === 'string')

  const back = openEnvelope(key, env, downAad('GET', '/sessions', 123, 'n1'))
  check('信封往返一致', JSON.stringify(back) === JSON.stringify(payload))

  // 用错 AAD
  let threw = false
  try {
    openEnvelope(key, env, downAad('GET', '/other', 123, 'n1'))
  } catch {
    threw = true
  }
  check('信封 AAD 不对被拒', threw)

  // 版本不对
  let threw2 = false
  try {
    openEnvelope(key, { ...env, v: 99 }, downAad('GET', '/sessions', 123, 'n1'))
  } catch {
    threw2 = true
  }
  check('信封版本不对被拒', threw2)
}

console.log('\n=== 7. 重放检测 ===')
{
  const guard = new ReplayGuard()
  const now = Date.now()

  const r1 = guard.check(now, 'nonce-1', now)
  check('首次通过', r1.ok)

  const r2 = guard.check(now, 'nonce-1', now)
  check('同 nonce 重放被拒', !r2.ok && r2.reason === 'replay')

  const r3 = guard.check(now, 'nonce-2', now)
  check('不同 nonce 通过', r3.ok)

  // 时间窗
  const old = now - 10 * 60 * 1000
  const r4 = guard.check(old, 'nonce-3', now)
  check('过期时间戳被拒', !r4.ok && r4.reason === 'stale')

  const future = now + 10 * 60 * 1000
  const r5 = guard.check(future, 'nonce-4', now)
  check('未来时间戳被拒', !r5.ok && r5.reason === 'stale')
}

console.log('\n=== 8. 跨端一致性（测试向量） ===')
{
  // 固定输入，两端必须算出同样结果。
  // App 侧（Kotlin）要用同一份向量验证，谁算错一眼就发现。
  const deviceKey = Buffer.from('0123456789abcdef0123456789abcdef', 'utf8')
  const keys = deriveSessionKeys(deviceKey)

  console.log('  deviceKey:', deviceKey.toString('hex'))
  console.log('  up  :', keys.up.toString('hex'))
  console.log('  down:', keys.down.toString('hex'))
  console.log('  sig :', keys.sig.toString('hex'))

  // 固定 nonce 的密文（App 侧要能解开这一份）
  const fixedNonce = Buffer.from('000102030405060708090a0b', 'hex')
  const { sealWithNonce } = await import('file:///D:/DSH-Workspace/dsh-mobile-app/dsh-mobile-host/lib/e2ee.js')
  const sealed = sealWithNonce(keys.up, fixedNonce, Buffer.from('灵机测试', 'utf8'), 'fixed-aad')
  console.log('  密文:', sealed.toString('hex'))

  // 自验证：解回来
  const back = open(keys.up, sealed, 'fixed-aad').toString('utf8')
  check('固定向量可解', back === '灵机测试')

  // 签名向量
  const canonical = canonicalString({
    method: 'GET',
    path: '/api/phone/v1/health',
    query: '',
    ts: 1796688000000,
    nonce: 'test-nonce',
    bodyBytes: Buffer.alloc(0),
  })
  const s = sign(keys.sig, canonical)
  console.log('  规范串:', JSON.stringify(canonical))
  console.log('  签名:', s)
  check('签名向量可验', verifySignature(keys.sig, canonical, s))
}

console.log('\n=== 9. 配对密钥 ===')
{
  const ticket = crypto.randomBytes(32)
  const k1 = derivePairKey(ticket, 'instance-A')
  const k2 = derivePairKey(ticket, 'instance-B')
  const k3 = derivePairKey(ticket, 'instance-A')
  check('不同实例派生不同密钥', !k1.equals(k2))
  check('同实例派生相同密钥', k1.equals(k3))
}

console.log(`\n========================================`)
console.log(`  通过 ${pass}，失败 ${fail}`)
console.log(`========================================`)
process.exit(fail > 0 ? 1 : 0)
