/**
 * 灵机 · 链路加密（E2EE）
 *
 * 算法与口径照 dsh-mobile-plugin 的协议 v2，但只做我们自己用得到的部分。
 *
 * ## 为什么选这些
 *
 * - **AES-256-GCM**：Node 内置，Android 也内置。不用 ChaCha20 —— Electron 的 BoringSSL
 *   没有 chacha20-poly1305，解封会直接抛错。
 * - **HKDF-SHA256**：两端都现成。
 * - **HMAC-SHA256**：签名。
 *
 * ## 三层密钥
 *
 * 设备主密钥 → HKDF 派生三把：
 *   up    上行加密（手机 → 电脑）
 *   down  下行加密（电脑 → 手机）
 *   sig   请求签名
 *
 * **上下行必须分开**：两个方向各自随机产 nonce，AEAD 的 keystream 只由「密钥 + nonce」
 * 决定、AAD 不参与。共用一把时两个方向一旦撞 nonce，两条消息的正文直接 XOR 掉。
 *
 * ## 信封形状
 *
 * 请求：`{ v: 2, n: <nonce b64url>, d: <密文 b64url> }`
 * 响应：同形。
 *
 * AAD 把「请求身份」绑进密文，防止密文被挪用到别的路由：
 *   上行：`v2|up|METHOD|PATH`
 *   下行：`v2|down|METHOD|PATH|ts|nonce`
 */

import crypto from 'node:crypto'

export const PROTO_VERSION = 2
export const ENVELOPE_VERSION = 2
const NONCE_BYTES = 12
const TAG_BYTES = 16
const KEY_BYTES = 32
const AEAD = 'aes-256-gcm'

/* ── 编码 ─────────────────────────────────────────────────────────── */

export const b64url = (buf) => Buffer.from(buf).toString('base64url')

export function unb64url(text) {
  const value = String(text || '')
  // Buffer 的 base64 解码是宽容的（坏字符会被跳过），先按字符集挡一道：
  // 一个畸形串静默解成一段字节，最后表现为「认证标签不过」，很难查。
  if (value !== '' && !/^[A-Za-z0-9_-]*={0,2}$/.test(value)) throw new Error('bad base64url')
  return Buffer.from(value, 'base64url')
}

/* ── 密钥派生 ─────────────────────────────────────────────────────── */

function hkdf32(ikm, salt, info) {
  return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from(info, 'utf8'), KEY_BYTES))
}

/**
 * 配对票据 → 配对密钥。
 * salt 取实例号，把两张不同主机的二维码绑死在各自机器上。
 */
export function derivePairKey(ticket, instanceId) {
  return hkdf32(ticket, Buffer.from(String(instanceId), 'utf8'), 'lingji-pair-v2')
}

/** 设备主密钥 → 三把方向/用途分开的密钥 */
export function deriveSessionKeys(deviceKey) {
  return {
    up: hkdf32(deviceKey, Buffer.alloc(0), 'lingji-v2|up'),
    down: hkdf32(deviceKey, Buffer.alloc(0), 'lingji-v2|down'),
    sig: hkdf32(deviceKey, Buffer.alloc(0), 'lingji-v2|sig'),
  }
}

/* ── AEAD ────────────────────────────────────────────────────────── */

/** 封：`nonce(12) || 密文 || tag(16)` */
export function sealWithNonce(key, nonce, plain, aad) {
  const cipher = crypto.createCipheriv(AEAD, key, nonce, { authTagLength: TAG_BYTES })
  if (aad) cipher.setAAD(Buffer.from(aad))
  return Buffer.concat([
    Buffer.from(nonce),
    cipher.update(Buffer.from(plain)),
    cipher.final(),
    cipher.getAuthTag(),
  ])
}

/** 封（自己产 nonce） */
export function seal(key, plain, aad) {
  return sealWithNonce(key, crypto.randomBytes(NONCE_BYTES), plain, aad)
}

/** 解：入参是 `nonce || 密文 || tag`。认证不过抛错，绝不返回半截明文。 */
export function open(key, sealed, aad) {
  const buf = Buffer.from(sealed)
  if (buf.length < NONCE_BYTES + TAG_BYTES) throw new Error('ciphertext too short')
  const nonce = buf.subarray(0, NONCE_BYTES)
  const body = buf.subarray(NONCE_BYTES, buf.length - TAG_BYTES)
  const tag = buf.subarray(buf.length - TAG_BYTES)
  const decipher = crypto.createDecipheriv(AEAD, key, nonce, { authTagLength: TAG_BYTES })
  if (aad) decipher.setAAD(Buffer.from(aad))
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(body), decipher.final()])
}

/* ── AAD / 签名口径 ───────────────────────────────────────────────── */

export const pairAad = (instanceId) => `pair|v2|${instanceId}`
export const upAad = (method, path) => `v2|up|${String(method).toUpperCase()}|${path}`
export const downAad = (method, path, ts, nonce) =>
  `v2|down|${String(method).toUpperCase()}|${path}|${ts}|${nonce}`
export const sseAad = (path, ts, nonce, seq) => `v2|down|sse|${path}|${ts}|${nonce}|${seq}`

/**
 * 签名的规范串。**全部按线上原样**，不做任何规范化：
 *
 *   `v2 \n METHOD \n PATH \n QUERY \n TS \n NONCE \n HEX(sha256(body))`
 *
 * QUERY 带 `?`、按实际发出的顺序，不排序 —— 必须和真发出去的那串一致。
 * 摘要用小写十六进制 64 字符，不是 base64。
 */
export function canonicalString({ method, path, query, ts, nonce, bodyBytes }) {
  const digest = crypto.createHash('sha256').update(bodyBytes || Buffer.alloc(0)).digest('hex')
  return ['v2', String(method || 'GET').toUpperCase(), path, query || '', String(ts), nonce, digest].join('\n')
}

export const sign = (kSig, canonical) =>
  b64url(crypto.createHmac('sha256', kSig).update(Buffer.from(canonical, 'utf8')).digest())

export function verifySignature(kSig, canonical, presented) {
  let got
  try {
    got = unb64url(presented)
  } catch {
    return false
  }
  if (got.length !== 32) return false
  const want = crypto.createHmac('sha256', kSig).update(Buffer.from(canonical, 'utf8')).digest()
  return crypto.timingSafeEqual(want, got)
}

/* ── 信封 ─────────────────────────────────────────────────────────── */

/** 把明文对象封成信封 */
export function sealEnvelope(key, payload, aad) {
  const nonce = crypto.randomBytes(NONCE_BYTES)
  const plain = Buffer.from(JSON.stringify(payload), 'utf8')
  const sealed = sealWithNonce(key, nonce, plain, aad)
  return {
    v: ENVELOPE_VERSION,
    n: b64url(nonce),
    d: b64url(sealed),
  }
}

/** 拆信封，返回明文对象。任何一步不对都抛错。 */
export function openEnvelope(key, envelope, aad) {
  if (!envelope || typeof envelope !== 'object') throw new Error('bad envelope')
  if (envelope.v !== ENVELOPE_VERSION) throw new Error('unsupported envelope version')
  const sealed = unb64url(envelope.d)
  const plain = open(key, sealed, aad)
  const text = plain.toString('utf8')
  try {
    return JSON.parse(text)
  } catch {
    throw new Error('bad envelope payload')
  }
}

/* ── 重放防护 ─────────────────────────────────────────────────────── */

/**
 * 时间窗 + nonce 去重的重放检测。
 *
 * 允许的时钟偏差：前后 5 分钟。超过就当重放。
 * nonce 记 10 分钟（时间窗的两倍），过期自动清。
 *
 * **写入必须在验签之后**（用 `peek` 判、验签通过再 `commit`）：
 * 之前 `check()` 直接写表，导致未通过 HMAC 的请求也能往 seen 里塞 nonce，
 * 攻击者可以持续注入新 nonce 让 Map 无限增长。
 */
export class ReplayGuard {
  constructor({ windowMs = 5 * 60 * 1000, nonceTtlMs = 10 * 60 * 1000, maxEntries = 10000 } = {}) {
    this.windowMs = windowMs
    this.nonceTtlMs = nonceTtlMs
    this.maxEntries = maxEntries
    this.seen = new Map() // nonce -> 过期时刻
  }

  /**
   * 只判时间窗和查重，**不写入**。验签通过后再调 `commit`。
   * @returns {{ ok: true } | { ok: false, reason: 'stale' | 'replay' }}
   */
  peek(ts, nonce, now = Date.now()) {
    const t = Number(ts)
    if (!Number.isFinite(t)) return { ok: false, reason: 'stale' }
    if (Math.abs(now - t) > this.windowMs) return { ok: false, reason: 'stale' }

    const key = String(nonce || '')
    if (!key) return { ok: false, reason: 'stale' }

    if (this.seen.has(key)) return { ok: false, reason: 'replay' }
    return { ok: true }
  }

  /**
   * 验签通过后记账。
   * @returns {boolean} true = 记账成功；false = 表满且清理不掉（调用方应 fail-closed 拒绝请求）
   */
  commit(nonce, now = Date.now()) {
    const key = String(nonce || '')
    if (!key) return false
    // 硬上限：超了先清理；还超就返回 false 让调用方拒绝 —— **不能静默不记账**，
    // 否则表一满，peek 永远查不到，防重放整体失效而外面看不出来。
    if (this.seen.size >= this.maxEntries) {
      this._sweep(now)
      if (this.seen.size >= this.maxEntries) return false
    }
    this.seen.set(key, now + this.nonceTtlMs)
    return true
  }

  /** 一步完成（peek + commit），给不关心验签顺序的调用方用 */
  check(ts, nonce, now = Date.now()) {
    const r = this.peek(ts, nonce, now)
    if (!r.ok) return r
    if (!this.commit(nonce, now)) return { ok: false, reason: 'guard-full' }
    return { ok: true }
  }

  _sweep(now) {
    for (const [k, exp] of this.seen) {
      if (exp <= now) this.seen.delete(k)
    }
  }
}
