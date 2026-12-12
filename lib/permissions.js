/**
 * 灵机 · 权限与设备凭据
 *
 * 设计参考 dsh-mobile-plugin 的 10 位权限，但按个人使用场景简化为 3 档：
 *
 *   readonly  只看：会话列表、消息、文件读
 *   approve   只读 + 答审批（默认）
 *   full      全部：发消息、写文件、改模型、管设备
 *
 * 关键约束（照原版）：
 *   - 授权只能收窄不能放开
 *   - 每条路由必须登记所需权限，没登记 = fail-closed
 *   - 凭据按设备发放，每台一个，可单独吊销
 */

'use strict'

import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

// ── 权限位 ──
const PERMISSIONS = Object.freeze({
  VIEW: 'view',
  FILES_READ: 'files.read',
  INPUT: 'input',
  APPROVE: 'approve',
  FILES_WRITE: 'files.write',
  CONFIG: 'config',
  MANAGE: 'manage',
})

/** 三档 */
const TIERS = Object.freeze({
  readonly: [PERMISSIONS.VIEW, PERMISSIONS.FILES_READ],
  approve: [PERMISSIONS.VIEW, PERMISSIONS.FILES_READ, PERMISSIONS.APPROVE],
  full: Object.values(PERMISSIONS),
})

/**
 * 默认档位。
 *
 * **必须是 readonly 而不是 full**：`permissionsForTier` 对未知 tier 会回落到这里，
 * 而 devices.json 是普通 JSON 文件 —— 用户手改、编辑器写坏、跨版本回滚，
 * 任一情况都会让那台设备自动提权。默认取最小权限才是 fail-safe。
 */
const DEFAULT_TIER = 'readonly'

function isKnownTier(tier) {
  return typeof tier === 'string' && Object.prototype.hasOwnProperty.call(TIERS, tier)
}

/**
 * 档位 → 权限数组。
 *
 * **未知档位回落 readonly，绝不放大**。文件头写的「授权只能收窄不能放开」在这里兑现：
 * 之前回落到 DEFAULT_TIER（当时是 full），等于配置文件损坏即提权。
 */
function permissionsForTier(tier) {
  if (isKnownTier(tier)) return TIERS[tier].slice()
  return TIERS.readonly.slice()
}

// ── 路由 → 所需权限 ──
// 没登记的路由 fail-closed（返回 'unknown'，请求被拒）
const ROUTE_PERMISSIONS = Object.freeze({
  // 只读
  'GET /api/phone/v1/health': null,          // BASE：连上就能调
  'GET /api/phone/v1/sessions': PERMISSIONS.VIEW,
  'GET /api/phone/v1/search': PERMISSIONS.VIEW,
  'GET /api/phone/v1/tunnel': PERMISSIONS.VIEW,
  'POST /api/phone/v1/tunnel/restart': PERMISSIONS.CONFIG,
  'GET /api/phone/v1/session': PERMISSIONS.VIEW,
  'GET /api/phone/v1/session/attachment': PERMISSIONS.VIEW,
  'GET /api/phone/v1/roots': PERMISSIONS.FILES_READ,
  'GET /api/phone/v1/session/stream': PERMISSIONS.VIEW,
  'GET /api/phone/v1/session/running': PERMISSIONS.VIEW,
  'GET /api/phone/v1/session/export': PERMISSIONS.VIEW,
  'GET /api/phone/v1/session/insight': PERMISSIONS.VIEW,
  'GET /api/phone/v1/models': PERMISSIONS.VIEW,

  // 文件读
  'GET /api/phone/v1/files': PERMISSIONS.FILES_READ,
  'GET /api/phone/v1/file': PERMISSIONS.FILES_READ,
  'POST /api/phone/v1/upload': PERMISSIONS.FILES_WRITE,

  // 审批
  'GET /api/phone/v1/approvals': PERMISSIONS.APPROVE,
  'POST /api/phone/v1/approval/respond': PERMISSIONS.APPROVE,

  // 输入
  'POST /api/phone/v1/send': PERMISSIONS.INPUT,
  'POST /api/phone/v1/session/stop': PERMISSIONS.INPUT,
  'POST /api/phone/v1/session/unarchive': PERMISSIONS.VIEW,
  'POST /api/phone/v1/session/pin': PERMISSIONS.INPUT,
  'POST /api/phone/v1/session/unpin': PERMISSIONS.INPUT,
  'POST /api/phone/v1/session/fork': PERMISSIONS.INPUT,
  'POST /api/phone/v1/session/archive': PERMISSIONS.VIEW,
  'GET /api/phone/v1/voice/capabilities': PERMISSIONS.VIEW,
  'POST /api/phone/v1/voice/transcribe': PERMISSIONS.INPUT,
  'POST /api/phone/v1/session/rename': PERMISSIONS.INPUT,
  'POST /api/phone/v1/session/new': PERMISSIONS.INPUT,

  // 配置
  'POST /api/phone/v1/model/select': PERMISSIONS.CONFIG,

  // 管理
  'GET /api/phone/v1/devices': PERMISSIONS.MANAGE,
  // **BASE 路由**：首次配对时还没有任何令牌，这个接口必须能免鉴权调。
  // 否则就是鸡生蛋问题 —— 签令牌要先有令牌。
  // 风险可控：它只在本机监听，且签发出来的令牌仍然受权限体系约束。
  'POST /api/phone/v1/devices/issue': null,
  'POST /api/phone/v1/devices/tier': PERMISSIONS.MANAGE,
  'POST /api/phone/v1/devices/revoke': PERMISSIONS.MANAGE,
  'POST /api/phone/v1/session/cleanup': PERMISSIONS.MANAGE,

  // 调试口：仅 full 且本地
  'GET /api/phone/v1/debug/agents': PERMISSIONS.MANAGE,
  'GET /api/phone/v1/debug/apiproxy': PERMISSIONS.MANAGE,
  'GET /api/phone/v1/debug/services': PERMISSIONS.MANAGE,
  'GET /api/phone/v1/debug/agent-methods': PERMISSIONS.MANAGE,
  'GET /api/phone/v1/debug/resume': PERMISSIONS.MANAGE,
  'GET /api/phone/v1/debug/send': PERMISSIONS.MANAGE,
  'GET /api/phone/v1/debug/message': PERMISSIONS.MANAGE,
  'GET /api/phone/v1/debug/approval': PERMISSIONS.MANAGE,
  'GET /api/phone/v1/debug/title': PERMISSIONS.MANAGE,
  'GET /api/phone/v1/debug/shape': PERMISSIONS.MANAGE,
  'GET /api/phone/v1/debug/create': PERMISSIONS.MANAGE,
})

/**
 * 一条请求需要什么权限。
 * @returns {string|null|'unknown'} null = BASE 放行；'unknown' = 没登记，拒绝
 */
function permissionFor(method, pathname) {
  const key = String(method || 'GET').toUpperCase() + ' ' + pathname
  if (Object.prototype.hasOwnProperty.call(ROUTE_PERMISSIONS, key)) {
    return ROUTE_PERMISSIONS[key]
  }
  return 'unknown'
}

function hasPermission(record, permission) {
  if (!permission) return true
  if (!record || !Array.isArray(record.permissions)) return false
  return record.permissions.includes(permission)
}

// ── 凭据库 ──

class CredentialStore {
  constructor(filePath) {
    this.file = filePath
    this.state = this._load()
  }

  _load() {
    try {
      const text = fs.readFileSync(this.file, 'utf8')
      const parsed = JSON.parse(text)
      if (parsed && typeof parsed === 'object' && parsed.devices) return parsed
    } catch {
      /* 首次运行或文件坏了，给空库 */
    }
    return { devices: {}, version: 1 }
  }

  _save() {
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true })
      fs.writeFileSync(this.file, JSON.stringify(this.state, null, 2), 'utf8')
    } catch {
      /* 落盘失败不影响内存态 */
    }
  }

  /** 签发一枚新凭据。返回明文（只此一次可见）。 */
  issue({ name = '', tier = DEFAULT_TIER, expiresInDays = 365 } = {}) {
    const token = 'lj_' + crypto.randomBytes(24).toString('base64url')
    const hash = crypto.createHash('sha256').update(token).digest('hex')
    const now = Date.now()
    const record = {
      id: 'dev_' + crypto.randomBytes(8).toString('hex'),
      name: name || '未命名设备',
      tier,
      permissions: permissionsForTier(tier),
      hash,
      createdAt: now,
      expiresAt: expiresInDays > 0 ? now + expiresInDays * 86400000 : 0,
      lastSeenAt: 0,
      revokedAt: 0,
    }
    this.state.devices[record.id] = record
    this._save()
    return { token, record }
  }

  /** 按明文查记录（含吊销/过期判断） */
  lookup(token) {
    if (typeof token !== 'string' || !token) return { ok: false, reason: 'unauthorized' }
    const hash = crypto.createHash('sha256').update(token).digest('hex')
    for (const record of Object.values(this.state.devices)) {
      if (record.hash !== hash) continue
      if (record.revokedAt) return { ok: false, reason: 'revoked' }
      if (record.expiresAt && record.expiresAt <= Date.now()) return { ok: false, reason: 'expired' }
      // 顺手记一次活跃时间（只在变化超过 1 分钟时写盘，避免高频 I/O）
      const now = Date.now()
      if (!record.lastSeenAt || now - record.lastSeenAt > 60000) {
        record.lastSeenAt = now
        this._save()
      }
      return { ok: true, record }
    }
    return { ok: false, reason: 'credential-unknown' }
  }

  list() {
    return Object.values(this.state.devices).map((r) => ({
      id: r.id,
      name: r.name,
      tier: r.tier,
      permissions: r.permissions,
      createdAt: r.createdAt,
      expiresAt: r.expiresAt,
      lastSeenAt: r.lastSeenAt,
      revoked: Boolean(r.revokedAt),
    }))
  }

  revoke(deviceId) {
    const record = this.state.devices[deviceId]
    if (!record) return false
    record.revokedAt = Date.now()
    this._save()
    return true
  }

  /** 升降档（只能由电脑侧调用） */
  setTier(deviceId, tier) {
    const record = this.state.devices[deviceId]
    if (!record) return false
    if (!Object.prototype.hasOwnProperty.call(TIERS, tier)) return false
    record.tier = tier
    record.permissions = permissionsForTier(tier)
    this._save()
    return true
  }

  /** 有没有能答审批的设备（approve 位） */
  anyApprover() {
    return Object.values(this.state.devices).some(
      (r) => !r.revokedAt && (!r.expiresAt || r.expiresAt > Date.now()) && r.permissions?.includes(PERMISSIONS.APPROVE),
    )
  }
}

export {
  PERMISSIONS,
  TIERS,
  DEFAULT_TIER,
  ROUTE_PERMISSIONS,
  permissionsForTier,
  permissionFor,
  hasPermission,
  CredentialStore,
}
