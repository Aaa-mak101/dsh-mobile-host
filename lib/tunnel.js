/**
 * 隧道管理 —— 插件自己拉起 frpc 并保活。
 *
 * ## 为什么由插件管
 *
 * 之前 frpc 要手动启动，或者靠 Windows 启动目录里那个 .cmd。
 * 两个都不可靠：手动的重启就没了，.cmd 会因编码问题静默失败。
 * 用户的实际感受是「出门就连不上」，而且根本不知道为什么。
 *
 * 由插件管的好处：
 *   1. DSH 一启动就自动拉起，不需要任何手动操作
 *   2. frpc 挂了 3 秒内自动重拉（网络抖动、frps 重启都能自愈）
 *   3. DSH 关掉时一起退出，不留孤儿进程
 *   4. 状态通过 /tunnel 接口暴露给手机，App 里能看
 *
 * ## 配置（在插件 config 里）
 *
 * ```json
 * {
 *   "tunnel": {
 *     "enabled": true,
 *     "frpcPath": "D:/DSH-Workspace/dsh-mobile-app/cloud/frpc.exe",
 *     "configPath": "D:/DSH-Workspace/dsh-mobile-app/cloud/frpc.toml"
 *   }
 * }
 * ```
 *
 * 不配 `enabled` 就不启动（默认关，避免在没装 frpc 的机器上反复报错）。
 */

import { spawn } from 'node:child_process'
import fs from 'node:fs'

/** frpc 进程句柄 + 状态 */
let child = null
let restartTimer = null
let startedAt = 0
let restartCount = 0
let lastError = ''
let stopping = false

const RESTART_DELAY_MS = 3000
const HEALTHY_AFTER_MS = 10000

/** 检查文件是否存在（返回可读路径或空） */
function resolvePath(p) {
  if (typeof p !== 'string' || !p.trim()) return ''
  try {
    return fs.existsSync(p) ? p : ''
  } catch {
    return ''
  }
}

/**
 * 启动隧道。可重复调用（已在跑就什么都不做）。
 */
export function startTunnel(config = {}, log = () => {}) {
  const cfg = config?.tunnel || {}
  if (!cfg.enabled) return { ok: false, reason: 'disabled' }

  const exe = resolvePath(cfg.frpcPath)
  const toml = resolvePath(cfg.configPath)
  if (!exe) return { ok: false, reason: 'frpc-not-found', path: cfg.frpcPath }
  if (!toml) return { ok: false, reason: 'config-not-found', path: cfg.configPath }

  if (child && !child.killed) return { ok: true, reason: 'already-running', pid: child.pid }

  stopping = false
  try {
    child = spawn(exe, ['-c', toml], {
      cwd: exe.replace(/[\\/][^\\/]+$/, ''),
      windowsHide: true,
      stdio: 'ignore',
      detached: false,
    })
    startedAt = Date.now()
    lastError = ''

    child.on('error', (e) => {
      lastError = String(e?.message || e)
      log('frpc spawn error: ' + lastError)
    })

    child.on('exit', (code, signal) => {
      const lived = Date.now() - startedAt
      child = null
      if (stopping) return

      // 活得够久说明曾经正常过，重置计数（避免指数退避一路涨上去）
      if (lived > HEALTHY_AFTER_MS) restartCount = 0
      restartCount += 1
      lastError = `exit code=${code} signal=${signal || '-'} lived=${Math.round(lived / 1000)}s`
      log('frpc exited: ' + lastError)

      // 无限重拉，但拉长间隔避免疯狂重启
      const delay = Math.min(RESTART_DELAY_MS * Math.min(restartCount, 6), 30000)
      if (restartTimer) clearTimeout(restartTimer)
      restartTimer = setTimeout(() => {
        restartTimer = null
        if (!stopping) {
          log('frpc restarting (attempt ' + restartCount + ')')
          startTunnel(config, log)
        }
      }, delay)
    })

    log('frpc started pid=' + child.pid)
    return { ok: true, pid: child.pid }
  } catch (e) {
    lastError = String(e?.message || e)
    return { ok: false, reason: 'spawn-failed', message: lastError }
  }
}

/** 停掉隧道（DSH 关闭时调用） */
export function stopTunnel(log = () => {}) {
  stopping = true
  if (restartTimer) {
    clearTimeout(restartTimer)
    restartTimer = null
  }
  if (child && !child.killed) {
    try {
      child.kill()
      log('frpc stopped')
    } catch {
      /* 忽略 */
    }
  }
  child = null
}

/** 当前状态（给 /tunnel 接口用） */
export function tunnelStatus(config = {}) {
  const cfg = config?.tunnel || {}
  const running = Boolean(child && !child.killed)
  return {
    enabled: Boolean(cfg.enabled),
    running,
    pid: running ? child.pid : 0,
    uptimeMs: running ? Date.now() - startedAt : 0,
    restartCount,
    lastError,
    // 给手机看的可读结论
    summary: running
      ? '隧道已连接'
      : cfg.enabled
        ? (lastError ? '隧道断开，正在重连' : '隧道启动中')
        : '隧道未启用',
  }
}
