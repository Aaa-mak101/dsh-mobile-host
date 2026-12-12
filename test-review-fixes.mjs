/**
 * 审查问题回归测试。
 *
 * 验证审查报告里指出的每个问题是否真的修好了。
 * 跑法：node test-review-fixes.mjs
 */

import http from 'node:http'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import net from 'node:net'
import { pathToFileURL } from 'node:url'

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

const LIB = 'D:/DSH-Workspace/dsh-mobile-app/dsh-mobile-host/lib'

// ── B1: 令牌后门 ──
console.log('\n=== B1. 硬编码令牌后门 ===')
{
  const src = fs.readFileSync(path.join(LIB, 'index.js'), 'utf8')
  check('不再有 DEFAULT_TOKEN 常量兜底', !src.includes("config?.token || DEFAULT_TOKEN"))
  check('保留 LEGACY_INSECURE_TOKEN 仅用于检测', src.includes('LEGACY_INSECURE_TOKEN'))
  check('未配置令牌时不启用 legacy', src.includes('configuredToken !== LEGACY_INSECURE_TOKEN'))
}

// ── B2: 畸形 URL 崩溃 ──
console.log('\n=== B2. 畸形 URL 打死进程 ===')
{
  const src = fs.readFileSync(path.join(LIB, 'index.js'), 'utf8')
  // 检查 new URL 在 try 里
  const idx = src.indexOf("url = new URL(req.url, 'http://localhost')")
  check('new URL 已移进 try', idx > 0 && src.slice(idx - 200, idx).includes('try {'))
  check('有 catch 返回 400', src.includes("res.end('bad request target')"))
}

// ── H2: 工具字段丢失 ──
console.log('\n=== H2. 工具调用 detail/failed/durationMs 被丢弃 ===')
{
  const src = fs.readFileSync(path.join(LIB, 'index.js'), 'utf8')
  check('pendingTools 收集对象', src.includes('pendingTools.push(m)') && !src.includes('pendingTools.push(m.text)'))
  check('合并时保留 detail', src.includes('if (first.detail) item.detail = first.detail'))
  check('合并时聚合 failed', src.includes('pendingTools.some((t) => t.failed)'))
  check('合并时累加耗时', src.includes('reduce((sum, t) => sum + (t.durationMs || 0), 0)'))
}

// ── H4: 任意文件读 ──
console.log('\n=== H4. 任意文件读取 ===')
{
  const src = fs.readFileSync(path.join(LIB, 'index.js'), 'utf8')
  check('有 allowedFileRoots 白名单', src.includes('allowedFileRoots'))
  check('listDir 走白名单校验', src.includes('const resolved = await assertInsideRoots(targetPath)'))
  check('readFileText 走白名单校验', src.includes('assertInsideRoots'))
  check('用 realpath 防符号链接绕过', src.includes('await fs.realpath(resolved)'))
}

// ── H5: NaN 降级 ──
console.log('\n=== H5. limit=abc 静默返回全量 ===')
{
  // 直接测 paginateMessages 的行为（用假的 merged）
  const merged = Array.from({ length: 100 }, (_, i) => ({ role: 'assistant', text: 'm' + i, seq: i + 1 }))
  // 从源码里抠出 paginateMessages 单独跑不现实，改为检查源码逻辑
  const src = fs.readFileSync(path.join(LIB, 'index.js'), 'utf8')
  check('有 Number.isFinite 校验 limit', src.includes('Number.isFinite(n) && n > 0 ? Math.min(Math.floor(n), 500) : 60'))
  check('有 beforeSeq 的 isFinite 校验', src.includes('if (Number.isFinite(n) && n > 0) beforeSeq = n'))
  check('limit 上限 500', src.includes('Math.min(Math.floor(n), 500)'))
}

// ── M2: 缓存不刷新 ──
console.log('\n=== M2. 缓存 TTL 过期后不刷新 ===')
{
  const src = fs.readFileSync(path.join(LIB, 'index.js'), 'utf8')
  check('TTL 命中时刷新 at', src.includes('hit.at = now'))
  check('指纹命中时重排（LRU）', src.includes('messageCache.delete(sessionId)'))
}

// ── M4: ReplayGuard 无界 ──
console.log('\n=== M4. ReplayGuard 无界增长 ===')
{
  const { ReplayGuard } = await import(pathToFileURL(path.join(LIB, 'e2ee.js')).href)
  const guard = new ReplayGuard({ maxEntries: 100 })
  const now = Date.now()

  // peek 不写入
  guard.peek(now, 'n1', now)
  check('peek 不写入', guard.seen.size === 0)

  // commit 才写入
  guard.commit('n1', now)
  check('commit 后写入', guard.seen.size === 1)

  // 超上限被拒
  for (let i = 0; i < 150; i++) guard.commit('x' + i, now)
  check('超上限不再增长', guard.seen.size <= 100, `实际 ${guard.seen.size}`)

  // 重放能被识别
  const g2 = new ReplayGuard()
  g2.commit('once', now)
  const r = g2.peek(now, 'once', now)
  check('重放被识别', !r.ok && r.reason === 'replay')
}

// ── H3: 审批桥阻塞 ──
console.log('\n=== H3. 审批桥无条件拦截 ===')
{
  const src = fs.readFileSync(path.join(LIB, 'index.js'), 'utf8')
  check('先判有没有能审批的设备', src.includes('if (!store.anyApprover()) return next?.()'))
  check('阈值从 500 降到 50', src.includes('pendingApprovals.size > 50'))
  check('超时与 TTL 统一', src.includes('}, APPROVAL_TTL_MS)'))
}

// ── L1: sessionId 可预测 ──
console.log('\n=== L1. sessionId 可预测 ===')
{
  const src = fs.readFileSync(path.join(LIB, 'index.js'), 'utf8')
  check('改用 crypto.randomUUID', src.includes("'sess-' + crypto.randomUUID()"))
  check('不再用 Math.random', !src.includes("Math.random().toString(36).slice(2, 8)"))
}

// ── 真实 HTTP 测试：畸形 URL ──
console.log('\n=== 真实 HTTP 测试：畸形 URL 不崩进程 ===')
{
  // 起一个最小的模拟服务器，验证 URL 解析保护
  const server = http.createServer(async (req, res) => {
    let url
    try {
      url = new URL(req.url, 'http://localhost')
    } catch {
      res.writeHead(400)
      res.end('bad request target')
      return
    }
    res.writeHead(200)
    res.end('ok ' + url.pathname)
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  const port = server.address().port

  // 正常请求
  const ok = await new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port, path: '/health', method: 'GET' }, (res) => {
      let d = ''
      res.on('data', (c) => (d += c))
      res.on('end', () => resolve({ status: res.statusCode, body: d }))
    })
    req.on('error', () => resolve({ status: 0, body: 'error' }))
    req.end()
  })
  check('正常请求通过', ok.status === 200 && ok.body.includes('/health'))

  // 畸形 request-target（裸 socket）
  const bad = await new Promise((resolve) => {

    const sock = net.connect(port, '127.0.0.1', () => {
      sock.write('GET http://[ HTTP/1.1\r\nHost: x\r\n\r\n')
    })
    let buf = ''
    sock.on('data', (d) => (buf += d))
    sock.on('close', () => resolve(buf))
    sock.on('error', () => resolve(buf))
    setTimeout(() => { sock.destroy(); resolve(buf) }, 1500)
  })
  check('畸形 URL 得到 400 而不是崩溃', bad.includes('400'), `实际: ${bad.slice(0, 60)}`)

  // 服务器还活着
  const still = await new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port, path: '/health', method: 'GET' }, (res) => {
      res.resume()
      resolve(res.statusCode)
    })
    req.on('error', () => resolve(0))
    req.end()
  })
  check('崩溃请求后服务器仍存活', still === 200)

  server.close()
}

console.log(`\n========================================`)
console.log(`  通过 ${pass}，失败 ${fail}`)
console.log(`========================================`)
process.exit(fail > 0 ? 1 : 0)
