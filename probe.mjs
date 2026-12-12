/**
 * 独立探针：脱离 DSH 主进程，单独跑一个 HTTP 服务，
 * 直接读 DSH 的会话日志文件，验证「标题到底存在哪、怎么读」。
 *
 * 只用于开发期探查，不是最终插件。
 *
 * 用法: node probe.mjs [--port 51999]
 */
import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'

const PORT = Number(process.argv.find((a) => a.startsWith('--port='))?.split('=')[1] || 51999)
const TOKEN = 'dsh-phone-local'

const DSH_HOME = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')

function json(res, status, body) {
  const text = JSON.stringify(body, null, 2)
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(text),
  })
  res.end(text)
}

/** 找会话日志目录 */
function findSessionRoot() {
  const candidates = [
    path.join(DSH_HOME, 'sessions'),
    path.join(DSH_HOME, 'profiles', 'desktop', 'sessions'),
    path.join(DSH_HOME, 'storages'),
  ]
  for (const c of candidates) {
    if (fs.existsSync(c)) return c
  }
  return null
}

/** 列出一个目录下的文件（最多两层） */
function walk(dir, depth = 0, out = []) {
  if (depth > 2 || out.length > 200) return out
  let entries = []
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true })
  } catch {
    return out
  }
  for (const e of entries) {
    const full = path.join(dir, e.name)
    if (e.isDirectory()) walk(full, depth + 1, out)
    else out.push(full)
  }
  return out
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost')

  if (url.pathname === '/health') {
    return json(res, 200, { ok: true, service: 'dsh-probe', dshHome: DSH_HOME })
  }

  if (url.pathname === '/sessions') {
    const root = findSessionRoot()
    if (!root) return json(res, 404, { ok: false, error: '找不到会话目录' })

    const files = walk(root)
    const sounds = files.filter((f) => /\.(jsonl|json)$/i.test(f))

    const sample = []
    for (const f of sounds.slice(0, 3)) {
      try {
        const stat = fs.statSync(f)
        const head = fs.readFileSync(f, 'utf8').slice(0, 1200)
        sample.push({
          file: path.relative(root, f),
          size: stat.size,
          firstLines: head.split('\n').slice(0, 4),
        })
      } catch {
        /* 忽略 */
      }
    }

    return json(res, 200, {
      ok: true,
      root,
      fileCount: files.length,
      sessionFileCount: sounds.length,
      sample,
    })
  }

  json(res, 404, { ok: false })
})

server.listen(PORT, '0.0.0.0', () => {
  console.log(`probe listening on http://0.0.0.0:${PORT}`)
  console.log(`DSH_HOME = ${DSH_HOME}`)
  const root = findSessionRoot()
  console.log(`会话目录 = ${root || '(未找到)'}`)
})
