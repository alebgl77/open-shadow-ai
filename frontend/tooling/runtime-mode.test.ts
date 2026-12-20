import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { expect, it } from 'vitest'
import { resolveConfig } from 'vite'

const root = fileURLToPath(new URL('../', import.meta.url))
const read = (path: string) => readFile(new URL('../' + path, import.meta.url), 'utf8')

it('loads the default-false classic configuration before the application module', async () => {
  const [html, runtime] = await Promise.all([read('index.html'), read('public/runtime-mode.js')])
  expect(html).toContain('<script src="/runtime-mode.js"></script>')
  expect(html.indexOf('src="/runtime-mode.js"')).toBeLessThan(html.indexOf('type="module"'))
  expect(runtime).toMatch(/window\.__SHADAI_DEMO_ONLY__\s*=\s*false\s*;/)
})

it('makes the production runtime choice uncacheable while retaining response protections', async () => {
  const nginx = await read('nginx.conf')
  const location = nginx.match(/location = \/runtime-mode\.js\s*\{([^}]+)\}/)?.[1]
  expect(location).toContain('add_header Cache-Control "no-store" always;')
  for (const header of ['X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy', 'Content-Security-Policy']) expect(location).toContain('add_header ' + header)
  expect(location).toContain('try_files $uri =404;')
})

it('removes the API proxy entirely in demo mode and preserves normal development', async () => {
  const demo = await resolveConfig({ root, mode: 'demo' }, 'serve')
  const development = await resolveConfig({ root, mode: 'development' }, 'serve')
  expect(demo.server.proxy).toBeUndefined()
  expect(development.server.proxy).toMatchObject({ '/api': { target: 'http://localhost:8443', changeOrigin: true } })
})

it('starts the dedicated Vite demo only on loopback with a strict port', async () => {
  const pkg = JSON.parse(await read('package.json'))
  expect(pkg.scripts.demo).toContain('--mode demo')
  expect(pkg.scripts.demo).toContain('--host 127.0.0.1')
  expect(pkg.scripts.demo).toContain('--port 5173 --strictPort')
  expect(pkg.scripts['build:demo']).toContain('vite build --mode demo')
})
