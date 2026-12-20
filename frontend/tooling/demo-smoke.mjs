// After npm run build: node tooling/demo-smoke.mjs [temporary-screenshot-directory]
import { mkdir } from 'node:fs/promises'
import { join } from 'node:path'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'

const output = process.argv[2]
const standalone = process.env.SHADAI_DEMO_ONLY === '1'
const suppliedOrigin = process.env.SHADAI_DEMO_ORIGIN
if (output) await mkdir(output, { recursive: true })
const locales = [
  ['en', 'Discoveries', 'Confidence', 'Risk'],
  ['fr', 'Découvertes', 'Confiance', 'Risque'],
  ['zh-CN', '发现', '置信度', '风险'],
]

async function checkLayout(page, name) {
  // The app shell scrolls independently. Tables may scroll inside their own wrappers.
  await page.evaluate(() => document.fonts.ready)
  const overflow = await page.locator('html, body, header, main').evaluateAll(elements =>
    elements.filter(el => el.scrollWidth > el.clientWidth + 1)
      .map(el => [el.tagName, el.scrollWidth, el.clientWidth]))
  if (output) await page.screenshot({ path: join(output, name + '.png'), animations: 'disabled' })
  if (overflow.length) {
    console.log('Overflowing elements', await page.locator('main *').evaluateAll(nodes => nodes
      .filter(el => el.getBoundingClientRect().right > window.innerWidth && !el.closest('table'))
      .map(el => [el.tagName, el.getAttribute('class'), el.clientWidth, el.scrollWidth]).slice(0, 12)))
  }
  expect(overflow, name + ' horizontal overflow').toEqual([])
}

// A page can fit while its inner table still scrolls past risk and status.
async function checkDiscoveryWidth(table, label) {
  const overflow = await table.evaluate(el => [el, el.parentElement, ...el.rows]
    .filter(node => node.scrollWidth > node.clientWidth + 1).map(node => node.tagName))
  expect(overflow, label + ' discoveries').toEqual([])
}

async function exercise(browser, origin, [locale, title, confidence, risk], width) {
  const label = `${locale}-${width}`
  const page = await browser.newPage({ viewport: { width, height: width === 360 ? 800 : 1000 } })
  page.setDefaultTimeout(10_000)
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  if (standalone) {
    await page.exposeFunction('recordDemoConnectionAttempt', attempt => errors.push('Browser transport: ' + attempt))
    await page.addInitScript(() => {
      window.__demoConnectionAttempts = []
      const forbidden = name => (...args) => {
        window.__demoConnectionAttempts.push(name + ':' + String(args[0]))
        void window.recordDemoConnectionAttempt(name + ':' + String(args[0]))
        throw new Error('Standalone demo attempted ' + name)
      }
      window.fetch = forbidden('fetch')
      XMLHttpRequest.prototype.open = forbidden('XMLHttpRequest')
      window.WebSocket = forbidden('WebSocket')
      window.EventSource = forbidden('EventSource')
      navigator.sendBeacon = forbidden('sendBeacon')
    })
  }
  // Simulate a signed-out visitor. No real API, directory or external service is needed.
  await page.route('**/*', route => {
    const url = new URL(route.request().url())
    if (url.origin === origin) {
      // Local preview uses the normal production artifact and supplies only its runtime choice.
      // A supplied deployment URL must serve its own real configuration.
      if (standalone && !suppliedOrigin && url.pathname === '/runtime-mode.js') return route.fulfill({ contentType: 'application/javascript', body: 'window.__SHADAI_DEMO_ONLY__ = true;' })
      if (!standalone && url.pathname === '/api/v1/auth/session') return route.fulfill({ status: 401, json: {} })
      if (!url.pathname.startsWith('/api/')) return route.continue()
    }
    errors.push('Unexpected request: ' + url.pathname)
    return route.abort()
  })

  await page.goto(origin + '/demo')
  await expect(page).toHaveURL(origin + '/dashboard')
  if (standalone) {
    expect(await page.evaluate(() => window.__SHADAI_DEMO_ONLY__)).toBe(true)
    // A real reload must start synthetic again, rather than relying on in-memory auth.
    await page.reload()
    await expect(page.getByRole('main').getByRole('link', { name: 'ChatGPT', exact: true })).toBeVisible()
  }
  await page.locator('header').getByRole('combobox').selectOption(locale)
  await expect(page.locator('html')).toHaveAttribute('lang', locale)
  const main = page.getByRole('main')
  await expect(main.getByRole('link', { name: 'ChatGPT', exact: true })).toBeVisible()
  await checkLayout(page, 'dashboard-' + label)
  if (locale === 'en') {
    const week = main.getByRole('button', { name: '7 days', exact: true })
    await week.click()
    await expect(week).toHaveAttribute('aria-pressed', 'true')
  }

  if (width === 360) await page.locator('button[aria-controls="app-navigation"]').click()
  await page.getByRole('navigation').getByRole('link', { name: title, exact: true }).click()
  await expect(main.getByRole('heading', { level: 1, name: title, exact: true })).toBeVisible()
  const table = main.getByRole('table', { name: title })
  const chatGPT = table.getByRole('link', { name: 'ChatGPT', exact: true })
  await expect(chatGPT).toBeVisible()
  if (width === 360) await checkDiscoveryWidth(table, label)
  await main.locator('button[aria-controls="discovery-filters"]').click()
  await main.getByRole('combobox', { name: confidence, exact: true }).selectOption('high')
  await expect(page).toHaveURL(/\/discoveries\?[^#]*\bconfidence_level=high(?:&|$)/)
  await expect(chatGPT).toHaveCount(0)
  await expect(table.getByRole('link', { name: 'Ollama', exact: true })).toBeVisible()
  if (width === 360) {
    await main.locator('button[aria-controls="discovery-filters"]').click()
    const row = table.getByRole('row').filter({ hasText: 'Ollama' })
    await row.getByRole('checkbox').check()
    await expect(table.getByRole('columnheader').getByRole('checkbox')).toBeChecked({ indeterminate: true })
    const sort = table.getByRole('columnheader', { name: risk, exact: true })
    await sort.getByRole('button').click()
    await expect(sort).toHaveAttribute('aria-sort', 'descending')
    await expect(page).toHaveURL(/\/discoveries\?[^#]*\bconfidence_level=high(?:&|$)/)
    await expect(table).toHaveAttribute('aria-busy', 'false')
    await expect(row.getByRole('checkbox')).not.toBeChecked()
    await expect(row.getByText(risk, { exact: true })).toBeVisible()
    // The initial recency order happens to match descending risk on these fixtures.
    await sort.getByRole('button').click()
    await expect(sort).toHaveAttribute('aria-sort', 'ascending')
    await expect(table.getByRole('rowheader')).toHaveText(['vLLM', 'Perplexity', 'Ollama'])
  } else {
    // At desktop width the short tool names and score badges in the demo fit on one line.
    const wrapped = await table.locator('tbody a, tbody .inline-flex, tbody .badge').evaluateAll(nodes =>
      nodes.filter(node => node.getClientRects().length > 1
        || node.getBoundingClientRect().height >= 2 * parseFloat(getComputedStyle(node).lineHeight))
        .map(node => node.textContent))
    expect(wrapped, label + ' wrapped names or badges').toEqual([])
  }
  await checkDiscoveryWidth(table, label)
  await checkLayout(page, 'discoveries-' + label)

  await table.getByRole('link', { name: 'Perplexity', exact: true }).click()
  const inspect = main.locator('a[href="/network?catalog_match_id=catalog-7"]')
  await expect(inspect).toBeVisible()
  await checkLayout(page, 'discovery-evidence-' + label)
  await inspect.click()
  await expect(page).toHaveURL(origin + '/network?catalog_match_id=catalog-7')
  const observations = main.getByRole('table')
  await expect(observations.getByRole('rowheader').filter({ hasText: 'Perplexity' })).toHaveCount(5)
  await observations.locator('summary').first().click()
  await checkLayout(page, 'network-evidence-' + label)
  const tls = main.getByRole('button', { name: /TLS/ })
  await tls.click()
  await expect(tls).toHaveAttribute('aria-pressed', 'true')
  await expect(page).toHaveURL(/catalog_match_id=catalog-7.*protocol=TLS/)
  await expect(main.locator('#observation-results').getByRole('heading', { level: 3 })).toBeVisible()
  await expect(main.getByText('Perplexity', { exact: true })).toBeVisible()
  await expect(observations).toHaveCount(0)
  await tls.click()
  await expect(observations.getByRole('rowheader')).toHaveCount(5)

  for (const [path, tool] of [['local-ai', 'Ollama'], ['oauth-apps', 'Otter.ai'], ['extensions', 'Sider']]) {
    if (width === 360) await page.locator('button[aria-controls="app-navigation"]').click()
    await page.getByRole('navigation').locator(`a[href="/${path}"]`).click()
    await expect(main.getByRole('link', { name: tool, exact: true })).toBeVisible()
    await checkLayout(page, path + '-' + label)
  }

  if (width === 360) await page.locator('button[aria-controls="app-navigation"]').click()
  await page.getByRole('navigation').locator('a[href="/governance"]').click()
  const policies = main.getByRole('table')
  await expect(policies.getByRole('rowheader')).toHaveCount(3)
  await checkLayout(page, 'governance-' + label)
  const review = main.locator('button[aria-describedby="review-scope"]')
  await review.click()
  await expect(review).toHaveAttribute('aria-pressed', 'true')
  await expect(policies.getByRole('rowheader')).toHaveCount(1)
  const search = main.getByRole('searchbox')
  await search.fill('IT governance')
  await expect(policies).toHaveCount(0)
  await search.fill('platform')
  await expect(policies.getByRole('rowheader')).toHaveCount(1)
  await policies.getByRole('link').click()
  await expect(page).toHaveURL(origin + '/discoveries?search=catalog-5')
  await expect(table.getByRole('link', { name: 'Ollama', exact: true })).toBeVisible()
  await expect(chatGPT).toHaveCount(0)

  if (width === 360) await page.locator('button[aria-controls="app-navigation"]').click()
  await page.getByRole('navigation').locator('a[href="/catalog"]').click()
  const catalog = main.getByRole('table')
  await expect(catalog.getByRole('rowheader')).toHaveCount(9)
  await checkLayout(page, 'catalog-' + label)
  const name = main.getByRole('searchbox')
  await name.fill('Ollama')
  await name.press('Enter')
  await expect(catalog.getByRole('rowheader')).toHaveCount(1)
  await expect(catalog.getByText('catalog-5', { exact: true })).toBeVisible()
  if (standalone) {
    const resetLabels = { en: 'Reset demo', fr: 'Réinitialiser la démo', 'zh-CN': '重置演示' }
    // Login and callback routes must never mount auth-provider or ticket-exchange flows.
    for (const path of ['/login', '/auth/callback', '/discoveries/demo-5', '/sources', '/cartography']) {
      await page.goto(origin + path)
      await expect(page.locator('main h1')).toBeVisible()
      await expect(page.locator('main').getByRole('alert')).toHaveCount(0)
      await checkLayout(page, path.replaceAll('/', '-') + '-' + label)
    }
    if (width === 360) await page.locator('button[aria-controls="app-navigation"]').click()
    await page.getByRole('button', { name: resetLabels[locale], exact: true }).click()
    await expect(page).toHaveURL(origin + '/dashboard')
    await expect(page.getByRole('main').getByRole('link', { name: 'ChatGPT', exact: true })).toBeVisible()
    await page.reload()
    await expect(page.getByRole('main').getByRole('link', { name: 'ChatGPT', exact: true })).toBeVisible()
    // Source-health polling is also synthetic after the reset/session boundary.
    await page.clock.install()
    await page.clock.fastForward(61_000)
    await page.waitForTimeout(100)
    await expect(page.locator('main h1')).toBeVisible()
    await checkLayout(page, 'standalone-reset-' + label)
    expect(await page.evaluate(() => window.__demoConnectionAttempts), label + ' browser transport attempts').toEqual([])
  }
  expect(errors, label).toEqual([])
  await page.close()
  console.log('PASS demo', label)
}

const server = suppliedOrigin ? null : await preview({
  root: join(import.meta.dirname, '..'),
  configFile: false,
  preview: { host: '127.0.0.1', port: 0, strictPort: true },
})
let browser
try {
  const origin = suppliedOrigin || 'http://127.0.0.1:' + server.httpServer.address().port
  browser = await chromium.launch(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE } : {})
  for (const locale of locales) {
    for (const width of [1440, 360]) await exercise(browser, origin, locale, width)
  }
} finally {
  await browser?.close()
  await server?.close()
}
