// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import client from '@/api/client'
import type { DashboardSummary, EvidenceSummary, SourceHealth, TrendData } from '@/api/dashboard'
import { createI18n, LocaleContext, type Locale } from '@/i18n'
import { useAuthStore } from '@/stores/auth'
import Dashboard from './Dashboard'

const emptyEvidence: EvidenceSummary = {
  window_days: 30,
  window_start: '2026-10-01T13:30:00Z',
  window_end: '2026-10-31T13:30:00Z',
  total_events: 0,
  by_category: [],
  by_source: [],
  models: [],
  measurement: { model_known_events: 0, tokens_reported_events: 0, cost_reported_events: 0, input_tokens: null, output_tokens: null, cost_usd: null },
  unique_users: 0,
  unique_devices: 0,
}
const emptySummary: DashboardSummary = { total: 0, unsanctioned: 0, high_risk: 0, unreviewed: 0 }

function mockDashboard({
  evidence = emptyEvidence,
  sources = [],
  summary = emptySummary,
  trend = [],
}: {
  evidence?: EvidenceSummary | Error
  sources?: SourceHealth[] | Error
  summary?: DashboardSummary | Error
  trend?: TrendData[] | Error
} = {}) {
  vi.spyOn(client, 'get').mockImplementation(async url => {
    const response = {
      '/dashboard/evidence?days=30': evidence,
      '/dashboard/source-health': sources,
      '/dashboard/summary': summary,
      '/dashboard/trend?days=30': trend,
    }[url] ?? { items: [], total: 0, page: 1, page_size: 10 }
    if (response instanceof Error) throw response
    return { data: response }
  })
}

function openDashboard(locale: Locale = 'en') {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(<LocaleContext.Provider value={{ ...createI18n(locale), setLocale: () => {} }}>
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={['/dashboard']}>
        <Routes>
          <Route path="/dashboard" element={<Dashboard/>}/>
          <Route path="/sources" element={<p>Source details destination</p>}/>
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>
  </LocaleContext.Provider>)
  return queryClient
}

afterEach(() => { cleanup(); useAuthStore.getState().logout(); vi.restoreAllMocks(); vi.unstubAllGlobals() })

describe('dashboard pilot checkpoint', () => {
  it.each([
    ['en', 'Pilot checkpoint', 'No events observed in this window.'],
    ['fr', 'Point d’étape du pilote', 'Aucun événement observé sur cette période.'],
    ['zh-CN', '试点检查', '此窗口内未观测到事件。'],
  ] as const)('renders an empty observation window in %s without a model percentage', async (locale, heading, empty) => {
    mockDashboard()
    openDashboard(locale)
    const checkpoint = within(screen.getByRole('region', { name: heading }))
    expect(await checkpoint.findByText(empty)).toBeTruthy()
    expect(checkpoint.queryByText(/0\s*%/)).toBeNull()
    const time = screen.getByRole('region', { name: heading }).querySelector('time')
    expect(time?.getAttribute('datetime')).toBe(emptyEvidence.window_start)
    expect(time?.textContent).toMatch(/UTC/)
  })

  it('keeps zero model reporting and review counts tied to their separate scopes', async () => {
    mockDashboard({ evidence: { ...emptyEvidence, total_events: 8 }, summary: { ...emptySummary, total: 4, unreviewed: 3 } })
    openDashboard()
    const checkpoint = within(screen.getByRole('region', { name: 'Pilot checkpoint' }))
    expect(await checkpoint.findByText('Model reporting · 0% (0 of 8 events)')).toBeTruthy()
    expect(await checkpoint.findByText('New findings · 3')).toBeTruthy()
    expect(checkpoint.getByText('This count can include retained findings from outside the observation window.')).toBeTruthy()
    expect(await checkpoint.findByText('No source types returned.')).toBeTruthy()
  })

  it('shows an unavailable query separately from a successful empty response', async () => {
    mockDashboard({ evidence: new Error('offline'), sources: new Error('offline') })
    openDashboard()
    const checkpoint = within(screen.getByRole('region', { name: 'Pilot checkpoint' }))
    expect(checkpoint.getByText('Loading evidence…')).toBeTruthy()
    expect(checkpoint.getByText('Checking sources…')).toBeTruthy()
    expect(await checkpoint.findByText('Evidence metrics unavailable')).toBeTruthy()
    expect(await checkpoint.findByText('Source health is unavailable.')).toBeTruthy()
    expect(await checkpoint.findByText('No new findings among retained detections.')).toBeTruthy()
    expect(checkpoint.queryByText('No events observed in this window.')).toBeNull()
    expect(checkpoint.queryByText('No source types returned.')).toBeNull()
  })

  it('shows retained source timestamps and keeps navigation inside the synthetic demo', async () => {
    const requestedAt = Date.now()
    useAuthStore.getState().enterDemo()
    const session = useAuthStore.getState()
    openDashboard()
    const checkpoint = within(screen.getByRole('region', { name: 'Pilot checkpoint' }))
    fireEvent.click(await checkpoint.findByText('Last event by source'))
    const checked = checkpoint.getByText('Source status checked ·').querySelector('time')
    expect(Date.parse(checked?.dateTime ?? '')).toBeGreaterThanOrEqual(requestedAt)
    expect(checked?.textContent).toMatch(/UTC/)
    const sourceRows = checkpoint.getAllByRole('listitem')
    expect(sourceRows.some(row => /Recent event/.test(row.textContent ?? '') && row.querySelector('time[datetime]'))).toBe(true)
    expect(sourceRows.some(row => /Older event/.test(row.textContent ?? '') && row.querySelector('time[datetime]'))).toBe(true)
    expect(sourceRows.some(row => /No retained event/.test(row.textContent ?? '') && !row.querySelector('time'))).toBe(true)
    expect(checkpoint.getByRole('link', { name: 'Open review queue' }).getAttribute('href')).toBe('/discoveries?include_false_positives=false&analyst_status=new')
    expect((await screen.findByRole('link', { name: /High & critical risk/ })).getAttribute('href'))
      .toBe('/discoveries?include_false_positives=false&risk_level=critical,high')
    fireEvent.click(checkpoint.getByRole('link', { name: 'Sources & coverage' }))
    expect(await screen.findByText('Source details destination')).toBeTruthy()
    expect(useAuthStore.getState()).toBe(session)
  })
})

describe('dashboard investigation', () => {
  it('cancels abandoned reads so a late pre-review response cannot repopulate the cache', async () => {
    let finish!: () => void
    const pending = new Promise<void>(resolve => { finish = resolve })
    const get = vi.spyOn(client, 'get').mockImplementation(async () => {
      await pending // Simulate a transport that still delivers a response after cancellation.
      return { data: [] }
    })
    const cache = openDashboard()
    await waitFor(() => expect(get).toHaveBeenCalledTimes(5))
    for (const [, config] of get.mock.calls) expect(config?.signal?.aborted).toBe(false)

    fireEvent.click(screen.getByRole('button', { name: '7 days' }))
    await waitFor(() => expect(get).toHaveBeenCalledTimes(6))
    const monthly = '/dashboard/trend?days=30'
    expect(get.mock.calls.map(([url]) => url)).toContain(monthly)
    for (const [url, config] of get.mock.calls) expect(config?.signal?.aborted).toBe(url === monthly)

    fireEvent.click(screen.getByRole('link', { name: 'Sources & coverage' }))
    await screen.findByText('Source details destination')
    for (const [, config] of get.mock.calls) expect(config?.signal?.aborted).toBe(true)
    await act(async () => {
      finish()
      await pending
    })
    expect(cache.getQueryData(['trend', 30])).toBeUndefined()
    expect(cache.getQueryData(['trend', 7])).toBeUndefined()
    expect(cache.getQueryData(['priority-detections'])).toBeUndefined()
  })

  it('keeps the inspected UTC date when a refresh moves the window past midnight', async () => {
    const rows = Array.from({ length: 32 }, (_, i) => ({
      date: new Date(Date.UTC(2026, 9, i + 1)).toISOString(),
      count: i,
    }))
    mockDashboard({ trend: rows.slice(0, 31) })
    const cache = openDashboard()
    const slider = await screen.findByRole('slider') as HTMLInputElement
    fireEvent.change(slider, { target: { value: '10' } })
    const selected = slider.getAttribute('aria-valuetext')
    expect(selected).toMatch(/ · 10$/)
    act(() => { cache.setQueryData(['trend', 30], rows.slice(1)) })
    await waitFor(() => expect(slider.value).toBe('9'))
    expect(slider.getAttribute('aria-valuetext')).toBe(selected)
  })

  it.each([
    [0, '$0.00'],
    [0.0000002, '< $0.000001'],
    [0.000001, '$0.000001'],
  ] as const)('keeps a reported cost of %s distinct from missing or rounded zero', async (cost, display) => {
    mockDashboard({ evidence: { ...emptyEvidence, total_events: 1, measurement: {
      ...emptyEvidence.measurement, cost_reported_events: 1, cost_usd: cost,
    } } })
    openDashboard()
    const coverage = within(screen.getByRole('region', { name: 'Reporting coverage' }))
    expect(await coverage.findByText(display)).toBeTruthy()
  })

  it('distinguishes partial telemetry from measured zero and absent costs', async () => {
    mockDashboard({ evidence: { ...emptyEvidence, total_events: 8, measurement: {
      ...emptyEvidence.measurement, model_known_events: 4, tokens_reported_events: 2, input_tokens: 0,
    } } })
    openDashboard()
    const coverage = within(screen.getByRole('region', { name: 'Reporting coverage' }))
    expect(await coverage.findByText('4 of 8 events')).toBeTruthy()
    expect(coverage.getByText('2 of 8 events')).toBeTruthy()
    expect(coverage.getByText('0 of 8 events')).toBeTruthy()
    expect(coverage.getByText('Input tokens').nextElementSibling?.textContent).toBe('0')
    expect(coverage.getByText('Output tokens').nextElementSibling?.textContent).toBe('Not reported')
    expect(coverage.getAllByText('Not reported')).toHaveLength(2)
  })

  it('makes a failed trend retryable without presenting an image', async () => {
    mockDashboard({ trend: new Error('offline') })
    openDashboard()
    const trend = within(screen.getByRole('region', { name: 'Discovery activity' }))
    const retry = await trend.findByRole('button', { name: 'Retry' })
    expect(trend.queryByRole('img')).toBeNull()
    vi.mocked(client.get).mockResolvedValueOnce({ data: [] })
    fireEvent.click(retry)
    expect(await trend.findByText('No discoveries in this period.')).toBeTruthy()
  })

  it('inspects exact UTC counts including quiet days and scopes range changes to the trend', async () => {
    useAuthStore.getState().enterDemo()
    openDashboard()
    const trend = within(screen.getByRole('region', { name: 'Discovery activity' }))
    const slider = await trend.findByRole('slider')
    expect(slider.getAttribute('max')).toBe('30')
    fireEvent.click(trend.getByRole('button', { name: '7 days' }))
    const week = await trend.findByRole('slider')
    expect(week.getAttribute('max')).toBe('7')
    expect(trend.getByRole('button', { name: '7 days' }).getAttribute('aria-pressed')).toBe('true')
    fireEvent.change(week, { target: { value: '6' } })
    expect(week.getAttribute('aria-valuetext')).toMatch(/ · 0$/)
    fireEvent.change(week, { target: { value: '5' } })
    expect(week.getAttribute('aria-valuetext')).toMatch(/ · 2$/)
    expect(screen.getByText('Explicitly reported telemetry · last 30 days')).toBeTruthy()
  })
})
