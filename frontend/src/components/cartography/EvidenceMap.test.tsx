// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AxiosError, AxiosHeaders } from 'axios'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { MemoryRouter } from 'react-router-dom'
import client from '@/api/client'
import { EVIDENCE_TUPLE, type EvidenceRelations } from '@/api/evidence'
import { demoEvidence, demoEvidenceEvents } from '@/api/demoEvidence'
import { LocaleProvider, createI18n, LOCALE_STORAGE_KEY } from '@/i18n'
import { useAuthStore } from '@/stores/auth'
import Cartography from '@/pages/Cartography'

const user = { user_id: 'analyst', username: 'analyst', email: null, role: 'analyst' as const, is_active: true }
const snapshot = () => demoEvidence('/evidence/relations', new URLSearchParams({ hours: '24', source_type: 'instrumented' })) as EvidenceRelations
const clients: QueryClient[] = []
const fail = (status: number) => new AxiosError('PRIVATE_DATABASE_MESSAGE', String(status), undefined, undefined, { data: {}, status, statusText: '', headers: {}, config: { headers: new AxiosHeaders() } })
function serve(data = snapshot()) {
  return vi.spyOn(client, 'get').mockImplementation(async url => {
    const parsed = new URL(url || '', 'https://test.invalid')
    if (parsed.pathname === '/evidence/relations') return { data }
    if (parsed.pathname === '/evidence/events') return { data: demoEvidence(parsed.pathname, parsed.searchParams) }
    if (parsed.pathname === '/catalog') return { data: [{ catalog_item_id: 'catalog-9', canonical_name: 'Reviewed API', category: 'api_service' }] }
    throw new Error('Unexpected mocked route')
  })
}
function mount() {
  const cache = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  clients.push(cache)
  return render(<LocaleProvider><QueryClientProvider client={cache}><MemoryRouter><Cartography/></MemoryRouter></QueryClientProvider></LocaleProvider>)
}
beforeEach(() => { localStorage.clear(); useAuthStore.getState().login('csrf', user) })
afterEach(() => { cleanup(); clients.splice(0).forEach(cache => cache.clear()); useAuthStore.getState().logout(); vi.restoreAllMocks() })

describe('cross-source evidence cartography', () => {
  it('starts on all sources and reads exact tuple and snapshot for paginated evidence', async () => {
    const data = snapshot(); const get = serve(data); mount()
    expect(screen.getByRole('button', { name: 'All sources' }).getAttribute('aria-pressed')).toBe('true')
    const inspect = await screen.findByRole('button', { name: 'Inspect relationship' })
    inspect.focus(); fireEvent.click(inspect)
    const panel = await screen.findByRole('complementary', { name: 'Cross-source evidence detail' })
    await within(panel).findByText('00000000-0000-4000-8000-000000000601')
    expect(document.activeElement).toBe(panel)
    const call = get.mock.calls.find(([url]) => url?.startsWith('/evidence/events'))!
    const params = new URL(call[0]!, 'https://test.invalid').searchParams
    expect(params.get('end')).toBe(data.window_end)
    for (const key of EVIDENCE_TUPLE) expect(params.get(key)).toBe(data.items[0][key])
    expect(params.get('page_size')).toBe('20')
    expect(within(panel).queryByText('PRIVATE_DATABASE_MESSAGE')).toBeNull()
    // Missing cost stays unknown while a genuine zero input measurement is retained.
    const event = within(panel).getByText('00000000-0000-4000-8000-000000000601').closest('details')!
    expect(event.textContent).toContain('0 / 24')
    expect(event.textContent).toContain('Not reported')
    fireEvent.click(within(panel).getByRole('button', { name: 'Next' }))
    await within(panel).findByText('00000000-0000-4000-8000-000000000623')
    expect(get.mock.calls.some(([url]) => new URL(url!, 'https://test.invalid').searchParams.get('page') === '2')).toBe(true)
    fireEvent.keyDown(window, { key: 'Escape' })
    expect(screen.queryByRole('complementary')).toBeNull()
    expect(document.activeElement).toBe(inspect)
  })

  it('queries the selected server scope, clears details on refresh and reports truncation', async () => {
    const data = snapshot(); data.truncated = true; data.total_relations = 550; data.total_events = 10000
    const get = serve(data); mount()
    expect(await screen.findByText(/The server returned a bounded sample/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Inspect relationship' }))
    await screen.findByRole('complementary')
    fireEvent.click(screen.getByRole('button', { name: 'Refresh evidence' }))
    expect(screen.queryByRole('complementary')).toBeNull()
    fireEvent.change(screen.getByLabelText('Collection source'), { target: { value: 'proxy' } })
    fireEvent.change(screen.getByLabelText('Evidence level'), { target: { value: 'observation' } })
    await waitFor(() => expect(get.mock.calls.some(([url]) => url?.includes('source_type=proxy') && url.includes('evidence_type=observation'))).toBe(true))
    fireEvent.change(screen.getByLabelText('Search sources, services and models'), { target: { value: 'rare-model' } })
    fireEvent.click(screen.getByRole('button', { name: 'Search retained evidence' }))
    await waitFor(() => expect(get.mock.calls.some(([url]) => url?.includes('search=rare-model') && new URL(url, 'https://test.invalid').searchParams.get('end') === data.window_end)).toBe(true))
  })

  it('separates event caches when the hours change at the same end anchor', async () => {
    const data = snapshot(), get = serve(data)
    const original = get.getMockImplementation()!
    let finish!: (value: { data: unknown }) => void
    get.mockImplementation((url, config) => {
      const params = new URL(url || '', 'https://test.invalid').searchParams
      if (url?.startsWith('/evidence/relations') && params.get('hours') === '168') return Promise.resolve({ data: { ...data, hours: 168, window_start: new Date(Date.parse(data.window_end) - 168 * 3600000).toISOString() } })
      if (url?.startsWith('/evidence/events') && params.get('hours') === '168') return new Promise(resolve => { finish = resolve })
      return original(url, config)
    })
    mount(); fireEvent.click(await screen.findByRole('button', { name: 'Inspect relationship' }))
    await screen.findByText('00000000-0000-4000-8000-000000000601')
    fireEvent.change(screen.getByLabelText('Observation window'), { target: { value: '168' } })
    fireEvent.click(await screen.findByRole('button', { name: 'Inspect relationship' }))
    expect(screen.queryByText('00000000-0000-4000-8000-000000000601')).toBeNull()
    await waitFor(() => expect(finish).toBeTypeOf('function'))
    await act(async () => finish({ data: { hours: 168, window_start: data.window_start, window_end: data.window_end, items: [], total: 0, page: 1, page_size: 20 } }))
    expect(screen.queryByText('00000000-0000-4000-8000-000000000601')).toBeNull()
  })

  it('keeps unavailable, empty and late previous-scope data distinct', async () => {
    let resolve!: (value: { data: EvidenceRelations }) => void
    const get = serve()
    get.mockImplementation(async url => {
      if (url?.startsWith('/catalog')) return { data: [] }
      if (url?.includes('source_type=directory')) return { data: { ...snapshot(), items: [], by_source: [], total_relations: 0, represented_relations: 0, total_events: 0, represented_events: 0 } }
      return new Promise(value => { resolve = value })
    })
    mount()
    expect(screen.getByRole('status').textContent).toBe('Loading cartography…')
    fireEvent.change(screen.getByLabelText('Collection source'), { target: { value: 'directory' } })
    await screen.findByText('No relationships in this selection')
    await act(async () => resolve({ data: snapshot() }))
    expect(screen.queryByText('Reviewed API')).toBeNull()
    get.mockRejectedValue(fail(503))
    fireEvent.click(screen.getByRole('button', { name: 'Refresh evidence' }))
    expect((await screen.findByRole('alert')).textContent).toContain('Cross-source evidence is unavailable')
    expect(screen.queryByText('No relationships in this selection')).toBeNull()
    expect(screen.queryByText('PRIVATE_DATABASE_MESSAGE')).toBeNull()
  })

  it('clears all evidence on authorization refusal and never fetches for a viewer', async () => {
    const get = serve(); mount()
    fireEvent.click(await screen.findByRole('button', { name: 'Inspect relationship' }))
    await screen.findByRole('complementary')
    get.mockRejectedValue(fail(403))
    fireEvent.click(screen.getByRole('button', { name: 'Refresh evidence' }))
    expect((await screen.findByRole('alert')).textContent).toContain('Cartography access denied')
    expect(screen.queryByText('Reviewed API')).toBeNull()
    cleanup(); get.mockClear()
    useAuthStore.getState().login('csrf', { ...user, role: 'viewer' })
    mount()
    expect(screen.getByRole('alert').textContent).toContain('analyst or administrator')
    expect(get).not.toHaveBeenCalled()
  })

  it.each(['en', 'fr', 'zh-CN'] as const)('shows localized source and evidence controls in %s', async locale => {
    localStorage.setItem(LOCALE_STORAGE_KEY, locale); serve(); mount()
    const { tr } = createI18n(locale)
    expect(await screen.findByRole('button', { name: tr('Inspect relationship') })).toBeTruthy()
    expect(screen.getByLabelText(tr('Collection source'))).toBeTruthy()
    expect(screen.getByLabelText(tr('Evidence level'))).toBeTruthy()
    expect(screen.getByRole('button', { name: tr('Network and installations') })).toBeTruthy()
  })
})

describe('synthetic all-source evidence', () => {
  it('covers nine sources with separate valid levels, exact event filters and genuine zero measurements', () => {
    const data = demoEvidence('/evidence/relations', new URLSearchParams()) as EvidenceRelations
    expect(new Set(data.items.map(row => row.source_type)).size).toBe(9)
    expect(data.total_events).toBe(demoEvidenceEvents().length)
    const row = data.items.find(row => row.source_type === 'instrumented')!
    const params = new URLSearchParams({ end: data.window_end })
    for (const key of EVIDENCE_TUPLE) params.set(key, row[key])
    const filtered = demoEvidence('/evidence/events', params)
    expect(filtered.items).toHaveLength(20)
    expect(filtered.total).toBe(23)
    expect(demoEvidenceEvents().filter(row => row.source_type === 'dns').every(row => row.evidence_type === 'observation' && row.model === '' && row.input_tokens === null)).toBe(true)
    expect(demoEvidenceEvents().some(row => row.input_tokens === 0)).toBe(true)
    expect(data.items.find(row => row.source_type === 'casb')?.catalog_match_id).toBe('')
  })
})
