// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AxiosHeaders } from 'axios'
import client from '@/api/client'
import { ANTI_HR_NOTICE, exportDetections, type Detection, type DetectionListResponse } from '@/api/detections'
import { demoRequest, resetDemo } from '@/api/demo'
import { useAuthStore } from '@/stores/auth'
import * as downloads from '@/lib/export'
import DiscoveryList from './DiscoveryList'

const listing: DetectionListResponse = { items: [], total: 7, page: 1, page_size: 25 }
function renderList(role: 'admin' | 'analyst' | 'viewer', path = '/discoveries?risk_level=high&search=chat', response = listing) {
  useAuthStore.getState().login('csrf', { user_id: '1', username: role, email: null, role, is_active: true })
  vi.spyOn(client, 'get').mockResolvedValue({ data: response })
  const queries = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return { ...render(<QueryClientProvider client={queries}><MemoryRouter initialEntries={[path]}><DiscoveryList /></MemoryRouter></QueryClientProvider>), queries }
}
beforeEach(() => { useAuthStore.getState().logout() })
afterEach(() => { cleanup(); vi.restoreAllMocks() })

describe('audited export of every matching discovery', () => {
  it('posts the current filters to the server export and keeps a safe file name', async () => {
    const post = vi.spyOn(client, 'post').mockResolvedValue({ data: new Blob(['# WARNING\n']), headers: new AxiosHeaders({ 'content-disposition': 'attachment; filename="../shadai detections.csv"' }) })
    const result = await exportDetections({ risk_level: 'high,critical', search: 'chat', sort_by: 'risk_score', sort_order: 'desc', page: 3, page_size: 25 })
    expect(post).toHaveBeenCalledWith('/exports/detections?format=csv&risk_level=high%2Ccritical&search=chat&sort_by=risk_score&sort_order=desc', undefined, { responseType: 'blob' })
    expect(result.filename).toBe('.._shadai_detections.csv')
    expect(result.blob).toBeInstanceOf(Blob)
  })
  it.each(['remove scope', 'show false-positive history'])('makes dashboard scope and risk visible, then lets an analyst %s', async action => {
    const post = vi.spyOn(client, 'post').mockResolvedValue({ data: new Blob(['rows']), headers: {} })
    vi.spyOn(downloads, 'downloadBlob').mockImplementation(() => undefined)
    renderList('analyst', '/discoveries?include_false_positives=false&risk_level=critical,high')
    await screen.findByText('7 results')
    expect(screen.getByText('False positives excluded')).toBeTruthy()
    expect(vi.mocked(client.get).mock.calls[0][0]).toContain('include_false_positives=false')
    fireEvent.click(screen.getByRole('button', { name: /^Filters/ }))
    const risk = screen.getByRole('combobox', { name: 'Risk' }) as HTMLSelectElement
    expect(risk.selectedOptions[0].textContent).toBe('High & critical risk')
    fireEvent.click(screen.getByRole('button', { name: 'Export all' }))
    fireEvent.click(screen.getByRole('button', { name: 'Confirm export' }))
    await waitFor(() => expect(post.mock.calls[0][0]).toContain('risk_level=critical%2Chigh&include_false_positives=false'))

    if (action === 'remove scope') fireEvent.click(screen.getByRole('button', { name: 'False positives excluded. Include false positives' }))
    else fireEvent.change(screen.getByRole('combobox', { name: 'Status' }), { target: { value: 'false_positive' } })
    await waitFor(() => expect(screen.queryByText('False positives excluded')).toBeNull())
    await waitFor(() => expect(vi.mocked(client.get).mock.calls.length).toBeGreaterThan(1))
    const lastRequest = vi.mocked(client.get).mock.calls.at(-1)?.[0]
    expect(lastRequest).not.toContain('include_false_positives')
    if (action !== 'remove scope') expect(lastRequest).toContain('analyst_status=false_positive')
  })
  it('is hidden from viewers, who cannot export', async () => {
    renderList('viewer')
    await screen.findByText('7 results')
    expect(screen.queryByRole('button', { name: 'Export all' })).toBeNull()
  })
  it('shows the anti-HR notice before an analyst confirms, then downloads the server file', async () => {
    const createObjectURL = vi.fn(() => 'blob:export')
    Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() })
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined)
    const post = vi.spyOn(client, 'post').mockResolvedValue({ data: new Blob(['rows']), headers: new AxiosHeaders({ 'content-disposition': 'attachment; filename=shadai_detections_20261002.csv' }) })
    renderList('analyst')
    await screen.findByText('7 results')
    fireEvent.click(screen.getByRole('button', { name: 'Export all' }))
    expect(screen.getByText(/must not be used for individual employee surveillance/).textContent).toContain(ANTI_HR_NOTICE)
    expect(post).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Confirm export' }))
    await waitFor(() => expect(click).toHaveBeenCalledOnce())
    expect(post.mock.calls[0][0]).toBe('/exports/detections?format=csv&risk_level=high&search=chat&sort_by=last_seen_at&sort_order=desc')
    expect(createObjectURL).toHaveBeenCalledOnce()
    expect(screen.queryByRole('button', { name: 'Confirm export' })).toBeNull()
  })
  it.each(['sign-out', 'unmount', 'cancel'])('discards a late discovery export after %s', async action => {
    let finish!: () => void
    const post = vi.spyOn(client, 'post').mockImplementation(() => new Promise(resolve => {
      finish = () => resolve({ data: new Blob(['live rows']), headers: {} })
    }))
    const download = vi.spyOn(downloads, 'downloadBlob').mockImplementation(() => undefined)
    const { queries, unmount } = renderList('analyst')
    await screen.findByText('7 results')
    fireEvent.click(screen.getByRole('button', { name: 'Export all' }))
    fireEvent.click(screen.getByRole('button', { name: 'Confirm export' }))
    await waitFor(() => expect(post).toHaveBeenCalledOnce())

    if (action === 'sign-out') act(() => useAuthStore.getState().logout())
    else if (action === 'unmount') unmount()
    else fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    await act(async () => { finish() })
    await waitFor(() => expect(queries.isMutating()).toBe(0))
    expect(download).not.toHaveBeenCalled()
  })
  it('exports matching synthetic discoveries in the demo and records the export', () => {
    resetDemo()
    const csv = demoRequest('post', '/exports/detections?format=csv&risk_level=high,critical') as string
    expect(csv.startsWith('# WARNING: Synthetic demo export.')).toBe(true)
    expect(csv.split('\r\n')).toHaveLength(3)
    expect((demoRequest('get', '/audit/logs') as Array<{ action: string }>)[0].action).toBe('export_detections')
  })
})

function detection(id: string): Detection {
  return {
    detection_id: id, entity_name: id, entity_type: 'saas_app', entity_category: null, catalog_item_id: null,
    classification: 'unknown', shadow_ai_status: 'detected', confidence_score: 80, confidence_level: 'high',
    risk_score: 50, risk_level: 'medium', first_seen_at: '2026-09-01T12:00:00Z', last_seen_at: '2026-09-01T12:00:00Z',
    impacted_users_count: 1, impacted_devices_count: 1, total_events_count: 1, source_types: [], primary_evidence: null,
    evidence_bundle: {}, reasoning_summary: null, analyst_status: 'new', analyst_notes: null, reviewed_at: null,
    recommended_action: null, created_at: '2026-09-01T12:00:00Z', updated_at: '2026-09-01T12:00:00Z',
  }
}

describe('matching discovery results', () => {
  it.each(['filter', 'page'])('blocks stale exports and selections during a delayed %s change', async change => {
    const oldResults = { ...listing, items: [detection('Old tool')], total: 30 }
    const newResults = { ...oldResults, items: [detection('New tool')], page: change === 'page' ? 2 : 1 }
    const csv = vi.spyOn(downloads, 'downloadCsv').mockImplementation(() => undefined)
    const post = vi.spyOn(client, 'post').mockResolvedValue({ data: new Blob(['new rows']), headers: {} })
    const patch = vi.spyOn(client, 'patch').mockResolvedValue({ data: newResults.items[0] })
    renderList('analyst', '/discoveries', oldResults)
    await screen.findByRole('link', { name: 'Old tool' })
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Old tool' }))
    fireEvent.click(screen.getByRole('button', { name: 'Export all' }))
    expect(screen.getByRole('button', { name: 'Confirm export' })).toBeTruthy()
    let answer: (value: { data: DetectionListResponse }) => void = () => undefined
    vi.mocked(client.get).mockReturnValueOnce(new Promise(resolve => { answer = resolve }))
    if (change === 'filter') {
      fireEvent.click(screen.getByRole('button', { name: 'Filters' }))
      fireEvent.change(screen.getByRole('combobox', { name: 'Risk' }), { target: { value: 'high' } })
    } else fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(screen.getByRole('status').textContent).toBe('Updating results…')
    expect(screen.getByRole('link', { name: 'Old tool' }).getAttribute('aria-disabled')).toBe('true')
    for (const name of ['Export page', 'Export all']) {
      const button = screen.getByRole('button', { name }) as HTMLButtonElement
      expect(button.disabled).toBe(true)
      fireEvent.click(button)
    }
    for (const checkbox of screen.getAllByRole('checkbox') as HTMLInputElement[]) {
      expect(checkbox.disabled).toBe(true)
      expect(checkbox.checked).toBe(false)
      fireEvent.click(checkbox)
    }
    expect(screen.queryByRole('button', { name: 'Confirm export' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'sanctioned' })).toBeNull()
    expect(csv).not.toHaveBeenCalled()
    expect(post).not.toHaveBeenCalled()
    expect(patch).not.toHaveBeenCalled()
    vi.mocked(client.get).mockResolvedValue({ data: newResults })
    await act(async () => { answer({ data: newResults }) })
    await screen.findByRole('link', { name: 'New tool' })
    expect(screen.queryByRole('status')).toBeNull()
    for (const name of ['Export page', 'Export all']) expect((screen.getByRole('button', { name }) as HTMLButtonElement).disabled).toBe(false)
    const checkbox = screen.getByRole('checkbox', { name: 'Select New tool' }) as HTMLInputElement
    expect(checkbox.disabled).toBe(false)
    expect(checkbox.checked).toBe(false)
    fireEvent.click(screen.getByRole('button', { name: 'Export page' }))
    expect(csv.mock.calls[0][0][1][0]).toBe('New tool')
    fireEvent.click(checkbox)
    fireEvent.click(screen.getByRole('button', { name: 'sanctioned' }))
    await waitFor(() => expect(patch).toHaveBeenCalledExactlyOnceWith('/detections/New tool', { classification: 'sanctioned' }))
  })

  it('preserves valid selections on refetch and discards IDs removed from fresh results', async () => {
    const response = { ...listing, total: 30, items: [detection('Kept tool'), detection('Removed tool')] }
    const { queries } = renderList('analyst', '/discoveries', response)
    await screen.findByRole('link', { name: 'Kept tool' })
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select visible discoveries' }))
    fireEvent.click(screen.getByRole('button', { name: 'Export all' }))
    let answer: (value: { data: DetectionListResponse }) => void = () => undefined
    vi.mocked(client.get).mockReturnValueOnce(new Promise(resolve => { answer = resolve }))
    act(() => { void queries.invalidateQueries() })
    await screen.findByRole('status')
    const kept = screen.getByRole('checkbox', { name: 'Select Kept tool' }) as HTMLInputElement
    expect(kept.checked).toBe(true)
    expect(kept.disabled).toBe(true)
    expect(screen.getByRole('link', { name: 'Kept tool' }).getAttribute('aria-disabled')).toBe('true')
    for (const name of ['Export page', 'Export all', 'Confirm export', 'sanctioned', 'Next']) {
      expect((screen.getByRole('button', { name }) as HTMLButtonElement).disabled).toBe(true)
    }
    await act(async () => { answer({ data: { ...response, items: [response.items[0]] } }) })
    await waitFor(() => expect(screen.queryByRole('link', { name: 'Removed tool' })).toBeNull())
    expect(screen.getByText('1 selected')).toBeTruthy()
    expect((screen.getByRole('checkbox', { name: 'Select Kept tool' }) as HTMLInputElement).disabled).toBe(false)
    expect((screen.getByRole('button', { name: 'Export page' }) as HTMLButtonElement).disabled).toBe(false)
    act(() => { queries.setQueriesData({ queryKey: ['detections'] }, response) })
    await screen.findByRole('link', { name: 'Removed tool' })
    expect((screen.getByRole('checkbox', { name: 'Select Removed tool' }) as HTMLInputElement).checked).toBe(false)
    expect((screen.getByRole('checkbox', { name: 'Select Kept tool' }) as HTMLInputElement).checked).toBe(true)
  })

  it('keeps exports unavailable while loading and when the changed query fails', async () => {
    let answer: (reason: Error) => void = () => undefined
    renderList('analyst')
    expect(screen.getByText('Loading results…')).toBeTruthy()
    for (const name of ['Export page', 'Export all']) expect((screen.getByRole('button', { name }) as HTMLButtonElement).disabled).toBe(true)
    await screen.findByText('7 results')
    vi.mocked(client.get).mockReturnValueOnce(new Promise((_resolve, reject) => { answer = reject }))
    fireEvent.change(screen.getByRole('textbox', { name: 'Search discoveries' }), { target: { value: 'offline' } })
    fireEvent.keyDown(screen.getByRole('textbox', { name: 'Search discoveries' }), { key: 'Enter' })
    await act(async () => { answer(new Error('offline')) })
    expect(await screen.findByText('Failed to load detections')).toBeTruthy()
    expect(screen.queryByText('Loading results…')).toBeNull()
    for (const name of ['Export page', 'Export all']) expect((screen.getByRole('button', { name }) as HTMLButtonElement).disabled).toBe(true)
  })
})

describe('discovery scope and navigation', () => {
  it('keeps confidence in linked results, the filter panel and the audited export', async () => {
    const post = vi.spyOn(client, 'post').mockResolvedValue({ data: new Blob(['rows']), headers: {} })
    vi.spyOn(downloads, 'downloadBlob').mockImplementation(() => undefined)
    renderList('analyst', '/discoveries?confidence_level=very_high&risk_level=high&include_false_positives=false')
    await screen.findByText('7 results')
    expect(vi.mocked(client.get).mock.calls[0][0]).toContain('confidence_level=very_high')
    const toggle = screen.getByRole('button', { name: /^Filters/ })
    expect(toggle.getAttribute('aria-expanded')).toBe('false')
    const clearConfidence = screen.getByRole('button', { name: 'Clear · Confidence · very high' })
    fireEvent.click(toggle)
    expect(toggle.getAttribute('aria-expanded')).toBe('true')
    const confidence = screen.getByRole('combobox', { name: 'Confidence' }) as HTMLSelectElement
    expect(confidence.value).toBe('very_high')
    fireEvent.click(screen.getByRole('button', { name: 'Export all' }))
    fireEvent.click(screen.getByRole('button', { name: 'Confirm export' }))
    await waitFor(() => expect(post.mock.calls[0][0]).toContain('confidence_level=very_high'))
    fireEvent.click(clearConfidence)
    await waitFor(() => expect(vi.mocked(client.get).mock.calls).toHaveLength(2))
    const request = vi.mocked(client.get).mock.calls[1][0]
    expect(request).not.toContain('confidence_level')
    expect(request).toContain('risk_level=high')
    expect(request).toContain('include_false_positives=false')
    expect(confidence.value).toBe('')
    fireEvent.change(confidence, { target: { value: 'medium' } })
    await waitFor(() => expect(vi.mocked(client.get).mock.calls[2][0]).toContain('confidence_level=medium'))
  })

  it('distinguishes a failed search from a fresh install and preserves the table settings on clear', async () => {
    renderList('analyst', '/discoveries?search=absent&page_size=50&sort_by=risk_score&sort_order=asc', { ...listing, total: 0, page_size: 50 })
    await screen.findByText('No results match your filters')
    expect(screen.queryByText('No AI tools discovered yet')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    await screen.findByText('No AI tools discovered yet')
    const request = vi.mocked(client.get).mock.calls[1][0]
    expect(request).not.toContain('search=')
    expect(request).toContain('page_size=50')
    expect(request).toContain('sort_by=risk_score&sort_order=asc')
  })

  it('requires a new search to be applied before exporting and respects composition', async () => {
    renderList('analyst', '/discoveries', { ...listing, items: [detection('Ollama')] })
    await screen.findByRole('link', { name: 'Ollama' })
    fireEvent.click(screen.getByRole('button', { name: 'Export all' }))
    const input = screen.getByRole('textbox', { name: 'Search discoveries' })
    fireEvent.change(input, { target: { value: '  chat  ' } })
    fireEvent.keyDown(input, { key: 'Enter', isComposing: true })
    expect(vi.mocked(client.get)).toHaveBeenCalledOnce()
    expect(screen.queryByRole('button', { name: 'Confirm export' })).toBeNull()
    for (const name of ['Export page', 'Export all']) expect((screen.getByRole('button', { name }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Search' }))
    await waitFor(() => expect(vi.mocked(client.get).mock.calls[1][0]).toContain('search=chat&'))
    await waitFor(() => expect((screen.getByRole('button', { name: 'Export all' }) as HTMLButtonElement).disabled).toBe(false))
  })

  it('preserves an unapplied search across facet and sort changes until explicitly cleared', async () => {
    renderList('analyst', '/discoveries', { ...listing, items: [detection('Ollama')] })
    await screen.findByRole('link', { name: 'Ollama' })
    const input = screen.getByRole('textbox', { name: 'Search discoveries' }) as HTMLInputElement
    fireEvent.change(input, { target: { value: 'draft' } })
    fireEvent.click(screen.getByRole('button', { name: 'Filters' }))
    fireEvent.change(screen.getByRole('combobox', { name: 'Confidence' }), { target: { value: 'high' } })
    await waitFor(() => expect(vi.mocked(client.get).mock.calls[1][0]).toContain('confidence_level=high'))
    expect(input.value).toBe('draft')
    fireEvent.click(screen.getByRole('button', { name: 'Risk' }))
    await waitFor(() => expect(vi.mocked(client.get).mock.calls[2][0]).toContain('sort_by=risk_score'))
    await waitFor(() => expect(screen.queryByRole('status')).toBeNull())
    expect(vi.mocked(client.get).mock.calls[2][0]).not.toContain('search=')
    expect(input.value).toBe('draft')
    expect((screen.getByRole('button', { name: 'Export all' }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    expect(input.value).toBe('')
    await waitFor(() => expect((screen.getByRole('button', { name: 'Export all' }) as HTMLButtonElement).disabled).toBe(false))
  })

  it('resets the page and retains keyboard focus when switching sort columns', async () => {
    renderList('analyst', '/discoveries?page=2', { ...listing, items: [detection('A'), detection('B')], page: 2, total: 27 })
    const risk = await screen.findByRole('button', { name: 'Risk' })
    expect(screen.getByRole('columnheader', { name: 'Last Seen' }).getAttribute('aria-sort')).toBe('descending')
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select A' }))
    expect((screen.getByRole('checkbox', { name: 'Select visible discoveries' }) as HTMLInputElement).indeterminate).toBe(true)
    vi.mocked(client.get).mockResolvedValue({ data: { ...listing, items: [detection('C')], total: 27 } })
    risk.focus()
    fireEvent.click(risk)
    await screen.findByRole('link', { name: 'C' })
    expect(document.activeElement).toBe(risk)
    expect(risk.closest('th')?.getAttribute('aria-sort')).toBe('descending')
    expect(vi.mocked(client.get).mock.calls[1][0]).toContain('page=1&')
    expect(vi.mocked(client.get).mock.calls[1][0]).toContain('sort_by=risk_score&sort_order=desc')
    fireEvent.click(risk)
    expect(risk.closest('th')?.getAttribute('aria-sort')).toBe('ascending')
  })

  it('recovers a bookmarked page after the last result disappears', async () => {
    renderList('analyst', '/discoveries?page=3&risk_level=high', { ...listing, page: 3, total: 29 })
    vi.mocked(client.get).mockResolvedValue({ data: { ...listing, items: [detection('Kept')], page: 2, total: 29 } })
    await screen.findByRole('link', { name: 'Kept' })
    expect(vi.mocked(client.get).mock.calls[1][0]).toContain('risk_level=high&page=2&')
    expect(screen.getByText('26–29 of 29')).toBeTruthy()
  })
})
