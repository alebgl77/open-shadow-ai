// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, expect, it, vi } from 'vitest'
import client from '@/api/client'
import LocalAI from './LocalAI'
import OAuthApps from './OAuthApps'

afterEach(() => { cleanup(); vi.restoreAllMocks() })

function mount(Page: typeof LocalAI | typeof OAuthApps) {
  const queries = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  render(<QueryClientProvider client={queries}><MemoryRouter><Page /></MemoryRouter></QueryClientProvider>)
  return queries
}

function page(...items: unknown[]) {
  return { data: { items, total: items.length, page: 1, page_size: 100 } }
}

const runtime = {
  detection_id: 'r1', entity_name: 'Local runtime', entity_type: 'local_runtime', classification: 'unknown',
  impacted_devices_count: 7, impacted_users_count: 2, analyst_status: 'new', risk_score: 75, risk_level: 'high',
  first_seen_at: '2026-10-01T10:00:00Z',
  evidence_bundle: { endpoint: { sample_values: ['1234', '11434'], sample_observations: [
    { field: 'process_name', value: '1234' }, { field: 'local_port', value: '11434' },
    { field: 'local_port', value: '11434' }, { field: 'local_port', value: '65536' },
  ] } },
}
const container = { ...runtime, detection_id: 'c1', entity_name: 'Container A', entity_type: 'local_container', evidence_bundle: {} }
const app = {
  ...runtime, detection_id: 'a1', entity_name: 'Mail integration', entity_type: 'oauth_app',
  evidence_bundle: { _oauth_scopes: ['Mail.Read'], risk_factors: [{ factor: 'oauth_sensitive_scopes', value: 15 }] },
}

it('requires both local sources and hides a cached partial result until the failed request recovers', async () => {
  let failing = false
  let name = 'Container A'
  vi.spyOn(client, 'get').mockImplementation(async url => {
    if (url?.includes('entity_type=local_runtime')) return page(runtime)
    if (failing) throw new Error('Container inventory unavailable')
    return page({ ...container, entity_name: name })
  })
  const queries = mount(LocalAI)
  expect(screen.queryByText('0 tools')).toBeNull()
  const table = await screen.findByRole('table', { name: 'Local AI Runtimes' })
  expect(screen.getByText('2 tools')).toBeTruthy()
  expect(within(table).getAllByRole('columnheader')).toHaveLength(8)
  expect(within(table).getAllByRole('rowheader')).toHaveLength(2)
  expect(within(table).getByRole('link', { name: 'Local runtime' }).getAttribute('href')).toBe('/discoveries/r1')
  expect(within(table).getByText('11434')).toBeTruthy()
  expect(table.textContent).not.toContain('1234')
  expect(table.textContent).not.toContain('65536')

  failing = true
  await act(async () => { await queries.invalidateQueries() })
  await screen.findByRole('alert')
  expect(screen.queryByRole('table')).toBeNull()
  expect(screen.queryByText(/^\d+ tools?$/)).toBeNull()
  expect(screen.queryByText('No local AI runtimes detected')).toBeNull()

  failing = false
  name = 'Container B'
  fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
  expect(await screen.findByRole('link', { name: 'Container B' })).toBeTruthy()
  expect(screen.queryByText('Container A')).toBeNull()
  expect(screen.getByText('2 tools')).toBeTruthy()
})

it('pluralizes the review warning for multiple OAuth apps with sensitive scopes', async () => {
  vi.spyOn(client, 'get').mockResolvedValueOnce(page(app, { ...app, detection_id: 'a2', entity_name: 'Calendar integration' }))
  mount(OAuthApps)
  expect(await screen.findByText('2 OAuth apps with sensitive scopes require review')).toBeTruthy()
})

it('withdraws OAuth rows, count and scope warning on refetch failure and accepts a verified zero on retry', async () => {
  vi.spyOn(client, 'get')
    .mockResolvedValueOnce(page(app, { ...app, detection_id: 'a2', entity_name: 'Other risk', evidence_bundle: {} },
      { ...app, detection_id: 'a3', entity_name: 'Stale score', risk_score_stale: true }))
    .mockRejectedValueOnce(new Error('Unavailable'))
    .mockResolvedValueOnce(page())
  const queries = mount(OAuthApps)
  expect(screen.queryByText('0 apps discovered')).toBeNull()
  const table = await screen.findByRole('table', { name: 'OAuth AI Apps' })
  expect(within(table).getAllByRole('columnheader')).toHaveLength(7)
  expect(within(table).getByRole('link', { name: 'Mail integration' }).getAttribute('href')).toBe('/discoveries/a1')
  expect(screen.getByText('3 apps discovered')).toBeTruthy()
  expect(screen.getByText('1 OAuth app with sensitive scopes requires review')).toBeTruthy()

  await act(async () => { await queries.invalidateQueries() })
  await screen.findByRole('alert')
  expect(screen.queryByRole('table')).toBeNull()
  expect(screen.queryByText(/apps discovered/)).toBeNull()
  expect(screen.queryByText(/with sensitive scopes/)).toBeNull()

  fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
  expect(await screen.findByText('0 apps discovered')).toBeTruthy()
  expect(screen.getByText('No OAuth AI apps discovered')).toBeTruthy()
  expect(screen.queryByText(/with sensitive scopes/)).toBeNull()
  expect(screen.queryByRole('alert')).toBeNull()
})
