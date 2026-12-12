// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import client from '@/api/client'
import type { Governance as Policy } from '@/types'
import Governance from './Governance'

const policy: Policy = {
  governance_id: 'p1', target_type: 'catalog_item', target_id: 'assistant', owner: 'Platform',
  org_classification: 'sanctioned', enforcement_mode: 'monitor', exception_policy: null,
  justification: null, approved_by: null, approved_at: null, approved_until: null,
  approval_status: 'active', is_latest_for_target: true, created_by: 'admin',
  created_at: '2026-03-01T12:00:00Z', updated_at: '2026-03-01T12:00:00Z',
}

function mount(policies: Policy[]) {
  const get = vi.spyOn(client, 'get').mockResolvedValue({ data: policies })
  const queries = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  render(<QueryClientProvider client={queries}><MemoryRouter><Governance /></MemoryRouter></QueryClientProvider>)
  return get
}

afterEach(() => { cleanup(); vi.restoreAllMocks() })

describe('Governance policy review', () => {
  it('keeps server precedence when searching and checks only latest expired catalog approvals', async () => {
    const expired: Policy = { ...policy, approval_status: 'expired', approved_until: '2026-06-05T23:12:34Z', updated_at: '2026-04-04T20:01:02Z' }
    const get = mount([
      { ...expired, governance_id: 'old', owner: 'Legacy', is_latest_for_target: false },
      expired,
      { ...expired, governance_id: 'other', target_type: 'service', target_id: 'Other', is_latest_for_target: null },
      { ...policy, governance_id: 'current', target_id: 'Current' },
    ])
    const toggle = await screen.findByRole('button', { name: 'Expired approvals to review (1)' })
    expect(screen.getByText('Superseded')).toBeTruthy()
    expect(screen.getByText('Other').closest('a')).toBeNull()
    const search = screen.getByRole('searchbox', { name: 'Search by target or owner' })
    fireEvent.change(search, { target: { value: '  LEGACY ' } })
    expect(screen.getByText('Superseded')).toBeTruthy()
    fireEvent.click(toggle)
    expect(screen.getByText('No results match your filters')).toBeTruthy()
    expect(screen.queryByRole('table')).toBeNull()
    fireEvent.change(search, { target: { value: 'assist' } })
    const table = screen.getByRole('table', { name: 'Governance Policies' })
    expect(within(table).getAllByRole('rowheader')).toHaveLength(1)
    expect(within(table).getByText('Approval expired')).toBeTruthy()
    expect([...table.querySelectorAll('time')].map(time => time.dateTime))
      .toEqual([expired.approved_until, expired.updated_at, expired.created_at])
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    expect(toggle.getAttribute('aria-pressed')).toBe('false')
    expect(screen.getByText('4 policies')).toBeTruthy()
    expect(get).toHaveBeenCalledTimes(1)
  })

  it('does not infer an empty review queue when an older API omits precedence', async () => {
    mount([{ ...policy, is_latest_for_target: undefined }])
    const table = await screen.findByRole('table')
    expect(within(table).getByText('Policy order unknown')).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Expired approvals to review/ })).toBeNull()
  })

  it('encodes a catalog target as a single discovery search and skips blank targets', async () => {
    const target = 'R&D + #助手?risk_level=high'
    mount([{ ...policy, target_id: target }, { ...policy, governance_id: 'blank', target_id: '  ' }])
    const link = await screen.findByRole('link', { name: 'Search discoveries for ' + target })
    expect(link.textContent).toBe(target)
    const url = new URL(link.getAttribute('href')!, 'https://example.test')
    expect(url.pathname).toBe('/discoveries')
    expect([...url.searchParams]).toEqual([['search', target]])
    expect(screen.getAllByRole('link')).toHaveLength(1)
  })

  it('bounds the number of rendered policies and starts at the first page when filtered', async () => {
    mount(Array.from({ length: 26 }, (_, i) => ({ ...policy, governance_id: String(i), target_id: 'Tool-' + i })))
    await screen.findByRole('table')
    expect(screen.getAllByRole('rowheader')).toHaveLength(25)
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(screen.getByText('Tool-25')).toBeTruthy()
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'tool-0' } })
    expect(screen.getByText('Tool-0')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Next' })).toBeNull()
  })

  it('distinguishes pending, failed refresh and a genuinely empty response', async () => {
    const get = mount([policy])
    expect(screen.getByText('Loading results…')).toBeTruthy()
    expect(screen.queryByText('0 policies')).toBeNull()
    await screen.findByRole('table')
    get.mockRejectedValueOnce(new Error('offline')).mockResolvedValueOnce({ data: [] })
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    await screen.findByRole('alert')
    expect(screen.queryByRole('table')).toBeNull()
    expect(screen.queryByText('No governance policies defined')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('No governance policies defined')).toBeTruthy()
  })
})
