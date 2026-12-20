// @vitest-environment jsdom
import { QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { AxiosAdapter } from 'axios'
import type { Governance } from '@/types'
import client from '@/api/client'
import { queryClient } from '@/api/query-client'
import { demoRequest, resetDemo } from '@/api/demo'
import { useAuthStore } from '@/stores/auth'
import App from './App'

vi.mock('@/runtimeMode', () => ({ DEMO_ONLY: true }))

const transport = vi.fn<AxiosAdapter>(() => Promise.reject(new Error('HTTP transport forbidden in standalone demo')))
let originalAdapter: typeof client.defaults.adapter
let fetchSpy: ReturnType<typeof vi.fn>
let getSpy: ReturnType<typeof vi.spyOn>
let postSpy: ReturnType<typeof vi.spyOn>

beforeEach(() => {
  originalAdapter = client.defaults.adapter
  client.defaults.adapter = transport
  transport.mockClear()
  fetchSpy = vi.fn(() => Promise.reject(new Error('fetch forbidden in standalone demo')))
  vi.stubGlobal('fetch', fetchSpy)
  getSpy = vi.spyOn(client, 'get')
  postSpy = vi.spyOn(client, 'post')
  queryClient.setDefaultOptions({ queries: { retry: false, gcTime: 0 } })
  resetDemo()
})

afterEach(() => {
  cleanup()
  queryClient.clear()
  client.defaults.adapter = originalAdapter
  const authCalls = [...getSpy.mock.calls, ...postSpy.mock.calls].filter(([url]) => String(url).startsWith('/auth/'))
  expect(authCalls).toEqual([])
  expect(transport).not.toHaveBeenCalled()
  expect(fetchSpy).not.toHaveBeenCalled()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

function mount(path: string) {
  return render(<QueryClientProvider client={queryClient}><MemoryRouter initialEntries={[path]}><App /></MemoryRouter></QueryClientProvider>)
}

describe('standalone demo isolation', () => {
  it('initializes synthetic identity before any render or session restoration', () => {
    expect(useAuthStore.getState()).toMatchObject({ mode: 'demo', isAuthenticated: true, csrfToken: null, restoring: false, user: { user_id: 'demo-reviewer' } })
  })

  it.each(['/demo', '/demo/', '/dashboard', '/governance', '/network', '/sources', '/login', '/auth/callback'])('loads %s without authentication or HTTP', async path => {
    mount(path)
    expect(await screen.findByRole('navigation', { name: 'Main navigation' })).toBeTruthy()
    await waitFor(() => expect(screen.queryByText('Loading page…')).toBeNull())
    expect(screen.getByText('Standalone demo · No connected services')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Exit demo' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Reset demo' })).toBeTruthy()
    expect(useAuthStore.getState()).toMatchObject({ mode: 'demo', csrfToken: null, isAuthenticated: true })
  })

  it('keeps logout and late login completion inside the synthetic session boundary', () => {
    const before = useAuthStore.getState().session
    useAuthStore.getState().logout()
    useAuthStore.getState().login('real-csrf', { user_id: 'real-user', username: 'Real user', email: null, role: 'viewer', is_active: true })
    expect(useAuthStore.getState()).toMatchObject({ mode: 'demo', csrfToken: null, isAuthenticated: true, session: before + 2, user: { user_id: 'demo-reviewer', role: 'admin' } })
  })

  it('resets mutations and the query cache locally, then stays in the demo', async () => {
    mount('/governance')
    await screen.findByRole('heading', { level: 1 })
    const policyState = () => (demoRequest('get', '/governance') as Governance[]).map(({ governance_id, target_id, org_classification, owner }) => ({ governance_id, target_id, org_classification, owner }))
    const baseline = policyState()
    demoRequest('post', '/governance', { target_type: 'catalog_item', target_id: 'catalog-5', org_classification: 'tolerated' })
    queryClient.setQueryData(['reset-marker'], 'synthetic-only')
    expect(policyState()).not.toEqual(baseline)
    const before = useAuthStore.getState().session
    fireEvent.click(screen.getByRole('button', { name: 'Reset demo' }))
    await screen.findByRole('heading', { name: 'Evidence into oversight.', level: 1 })
    expect(policyState()).toEqual(baseline)
    expect(queryClient.getQueryData(['reset-marker'])).toBeUndefined()
    expect(useAuthStore.getState()).toMatchObject({ mode: 'demo', isAuthenticated: true, session: before + 1 })
  })

  it('never falls back to HTTP after a rejected synthetic route', async () => {
    await expect(client.get('/no-synthetic-endpoint')).rejects.toThrow()
    expect(useAuthStore.getState().mode).toBe('demo')
    await expect(client.post('/auth/logout')).rejects.toThrow()
    // This is an intentional rejected auth call, not a startup/UI path.
    postSpy.mockClear()
  })
})
