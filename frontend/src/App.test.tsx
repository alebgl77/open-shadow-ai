// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, expect, it, vi } from 'vitest'
import client from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import App from './App'

const loadDashboard = vi.hoisted(() => vi.fn())
vi.mock('@/pages/Dashboard', () => {
  loadDashboard()
  throw new Error('Dashboard chunk unavailable')
})
vi.mock('@/pages/Catalog', () => ({ default: () => <h1>Catalog loaded</h1> }))
vi.mock('@/api/demo', () => { throw new Error('Demo chunk unavailable') })

function mount(path: string) {
  const queries = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  render(
    <QueryClientProvider client={queries}>
      <MemoryRouter initialEntries={[path]}><App /></MemoryRouter>
    </QueryClientProvider>,
  )
}

afterEach(() => {
  cleanup()
  loadDashboard.mockClear()
  useAuthStore.getState().logout()
  vi.restoreAllMocks()
})

it('does not request protected pages while restoring or after a sign-in redirect', async () => {
  useAuthStore.setState({ restoring: true })
  vi.spyOn(client, 'get').mockRejectedValue(new Error('Signed out'))
  mount('/dashboard')
  expect(screen.getByText('Restoring your session…')).toBeTruthy()
  expect(await screen.findByLabelText('Username')).toBeTruthy()
  expect(loadDashboard).not.toHaveBeenCalled()
})

it('restores a real cookie session and its role in the standard deployment', async () => {
  useAuthStore.setState({ restoring: true })
  const user = { user_id: 'live-viewer', username: 'Workspace viewer', email: null, role: 'viewer', is_active: true }
  const get = vi.spyOn(client, 'get').mockImplementation(async path => ({ data: path === '/auth/session' ? { token_type: 'cookie', access_token: null, csrf_token: 'restored-csrf', user } : [] }))
  mount('/catalog')
  expect(await screen.findByRole('heading', { name: 'Catalog loaded' })).toBeTruthy()
  expect(get).toHaveBeenCalledWith('/auth/session')
  expect(useAuthStore.getState()).toMatchObject({ mode: 'live', csrfToken: 'restored-csrf', isAuthenticated: true, user: { role: 'viewer' } })
  expect(screen.queryByRole('link', { name: 'Settings' })).toBeNull()
})

it('checks an unknown cookie session before offering to replace it with a standard /demo visit', async () => {
  useAuthStore.setState({ restoring: true })
  const user = { user_id: 'live-analyst', username: 'Workspace analyst', email: null, role: 'analyst', is_active: true }
  const get = vi.spyOn(client, 'get').mockResolvedValue({ data: { token_type: 'cookie', access_token: null, csrf_token: 'existing-csrf', user } })
  const post = vi.spyOn(client, 'post')
  mount('/demo')
  expect(await screen.findByRole('button', { name: 'Sign out and open the demo' })).toBeTruthy()
  expect(get).toHaveBeenCalledWith('/auth/session')
  expect(post).not.toHaveBeenCalled()
  expect(useAuthStore.getState()).toMatchObject({ mode: 'live', csrfToken: 'existing-csrf', user: { user_id: 'live-analyst' } })
})

it('preserves the shell and lets the user leave a page whose chunk failed', async () => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  vi.spyOn(client, 'get').mockResolvedValue({ data: [] })
  useAuthStore.getState().enterDemo()
  mount('/dashboard')
  const navigation = screen.getByRole('navigation', { name: 'Main navigation' })
  expect(await screen.findByRole('button', { name: 'Reload page' })).toBeTruthy()
  fireEvent.click(screen.getByRole('link', { name: 'AI catalog' }))
  expect(await screen.findByRole('heading', { name: 'Catalog loaded' })).toBeTruthy()
  expect(screen.getByRole('navigation', { name: 'Main navigation' })).toBe(navigation)
  expect(useAuthStore.getState().mode).toBe('demo')
})

it('offers recovery when the demo import fails without entering the workspace', async () => {
  vi.spyOn(client, 'get').mockRejectedValue(new Error('Signed out'))
  mount('/demo')
  expect(await screen.findByRole('alert')).toBeTruthy()
  expect(screen.getByRole('button', { name: 'Reload page' })).toBeTruthy()
  expect(screen.getByRole('link', { name: 'Back to sign in' }).getAttribute('href')).toBe('/login')
  expect(useAuthStore.getState()).toMatchObject({ isAuthenticated: false, mode: 'live' })
})
