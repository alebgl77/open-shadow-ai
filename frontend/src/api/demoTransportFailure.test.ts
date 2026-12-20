import type { AxiosAdapter } from 'axios'
import { expect, it, vi } from 'vitest'
import client from './client'

vi.mock('@/runtimeMode', () => ({ DEMO_ONLY: true }))
vi.mock('./demo', () => { throw new Error('Synthetic adapter unavailable') })

it('rejects a failed synthetic adapter import without using the HTTP transport', async () => {
  const originalAdapter = client.defaults.adapter
  const transport = vi.fn<AxiosAdapter>(() => Promise.reject(new Error('HTTP transport forbidden')))
  client.defaults.adapter = transport
  try {
    await expect(client.get('/dashboard/evidence')).rejects.toThrow()
    expect(transport).not.toHaveBeenCalled()
  } finally { client.defaults.adapter = originalAdapter }
})
