// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { AxiosHeaders } from 'axios'
import client from '@/api/client'
import Catalog from './Catalog'

const catalog = Array.from({ length: 106 }, (_, i) => ({
  catalog_item_id: 'catalog-' + (i + 1), canonical_name: 'Service ' + (i + 1),
  category: 'assistant', vendor: 'Example', domains: ['example.test', 'app.example.test'],
  processes: ['assistant.exe'], source_of_truth: 'community', status: 'active',
}))

function response(data: typeof catalog, total?: number) {
  const headers = new AxiosHeaders()
  if (total !== undefined) headers.set('x-total-count', String(total))
  return { data, headers }
}

function mount() {
  const queries = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  render(<QueryClientProvider client={queries}><Catalog /></QueryClientProvider>)
}

const button = (name: string) => screen.getByRole('button', { name }) as HTMLButtonElement
const params = (path: string) => new URL(path, 'https://example.test').searchParams
afterEach(() => { cleanup(); vi.restoreAllMocks() })

describe('Catalog navigation', () => {
  it('reaches all 106 catalog IDs in five bounded server requests', async () => {
    const get = vi.spyOn(client, 'get')
    for (let offset = 0; offset < catalog.length; offset += 25) {
      get.mockResolvedValueOnce(response(catalog.slice(offset, offset + 25), catalog.length))
    }
    mount()
    const viewed: string[] = []
    for (let page = 1; page <= 5; page++) {
      if (page > 1) fireEvent.click(button('Next'))
      await screen.findByText('catalog-' + ((page - 1) * 25 + 1))
      const request = params(get.mock.calls[page - 1][0])
      expect(request.get('page')).toBe(String(page))
      expect(request.get('page_size')).toBe('25')
      viewed.push(...screen.getAllByText(/^catalog-\d+$/).map(id => id.textContent!))
    }
    expect(viewed).toEqual(catalog.map(item => item.catalog_item_id))
    expect(screen.getByText('101–106 of 106')).toBeTruthy()
    expect(button('Next').disabled).toBe(true)
    expect(get).toHaveBeenCalledTimes(5)
  })

  it('keeps Previous available after a full page without a total leads to an empty page', async () => {
    const first = response(catalog.slice(0, 25))
    vi.spyOn(client, 'get').mockResolvedValueOnce(first).mockResolvedValueOnce(response([])).mockResolvedValue(first)
    mount()
    await screen.findByText('Page 1')
    fireEvent.click(button('Next'))
    await screen.findByText('No catalog entries found')
    expect(button('Next').disabled).toBe(true)
    fireEvent.click(button('Previous'))
    expect(await screen.findByText('catalog-1')).toBeTruthy()
  })

  it('submits the trimmed name once, resets the page and clears the applied search', async () => {
    const get = vi.spyOn(client, 'get')
      .mockResolvedValueOnce(response(catalog.slice(0, 25), 106))
      .mockResolvedValueOnce(response(catalog.slice(25, 50), 106))
      .mockResolvedValueOnce(response([], 0))
      .mockResolvedValueOnce(response(catalog.slice(0, 25), 106))
    mount()
    await screen.findByRole('table', { name: 'AI catalog' })
    fireEvent.click(button('Next'))
    await screen.findByText('catalog-26')
    const input = screen.getByRole('searchbox', { name: 'Search catalog' })
    fireEvent.change(input, { target: { value: 'R' } })
    fireEvent.change(input, { target: { value: ' R&D + 中文 ' } })
    expect(get).toHaveBeenCalledTimes(2)
    fireEvent.click(button('Search'))
    await screen.findByText('No catalog entries found')
    expect(params(get.mock.calls[2][0]).get('search')).toBe('R&D + 中文')
    expect(params(get.mock.calls[2][0]).get('page')).toBe('1')
    fireEvent.click(button('Clear'))
    await screen.findByText('catalog-1')
    expect(params(get.mock.calls[3][0]).get('search') || '').toBe('')
    expect(button('Previous').disabled).toBe(true)
  })

  it('aborts an in-flight request when a new name is submitted', async () => {
    const get = vi.spyOn(client, 'get').mockReturnValueOnce(new Promise<never>(() => {}))
      .mockResolvedValueOnce(response(catalog.slice(105), 1))
    mount()
    const signal = get.mock.calls[0][1]?.signal
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'Service 106' } })
    fireEvent.click(button('Search'))
    await screen.findByText('catalog-106')
    expect(signal?.aborted).toBe(true)
  })
})
