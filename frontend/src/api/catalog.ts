import client from './client'
import type { CatalogItem } from '@/types'

type CatalogFilters = { search?: string; category?: string; page?: number; page_size?: number; ids?: string[] }

function catalogPath(params: CatalogFilters = {}) {
  const query = new URLSearchParams()
  if (params.search) query.set('search', params.search)
  if (params.category) query.set('category', params.category)
  for (const id of params.ids ?? []) query.append('ids', id)
  if (params.page != null) query.set('page', String(params.page))
  query.set('page_size', String(params.page_size ?? 100))
  return `/catalog?${query}`
}

export const listCatalog = (params?: CatalogFilters) =>
  client.get<CatalogItem[]>(catalogPath(params)).then(r => r.data)

export async function listCatalogPage(params: CatalogFilters, signal?: AbortSignal) {
  const { data: items, headers } = await client.get<CatalogItem[]>(catalogPath(params), { signal })
  const raw = headers?.['x-total-count']
  const count = raw == null || String(raw).trim() === '' ? NaN : Number(raw)
  return { items, total: Number.isSafeInteger(count) && count >= 0 ? count : null }
}

export const getCatalogItem = (id: string) =>
  client.get<CatalogItem>(`/catalog/${id}`).then(r => r.data)

export const createCatalogItem = (body: Partial<CatalogItem> & { catalog_item_id: string; canonical_name: string; category: string }) =>
  client.post<CatalogItem>('/catalog', body).then(r => r.data)

export const updateCatalogItem = (id: string, body: Partial<CatalogItem>) =>
  client.put<CatalogItem>(`/catalog/${id}`, body).then(r => r.data)

export const deleteCatalogItem = (id: string) =>
  client.delete(`/catalog/${id}`).then(r => r.data)
