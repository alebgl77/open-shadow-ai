import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { BookOpen, Search } from 'lucide-react'
import { listCatalogPage } from '@/api/catalog'
import { useI18n } from '@/i18n'
import type { CatalogItem } from '@/types'
import ErrorAlert from '@/components/ui/ErrorAlert'
import ResponsiveTable, { ResponsiveRow } from '@/components/ui/ResponsiveTable'
import EmptyState from '@/components/ui/EmptyState'
import { TableSkeleton } from '@/components/ui/LoadingSkeleton'

const pageSize = 25
const columns = ['Name', 'Category', 'Identifiers', 'Source', 'Status'] as const

function CatalogRow({ item }: { item: CatalogItem }) {
  const { tr, enumLabel, formatNumber } = useI18n()
  const ids = [
    item.domains, item.processes, item.extension_ids, item.oauth_app_ids, item.url_patterns,
    item.local_ports, item.local_paths, item.container_patterns, item.user_agent_patterns,
  ].filter(Boolean).flat()

  return (
    <ResponsiveRow>
      <th role="rowheader" scope="row" className="text-left font-normal md:max-w-64">
        <span className="block text-sm font-medium text-slate-100">{item.canonical_name}</span>
        <span className="sr-only">{tr('Catalog ID')}</span>
        <code className="select-all text-accent">{item.catalog_item_id}</code>
      </th>
      <td role="cell">
        <span className="md:hidden">{tr('Category')} · </span>{enumLabel(item.category)}
        <p className="mt-1 text-slate-400">{tr('Vendor')} · {item.vendor || '—'}</p>
      </td>
      <td role="cell" className="md:max-w-72">
        <span className="md:hidden">{tr('Identifiers')} · </span>
        {ids.length > 2 ? (
          <details className="font-mono">
            <summary className="cursor-pointer">{ids.slice(0, 2).join(', ')} <span className="text-accent">+{formatNumber(ids.length - 2)}</span></summary>
            <p className="mt-1 text-slate-400">{ids.slice(2).join(', ')}</p>
          </details>
        ) : <code>{ids.join(', ') || '—'}</code>}
      </td>
      <td role="cell" className="text-slate-400"><span className="md:hidden">{tr('Source')} · </span>{item.source_of_truth}</td>
      <td role="cell"><span className="md:hidden">{tr('Status')} · </span><span className="badge bg-surface-700">{enumLabel(item.status)}</span></td>
    </ResponsiveRow>
  )
}

export default function Catalog() {
  const { tr, formatNumber } = useI18n()
  const [draft, setDraft] = useState('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const query = useQuery({
    queryKey: ['catalog', { search, page, page_size: pageSize }],
    queryFn: ({ signal }) => listCatalogPage({ search, page, page_size: pageSize }, signal),
  })
  const results = query.isSuccess ? query.data : undefined
  const count = results?.items.length ?? 0
  const offset = (page - 1) * pageSize
  const hasNext = results && count > 0 && (results.total === null ? count === pageSize : offset + count < results.total)

  function applySearch(value: string) {
    const name = value.trim()
    setDraft(name)
    setSearch(name)
    setPage(1)
  }

  return (
    <div className="space-y-4">
      <div>
        <p className="eyebrow mb-2">{tr('Detection knowledge')}</p>
        <h1 id="catalog-title" className="page-heading">{tr('AI catalog')}</h1>
        <p className="page-description">{tr('Known service identifiers used to match incoming evidence. Catalog entries are not proof of organizational use.')}</p>
      </div>
      <form role="search" className="flex flex-wrap gap-2" onSubmit={event => { event.preventDefault(); applySearch(draft) }}>
        <label className="flex min-w-0 flex-1 basis-72 items-center gap-3 text-sm text-slate-300 md:max-w-lg">
          {tr('Search catalog')}
          <input type="search" className="field flex-1" placeholder={tr('Name')}
            value={draft} onChange={event => setDraft(event.target.value)} />
        </label>
        <button type="submit" className="primary-button"><Search size={16} aria-hidden="true" />{tr('Search')}</button>
        <button type="button" className="secondary-button" disabled={!search && !draft} onClick={() => applySearch('')}>{tr('Clear')}</button>
      </form>
      <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-slate-300">
        <div role="status" className="min-w-0 [overflow-wrap:anywhere]">
          {search && <span className="mr-3 text-accent">{tr('Name')} · {search}</span>}
          {query.isPending ? tr('Loading results…') : count > 0 && results?.total != null
            ? tr('{first}–{last} of {total}', { first: formatNumber(offset + 1), last: formatNumber(offset + count), total: formatNumber(results.total) })
            : tr('Page {page}', { page: formatNumber(page) })}
        </div>
        <div className="flex gap-2">
          <button type="button" className="secondary-button" disabled={page === 1} onClick={() => setPage(page - 1)}>{tr('Previous')}</button>
          <button type="button" className="secondary-button" disabled={!hasNext} onClick={() => setPage(page + 1)}>{tr('Next')}</button>
        </div>
      </div>
      {query.isError && <div role="alert"><ErrorAlert onRetry={() => query.refetch()} /></div>}
      {query.isPending && <TableSkeleton rows={6} columns={columns.length} />}
      {results && (count === 0 ? (
        <EmptyState icon={BookOpen} title={tr('No catalog entries found')}
          description={page === 1 ? tr('Adjust your search or import the community catalog during deployment.') : undefined} />
      ) : (
        <ResponsiveTable labelledBy="catalog-title" columns={columns}>
          {results.items.map(item => <CatalogRow key={item.catalog_item_id} item={item} />)}
        </ResponsiveTable>
      ))}
    </div>
  )
}
