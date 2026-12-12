import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { RefreshCw, Search, Shield } from 'lucide-react'
import { useI18n } from '@/i18n'
import { listGovernance } from '@/api/governance'
import type { Governance as Policy } from '@/types'
import ClassificationBadge from '@/components/badges/ClassificationBadge'
import ApprovalBadge from '@/components/badges/ApprovalBadge'
import EmptyState from '@/components/ui/EmptyState'
import ErrorAlert from '@/components/ui/ErrorAlert'
import { TableSkeleton } from '@/components/ui/LoadingSkeleton'

const pageSize = 25
const columns = ['Target', 'Classification', 'Expires', 'Owner', 'Updated'] as const
const dateOptions = { dateStyle: 'medium', timeStyle: 'long' } as const

function PolicyRow({ policy }: { policy: Policy }) {
  const { tr, enumLabel, formatDate } = useI18n()
  const catalog = policy.target_type === 'catalog_item'
  const latest = policy.is_latest_for_target
  const historical = catalog && latest === false

  return (
    <tr role="row" className="data-row max-md:grid max-md:gap-3 max-md:p-4 [&>*]:whitespace-normal [&>*]:[overflow-wrap:anywhere] md:[&>*]:px-4 md:[&>*]:py-3">
      <th role="rowheader" scope="row" className="text-left font-normal md:max-w-64">
        <span className="block text-xs text-slate-400">{catalog ? tr('Catalog item') : enumLabel(policy.target_type)}</span>
        {catalog && policy.target_id.trim() ? (
          <Link to={'/discoveries?' + new URLSearchParams({ search: policy.target_id })}
            aria-label={tr('Search discoveries for {target}', { target: policy.target_id })}
            className="font-mono text-sm text-accent underline underline-offset-4">{policy.target_id}</Link>
        ) : <span className="font-mono text-sm text-slate-200">{policy.target_id.trim() ? policy.target_id : '—'}</span>}
      </th>
      <td role="cell">
        <span className="sr-only">{tr('Classification')}</span>
        {(catalog && latest !== true) || policy.approval_status === 'expired'
          ? <span className="text-slate-300">{enumLabel(policy.org_classification)}</span>
          : <ClassificationBadge classification={policy.org_classification} />}
        {catalog && <span className={historical ? 'ml-2 text-slate-300 italic' : 'ml-2 text-slate-400'}>
          {latest == null ? tr('Policy order unknown') : historical ? tr('Superseded') : tr('Latest for target')}
        </span>}
        <p className="mt-1 text-slate-400">{tr('Mode')} · {enumLabel(policy.enforcement_mode)}</p>
      </td>
      <td role="cell">
        <div className="flex flex-wrap items-center gap-2 md:flex-col md:items-start md:gap-1">
          <span className="md:hidden">{tr('Expires')}</span>
          <ApprovalBadge status={policy.approval_status} />
          {policy.approved_until
            ? <time dateTime={policy.approved_until}>{formatDate(policy.approved_until, dateOptions)}</time>
            : tr('Never')}
        </div>
      </td>
      <td role="cell" className="md:max-w-52"><span className="md:hidden">{tr('Owner')} · </span>{policy.owner || '—'}</td>
      <td role="cell" className="text-slate-400">
        <span className="md:hidden">{tr('Updated')} · </span>
        <time dateTime={policy.updated_at}>{formatDate(policy.updated_at, dateOptions)}</time>
        {policy.created_at !== policy.updated_at && <p className="mt-1">
          {tr('Created')} · <time dateTime={policy.created_at}>{formatDate(policy.created_at, dateOptions)}</time>
        </p>}
      </td>
    </tr>
  )
}

export default function Governance() {
  const { tr, formatDate, formatNumber } = useI18n()
  const [search, setSearch] = useState('')
  const [review, setReview] = useState(false)
  const [page, setPage] = useState(1)
  const { data, dataUpdatedAt, isPending, isError, isFetching, refetch } = useQuery({
    queryKey: ['governance'],
    queryFn: () => listGovernance(),
    refetchOnWindowFocus: true,
  })

  // The server owns precedence and expiry. Never promote a matching historical row after filtering.
  const expired = useMemo(() => {
    const catalog = data?.filter(policy => policy.target_type === 'catalog_item') ?? []
    if (catalog.some(policy => policy.is_latest_for_target == null
      || (policy.is_latest_for_target && policy.approval_status == null))) return null
    return catalog.filter(policy => policy.is_latest_for_target && policy.approval_status === 'expired')
  }, [data])
  const needle = search.trim().toLowerCase()
  const matches = useMemo(() => {
    const scope = review && expired ? expired : data ?? []
    return needle ? scope.filter(policy => policy.target_id.toLowerCase().includes(needle)
      || policy.owner?.toLowerCase().includes(needle)) : scope
  }, [data, expired, needle, review])
  const pages = Math.ceil(matches.length / pageSize)
  const current = Math.min(page, Math.max(1, pages))
  const start = (current - 1) * pageSize
  const rows = matches.slice(start, start + pageSize)

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 id="governance-title" className="page-heading flex items-center gap-3">
          <Shield aria-hidden="true" className="size-6 shrink-0 text-accent" />{tr('Governance Policies')}
        </h1>
        {data && !isError && <div className="flex flex-wrap items-center gap-3 text-xs text-slate-400">
          <span>{tr('Updated')} · {formatDate(dataUpdatedAt)}</span>
          <button type="button" className="secondary-button" disabled={isFetching} onClick={() => refetch()}>
            <RefreshCw aria-hidden="true" size={14} />{tr('Refresh')}
          </button>
        </div>}
      </div>
      <p className="page-description">{tr('Governance policies define the organizational classification for AI tools. Review policy intent alongside the current classification on each detection. Enforcement labels record intent; this console does not block AI requests.')}</p>

      {isPending && <div role="status"><span className="sr-only">{tr('Loading results…')}</span><TableSkeleton columns={columns.length} /></div>}
      {isError && <div role="alert"><ErrorAlert onRetry={() => refetch()} /></div>}
      {!isError && data?.length === 0 && (
        <EmptyState icon={Shield} title={tr('No governance policies defined')}
          description={tr('Administrators can create policies through the governance API. Review observed tools in Discoveries before recording a decision.')} />
      )}
      {!isError && data && data.length > 0 && (
        <>
          <div className="flex flex-wrap items-center gap-3">
            <label className="relative min-w-0 flex-1 basis-72">
              <Search size={16} aria-hidden="true" className="absolute left-3 top-3 text-slate-400" />
              <input type="search" className="field w-full pl-10" aria-label={tr('Search by target or owner')}
                placeholder={tr('Search by target or owner')} value={search}
                onChange={event => { setSearch(event.target.value); setPage(1) }} />
            </label>
            {expired ? <button type="button" className="secondary-button aria-pressed:border-accent aria-pressed:text-accent"
              aria-pressed={review} aria-describedby="review-scope" onClick={() => { setReview(!review); setPage(1) }}>
              {tr('Expired approvals to review ({count})', { count: formatNumber(expired.length) })}
            </button> : <span className="text-sm text-amber-300">{tr('Policy order unknown')}</span>}
            {(search || review) && <button type="button" className="secondary-button"
              onClick={() => { setSearch(''); setReview(false); setPage(1) }}>{tr('Clear')}</button>}
          </div>
          <p id="review-scope" className="text-xs leading-relaxed text-slate-400">
            {tr('Only the latest policy for each catalog item is checked for review. Expiration never restores a previous approval.')}
          </p>
          <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-slate-300">
            <p role="status">
              {matches.length === 0 ? tr('No results match your filters') : pages > 1
                ? tr('{first}–{last} of {total}', { first: formatNumber(start + 1), last: formatNumber(start + rows.length), total: formatNumber(matches.length) })
                : tr(matches.length === 1 ? '{count} policy' : '{count} policies', { count: formatNumber(matches.length) })}
            </p>
            {pages > 1 && <div className="flex gap-2">
              <button type="button" className="secondary-button" disabled={current === 1} onClick={() => setPage(current - 1)}>{tr('Previous')}</button>
              <button type="button" className="secondary-button" disabled={current === pages} onClick={() => setPage(current + 1)}>{tr('Next')}</button>
            </div>}
          </div>
          {rows.length > 0 && (
            <div className="rounded-xl border border-surface-600/30 bg-surface-800">
              <table role="table" aria-labelledby="governance-title" className="w-full text-left text-xs text-slate-300 max-md:block">
                <thead role="rowgroup" className="max-md:sr-only">
                  <tr role="row" className="border-b border-surface-600/30 uppercase tracking-wide text-slate-400">
                    {columns.map(column => <th role="columnheader" scope="col" key={column} className="px-4 py-3 font-medium">{tr(column)}</th>)}
                  </tr>
                </thead>
                <tbody role="rowgroup" className="max-md:block">
                  {rows.map(policy => <PolicyRow key={policy.governance_id} policy={policy} />)}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  )
}
