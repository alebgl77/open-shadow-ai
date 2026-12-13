import { useI18n } from '@/i18n'
import { useState, useCallback, useEffect, useMemo, type ReactNode } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import { useAuthStore } from '@/stores/auth'
import { downloadCsv } from '@/lib/export'
import { useSessionExport } from '@/lib/useSessionExport'
import { Search, Download, ChevronUp, ChevronDown, Filter, X } from 'lucide-react'
import { ANTI_HR_NOTICE, DETECTION_SORT_COLUMNS, HIGH_RISK_LEVELS, exportDetections, listDetections, updateDetection, type DetectionFilter, type DetectionSortColumn } from '@/api/detections'
import RiskBadge from '@/components/badges/RiskBadge'
import ApprovalBadge from '@/components/badges/ApprovalBadge'
import ConfidenceBadge from '@/components/badges/ConfidenceBadge'
import ClassificationBadge from '@/components/badges/ClassificationBadge'
import EntityTypeBadge from '@/components/badges/EntityTypeBadge'
import StatusBadge from '@/components/badges/StatusBadge'
import SourceIcons from '@/components/ui/SourceIcons'
import EmptyState from '@/components/ui/EmptyState'
import ErrorAlert from '@/components/ui/ErrorAlert'
import { TableSkeleton } from '@/components/ui/LoadingSkeleton'
import clsx from 'clsx'

const PAGE_SIZES = [25, 50, 100]
const FILTER_FIELDS = [
  { key: 'classification', label: 'Classification', all: 'All classifications', options: ['unsanctioned', 'unknown', 'tolerated', 'sanctioned'] },
  { key: 'risk_level', label: 'Risk', all: 'All risks', options: [HIGH_RISK_LEVELS, 'critical', 'high', 'medium', 'low', 'info'] },
  { key: 'confidence_level', label: 'Confidence', all: 'All confidence levels', options: ['very_high', 'high', 'medium', 'low'] },
  { key: 'entity_type', label: 'Type', all: 'All types', options: ['saas_app', 'api_service', 'browser_extension', 'oauth_app', 'local_runtime', 'local_container', 'desktop_app'] },
  { key: 'analyst_status', label: 'Status', all: 'All statuses', options: ['new', 'investigating', 'classified', 'false_positive', 'escalated'] },
] as const

class BulkUpdateError extends Error {
  constructor(readonly failed: number, readonly total: number) {
    super('Bulk update failed')
  }
}

// On narrow tables the column headers double as sort controls. Keep the labels
// next to their values without repeating them for screen readers.
function DiscoveryField({ label, children }: { label: string, children: ReactNode }) {
  return (
    <td role="cell" className="@max-5xl:col-span-full @max-5xl:flex @max-5xl:items-start @max-5xl:justify-between @max-5xl:gap-3">
      <span aria-hidden="true" className="shrink-0 text-xs leading-5 text-slate-400 @5xl:hidden">{label}</span>
      {children}
    </td>
  )
}

export default function DiscoveryList() {
  const { tr, textLabel, enumLabel, formatNumber, relativeTime } = useI18n()

  const navigate = useNavigate()
  const detailState = { discoverySearch: useLocation().search }
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()

  const riskLevel = searchParams.get('risk_level') || undefined
  const excludeFalsePositives = searchParams.get('include_false_positives') === 'false'
  const page = Number(searchParams.get('page'))
  const filters: DetectionFilter = {
    search: searchParams.get('search') || undefined,
    classification: searchParams.get('classification') || undefined,
    risk_level: riskLevel === 'high,critical' ? HIGH_RISK_LEVELS : riskLevel,
    confidence_level: searchParams.get('confidence_level') || undefined,
    entity_type: searchParams.get('entity_type') || undefined,
    analyst_status: searchParams.get('analyst_status') || undefined,
    include_false_positives: excludeFalsePositives ? false : undefined,
    page: Number.isSafeInteger(page) && page > 0 ? page : 1,
    page_size: PAGE_SIZES.includes(Number(searchParams.get('page_size'))) ? Number(searchParams.get('page_size')) : 25,
    sort_by: (DETECTION_SORT_COLUMNS as readonly string[]).includes(searchParams.get('sort_by') || '') ? searchParams.get('sort_by') as DetectionSortColumn : 'last_seen_at',
    sort_order: searchParams.get('sort_order') === 'asc' ? 'asc' : 'desc',
  }

  const [searchInput, setSearchInput] = useState(filters.search || '')
  const selectionKey = searchParams.toString()
  const [selection, setSelection] = useState({ key: selectionKey, ids: new Set<string>() })
  const [showFilters, setShowFilters] = useState(false)
  const [confirmExport, setConfirmExport] = useState(false)
  const canEdit = useAuthStore(s => s.user?.role === 'analyst' || s.user?.role === 'admin')
  const exportAll = useSessionExport(() => exportDetections(filters), () => setConfirmExport(false))
  useEffect(() => { setConfirmExport(false) }, [searchParams])
  // Keep unsubmitted text across sort and facet changes, but follow a linked or restored search.
  useEffect(() => { setSearchInput(filters.search ?? '') }, [filters.search])

  const setFilter = useCallback((key: string, value: string | undefined) => {
    const next = new URLSearchParams(searchParams)
    if (value) next.set(key, value); else next.delete(key)
    if (key === 'analyst_status' && value === 'false_positive') next.delete('include_false_positives')
    if (key !== 'page') next.set('page', '1')
    setSearchParams(next)
  }, [searchParams, setSearchParams])

  const { data, isLoading, isError, isFetching, isPlaceholderData, refetch } = useQuery({
    queryKey: ['detections', filters],
    queryFn: () => listDetections(filters),
    placeholderData: prev => prev,
  })
  const actionsDisabled = isLoading || isError || isPlaceholderData || isFetching
  const exportDisabled = actionsDisabled || searchInput.trim() !== (filters.search ?? '').trim() || exportAll.isPending
  const visibleIds = useMemo(() => new Set(data?.items.map(d => d.detection_id)), [data?.items])
  const selectedIds = new Set(!isPlaceholderData && !isError && selection.key === selectionKey
    ? [...selection.ids].filter(id => visibleIds.has(id)) : [])
  const setSelectedIds = (ids: Set<string>) => setSelection({ key: selectionKey, ids })

  useEffect(() => {
    setSelection(current => {
      const ids = current.key === selectionKey && !isPlaceholderData && !isError
        ? new Set([...current.ids].filter(id => visibleIds.has(id))) : new Set<string>()
      return current.key === selectionKey && ids.size === current.ids.size ? current : { key: selectionKey, ids }
    })
  }, [selectionKey, visibleIds, isPlaceholderData, isError])

  useEffect(() => {
    // A bookmarked page can disappear after review or a retention sweep.
    if (!data || actionsDisabled || data.page !== filters.page || data.page <= 1 || data.items.length > 0) return
    const lastPage = Math.max(1, Math.ceil(data.total / data.page_size))
    if (data.page <= lastPage) return
    const next = new URLSearchParams(searchParams)
    next.set('page', String(lastPage))
    setSearchParams(next, { replace: true })
  }, [data, actionsDisabled, filters.page, searchParams, setSearchParams])

  const bulkMutation = useMutation({
    mutationFn: async ({ ids, classification }: { ids: string[]; classification: string }) => {
      const results = await Promise.allSettled(ids.map(id => updateDetection(id, { classification })))
      const failures = results.filter(result => result.status === 'rejected').length
      if (failures) throw new BulkUpdateError(failures, ids.length)
    },
    onSuccess: () => { setSelectedIds(new Set()) },
    onSettled: () => { queryClient.invalidateQueries() },
  })

  const handleSearch = () => {
    const search = searchInput.trim()
    setSearchInput(search)
    setFilter('search', search || undefined)
  }
  const toggleSort = (col: DetectionSortColumn) => {
    const next = new URLSearchParams(searchParams)
    next.set('sort_by', col)
    next.set('sort_order', filters.sort_by === col && filters.sort_order === 'desc' ? 'asc' : 'desc')
    next.set('page', '1')
    setSearchParams(next)
  }
  const toggleSelect = (id: string) => { if (actionsDisabled) return; const n = new Set(selectedIds); n.has(id) ? n.delete(id) : n.add(id); setSelectedIds(n) }
  const toggleSelectAll = () => {
    if (!data || actionsDisabled) return
    setSelectedIds(selectedIds.size === visibleIds.size ? new Set() : new Set(visibleIds))
  }

  const activeFilters = FILTER_FIELDS.filter(field => filters[field.key])
  const activeFilterCount = activeFilters.length + Number(excludeFalsePositives)
  const appliedFields = filters.search ? [{ key: 'search', label: 'Search' } as const, ...activeFilters] : activeFilters
  const hasScope = appliedFields.length > 0 || excludeFalsePositives
  const filterLabel = (value: string) => value === HIGH_RISK_LEVELS
    ? tr("High & critical risk") : value.split(',').map(enumLabel).join(', ')
  const clearScope = () => {
    setSearchInput('')
    const next = new URLSearchParams(searchParams)
    for (const { key } of FILTER_FIELDS) next.delete(key)
    next.delete('include_false_positives')
    next.delete('search')
    next.set('page', '1')
    setSearchParams(next)
  }

  function sortHeader(col: DetectionSortColumn, label: string) {
    const active = filters.sort_by === col
    const descending = filters.sort_order === 'desc'
    return (
      <th role="columnheader" scope="col" aria-sort={active ? (descending ? 'descending' : 'ascending') : undefined}
        className="font-medium hover:text-slate-300 transition-colors select-none">
        <button onClick={() => toggleSort(col)} className={clsx(
          'flex items-center gap-1 @max-5xl:min-h-9 @max-5xl:rounded-lg @max-5xl:px-2.5',
          active ? '@max-5xl:bg-accent/10 @max-5xl:text-accent' : '@max-5xl:bg-surface-700',
        )}>
          {label}
          {active && (descending ? <ChevronDown aria-hidden="true" className="w-3 h-3 text-accent" /> : <ChevronUp aria-hidden="true" className="w-3 h-3 text-accent" />)}
        </button>
      </th>
    )
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-2xl font-bold tracking-tight">{tr("Discoveries")}</h1>
        {!isError && <span aria-live="polite" className="text-sm text-slate-400">{data ? tr('{count} results', { count: formatNumber(data.total) }) : tr("Loading results…")}</span>}
      </div>
      {isFetching && !isLoading && <p role="status" className="text-sm text-slate-400">{tr("Updating results…")}</p>}

      {/* Search + filter toggle */}
      <div className="flex flex-wrap gap-3 items-center">
        <div className="relative w-full sm:flex-1 sm:min-w-56 sm:max-w-md">
          <input aria-label={tr("Search discoveries")} type="text" value={searchInput} onChange={e => { setSearchInput(e.target.value); setConfirmExport(false) }}
            onKeyDown={(e) => e.key === 'Enter' && !e.nativeEvent.isComposing && handleSearch()} placeholder={tr("Search AI tools...")}
            className="w-full bg-surface-800 border border-surface-600/40 rounded-lg pl-3 pr-10 py-2 text-sm focus:outline-hidden focus:border-accent placeholder-slate-400" />
          <button type="button" aria-label={tr("Search")} onClick={handleSearch}
            className="absolute inset-y-0 right-0 grid w-10 place-items-center rounded-lg text-slate-300 hover:bg-accent/10 hover:text-accent">
            <Search aria-hidden="true" className="w-4 h-4" />
          </button>
        </div>
        <button aria-expanded={showFilters} aria-controls="discovery-filters" onClick={() => setShowFilters(!showFilters)}
          className={clsx('flex items-center gap-2 px-3 py-2 text-sm rounded-lg border transition-colors',
            showFilters || activeFilterCount > 0 ? 'bg-accent/10 text-accent border-accent/30' : 'bg-surface-800 text-slate-400 border-surface-600/40 hover:text-slate-200')}>
          <Filter className="w-4 h-4" />{tr("Filters")} {activeFilterCount > 0 && <span className="w-5 h-5 rounded-full bg-accent text-surface-950 text-[10px] font-bold flex items-center justify-center">{activeFilterCount}</span>}
        </button>
        <button disabled={exportDisabled || !data?.items.length} onClick={() => downloadCsv([['Tool','Type','Classification','Risk','Events','Last seen'], ...(data?.items.map(d=>[d.entity_name,d.entity_type,d.classification,d.risk_score_stale ? 'Needs recalculation' : d.risk_score,d.total_events_count,d.last_seen_at]) || [])], 'open-shadow-ai-visible-discoveries.csv')} className="flex items-center gap-2 px-3 py-2 text-sm bg-surface-800 text-slate-400 border border-surface-600/40 rounded-lg hover:text-slate-200 transition-colors disabled:opacity-50">
          <Download className="w-4 h-4" />{tr("Export page")} </button>
        {canEdit && (
          <button disabled={exportDisabled || !data?.total} onClick={() => { exportAll.reset(); setConfirmExport(true) }} aria-expanded={confirmExport} aria-controls="export-all"
            className="flex items-center gap-2 px-3 py-2 text-sm bg-surface-800 text-slate-400 border border-surface-600/40 rounded-lg hover:text-slate-200 transition-colors disabled:opacity-50">
            <Download className="w-4 h-4" />{tr("Export all")} </button>
        )}
      </div>

      {hasScope && (
        <div className="flex flex-wrap items-center gap-2">
          {appliedFields.map(({ key, label }) => {
            const value = key === 'search' ? filters[key]! : filterLabel(filters[key]!)
            return (
              <button key={key} type="button" onClick={() => setFilter(key, undefined)}
                aria-label={`${tr("Clear")} · ${tr(label)} · ${value}`}
                className="inline-flex max-w-full items-center gap-2 rounded-full border border-surface-600/50 bg-surface-800 px-3 py-1.5 text-xs hover:border-accent/50">
                <span className="text-slate-400">{tr(label)}</span>
                <span className="truncate" title={value}>{value}</span>
                <X className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              </button>
            )
          })}
          {excludeFalsePositives && (
            <button type="button" onClick={() => setFilter('include_false_positives', undefined)}
              aria-label={tr("False positives excluded") + ". " + tr("Include false positives")}
              className="inline-flex items-center gap-2 rounded-full border border-accent/30 bg-accent/10 px-3 py-1.5 text-xs text-accent">
              {tr("False positives excluded")}<X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
          <button type="button" onClick={clearScope} className="flex items-center gap-1 px-2 py-1.5 text-xs text-slate-300 hover:text-accent">
            <X className="w-3 h-3" aria-hidden="true" />{tr("Clear")}
          </button>
        </div>
      )}

      {confirmExport && (
        <section id="export-all" aria-labelledby="export-all-title" className="stat-card space-y-3">
          <h2 id="export-all-title" className="text-sm font-medium">{tr('Export all {count} matching discoveries', { count: formatNumber(data?.total ?? 0) })}</h2>
          <p className="text-xs text-slate-400 leading-relaxed">{textLabel(ANTI_HR_NOTICE)}{' '}{tr("The server records this export, with its filters, in the audit log.")}</p>
          <div className="flex gap-2">
            <button onClick={() => exportAll.mutate()} disabled={exportDisabled || !data?.total} className="primary-button">{exportAll.isPending ? tr("Exporting…") : tr("Confirm export")}</button>
            <button onClick={() => { exportAll.reset(); setConfirmExport(false) }} className="secondary-button">{tr("Cancel")}</button>
          </div>
          {exportAll.isError && <p role="alert" className="text-xs text-red-400">{tr("The export could not be completed. Check your role and try again.")}</p>}
        </section>
      )}

      <div id="discovery-filters" hidden={!showFilters}>
        {showFilters && (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5 bg-surface-800/50 border border-surface-600/20 rounded-lg p-4">
            {FILTER_FIELDS.map(({ key, label, all, options }) => {
              const value = filters[key] ?? ''
              return (
                <label key={key} className="grid min-w-0 gap-1 text-xs text-slate-400">
                  {tr(label)}
                  <select value={value} onChange={e => setFilter(key, e.target.value || undefined)}
                    className="min-w-0 w-full bg-surface-900 border border-surface-600/40 rounded-lg px-3 py-1.5 text-sm text-slate-200">
                    <option value="">{tr(all)}</option>
                    {value && !options.some(option => option === value) && <option value={value}>{filterLabel(value)}</option>}
                    {options.map(option => <option key={option} value={option}>{filterLabel(option)}</option>)}
                  </select>
                </label>
              )
            })}
          </div>
        )}
      </div>

      {/* Bulk actions */}
      {canEdit && selectedIds.size > 0 && (
        <div className="flex flex-wrap items-center gap-4 bg-accent/5 border border-accent/20 rounded-lg px-4 py-2.5">
          <span className="text-sm text-accent font-medium">{tr('{count} selected', { count: formatNumber(selectedIds.size) })}</span>
          <div className="flex flex-wrap gap-2">
            {(['sanctioned', 'tolerated', 'unsanctioned'] as const).map(cls => (
              <button disabled={actionsDisabled || bulkMutation.isPending} key={cls} onClick={() => bulkMutation.mutate({ ids: Array.from(selectedIds), classification: cls })}
                className="px-3 py-1 text-xs bg-surface-700 text-slate-300 rounded-sm hover:bg-surface-600 transition-colors capitalize">{enumLabel(cls)}</button>
            ))}
          </div>
          <button onClick={() => setSelectedIds(new Set())} className="ml-auto text-xs text-slate-500 hover:text-slate-300">{tr("Deselect")}</button>
        </div>
      )}

      {/* Table */}
      {bulkMutation.isError && <p role="alert" className="text-sm text-red-300">{bulkMutation.error instanceof BulkUpdateError ? tr('{failed} of {total} updates failed. Refresh the list before retrying.', { failed: formatNumber(bulkMutation.error.failed), total: formatNumber(bulkMutation.error.total) }) : bulkMutation.error.message}</p>}
      {isLoading && <TableSkeleton rows={10} columns={10} />}
      {isError && <ErrorAlert message={tr("Failed to load detections")} onRetry={refetch} />}

      {!isLoading && !isError && (
        <div className="bg-surface-800 border border-surface-600/30 rounded-xl overflow-hidden">
          <div className="@container overflow-x-auto">
            <table role="table" aria-label={tr("Discoveries")} aria-busy={isFetching} className="w-full text-sm @max-5xl:block">
              <thead role="rowgroup" className="@max-5xl:block">
                <tr role="row" className={clsx(
                  'border-b border-surface-600/30 text-left text-xs text-slate-400',
                  '@max-5xl:flex @max-5xl:flex-wrap @max-5xl:gap-1.5 @max-5xl:p-3',
                  '@5xl:uppercase @5xl:tracking-wider @5xl:[&>th]:p-3',
                )}>
                  <th role="columnheader" scope="col" className="@max-5xl:basis-full @5xl:w-10">
                    <label className="inline-flex items-center gap-2 font-medium @max-5xl:min-h-9">
                      <input aria-label={tr("Select visible discoveries")} disabled={actionsDisabled || !canEdit || bulkMutation.isPending || !visibleIds.size}
                        ref={input => { if (input) input.indeterminate = selectedIds.size > 0 && selectedIds.size < visibleIds.size }}
                        type="checkbox" checked={selectedIds.size === visibleIds.size && visibleIds.size > 0}
                        onChange={toggleSelectAll} className="rounded-sm bg-surface-900 border-surface-600 @max-5xl:size-5" />
                      <span aria-hidden="true" className="@5xl:hidden">{tr("Select visible discoveries")}</span>
                    </label>
                  </th>
                  {sortHeader("entity_name", tr("AI Tool"))}
                  <th role="columnheader" scope="col" className="font-medium @max-5xl:sr-only">{tr("Type")}</th>
                  <th role="columnheader" scope="col" className="font-medium @max-5xl:sr-only">{tr("Classification")}</th>
                  {sortHeader("confidence_score", tr("Confidence"))}
                  {sortHeader("risk_score", tr("Risk"))}
                  {sortHeader("impacted_users_count", tr("Users"))}
                  {sortHeader("last_seen_at", tr("Last Seen"))}
                  <th role="columnheader" scope="col" className="font-medium @max-5xl:sr-only">{tr("Status")}</th>
                  <th role="columnheader" scope="col" className="font-medium @max-5xl:sr-only">{tr("Sources")}</th>
                </tr>
              </thead>
              <tbody role="rowgroup" className="@max-5xl:block">
                {data && data.items.length === 0 && (
                  <tr role="row" className="@max-5xl:block"><td role="cell" colSpan={10} className="whitespace-normal @max-5xl:block">
                    <EmptyState icon={Search}
                      title={hasScope ? tr("No results match your filters") : tr("No AI tools discovered yet")}
                      description={hasScope ? tr("Try adjusting your filter criteria.") : tr("Review source coverage and ingestion to start collecting evidence.")} />
                  </td></tr>
                )}
                {data?.items.map((d) => (
                  <tr key={d.detection_id} role="row" className={clsx(
                    'data-row cursor-pointer group @max-5xl:[&>*]:min-w-0 @max-5xl:[&>*]:whitespace-normal @max-5xl:[&>*]:[overflow-wrap:anywhere]',
                    '@max-5xl:grid @max-5xl:grid-cols-[auto_minmax(0,1fr)_auto] @max-5xl:items-center @max-5xl:gap-2.5 @max-5xl:p-4',
                    '@5xl:[&>*]:p-3',
                  )} onClick={event => {
                    if (actionsDisabled || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || event.button !== 0) return
                    navigate(`/discoveries/${d.detection_id}`, { state: detailState })
                  }}>
                    <td role="cell" onClick={(e) => e.stopPropagation()}>
                      <label className="flex items-center justify-center @max-5xl:-mx-2 @max-5xl:size-9">
                        <input aria-label={tr("Select {name}", { name: d.entity_name })} disabled={actionsDisabled || !canEdit || bulkMutation.isPending} type="checkbox" checked={selectedIds.has(d.detection_id)} onChange={() => toggleSelect(d.detection_id)}
                          className="rounded-sm bg-surface-900 border-surface-600 @max-5xl:size-5" />
                      </label>
                    </td>
                    <th role="rowheader" scope="row" className="text-left font-normal @5xl:max-w-48 @5xl:[overflow-wrap:break-word]">
                      <Link to={`/discoveries/${d.detection_id}`} state={detailState} aria-disabled={actionsDisabled || undefined}
                        onClick={e => { e.stopPropagation(); if (actionsDisabled) e.preventDefault() }}
                        className="font-medium text-slate-100 group-hover:text-accent transition-colors @max-5xl:text-base @max-5xl:text-accent @max-5xl:underline @max-5xl:underline-offset-4">{d.entity_name}</Link>
                    </th>
                    <td role="cell" className="@max-5xl:max-w-32"><EntityTypeBadge entityType={d.entity_type} /></td>
                    <DiscoveryField label={tr("Classification")}>
                      <div className="flex flex-wrap gap-1 @max-5xl:justify-end"><ClassificationBadge classification={d.classification} /><ApprovalBadge status={d.governance_status} /></div>
                    </DiscoveryField>
                    <DiscoveryField label={tr("Confidence")}><ConfidenceBadge level={d.confidence_level} score={d.confidence_score} showScore /></DiscoveryField>
                    <DiscoveryField label={tr("Risk")}><RiskBadge stale={d.risk_score_stale} level={d.risk_level} score={d.risk_score} showScore /></DiscoveryField>
                    <DiscoveryField label={tr("Users")}><span className="font-mono text-xs">{formatNumber(d.impacted_users_count)}</span></DiscoveryField>
                    <DiscoveryField label={tr("Last Seen")}><span className="text-xs">{relativeTime(d.last_seen_at)}</span></DiscoveryField>
                    <DiscoveryField label={tr("Status")}><StatusBadge status={d.analyst_status} /></DiscoveryField>
                    <DiscoveryField label={tr("Sources")}><SourceIcons sources={d.source_types} /></DiscoveryField>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {data && data.total > 0 && (data.page - 1) * data.page_size < data.total && (
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-t border-surface-600/30">
              <div className="flex items-center gap-3">
                <span className="text-xs text-slate-500">
                  {tr('{first}–{last} of {total}', { first: formatNumber((data.page - 1) * data.page_size + 1), last: formatNumber(Math.min(data.page * data.page_size, data.total)), total: formatNumber(data.total) })}
                </span>
                <select aria-label={tr("Results per page")} value={filters.page_size} onChange={(e) => setFilter('page_size', e.target.value)}
                  className="bg-surface-900 border border-surface-600/40 rounded-sm px-2 py-1 text-xs text-slate-400">
                  {PAGE_SIZES.map(s => <option key={s} value={s}>{tr('{count}/page', { count: formatNumber(s) })}</option>)}
                </select>
              </div>
              <div className="flex gap-2">
                <button disabled={actionsDisabled || data.page <= 1} onClick={() => setFilter('page', String(data.page - 1))}
                  className="px-3 py-1 text-xs bg-surface-700 rounded-sm hover:bg-surface-600 disabled:opacity-30 transition-colors">{tr("Previous")}</button>
                <button disabled={actionsDisabled || data.page * data.page_size >= data.total} onClick={() => setFilter('page', String(data.page + 1))}
                  className="px-3 py-1 text-xs bg-surface-700 rounded-sm hover:bg-surface-600 disabled:opacity-30 transition-colors">{tr("Next")}</button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
