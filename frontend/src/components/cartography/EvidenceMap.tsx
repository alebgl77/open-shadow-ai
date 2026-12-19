import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { isAxiosError } from 'axios'
import { ArrowRight, ChevronLeft, ChevronRight, RefreshCw, Search, X } from 'lucide-react'
import { EVIDENCE_KINDS, EVIDENCE_SOURCES, evidenceKey, getEvidenceEvents, getEvidenceRelations, type EvidenceQuery, type EvidenceRelation, type EvidenceRelations } from '@/api/evidence'
import { loadCatalog } from './data'
import { useAuthStore } from '@/stores/auth'
import { useI18n } from '@/i18n'
import ErrorAlert from '@/components/ui/ErrorAlert'
import type { MessageKey } from '@/i18n/messages'
import './evidence.css'
import { formatTokenCount } from './tokenCount'

const PAGE_SIZE = 12
const kindLabels: Record<string, MessageKey> = { inventory: 'Presence evidence', observation: 'Observed signal', usage: 'Reported usage' }
type Scope = readonly [string, number, string]
type Selected = { row: EvidenceRelation; snapshot: EvidenceRelations; trigger: HTMLButtonElement }

export default function EvidenceMap({ scope }: { scope: Scope }) {
  const { tr, enumLabel, formatNumber, formatDate } = useI18n()
  const cache = useQueryClient()
  const [filters, setFilters] = useState<EvidenceQuery>({ hours: 24 })
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<Selected | null>(null)
  const [live, setLive] = useState(true)
  const [visible, setVisible] = useState(() => document.visibilityState !== 'hidden')
  const mounted = useRef(true)
  const denied = useRef(false)
  const prefix = useMemo(() => ['evidence-map', ...scope], [scope[0], scope[1], scope[2]])
  const guard = useCallback(async <T,>(read: () => Promise<T>) => {
    try {
      const value = await read()
      const auth = useAuthStore.getState()
      if (!mounted.current || denied.current || !auth.isAuthenticated || auth.mode !== scope[0] || auth.session !== scope[1] || auth.user?.role !== scope[2] || auth.cartographyDeniedSession === scope[1]) throw new DOMException('Aborted', 'AbortError')
      return value
    } catch (error) {
      if (mounted.current && isAxiosError(error) && [401, 403].includes(error.response?.status || 0)) {
        denied.current = true
        useAuthStore.getState().denyCartography(scope[1])
      }
      throw error
    }
  }, [scope[0], scope[1], scope[2]])
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false; void cache.cancelQueries({ queryKey: prefix }); cache.removeQueries({ queryKey: prefix }) }
  }, [cache, prefix])
  useEffect(() => {
    const visibility = () => setVisible(document.visibilityState !== 'hidden')
    document.addEventListener('visibilitychange', visibility)
    return () => document.removeEventListener('visibilitychange', visibility)
  }, [])
  const query = useQuery({ queryKey: [...prefix, 'relations', filters], queryFn: ({ signal }) => guard(() => getEvidenceRelations(filters, signal)), retry: false, staleTime: live ? 0 : Infinity, refetchInterval: live && visible ? 30000 : false, refetchIntervalInBackground: false, refetchOnWindowFocus: false, refetchOnReconnect: false })
  const catalog = useQuery({ queryKey: [...prefix, 'catalog'], queryFn: ({ signal }) => guard(() => loadCatalog(signal)), retry: false })
  const names = new Map(catalog.isSuccess ? catalog.data.items.map(item => [item.catalog_item_id, item.canonical_name]) : [])
  const data = query.isError ? undefined : query.data
  const rows = data?.items || []
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE))
  const currentPage = Math.min(page, pages)
  const currentRows = rows.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE)
  // Cache handoff keeps the selected event-time window, even if its payload identity changes.
  const active = selected && selected.snapshot.hours === data?.hours && selected.snapshot.window_end === data.window_end && !query.isError ? selected : null
  const change = (next: EvidenceQuery) => { setSelected(null); setPage(1); setFilters({ ...next, end: live ? undefined : next.end }) }
  const pin = (snapshot: EvidenceRelations) => {
    const next = { ...filters, hours: snapshot.hours, end: snapshot.window_end }
    void cache.cancelQueries({ queryKey: [...prefix, 'relations', filters], exact: true })
    cache.setQueryData([...prefix, 'relations', next], snapshot)
    setLive(false)
    setFilters(next)
  }
  const toggleLive = () => {
    if (live) { if (data) pin(data) }
    else { setSelected(null); setLive(true); setFilters({ ...filters, end: undefined }) }
  }
  const close = () => {
    const trigger = active?.trigger
    setSelected(null)
    if (trigger?.isConnected && !denied.current) trigger.focus()
  }
  return <section className="cartography space-y-5" aria-label={tr('All-source evidence map')}>
    <header className="flex flex-wrap justify-between items-start gap-4">
      <div><p className="eyebrow mb-2">{tr('Evidence topology')}</p><h1 className="page-heading">{tr('AI cartography')}</h1><p className="page-description">{tr('Connect collection sources, observed services and reported models. Inspect the evidence behind every relationship.')}</p></div>
      <div className="flex flex-wrap gap-2"><button className="secondary-button" aria-pressed={live} disabled={live && !data} onClick={toggleLive}>{tr(live ? 'Pause live updates' : 'Resume live updates')}</button><button className="secondary-button" disabled={query.isFetching} onClick={() => { setSelected(null); void query.refetch(); void catalog.refetch() }}><RefreshCw size={15}/>{tr('Refresh evidence')}</button></div>
    </header>
    {scope[0] === 'demo' && <p className="cart-note" role="status">{tr('Synthetic evidence across nine source types. No enterprise data is connected.')}</p>}
    <div className="cart-toolbar">
      <label>{tr('Observation window')}<select className="field" value={filters.hours} onChange={event => change({ ...filters, hours: Number(event.target.value) })}>{[24, 168].map(value => <option key={value} value={value}>{tr('Last {hours} hours', { hours: formatNumber(value) })}</option>)}</select></label>
      <label>{tr('Collection source')}<select className="field" value={filters.source_type || ''} onChange={event => change({ ...filters, source_type: event.target.value as EvidenceQuery['source_type'] || undefined })}><option value="">{tr('All source types')}</option>{EVIDENCE_SOURCES.map(value => <option key={value} value={value}>{enumLabel(value)}</option>)}</select></label>
      <label>{tr('Evidence level')}<select className="field" value={filters.evidence_type || ''} onChange={event => change({ ...filters, evidence_type: event.target.value as EvidenceQuery['evidence_type'] || undefined })}><option value="">{tr('All evidence levels')}</option>{EVIDENCE_KINDS.map(value => <option key={value} value={value}>{tr(kindLabels[value])}</option>)}</select></label>
      <form className="cart-search" onSubmit={event => { event.preventDefault(); change({ ...filters, search: search.trim() || undefined }) }}><label>{tr('Search sources, services and models')}<span><Search size={15}/><input className="field" type="search" maxLength={128} value={search} onChange={event => setSearch(event.target.value)}/></span></label><button className="secondary-button mt-2" type="submit">{tr('Search retained evidence')}</button></form>
    </div>
    {query.isError ? <div role="alert"><ErrorAlert message={tr('Cross-source evidence is unavailable. Retry after checking source and store health.')} onRetry={() => query.refetch()}/></div> : query.isPending ? <p role="status">{tr('Loading cartography…')}</p> : data && <>
      <p className="cart-note" role="status">{tr(live ? 'Live updates every 30 seconds' : 'Live updates paused')}{' · '}{tr('Checked through (UTC)')} <time dateTime={data.window_end}>{formatDate(data.window_end, { dateStyle: 'medium', timeStyle: 'medium', timeZone: 'UTC' })}</time></p>
      <p className="text-xs text-slate-400">{tr('Event-time window (UTC)')} <time dateTime={data.window_start}>{formatDate(data.window_start, { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' })}</time> → <time dateTime={data.window_end}>{formatDate(data.window_end, { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' })}</time></p>
      <div className="cart-summary" aria-label={tr('Cartography coverage')}><span><strong>{formatNumber(data.total_events)}</strong>{tr('Retained events in selected window')}</span><span><strong>{formatNumber(data.represented_relations)} / {formatNumber(data.total_relations)}</strong>{tr('Loaded / full relationships')}</span><span><strong>{formatNumber(data.represented_events)} / {formatNumber(data.total_events)}</strong>{tr('Represented / full events')}</span></div>
      <p className="cart-note">{tr('Presence, observations and reported usage are different evidence levels. Event counts are not verified AI request counts.')}</p>
      <ul className="evidence-sources" aria-label={tr('Full-window evidence breakdown')}>{data.by_source.map(row => <li key={`${row.source_type}:${row.evidence_type}`}><span>{enumLabel(row.source_type)}</span><span>{tr(kindLabels[row.evidence_type])}</span><strong>{formatNumber(row.events)}</strong></li>)}</ul>
      {data.truncated && <p className="cart-note cart-limit" role="status">{tr('The server returned a bounded sample. Narrow the source, evidence level or stored-label search to reach omitted relationships.')}</p>}
      {catalog.isError && <p className="cart-note" role="status">{tr('Catalog labels are unavailable. Stored catalog identifiers remain visible.')}</p>}
      {!rows.length ? <div className="cart-empty"><h2>{tr('No relationships in this selection')}</h2><p>{tr('An empty result does not establish the absence of network activity or AI use.')}</p></div> : <>
        <ol className="evidence-topology" aria-label={tr('Source to service to model relationships')}>
          {currentRows.map(row => <li key={evidenceKey(row)} className="stat-card evidence-relation" data-evidence={row.evidence_type}>
            <div className="flex flex-wrap justify-between gap-2 text-xs mb-4"><span className="badge">{tr(kindLabels[row.evidence_type])}</span><span>{tr('{count} retained events', { count: formatNumber(row.observations) })}</span></div>
            <div className="evidence-lanes">
              <div><p className="eyebrow">{tr('Collection scope')}</p><strong>{enumLabel(row.source_type)}</strong><span>{row.site_id || tr('Not reported')}</span><code>{row.collector_id || tr('Not reported')}</code>{row.service_name && <span>{tr('Reported application')} · {row.service_name}</span>}</div>
              <ArrowRight className="evidence-arrow" size={18} aria-hidden="true"/>
              <div><p className="eyebrow">{tr('Stored service association')}</p><strong>{row.catalog_match_id ? names.get(row.catalog_match_id) || row.catalog_match_id : tr('Unattributed service')}</strong>{row.catalog_match_id && <code>{row.catalog_match_id}</code>}<span>{tr('Declared provider')} · {row.provider || tr('Not reported')}</span></div>
              <ArrowRight className="evidence-arrow" size={18} aria-hidden="true"/>
              <div><p className="eyebrow">{tr('Reported model')}</p><strong>{row.model || tr('Not reported')}</strong><span>{tr('Provenance')} · {enumLabel(row.model_provenance)}</span></div>
            </div>
            <div className="evidence-footer"><span>{tr('Last event')} · {formatDate(row.last_seen)}</span><button className="secondary-button" onClick={event => { pin(data); setSelected({ row, snapshot: data, trigger: event.currentTarget }) }}>{tr('Inspect relationship')}</button></div>
          </li>)}
        </ol>
        <nav className="flex items-center justify-between gap-3" aria-label={tr('Relationship pages')}><button className="secondary-button" disabled={currentPage === 1} onClick={() => { setPage(currentPage - 1); setSelected(null) }}><ChevronLeft size={14}/>{tr('Previous')}</button><span className="text-xs">{tr('Page {page} of {pages}', { page: formatNumber(currentPage), pages: formatNumber(pages) })}</span><button className="secondary-button" disabled={currentPage === pages} onClick={() => { setPage(currentPage + 1); setSelected(null) }}>{tr('Next')}<ChevronRight size={14}/></button></nav>
      </>}
      {active && <EvidenceDetail key={`${evidenceKey(active.row)}:${active.snapshot.hours}:${active.snapshot.window_end}`} selected={active} prefix={prefix} guard={guard} close={close}/>}
    </>}
    <details className="cart-disclosure"><summary>{tr('Coverage and interpretation')}</summary><div><p>{tr('Collection scopes and reported application labels do not identify people or physical devices. No identity joins are inferred.')}</p><p>{tr('Models and measurements are declared by their sources. Missing values remain unknown; token and cost totals apply only to provenance-backed usage evidence.')}</p><p>{tr('Inventory rows here are events received in the selected window. The separate installation inventory keeps its own retention scope.')}</p><p>{tr('Server filters and literal search run before the 500-relationship limit. Search covers stored collector, site, application, catalog ID, provider and model labels. Each page shows up to 12 loaded relationships. Refresh replaces the snapshot and closes old evidence.')}</p></div></details>
  </section>
}

function EvidenceDetail({ selected, prefix, guard, close }: { selected: Selected; prefix: readonly unknown[]; guard: <T>(read: () => Promise<T>) => Promise<T>; close: () => void }) {
  const { tr, enumLabel, formatNumber, formatDate, locale } = useI18n()
  const [page, setPage] = useState(1)
  const panel = useRef<HTMLElement>(null)
  const events = useQuery({ queryKey: [...prefix, 'events', evidenceKey(selected.row), selected.snapshot.hours, selected.snapshot.window_end, page], queryFn: ({ signal }) => guard(() => getEvidenceEvents(selected.row, selected.snapshot, page, signal)), retry: false })
  useEffect(() => { panel.current?.focus() }, [])
  useEffect(() => { const escape = (event: KeyboardEvent) => { if (event.key === 'Escape') { event.preventDefault(); close() } }; window.addEventListener('keydown', escape); return () => window.removeEventListener('keydown', escape) }, [close])
  const value = (n: number | null, currency = false) => n === null ? tr('Not reported') : formatNumber(n, currency ? { style: 'currency', currency: 'USD', maximumFractionDigits: 6 } : undefined)
  const tokens = (n: EvidenceRelation['input_tokens']) => formatTokenCount(n, locale, tr('Not reported'))
  return <aside ref={panel} tabIndex={-1} aria-label={tr('Cross-source evidence detail')} className="stat-card evidence-detail">
    <div className="flex justify-between gap-3 mb-4"><div><h2 className="font-medium">{tr('Cross-source evidence detail')}</h2><p className="text-xs text-slate-400 mt-1">{tr(kindLabels[selected.row.evidence_type])} · {enumLabel(selected.row.source_type)}</p></div><button className="icon-button" onClick={close} aria-label={tr('Close evidence detail')}><X size={18}/></button></div>
    <dl className="evidence-measurements"><div><dt>{tr('Input tokens')}</dt><dd>{tokens(selected.row.input_tokens)}</dd><dd className="text-xs text-slate-400">{tr('{reported} of {total} events', { reported: formatNumber(selected.row.input_tokens_reported_events), total: formatNumber(selected.row.observations) })}</dd></div><div><dt>{tr('Output tokens')}</dt><dd>{tokens(selected.row.output_tokens)}</dd><dd className="text-xs text-slate-400">{tr('{reported} of {total} events', { reported: formatNumber(selected.row.output_tokens_reported_events), total: formatNumber(selected.row.observations) })}</dd></div><div><dt>{tr('Reported cost')}</dt><dd>{value(selected.row.cost_usd, true)}</dd><dd className="text-xs text-slate-400">{tr('{reported} of {total} events', { reported: formatNumber(selected.row.cost_reported_events), total: formatNumber(selected.row.observations) })}</dd></div></dl>
    <p className="cart-note">{tr('Measurements supplied on {tokens} events; cost supplied on {cost} events.', { tokens: formatNumber(selected.row.tokens_reported_events), cost: formatNumber(selected.row.cost_reported_events) })}</p>
    <p className="cart-note">{tr('Measurement provenance')} · {enumLabel(selected.row.measurement_provenance)}</p>
    {events.isError ? <div role="alert"><ErrorAlert message={tr('The evidence page is unavailable. Its snapshot may have expired. Refresh the map to begin again.')} onRetry={() => events.refetch()}/></div> : events.isPending ? <p role="status">{tr('Loading evidence…')}</p> : <>
      <p className="text-xs mb-3">{tr('{count} retained events', { count: formatNumber(events.data.total) })}</p>
      <ol className="evidence-events">{events.data.items.map(event => <li key={event.event_id}><details><summary><code>{event.event_id}</code><time dateTime={event.timestamp}>{formatDate(event.timestamp)}</time></summary><dl><div><dt>{tr('Collector')}</dt><dd>{event.collector_id || tr('Not reported')}</dd></div><div><dt>{tr('Reported application')}</dt><dd>{event.service_name || tr('Not reported')}</dd></div><div><dt>{tr('Reported model')}</dt><dd>{event.model || tr('Not reported')} · {enumLabel(event.model_provenance)}</dd></div><div><dt>{tr('Input tokens')} / {tr('Output tokens')}</dt><dd>{tokens(event.input_tokens)} / {tokens(event.output_tokens)}</dd></div><div><dt>{tr('Reported cost')}</dt><dd>{value(event.cost_usd, true)}</dd></div><div><dt>{tr('Observed hostname')}</dt><dd>{event.domain || tr('Not reported')}</dd></div><div><dt>{tr('Parser version')}</dt><dd>{event.parser_version || tr('Not reported')}</dd></div><div><dt>{tr('Stored match field')}</dt><dd>{event.match_field || tr('Not reported')}</dd></div><div><dt>{tr('Stored association score')}</dt><dd>{event.match_confidence === null ? tr('Not reported') : formatNumber(event.match_confidence)}</dd></div></dl></details></li>)}</ol>
      <nav className="flex justify-between gap-3 mt-4" aria-label={tr('Evidence pages')}><button className="secondary-button" disabled={page === 1} onClick={() => setPage(page - 1)}>{tr('Previous')}</button><span className="text-xs">{formatNumber(page)}</span><button className="secondary-button" disabled={page * events.data.page_size >= events.data.total} onClick={() => setPage(page + 1)}>{tr('Next')}</button></nav>
    </>}
  </aside>
}
