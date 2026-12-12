import { useI18n } from '@/i18n'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import DiscoveryTrend from '@/components/dashboard/DiscoveryTrend'
import Measurements from '@/components/dashboard/Measurements'
import { ArrowRight, ArrowUpRight, Search, ShieldAlert, Layers3, RefreshCw } from 'lucide-react'
import { getSummary, sourceHealthQueryOptions, getEvidence } from '@/api/dashboard'
import { DASHBOARD_DISCOVERIES_PATH, HIGH_RISK_LEVELS, listDetections, REVIEW_DISCOVERIES_PATH } from '@/api/detections'
import { useAuthStore } from '@/stores/auth'
import RiskBadge from '@/components/badges/RiskBadge'
import ClassificationBadge from '@/components/badges/ClassificationBadge'
import PilotCheckpoint from '@/components/dashboard/PilotCheckpoint'
import ErrorAlert from '@/components/ui/ErrorAlert'
import { CardsSkeleton } from '@/components/ui/LoadingSkeleton'

export default function Dashboard() {
  const { tr, textLabel, enumLabel, formatNumber } = useI18n()

  const cache = useQueryClient()
  const summary = useQuery({ queryKey: ['summary'], queryFn: ({ signal }) => getSummary(signal) })
  const mode = useAuthStore(state => state.mode)
  const session = useAuthStore(state => state.session)
  const sources = useQuery(sourceHealthQueryOptions(mode, session))
  const evidence = useQuery({ queryKey: ['evidence'], queryFn: ({ signal }) => getEvidence(signal) })
  const queue = useQuery({ queryKey: ['priority-detections'], queryFn: ({ signal }) => listDetections({ analyst_status: 'new', include_false_positives: false, page_size: 10, sort_by: 'risk_score', sort_order: 'desc' }, signal) })
  const stats = summary.data
  const ev = evidence.isError ? undefined : evidence.data
  const cards = stats ? [
    { label: 'Tools discovered', value: stats.total, detail: 'False positives excluded', icon: Search, to: DASHBOARD_DISCOVERIES_PATH, color: 'text-accent' },
    { label: 'Unsanctioned', value: stats.unsanctioned, detail: 'Organizational classification', icon: ShieldAlert, to: DASHBOARD_DISCOVERIES_PATH + '&classification=unsanctioned', color: 'text-rose-300' },
    { label: 'High & critical risk', value: stats.high_risk, detail: 'Last computed scores', icon: Layers3, to: DASHBOARD_DISCOVERIES_PATH + '&risk_level=' + HIGH_RISK_LEVELS, color: 'text-amber-300' },
  ] : []
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="eyebrow mb-2">{tr('Your AI landscape')}</p>
          <h1 className="page-heading">{tr('Evidence into oversight.')}</h1>
          <p className="page-description">{tr('Understand observed AI activity. Focus on what needs a decision.')}</p>
        </div>
        <div className="flex max-w-full gap-2">
          <button type="button" className="secondary-button" onClick={() => cache.invalidateQueries()} aria-label={tr('Refresh workspace')}>
            <RefreshCw size={14} aria-hidden="true"/><span className="hidden sm:inline">{tr('Refresh')}</span>
          </button>
          <Link to={REVIEW_DISCOVERIES_PATH} className="primary-button">{tr('Review discoveries')} <ArrowRight size={15} aria-hidden="true"/></Link>
        </div>
      </div>

      {summary.isError ? <ErrorAlert message={tr('Overview counts are unavailable.')} onRetry={summary.refetch}/> :
        !stats ? <CardsSkeleton count={3}/> :
        <div className="grid gap-3 sm:grid-cols-3 md:gap-4">
          {cards.map(card => (
            <Link to={card.to} key={card.label}
              className="stat-card group flex min-w-0 items-center justify-between gap-3 transition-colors hover:border-accent/50">
              <div className="min-w-0">
                <p className="flex items-center gap-2 text-sm text-slate-200">
                  <card.icon size={16} className={`shrink-0 ${card.color}`} aria-hidden="true"/>
                  {textLabel(card.label)}
                </p>
                <p className="mt-1 text-[11px] leading-relaxed text-slate-400">{textLabel(card.detail)}</p>
              </div>
              <p className="flex min-w-0 items-center gap-1 text-3xl font-medium tracking-tight tabular-nums">
                <span className="[overflow-wrap:anywhere]">{formatNumber(card.value)}</span>
                <ArrowUpRight size={14} aria-hidden="true" className="hidden shrink-0 text-slate-400 group-hover:text-accent xl:block"/>
              </p>
            </Link>
          ))}
        </div>}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.65fr)_minmax(340px,1fr)]">
        <DiscoveryTrend/>
        <Measurements evidence={evidence}/>
      </div>
      <PilotCheckpoint evidence={evidence} sources={sources} summary={summary}/>

      <section className="stat-card overflow-hidden p-0!">
        <div className="flex flex-wrap items-center justify-between gap-4 p-5">
          <div className="flex items-center gap-3">
            <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-amber-500/10">
              <ShieldAlert className="text-amber-300" size={16} aria-hidden="true"/>
            </span>
            <div>
              <h2 className="text-sm font-medium">{tr('Your review queue')}</h2>
              <p className="mt-1 text-xs text-slate-400">{tr('Last computed risk · new findings')}</p>
            </div>
          </div>
          <Link to={REVIEW_DISCOVERIES_PATH} className="flex items-center gap-2 text-xs text-accent">
            {tr('View all')} <ArrowRight size={13} aria-hidden="true"/>
          </Link>
        </div>
        {queue.isError ? <ErrorAlert message={tr('Review queue unavailable')} onRetry={queue.refetch}/> :
          queue.isPending ? <p className="p-5 text-sm text-slate-400">{tr('Loading review queue…')}</p> :
          !queue.data.items.length ? <p className="px-5 pb-7 text-sm text-slate-400">{tr('No new findings to review. Coverage depends on connected sources.')}</p> :
          <div className="relative overflow-x-auto">
            <table className="w-full text-sm" aria-label={tr('Your review queue')}>
              <thead className="bg-surface-950/40 text-left text-[11px] uppercase tracking-wide text-slate-400">
                <tr>
                  <th scope="col" className="px-5 py-3 font-medium">{tr('AI tool / service')}</th>
                  <th scope="col" className="px-5 py-3 font-medium">{tr('Risk')}</th>
                  <th scope="col" className="px-5 py-3 font-medium">{tr('Evidence source')}</th>
                  <th scope="col" className="px-5 py-3 font-medium">{tr('Classification')}</th>
                  <th scope="col" className="px-5 py-3 text-right font-medium">{tr('Events')}</th>
                  <th scope="col" className="px-5 py-3"><span className="sr-only">{tr('Review')}</span></th>
                </tr>
              </thead>
              <tbody>
                {queue.data.items.slice(0, 5).map(d => (
                  <tr key={d.detection_id} className="data-row">
                    <td className="px-5 py-4">
                      <Link to={`/discoveries/${d.detection_id}`} className="font-medium hover:text-accent">{d.entity_name}</Link>
                      <span className="mt-1 block text-[11px] text-slate-400">{enumLabel(d.entity_type)}</span>
                    </td>
                    <td className="px-5 py-4"><RiskBadge stale={d.risk_score_stale} level={d.risk_level} score={d.risk_score} showScore/></td>
                    <td className="px-5 py-4 text-xs text-slate-400">{d.source_types.map(enumLabel).join(' + ')}</td>
                    <td className="px-5 py-4"><ClassificationBadge classification={d.classification}/></td>
                    <td className="px-5 py-4 text-right font-mono text-xs text-slate-400">{formatNumber(d.total_events_count)}</td>
                    <td className="px-5 py-4">
                      <Link to={`/discoveries/${d.detection_id}`} aria-label={tr('Review {name}', { name: d.entity_name })} className="text-slate-400 hover:text-accent">
                        <ArrowUpRight size={16} aria-hidden="true"/>
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>}
      </section>

      {ev && ev.measurement.model_known_events > 0 && ev.models.length > 0 && (
        <section className="stat-card">
          <h2 className="text-sm font-medium">{tr('Source-reported models')}</h2>
          <p className="mt-1 mb-4 text-xs text-slate-400">{tr('Up to 100 groups, ranked by event count. Sources report these model names without independent verification.')}</p>
          <div className="relative overflow-x-auto">
            <table className="w-full text-xs" aria-label={tr('Source-reported models')}>
              <thead className="text-left text-slate-400">
                <tr>
                  <th scope="col" className="py-2 pr-5">{tr('Provider')}</th>
                  <th scope="col" className="py-2 pr-5">{tr('Reported model')}</th>
                  <th scope="col" className="py-2 pr-5">{tr('Provenance')}</th>
                  <th scope="col" className="py-2 text-right">{tr('Events')}</th>
                </tr>
              </thead>
              <tbody>
                {ev.models.map(model => (
                  <tr key={JSON.stringify([model.provider, model.model, model.model_provenance])} className="data-row">
                    <td className="py-3 pr-5">{model.provider || tr('Unknown')}</td>
                    <td className="py-3 pr-5 font-mono text-accent">{model.model}</td>
                    <td className="py-3 pr-5 text-slate-400">{enumLabel(model.model_provenance)}</td>
                    <td className="py-3 text-right font-mono">{formatNumber(model.events)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
      <p className="text-xs leading-relaxed text-slate-400">{tr('Detection totals cover retained records. Evidence and measurement metrics cover the last 30 days. Scores prioritize review; they do not establish data disclosure.')}</p>
    </div>
  )
}
