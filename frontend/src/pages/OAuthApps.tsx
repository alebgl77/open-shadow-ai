import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Key, ShieldAlert } from 'lucide-react'
import { useI18n } from '@/i18n'
import { listDetections, type Detection } from '@/api/detections'
import RiskBadge from '@/components/badges/RiskBadge'
import ClassificationBadge from '@/components/badges/ClassificationBadge'
import StatusBadge from '@/components/badges/StatusBadge'
import EmptyState from '@/components/ui/EmptyState'
import ErrorAlert from '@/components/ui/ErrorAlert'
import { TableSkeleton } from '@/components/ui/LoadingSkeleton'
import ResponsiveTable, { ResponsiveRow } from '@/components/ui/ResponsiveTable'

const columns = ['App Name', 'Scopes', 'Users', 'Classification', 'Risk', 'Status', 'First Seen'] as const

// A high risk score can have other causes. Only attribute it to scopes when the scorer did.
function needsScopeReview(item: Detection) {
  const factors = item.evidence_bundle?.risk_factors
  return !item.risk_score_stale && (item.risk_level === 'critical' || item.risk_level === 'high')
    && Array.isArray(factors) && factors.some(factor => factor?.factor === 'oauth_sensitive_scopes')
}

function Scopes({ values }: { values: unknown }) {
  const { tr, formatNumber } = useI18n()
  const scopes = Array.isArray(values) ? values.filter((s): s is string => typeof s === 'string' && !!s.trim()) : []
  if (!scopes.length) return <span className="text-slate-400">{tr('Not reported')}</span>
  const tags = scopes.map((scope, index) => (
    <code key={index} className="rounded-sm bg-surface-700 px-1.5 py-0.5">{scope}</code>
  ))
  return (
    <div className="flex flex-wrap gap-1">
      {tags.slice(0, 4)}
      {scopes.length > 4 && (
        <details>
          <summary className="cursor-pointer text-accent">+{formatNumber(scopes.length - 4)} <span className="sr-only">{tr('Scopes')}</span></summary>
          <div className="mt-1 flex flex-wrap gap-1">{tags.slice(4)}</div>
        </details>
      )}
    </div>
  )
}

function OAuthRow({ item }: { item: Detection }) {
  const { tr, formatNumber, relativeTime } = useI18n()
  return (
    <ResponsiveRow>
      <th role="rowheader" scope="row" className="text-left font-medium md:max-w-52">
        <Link className="inline-flex min-h-9 items-center text-sm text-accent underline underline-offset-4"
          to={`/discoveries/${item.detection_id}`}>{item.entity_name}</Link>
      </th>
      <td role="cell" className="md:max-w-64">
        <span aria-hidden="true" className="mb-1 block md:hidden">{tr('Scopes')}</span>
        <Scopes values={item.evidence_bundle?._oauth_scopes} />
      </td>
      <td role="cell" className="tabular-nums"><span aria-hidden="true" className="md:hidden">{tr('Users')} · </span>{formatNumber(item.impacted_users_count)}</td>
      <td role="cell"><span aria-hidden="true" className="md:hidden">{tr('Classification')} · </span><ClassificationBadge classification={item.classification} /></td>
      <td role="cell"><span aria-hidden="true" className="md:hidden">{tr('Risk')} · </span><RiskBadge stale={item.risk_score_stale} level={item.risk_level} score={item.risk_score} showScore /></td>
      <td role="cell"><span aria-hidden="true" className="md:hidden">{tr('Status')} · </span><StatusBadge status={item.analyst_status} /></td>
      <td role="cell" className="text-slate-400">
        <span aria-hidden="true" className="md:hidden">{tr('First Seen')} · </span>
        <time dateTime={item.first_seen_at}>{relativeTime(item.first_seen_at)}</time>
      </td>
    </ResponsiveRow>
  )
}

export default function OAuthApps() {
  const { tr, formatNumber } = useI18n()
  const query = useQuery({
    queryKey: ['detections', 'oauth'],
    queryFn: ({ signal }) => listDetections({ entity_type: 'oauth_app', page_size: 100, sort_by: 'risk_score', sort_order: 'desc' }, signal),
  })
  const results = query.isSuccess && !query.isRefetching ? query.data : undefined
  const reviewCount = results?.items.filter(needsScopeReview).length ?? 0

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 id="oauth-title" className="page-heading flex items-center gap-3">
          <Key aria-hidden="true" className="size-6 shrink-0 text-accent" />{tr('OAuth AI Apps')}
        </h1>
        <span role="status" className="text-sm text-slate-400">
          {results ? tr(results.total === 1 ? '{count} app discovered' : '{count} apps discovered', { count: formatNumber(results.total) })
            : query.isRefetching ? tr('Updating results…') : query.isPending && tr('Loading results…')}
        </span>
      </div>
      <p className="page-description">
        {tr('Showing up to 100 applications.')} <Link to="/discoveries?entity_type=oauth_app" className="text-accent">{tr('Open the complete paginated list')}</Link>
        {tr('. Permissions indicate a grant, not confirmed access.')}
      </p>
      {reviewCount > 0 && (
        <div className="flex items-center gap-2 rounded-lg border border-red-500/20 bg-red-500/10 px-4 py-2.5 text-sm text-red-300">
          <ShieldAlert aria-hidden="true" className="size-4 shrink-0" />
          {tr(reviewCount === 1
            ? '{count} OAuth app with sensitive scopes requires review'
            : '{count} OAuth apps with sensitive scopes require review', { count: formatNumber(reviewCount) })}
        </div>
      )}
      {query.isError && !query.isRefetching ? <div role="alert"><ErrorAlert onRetry={() => query.refetch()} /></div>
        : !results ? <TableSkeleton rows={8} columns={columns.length} />
        : results.items.length === 0 ? (
          <EmptyState icon={Key} title={tr('No OAuth AI apps discovered')}
            description={tr('Connect Microsoft 365 or Google Workspace sources to discover OAuth-connected AI applications.')} />
        ) : (
          <ResponsiveTable labelledBy="oauth-title" columns={columns}>
            {results.items.map(item => <OAuthRow key={item.detection_id} item={item} />)}
          </ResponsiveTable>
        )}
    </div>
  )
}
