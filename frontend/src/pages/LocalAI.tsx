import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Cpu } from 'lucide-react'
import { useI18n } from '@/i18n'
import { listDetections, type Detection } from '@/api/detections'
import RiskBadge from '@/components/badges/RiskBadge'
import ClassificationBadge from '@/components/badges/ClassificationBadge'
import StatusBadge from '@/components/badges/StatusBadge'
import EntityTypeBadge from '@/components/badges/EntityTypeBadge'
import EmptyState from '@/components/ui/EmptyState'
import ErrorAlert from '@/components/ui/ErrorAlert'
import { TableSkeleton } from '@/components/ui/LoadingSkeleton'
import ResponsiveTable, { ResponsiveRow } from '@/components/ui/ResponsiveTable'

const columns = ['Tool', 'Type', 'Devices', 'Users', 'Port', 'Classification', 'Risk', 'Status'] as const

function useLocalDetections(entity_type: 'local_runtime' | 'local_container') {
  return useQuery({
    queryKey: ['detections', entity_type],
    queryFn: ({ signal }) => listDetections({ entity_type, page_size: 100, sort_by: 'risk_score', sort_order: 'desc' }, signal),
  })
}

// Numeric process names and container tags are not port observations.
function observedPorts(endpoint: unknown) {
  if (!endpoint || typeof endpoint !== 'object' || !('sample_observations' in endpoint)) return []
  const samples = endpoint.sample_observations
  if (!Array.isArray(samples)) return []
  const ports = new Set<number>()
  for (const sample of samples) {
    if (sample?.field !== 'local_port' || typeof sample.value !== 'string' || !/^\d{1,5}$/.test(sample.value)) continue
    const port = Number(sample.value)
    if (port > 0 && port <= 65535) ports.add(port)
  }
  return [...ports]
}

function LocalRow({ item }: { item: Detection }) {
  const { tr, formatNumber } = useI18n()
  const ports = observedPorts(item.evidence_bundle?.endpoint)
  return (
    <ResponsiveRow>
      <th role="rowheader" scope="row" className="text-left font-medium md:max-w-52">
        <Link className="inline-flex min-h-9 items-center text-sm text-accent underline underline-offset-4"
          to={`/discoveries/${item.detection_id}`}>{item.entity_name}</Link>
      </th>
      <td role="cell"><span aria-hidden="true" className="md:hidden">{tr('Type')} · </span><EntityTypeBadge entityType={item.entity_type} /></td>
      <td role="cell" className="tabular-nums"><span aria-hidden="true" className="md:hidden">{tr('Devices')} · </span>{formatNumber(item.impacted_devices_count)}</td>
      <td role="cell" className="tabular-nums"><span aria-hidden="true" className="md:hidden">{tr('Users')} · </span>{formatNumber(item.impacted_users_count)}</td>
      <td role="cell">
        <span aria-hidden="true" className="md:hidden">{tr('Port')} · </span>
        {ports.length ? <code>{ports.join(', ')}</code> : <span className="text-slate-400">{tr('Not reported')}</span>}
      </td>
      <td role="cell"><span aria-hidden="true" className="md:hidden">{tr('Classification')} · </span><ClassificationBadge classification={item.classification} /></td>
      <td role="cell"><span aria-hidden="true" className="md:hidden">{tr('Risk')} · </span><RiskBadge stale={item.risk_score_stale} level={item.risk_level} /></td>
      <td role="cell"><span aria-hidden="true" className="md:hidden">{tr('Status')} · </span><StatusBadge status={item.analyst_status} /></td>
    </ResponsiveRow>
  )
}

export default function LocalAI() {
  const { tr, formatNumber } = useI18n()
  const runtimes = useLocalDetections('local_runtime')
  const containers = useLocalDetections('local_container')
  const failed = runtimes.isError || containers.isError
  const updating = runtimes.isRefetching || containers.isRefetching
  const results = runtimes.isSuccess && containers.isSuccess && !updating ? {
    total: runtimes.data.total + containers.data.total,
    items: [...runtimes.data.items, ...containers.data.items].sort((a, b) => b.risk_score - a.risk_score),
  } : undefined

  function retry() {
    if (runtimes.isError) void runtimes.refetch()
    if (containers.isError) void containers.refetch()
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 id="local-ai-title" className="page-heading flex items-center gap-3">
          <Cpu aria-hidden="true" className="size-6 shrink-0 text-accent" />{tr('Local AI Runtimes')}
        </h1>
        <span role="status" className="text-sm text-slate-400">
          {results ? tr(results.total === 1 ? '{count} tool' : '{count} tools', { count: formatNumber(results.total) })
            : updating ? tr('Updating results…') : !failed && tr('Loading results…')}
        </span>
      </div>
      <p className="page-description">
        {tr('Showing up to 100 runtimes and 100 containers.')} <Link to="/discoveries" className="text-accent">{tr('Open Discoveries')}</Link>{' '}
        {tr('to filter and page through all records. Unmanaged devices are outside endpoint coverage.')}
      </p>
      {failed && !updating ? <div role="alert"><ErrorAlert onRetry={retry} /></div>
        : !results ? <TableSkeleton rows={6} columns={columns.length} />
        : results.items.length === 0 ? (
          <EmptyState icon={Cpu} title={tr('No local AI runtimes detected')}
            description={tr('Deploy the endpoint agent on devices to discover Ollama, LM Studio, vLLM, and other local AI runtimes.')} />
        ) : (
          <ResponsiveTable labelledBy="local-ai-title" columns={columns}>
            {results.items.map(item => <LocalRow key={item.detection_id} item={item} />)}
          </ResponsiveTable>
        )}
    </div>
  )
}
