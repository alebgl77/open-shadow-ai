import type { UseQueryResult } from '@tanstack/react-query'
import type { EvidenceSummary } from '@/api/dashboard'
import ErrorAlert from '@/components/ui/ErrorAlert'
import { useI18n } from '@/i18n'

function ReportingCoverage({ data }: { data: EvidenceSummary }) {
  const { tr, formatNumber } = useI18n()
  const { measurement, total_events: total } = data
  const metrics = [
    { label: tr('Reported model'), count: measurement.model_known_events },
    { label: tr('Reported tokens'), count: measurement.tokens_reported_events },
    { label: tr('Reported cost'), count: measurement.cost_reported_events },
  ]
  const cost = measurement.cost_usd
  const currency = { style: 'currency', currency: 'USD', maximumFractionDigits: 6 } as const
  const amounts = [
    { label: tr('Input tokens'), value: measurement.input_tokens === null ? null : formatNumber(measurement.input_tokens) },
    { label: tr('Output tokens'), value: measurement.output_tokens === null ? null : formatNumber(measurement.output_tokens) },
    {
      label: tr('Reported cost'),
      value: cost === null ? null : cost > 0 && cost < 0.000001
        ? `< ${formatNumber(0.000001, currency)}`
        : formatNumber(cost, currency),
    },
  ]
  return (
    <>
      {total > 0 ? <dl className="mt-4 space-y-3">
        {metrics.map(({ label, count }) => (
          <div key={label}>
            <dt className="float-left mr-2 text-xs text-slate-300">{label}</dt>
            <dd className="text-right text-xs tabular-nums">{tr('{reported} of {total} events', {
                reported: formatNumber(count), total: formatNumber(total),
              })}
              <span className="mt-1.5 block h-1.5 clear-both overflow-hidden rounded-full bg-surface-700" aria-hidden="true">
                <span className="block h-full rounded-full bg-accent" style={{ width: `${100 * count / total}%` }}/>
              </span>
            </dd>
          </div>
        ))}
      </dl> : <p className="mt-4 text-sm text-slate-400">{tr('No events observed in this window.')}</p>}
      <dl className="mt-5 space-y-2 border-t border-surface-600/50 pt-4 text-xs">
        {amounts.map(({ label, value }) => (
          <div key={label} className="flex flex-wrap items-baseline justify-between gap-1">
            <dt className="text-slate-400">{label}</dt>
            <dd className="font-medium tabular-nums [overflow-wrap:anywhere]">
              {value === null ? <span className="text-slate-400">{tr('Not reported')}</span> : value}
            </dd>
          </div>
        ))}
      </dl>
      <p className="mt-3 text-xs leading-relaxed text-slate-400">{tr('Token coverage counts events with input or output tokens. Missing values are unknown.')}</p>
    </>
  )
}

export default function Measurements({ evidence }: { evidence: UseQueryResult<EvidenceSummary> }) {
  const { tr } = useI18n()
  return (
    <section className="stat-card min-w-0" aria-labelledby="reporting-coverage">
      <h2 className="text-sm font-medium" id="reporting-coverage">{tr('Reporting coverage')}</h2>
      <p className="mt-1 text-xs text-slate-400">{tr('Explicitly reported telemetry · last 30 days')}</p>
      {evidence.isError ? <ErrorAlert onRetry={evidence.refetch}/> :
        !evidence.data ? <p className="mt-5 text-xs text-slate-400" role="status">{tr('Loading measurements…')}</p> :
        <ReportingCoverage data={evidence.data}/>}
    </section>
  )
}
