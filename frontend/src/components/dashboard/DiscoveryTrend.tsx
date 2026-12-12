import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { getTrend, type TrendData } from '@/api/dashboard'
import ErrorAlert from '@/components/ui/ErrorAlert'
import { useI18n } from '@/i18n'

const windows = [7, 30, 90] as const
const shortDate = { month: 'short', day: 'numeric', timeZone: 'UTC' } as const

function DailyBars({ rows }: { rows: TrendData[] }) {
  const { tr, formatDate, formatNumber } = useI18n()
  const [selectedDate, setSelectedDate] = useState<string>()
  const total = rows.reduce((sum, row) => sum + row.count, 0)
  const peak = Math.max(...rows.map(row => row.count))
  const last = rows.length - 1
  // Keep the selected UTC date as the rolling window advances overnight.
  const selected = rows.findIndex(row => row.date === selectedDate)
  const index = selected < 0 ? rows.reduce((best, row, i) => row.count === peak ? i : best, 0) : selected
  const day = rows[index]
  const readout = formatDate(day.date, { dateStyle: 'medium', timeZone: 'UTC' }) + ' · ' + formatNumber(day.count)

  return (
    <div className="mt-4">
      <div className="mb-4 flex flex-wrap items-baseline justify-between gap-2 text-xs">
        <p><strong className="mr-2 text-2xl font-medium tabular-nums">{formatNumber(total)}</strong>{tr('New detections')}</p>
        <span className="font-medium tabular-nums text-accent">{readout}</span>
      </div>
      <div className="flex items-stretch gap-2" aria-hidden="true">
        <div className="flex flex-col justify-between text-right text-[11px] tabular-nums text-slate-400">
          <span>{formatNumber(peak)}</span><span>{formatNumber(0)}</span>
        </div>
        <div className="relative my-2 flex h-28 min-w-0 flex-1 border-y border-dashed border-surface-600">
          {rows.map((row, i) => (
            <div key={row.date} className={`flex min-w-0 flex-1 items-end justify-center ${i === index ? 'bg-accent/10' : ''}`}
              onPointerEnter={event => { if (event.pointerType === 'mouse') setSelectedDate(row.date) }}
              onPointerDown={() => setSelectedDate(row.date)}>
              {row.count > 0 && <span className={`w-[76%] max-w-10 rounded-t-sm ${i === index ? 'bg-accent-glow' : 'bg-accent/65'}`}
                style={{ height: `${100 * row.count / peak}%` }}/>}
            </div>
          ))}
        </div>
      </div>
      <input type="range" min={0} max={last} value={index} aria-label={tr('Inspect daily discoveries (UTC)')}
        aria-valuetext={readout} onChange={event => setSelectedDate(rows[event.currentTarget.valueAsNumber].date)}
        className="block h-6 w-full cursor-pointer accent-accent"/>
      <div className="flex justify-between text-[11px] text-slate-400">
        <span>{formatDate(rows[0].date, shortDate)}</span>
        <span>{formatDate(rows[last].date, shortDate)}</span>
      </div>
    </div>
  )
}

export default function DiscoveryTrend() {
  const { tr, formatNumber } = useI18n()
  const [days, setDays] = useState<number>(30)
  const trend = useQuery({ queryKey: ['trend', days], queryFn: ({ signal }) => getTrend(days, signal) })

  return (
    <section className="stat-card min-w-0" aria-labelledby="discovery-activity">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-sm font-medium" id="discovery-activity">{tr('Discovery activity')}</h2>
        <div role="group" aria-labelledby="discovery-activity" className="flex rounded-lg border border-surface-600/50 bg-surface-950 p-1">
          {windows.map(value => (
            <button type="button" key={value} aria-pressed={days === value} onClick={() => setDays(value)}
              className="min-h-8 rounded-md px-2 text-xs text-slate-300 hover:bg-surface-800 aria-pressed:bg-accent/15 aria-pressed:text-accent">
              {tr('{days} days', { days: formatNumber(value) })}
            </button>
          ))}
        </div>
      </div>
      <p className="mt-2 text-xs leading-relaxed text-slate-400">{tr('First observations by UTC day. The first and last days are partial.')}</p>
      {trend.isError ? <ErrorAlert message={tr('Trend unavailable')} onRetry={trend.refetch}/> :
        trend.isPending ? <p className="mt-5 text-sm text-slate-400" role="status">{tr('Loading activity…')}</p> :
        !trend.data.length ? <p className="mt-5 text-sm text-slate-400" role="status">{tr('No discoveries in this period.')}</p> :
        <DailyBars key={days} rows={trend.data}/>}
    </section>
  )
}
