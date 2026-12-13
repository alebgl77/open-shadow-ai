import type { CatalogItem } from '@/types'
import { networkEndpoint, type NetworkEvent } from '@/api/network'
import ResponsiveTable, { ResponsiveRow } from '@/components/ui/ResponsiveTable'
import { useI18n } from '@/i18n'

const columns = ['Observed at', 'Protocol', 'Service / hostname', 'Source address', 'Destination', 'Trace'] as const

interface Props {
  events: NetworkEvent[]
  services: ReadonlyMap<string, CatalogItem>
}

export default function ObservationTable({ events, services }: Props) {
  const { tr, formatDate, enumLabel } = useI18n()
  const missing = tr('Not observed')
  return (
    <ResponsiveTable labelledBy="observation-title" columns={columns}>
      {events.map(event => {
        const service = event.catalog_match_id ? services.get(event.catalog_match_id) : undefined
        const hostname = event.domain || event.sni || event.url_host
        const trace = [
          [tr('Sensor'), event.collector_id],
          [tr('Parser version'), event.parser_version || tr('Not reported')],
          [tr('Event ID'), event.event_id],
          [tr('SNI'), event.sni || missing],
          [tr('HTTP host'), event.url_host || missing],
        ]
        return (
          <ResponsiveRow key={event.event_id}>
            <td role="cell" className="text-slate-400 tabular-nums">
              {Number.isFinite(Date.parse(event.timestamp)) ? formatDate(event.timestamp) : missing}
            </td>
            <td role="cell"><span className="badge bg-surface-700 text-slate-200">{event.protocol}</span></td>
            <th role="rowheader" scope="row" className="text-left font-normal max-md:-order-1">
              <p className="text-sm font-medium text-slate-100">{service?.canonical_name || hostname || tr('Hostname not observed')}</p>
              {service && <p className="mt-1 text-slate-400">{enumLabel(service.category)}</p>}
              {service && hostname && <p className="mt-1 font-mono text-slate-300">{hostname}</p>}
              <p className="mt-1 text-slate-400">{event.matched ? tr('Catalog association') : tr('No catalog match')}</p>
            </th>
            <td role="cell">
              <span aria-hidden="true" className="block text-slate-400 md:hidden">{tr('Source address')}</span>
              <span className="font-mono">{networkEndpoint(event.src_ip, undefined, missing)}</span>
            </td>
            <td role="cell">
              <span aria-hidden="true" className="block text-slate-400 md:hidden">{tr('Destination')}</span>
              <span className="font-mono">{networkEndpoint(event.dst_ip, event.dst_port, missing)}</span>
            </td>
            <td role="cell">
              <details>
                <summary className="cursor-pointer py-1 text-accent">{tr('Observation details')}</summary>
                <dl className="mt-3 space-y-2 text-slate-400">
                  {trace.map(([label, value]) => <div key={label}>
                    <dt>{label}</dt>
                    <dd className="mt-0.5 font-mono text-slate-200">{value}</dd>
                  </div>)}
                </dl>
              </details>
            </td>
          </ResponsiveRow>
        )
      })}
    </ResponsiveTable>
  )
}
