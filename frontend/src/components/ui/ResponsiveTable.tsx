import type { ReactNode } from 'react'
import { useI18n } from '@/i18n'
import type { MessageKey } from '@/i18n/messages'

interface Props {
  labelledBy: string
  columns: readonly MessageKey[]
  children: ReactNode
}

// Keep one set of cells and explicit table semantics when rows become a grid on narrow screens.
export default function ResponsiveTable({ labelledBy, columns, children }: Props) {
  const { tr } = useI18n()
  return (
    <div className="rounded-xl border border-surface-600/30 bg-surface-800">
      <table role="table" aria-labelledby={labelledBy} className="w-full text-left text-xs text-slate-300 max-md:block">
        <thead role="rowgroup" className="max-md:sr-only">
          <tr role="row" className="border-b border-surface-600/30 uppercase tracking-wide text-slate-400">
            {columns.map(column => <th role="columnheader" scope="col" key={column} className="px-4 py-3 font-medium">{tr(column)}</th>)}
          </tr>
        </thead>
        <tbody role="rowgroup" className="max-md:block">{children}</tbody>
      </table>
    </div>
  )
}

export function ResponsiveRow({ children }: { children: ReactNode }) {
  return (
    <tr role="row" className="data-row max-md:grid max-md:gap-3 max-md:p-4 [&>*]:whitespace-normal [&>*]:[overflow-wrap:anywhere] md:[&>*]:px-4 md:[&>*]:py-3">
      {children}
    </tr>
  )
}
