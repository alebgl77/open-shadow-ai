import { EVIDENCE_SOURCES, EVIDENCE_TUPLE, evidenceKey, type EvidenceEvent, type EvidenceEvents, type EvidenceRelation, type EvidenceRelations } from './evidence'

// Every row is fictional metadata. Inventory and passive observations never acquire usage metrics.
const START = Date.now()
const ago = (hours: number) => new Date(START - hours * 3600000).toISOString()
export function demoEvidenceEvents(): EvidenceEvent[] {
  return EVIDENCE_SOURCES.flatMap((source_type, index) => {
    const usage = source_type === 'instrumented' || source_type === 'casb'
    const evidence_type = usage ? 'usage' : ['endpoint', 'browser', 'oauth', 'directory'].includes(source_type) ? 'inventory' : 'observation'
    return Array.from({ length: source_type === 'instrumented' ? 23 : 2 }, (_, offset) => ({
      event_id: `00000000-0000-4000-8000-${(index * 100 + offset + 1).toString().padStart(12, '0')}`,
      timestamp: ago(.5 + offset / 4), collector_id: `demo-${source_type}`, site_id: index % 2 ? 'demo-paris' : 'demo-singapore',
      service_name: usage ? 'demo-research-assistant' : '', source_type, evidence_type,
      catalog_match_id: source_type === 'casb' ? '' : source_type === 'instrumented' ? 'catalog-9' : source_type === 'endpoint' ? 'catalog-5' : 'catalog-1',
      provider: usage ? 'demo-provider' : '', model: usage ? 'demo-model-v1' : '',
      model_provenance: usage ? 'reported' : 'unknown', measurement_provenance: usage ? 'reported' : 'unknown',
      input_tokens: usage ? offset === 0 ? 0 : 120 : null, output_tokens: usage ? 24 : null, cost_usd: null,
      domain: source_type === 'instrumented' ? 'api.openai.com' : source_type === 'network' || source_type === 'dns' || source_type === 'proxy' ? 'chatgpt.com' : '',
      parser_version: 'demo-evidence-1', match_field: source_type === 'casb' ? '' : usage ? 'domain' : 'synthetic', match_confidence: source_type === 'casb' ? null : .7,
    } as EvidenceEvent))
  })
}

export function demoEvidence(path: '/evidence/events', params: URLSearchParams): EvidenceEvents
export function demoEvidence(path: '/evidence/relations', params: URLSearchParams): EvidenceRelations
export function demoEvidence(path: string, params: URLSearchParams): EvidenceEvents | EvidenceRelations
export function demoEvidence(path: string, params: URLSearchParams): EvidenceEvents | EvidenceRelations {
  const hours = Number(params.get('hours') || 24)
  const end = params.get('end') || new Date().toISOString()
  const start = new Date(Date.parse(end) - hours * 3600000).toISOString()
  const search = (params.get('search') || '').toLocaleLowerCase()
  const rows = demoEvidenceEvents().filter(row => row.timestamp >= start && row.timestamp <= end &&
    EVIDENCE_TUPLE.every(key => !params.has(key) || params.get(key) === row[key]) &&
    (!search || ['collector_id', 'site_id', 'service_name', 'catalog_match_id', 'provider', 'model'].some(key => row[key as keyof EvidenceEvent]?.toString().toLocaleLowerCase().includes(search))))
  if (path === '/evidence/events') {
    const page = Number(params.get('page') || 1), page_size = Number(params.get('page_size') || 20)
    return { hours, window_start: start, window_end: end, items: rows.slice((page - 1) * page_size, page * page_size), total: rows.length, page, page_size }
  }
  const groups = new Map<string, EvidenceEvent[]>()
  for (const row of rows) { const key = evidenceKey(row); groups.set(key, [...(groups.get(key) || []), row]) }
  const all: EvidenceRelation[] = [...groups.values()].map(group => {
    const { event_id: _id, timestamp: _time, domain: _domain, parser_version: _parser, match_field: _field, match_confidence: _score, ...tuple } = group[0]
    const sum = (field: 'input_tokens' | 'output_tokens') => {
      if (!group.some(row => row[field] !== null)) return null
      const total = group.reduce((n, row) => n + BigInt(row[field] ?? 0), 0n)
      return total <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(total) : total.toString()
    }
    return { ...tuple, observations: group.length, first_seen: group[group.length - 1].timestamp, last_seen: group[0].timestamp,
      input_tokens: sum('input_tokens'), output_tokens: sum('output_tokens'), cost_usd: group.some(row => row.cost_usd !== null) ? group.reduce((n, row) => n + (row.cost_usd ?? 0), 0) : null,
      tokens_reported_events: group.filter(row => row.input_tokens !== null || row.output_tokens !== null).length,
      input_tokens_reported_events: group.filter(row => row.input_tokens !== null).length,
      output_tokens_reported_events: group.filter(row => row.output_tokens !== null).length,
      cost_reported_events: group.filter(row => row.cost_usd !== null).length }
  }).sort((a, b) => b.observations - a.observations || evidenceKey(a).localeCompare(evidenceKey(b)))
  const items = all.slice(0, Number(params.get('limit') || 300))
  const bySource = new Map<string, EvidenceRelations['by_source'][number]>()
  for (const row of rows) {
    const key = JSON.stringify([row.source_type, row.evidence_type])
    const previous = bySource.get(key)
    bySource.set(key, { source_type: row.source_type, evidence_type: row.evidence_type, events: (previous?.events || 0) + 1 })
  }
  return { hours, window_start: start, window_end: end, items, total_relations: all.length, total_events: rows.length,
    represented_relations: items.length, represented_events: items.reduce((n, row) => n + row.observations, 0), truncated: items.length < all.length,
    by_source: [...bySource.values()], limitations: [] } satisfies EvidenceRelations
}
