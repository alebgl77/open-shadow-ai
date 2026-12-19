import client from './client'

export const EVIDENCE_SOURCES = ['dns', 'proxy', 'endpoint', 'browser', 'oauth', 'directory', 'instrumented', 'casb', 'network'] as const
export const EVIDENCE_KINDS = ['inventory', 'observation', 'usage'] as const
export type EvidenceSource = typeof EVIDENCE_SOURCES[number]
export type EvidenceKind = typeof EVIDENCE_KINDS[number]
export const EVIDENCE_TUPLE = ['collector_id', 'site_id', 'service_name', 'source_type', 'evidence_type', 'catalog_match_id', 'provider', 'model', 'model_provenance', 'measurement_provenance'] as const
export interface EvidenceTuple {
  collector_id: string
  site_id: string
  service_name: string
  source_type: EvidenceSource
  evidence_type: EvidenceKind
  catalog_match_id: string
  provider: string
  model: string
  model_provenance: string
  measurement_provenance: string
}
// JSON integers above 2^53-1 use canonical decimal strings to preserve every digit.
export type EvidenceTokens = number | string | null
export interface EvidenceMeasurements {
  input_tokens: EvidenceTokens
  output_tokens: EvidenceTokens
  cost_usd: number | null
}
export interface EvidenceRelation extends EvidenceTuple, EvidenceMeasurements {
  observations: number
  first_seen: string
  last_seen: string
  tokens_reported_events: number
  input_tokens_reported_events: number
  output_tokens_reported_events: number
  cost_reported_events: number
}
export interface EvidenceRelations {
  hours: number
  window_start: string
  window_end: string
  items: EvidenceRelation[]
  total_relations: number
  total_events: number
  represented_relations: number
  represented_events: number
  truncated: boolean
  by_source: { source_type: EvidenceSource; evidence_type: EvidenceKind; events: number }[]
  limitations: string[]
}
export interface EvidenceEvent extends EvidenceTuple, EvidenceMeasurements {
  event_id: string
  timestamp: string
  domain: string
  parser_version: string
  match_field: string
  match_confidence: number | null
}
export interface EvidenceEvents {
  hours: number
  window_start: string
  window_end: string
  items: EvidenceEvent[]
  total: number
  page: number
  page_size: number
}
export interface EvidenceQuery {
  hours: number
  source_type?: EvidenceSource
  evidence_type?: EvidenceKind
  search?: string
  end?: string
}
export const evidenceKey = (row: EvidenceTuple) => JSON.stringify(EVIDENCE_TUPLE.map(key => row[key]))
export function getEvidenceRelations(filters: EvidenceQuery, signal?: AbortSignal) {
  const params = new URLSearchParams({ hours: String(filters.hours), limit: '500' })
  if (filters.source_type) params.set('source_type', filters.source_type)
  if (filters.evidence_type) params.set('evidence_type', filters.evidence_type)
  if (filters.search) params.set('search', filters.search)
  if (filters.end) params.set('end', filters.end)
  return client.get<EvidenceRelations>(`/evidence/relations?${params}`, { signal }).then(response => response.data)
}
export function getEvidenceEvents(relation: EvidenceTuple, snapshot: Pick<EvidenceRelations, 'hours' | 'window_end'>, page: number, signal?: AbortSignal) {
  const params = new URLSearchParams({ hours: String(snapshot.hours), end: snapshot.window_end, page: String(page), page_size: '20' })
  // Empty fields are exact unknown-value filters, never omitted wildcards.
  for (const key of EVIDENCE_TUPLE) params.set(key, relation[key])
  return client.get<EvidenceEvents>(`/evidence/events?${params}`, { signal }).then(response => response.data)
}
