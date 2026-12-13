import { beforeEach, describe, expect, it, vi } from 'vitest'
import { AxiosError, AxiosHeaders } from 'axios'
import { demoRequest, resetDemo } from './demo'
import { useAuthStore } from '@/stores/auth'
import client from './client'
import { listDetections, type Detection, type DetectionListResponse } from './detections'
import type { NetworkEvents } from './network'
import { csvCell } from '@/lib/export'
import type { Governance } from '@/types'
import { listCatalogPage } from './catalog'

describe('explicit synthetic workspace', ()=>{
  beforeEach(()=>{ resetDemo(); useAuthStore.getState().logout() })
  it('paginates the synthetic catalog after filtering and reports the full matching count', async () => {
    useAuthStore.getState().enterDemo()
    const page = await listCatalogPage({ category: 'saas_app', page: 2, page_size: 2 })
    expect(page.total).toBe(4)
    expect(page.items.map(row => row.canonical_name)).toEqual(['Microsoft Copilot', 'Perplexity'])
    expect(await listCatalogPage({ search: 'absent' })).toEqual({ items: [], total: 0 })
    const scoped = await listCatalogPage({ ids: ['catalog-7', 'catalog-7', 'missing', 'catalog-2'] })
    expect(scoped.total).toBe(2)
    expect(scoped.items.map(row => row.canonical_name)).toEqual(['Claude', 'Perplexity'])
  })
  it('uses the same signatures in the catalog and in the retained samples', () => {
    const sample = (field: string, value: string) => ({
      matched_field: field, sample_values: [value], sample_observations: [{ field, value }],
    })
    expect(demoRequest('get', '/catalog/catalog-5')).toMatchObject({ processes: ['ollama'], local_ports: [11434] })
    expect(demoRequest('get', '/detections/demo-5')).toMatchObject({
      evidence_bundle: { endpoint: {
        matched_field: 'process_name', sample_values: ['ollama', '11434'],
        sample_observations: [{ field: 'process_name', value: 'ollama' }, { field: 'local_port', value: '11434' }],
      } },
    })
    expect(demoRequest('get', '/catalog/catalog-8')).toMatchObject({ processes: [], container_patterns: ['^vllm/vllm-openai$'] })
    expect(demoRequest('get', '/detections/demo-8')).toMatchObject({
      evidence_bundle: { endpoint: sample('container_image', 'vllm/vllm-openai') },
    })
    expect(demoRequest('get', '/detections/demo-6')).toMatchObject({
      evidence_bundle: { browser: sample('extension_id', 'demo-extension-id') },
    })
    expect(demoRequest('get', '/catalog/catalog-4')).toMatchObject({ oauth_app_ids: ['demo-otter-app'] })
    expect(demoRequest('get', '/detections/demo-4')).toMatchObject({
      evidence_bundle: { oauth: sample('oauth_app_id', 'demo-otter-app'), _oauth_scopes: ['Calendars.Read', 'Mail.Read'] },
    })
  })
  it('connects the Perplexity discovery to the same DNS observations across windows', () => {
    const path = '/network/events?catalog_match_id=catalog-7'
    const records = demoRequest('get', path + '&hours=168') as NetworkEvents
    expect(records.total).toBe(6)
    expect(records.items.every(row => row.protocol === 'DNS' && row.domain === 'perplexity.ai')).toBe(true)
    expect(demoRequest('get', path + '&hours=24')).toMatchObject({ total: 5 })
    expect(demoRequest('get', path + '&protocol=TLS')).toMatchObject({ total: 0 })
    expect(demoRequest('get', '/detections/demo-7')).toMatchObject({
      catalog_item_id: 'catalog-7', source_types: ['dns', 'network'], total_events_count: 96 + records.total,
      evidence_bundle: {
        dns: { event_count: 96, matched_field: 'domain', sample_values: ['perplexity.ai'] },
        network: { event_count: records.total, protocol_counts: { DNS: records.total, TLS: 0 }, network_observations: records.items },
      },
    })
  })
  it('keeps expired catalog approvals ahead of older approvals and resets new policies', () => {
    const list = () => demoRequest('get', '/governance?target_type=catalog_item') as Governance[]
    const original = list()
    expect(original.filter(p => p.target_id === 'catalog-5')).toMatchObject([
      { approval_status: 'expired', is_latest_for_target: true },
      { approval_status: 'active', is_latest_for_target: false },
    ])
    expect(demoRequest('get', '/governance?target_type=group')).toEqual([])
    const newPolicy = demoRequest('post', '/governance', {
      target_type: 'catalog_item', target_id: 'catalog-5', org_classification: 'tolerated',
    }) as Governance
    expect(newPolicy).toMatchObject({
      owner: null, approved_by: null, justification: null, enforcement_mode: 'monitor', is_latest_for_target: null,
    })
    expect(list().filter(p => p.target_id === 'catalog-5' && p.is_latest_for_target))
      .toMatchObject([{ governance_id: newPolicy.governance_id }])
    expect(demoRequest('get', '/detections/demo-5')).toMatchObject({
      governance_status: 'active', classification: 'tolerated', risk_score_stale: true,
    })
    resetDemo()
    expect(list().map(p => p.governance_id)).toEqual(original.map(p => p.governance_id))
    expect(demoRequest('get', '/detections/demo-5')).toMatchObject({ governance_status: 'expired', classification: 'unknown' })
  })
  it('finds catalog targets by ID under the same search scope in discoveries and JSON exports', () => {
    const target = { entity_name: 'Ollama', governance_status: 'expired' }
    expect(demoRequest('get', '/detections?search=CATALOG-5')).toMatchObject({ total: 1, items: [target] })
    expect(demoRequest('post', '/exports/detections?format=json&search=CATALOG-5'))
      .toMatchObject({ count: 1, detections: [target] })
  })
  it('counts matched observations once and keeps unmatched events in the dashboard total', () => {
    const evidence = demoRequest('get', '/dashboard/evidence') as {
      total_events: number; by_source: { events: number }[]; by_category: { events: number }[]; measurement: { cost_usd: number | null }
    }
    const { items } = demoRequest('get', '/detections') as DetectionListResponse
    const unmatched = demoRequest('get', '/network/events?hours=168&catalog_match_id=') as NetworkEvents
    expect(items.reduce((sum, item) => sum + item.total_events_count, unmatched.total)).toBe(evidence.total_events)
    expect(evidence.by_category).toContainEqual({ category: 'unmatched', events: unmatched.total })
    expect(evidence.by_category).toContainEqual({ category: 'local_runtime', events: 23 })
    expect(evidence.by_source).toContainEqual({ source_type: 'instrumented', evidence_type: 'usage', events: 128 })
    expect(evidence.by_source).toContainEqual({ source_type: 'network', evidence_type: 'observation', events: 36 })
    for (const breakdown of [evidence.by_source, evidence.by_category]) {
      expect(breakdown.reduce((sum, row) => sum + row.events, 0)).toBe(evidence.total_events)
    }
    expect(evidence.measurement.cost_usd).toBeNull()
  })
  it('appends analyst notes, preserving earlier entries until the demo resets', () => {
    const path = '/detections/demo-5'
    demoRequest('patch', path, { analyst_notes: 'Initial finding' })
    demoRequest('patch', path, { analyst_status: 'investigating', analyst_notes: null })
    const result = demoRequest('patch', path, { analyst_notes: 'Second review' }) as Detection
    expect(result.analyst_notes?.split('\n')).toEqual([
      expect.stringMatching(/^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}\] Demo reviewer: Initial finding$/),
      expect.stringMatching(/Demo reviewer: Second review$/),
    ])
    expect(result.risk_score_stale).toBe(false)
    resetDemo()
    expect(demoRequest('get', path)).toMatchObject({ analyst_notes: null })
  })
  it('exports the last calculated score with freshness and the current approval status', () => {
    const csv = () => demoRequest('post', '/exports/detections?format=csv&search=catalog-5') as string
    expect(csv()).toContain('"risk_score","risk_level","risk_score_stale","governance_status"')
    expect(csv()).toContain('"57","medium","False","expired"')
    demoRequest('post', '/governance', {
      target_type: 'catalog_item', target_id: 'catalog-5', org_classification: 'tolerated',
    })
    expect(csv()).toContain('"57","medium","True","active"')
    demoRequest('patch', '/detections/demo-5', { classification: 'sanctioned' })
    expect(csv()).toContain('"57","medium","True","none"')
  })
  it('groups active first observations into UTC dates and updates the chart after review', () => {
    const trend = (days: number) => demoRequest('get', '/dashboard/trend?days=' + days) as { date: string; count: number }[]
    const week = trend(7)
    expect(week.map(day => day.count)).toEqual([0, 1, 0, 0, 1, 2, 0, 0])
    const detection = demoRequest('get', '/detections/demo-1') as Detection
    expect(week[5].date).toBe(detection.first_seen_at.slice(0, 10) + 'T00:00:00+00:00')
    expect(trend(30).reduce((sum, day) => sum + day.count, 0)).toBe(9)
    demoRequest('patch', '/detections/demo-1', { analyst_status: 'false_positive' })
    expect(trend(7)[5].count).toBe(1)
    expect(trend(90)).toHaveLength(91)
    expect(() => trend(91)).toThrow('Invalid trend window')
    expect(demoRequest('get', '/detections?risk_level=info')).toMatchObject({ total: 2 })
  })
  it('applies search, multi-risk filters, ordering, pagination and total independently', ()=>{
    const result = demoRequest('get','/detections?risk_level=high,critical&sort_by=risk_score&sort_order=desc&page_size=10') as {total:number; items:Array<{entity_name:string}>}
    expect(result.total).toBe(2); expect(result.items[0].entity_name).toBe('Otter.ai')
    expect((demoRequest('get','/detections?search=claude') as {total:number}).total).toBe(1)
    expect((demoRequest('get','/detections?page=2&page_size=10') as {items:unknown[]}).items).toHaveLength(0)
  })
  it('updates reviews, aggregate counts and audit without persistence; resets cleanly', ()=>{
    demoRequest('patch','/detections/demo-1',{analyst_status:'investigating',classification:'sanctioned',analyst_notes:'Review context'})
    expect(demoRequest('get','/dashboard/summary')).toMatchObject({unreviewed:3,unsanctioned:1})
    expect(demoRequest('get','/audit/logs')).toHaveLength(1)
    resetDemo()
    expect(demoRequest('get','/dashboard/summary')).toMatchObject({unreviewed:4,unsanctioned:2})
    expect(demoRequest('get','/audit/logs')).toHaveLength(0)
  })
  it('keeps dashboard scope, live-style review transitions and both demo exports in agreement', () => {
    const risk = 'risk_level=critical,high'
    const scope = risk + '&include_false_positives=false'
    const matches = (params: string) => demoRequest('get', '/detections?' + params) as DetectionListResponse
    const { detection_id: id, entity_name: name } = matches(scope).items[0]
    const changeStatus = (analyst_status: string) => demoRequest('patch', '/detections/' + id, { analyst_status }) as Detection
    expect(changeStatus('false_positive').shadow_ai_status).toBe('false_positive')
    expect(demoRequest('patch', '/detections/' + id, { analyst_status: null })).toMatchObject({
      analyst_status: 'false_positive', shadow_ai_status: 'false_positive',
    })
    expect(demoRequest('get', '/dashboard/summary')).toMatchObject({ high_risk: 1 })
    expect(matches(scope).total).toBe(1)
    expect(matches(risk).total).toBe(2)
    expect(matches(risk + '&analyst_status=false_positive').items.map(item => item.detection_id)).toEqual([id])
    expect(demoRequest('post', '/exports/detections?' + scope)).not.toContain(name)
    const json = demoRequest('post', '/exports/detections?format=json&' + scope) as { count: number; detections: Detection[] }
    expect(json.count).toBe(1)
    expect((demoRequest('get', '/audit/logs') as unknown[])[0]).toMatchObject({
      action: 'export_detections', details: { count: 1, filters: { include_false_positives: false } },
    })
    expect(json.detections[0].detection_id).toBe(matches(scope).items[0].detection_id)
    expect(changeStatus('investigating').shadow_ai_status).toBe('suspected')
    expect(demoRequest('get', '/dashboard/summary')).toMatchObject({ high_risk: 2 })
    expect(matches(scope).total).toBe(2)
  })
  it('rejects unknown routes instead of inventing success', ()=>{
    expect(()=>demoRequest('post','/not-supported')).toThrow('Demo route unavailable')
    expect(()=>demoRequest('get','/detections/not-found')).toThrow('not found')
  })
  it('accepts exactly the sort columns the API supports', ()=>{
    const result = demoRequest('get','/detections?sort_by=impacted_users_count&sort_order=desc&page_size=100') as {items:Array<{impacted_users_count:number}>}
    const counts = result.items.map(item=>item.impacted_users_count)
    expect(counts).toEqual([...counts].sort((a,b)=>b-a))
    expect(()=>demoRequest('get','/detections?sort_by=evidence_bundle')).toThrow('Invalid sort')
  })
  it('enters demo without a live CSRF token and forgets it at sign-out', ()=>{
    useAuthStore.getState().login('csrf-secret', {user_id:'1',username:'analyst',email:null,role:'analyst',is_active:true})
    useAuthStore.getState().enterDemo()
    expect(useAuthStore.getState()).toMatchObject({csrfToken:null, mode:'demo',isAuthenticated:true})
    useAuthStore.getState().logout()
    expect(useAuthStore.getState()).toMatchObject({csrfToken:null,user:null,isAuthenticated:false,mode:'live'})
  })
  it('never falls back to fixtures when a live request fails', async()=>{
    const failure = vi.fn(async()=>{ throw new AxiosError('Offline','ERR_NETWORK') })
    await expect(client.get('/dashboard/summary',{adapter:failure})).rejects.toThrow('Offline')
    expect(failure).toHaveBeenCalledOnce()
    expect(useAuthStore.getState().mode).toBe('live')
  })
  it('does not expire a new session because of an older request response', async()=>{
    const user = {user_id:'1',username:'analyst',email:null,role:'analyst' as const,is_active:true}
    useAuthStore.getState().login('old-csrf',user)
    await expect(client.get('/dashboard/summary',{adapter:async config=>{
      useAuthStore.getState().login('new-csrf',user)
      throw new AxiosError('Unauthorized','401',config,null,{data:{},status:401,statusText:'Unauthorized',headers:new AxiosHeaders(),config})
    }})).rejects.toThrow('Unauthorized')
    expect(useAuthStore.getState()).toMatchObject({csrfToken:'new-csrf',isAuthenticated:true})
  })
  it('expires the matching live session on unauthorized response', async()=>{
    useAuthStore.getState().login('expired',{user_id:'1',username:'analyst',email:null,role:'analyst',is_active:true})
    await expect(client.get('/dashboard/summary',{adapter:async config=>{
      throw new AxiosError('Unauthorized','401',config,null,{data:{},status:401,statusText:'Unauthorized',headers:new AxiosHeaders(),config})
    }})).rejects.toThrow('Unauthorized')
    expect(useAuthStore.getState().isAuthenticated).toBe(false)
  })
  it('normalizes untrusted page limits before issuing API requests', async()=>{
    const spy=vi.spyOn(client,'get').mockResolvedValueOnce({data:{items:[],total:0,page:1,page_size:100}})
    const { signal } = new AbortController()
    await listDetections({ page: -3, page_size: 1000 }, signal)
    expect(spy).toHaveBeenCalledWith('/detections?page=1&page_size=100', { signal })
    spy.mockRestore()
  })
})
describe('synthetic extension inventory', ()=>{
  beforeEach(()=>{ resetDemo() })
  const inventory = () => demoRequest('get','/extensions/inventory?page_size=100') as {items:Array<{inventory_key:string; browser:string; install_source:string; enabled:boolean|null; catalog_item_id:string|null; host_label:string}>; total:number; identity_window:{days:number}; identity_mode:string}
  it('keeps the summary, the rows and the change history internally consistent', ()=>{
    const rows = inventory()
    const summary = demoRequest('get','/extensions/inventory/summary') as {installations:number; hosts:number; extensions:number; catalog_matched:number; by_browser:Record<string,number>; by_install_source:Record<string,number>; by_enabled:Record<string,number>; version_changes_7d:number; identity_mode:string; limitations:string[]}
    expect(rows.total).toBe(24); expect(rows.items).toHaveLength(24); expect(rows.identity_window.days).toBe(30); expect(rows.identity_mode).toBe('pseudonymized')
    expect(summary.installations).toBe(24); expect(summary.hosts).toBe(3); expect(summary.extensions).toBe(6); expect(summary.catalog_matched).toBe(4)
    for (const counts of [summary.by_browser, summary.by_install_source, summary.by_enabled]) expect(Object.values(counts).reduce((sum,value)=>sum+value,0)).toBe(24)
    expect(Object.keys(summary.by_install_source)).toEqual(['', 'store','user','unpacked','external','policy','component','orphan','unknown'])
    expect(summary.by_install_source['']).toBe(2)
    expect(summary.limitations.some(limitation=>limitation.includes('fictional'))).toBe(true)
    const keys = new Set(rows.items.map(item=>item.inventory_key))
    const changes = demoRequest('get','/extensions/version-changes?page_size=100') as {items:Array<{inventory_key:string; observed_at:string; from_version:string|null; to_version:string|null}>; total:number; since:string; until:string}
    expect(changes.total).toBe(19)
    expect(changes.items.every(change=>keys.has(change.inventory_key) && change.to_version !== null)).toBe(true)
    expect(changes.items.map(change=>change.observed_at)).toEqual([...changes.items.map(change=>change.observed_at)].sort().reverse())
    expect(Date.parse(changes.until)-Date.parse(changes.since)).toBe(30*86400000)
    expect(summary.version_changes_7d).toBe(16)
    const history = demoRequest('get',`/extensions/inventory/${rows.items[0].inventory_key}/versions`) as {installation:{inventory_key:string}; changes:unknown[]}
    expect(history.installation.inventory_key).toBe(rows.items[0].inventory_key)
    expect(history.changes).toEqual(changes.items.filter(change=>change.inventory_key===rows.items[0].inventory_key))
    expect(()=>demoRequest('get',`/extensions/inventory/${'f'.repeat(64)}/versions`)).toThrow('not found')
  })
  it('applies the inventory filters, windows and sort order deterministically', ()=>{
    expect((demoRequest('get','/extensions/inventory?browser=chrome') as {total:number}).total).toBe(6)
    expect((demoRequest('get','/extensions/inventory?browser=chrome,edge&enabled=unknown') as {total:number}).total).toBe(4)
    expect((demoRequest('get','/extensions/inventory?install_source=store') as {total:number}).total).toBe(3)
    expect((demoRequest('get','/extensions/inventory?catalog_match=matched') as {total:number}).total).toBe(4)
    expect((demoRequest('get','/extensions/inventory?host=HOST-01') as {total:number}).total).toBe(8)
    expect((demoRequest('get','/extensions/inventory?search=SIDER') as {total:number}).total).toBe(4)
    expect((demoRequest('get','/extensions/inventory?host=host-02&search=sider') as {total:number}).total).toBe(0)
    expect((demoRequest('get','/extensions/inventory?extension_id=demo-extension-id&page=2&page_size=3') as {items:unknown[]; total:number; page:number}).items).toHaveLength(1)
    const versions = (demoRequest('get','/extensions/inventory?sort_by=version&sort_order=asc&page_size=100') as {items:Array<{version:string|null}>}).items.map(item=>item.version)
    expect(versions.slice(-5)).toEqual([null,null,null,null,null])
    expect(versions.slice(0,-5)).toEqual([...versions.slice(0,-5)].sort())
    expect([24,72,168].map(hours=>(demoRequest('get',`/extensions/version-changes?since=${new Date(Date.now()-hours*3600000).toISOString()}`) as {total:number}).total)).toEqual([3,7,16])
    expect((demoRequest('get','/extensions/version-changes?browser=safari&host=demo-host') as {total:number}).total).toBe(6)
  })
  it('rejects the filter values, sort columns and windows the API rejects', ()=>{
    expect(()=>demoRequest('get','/extensions/inventory?enabled=maybe')).toThrow('Invalid inventory filter')
    expect(()=>demoRequest('get','/extensions/inventory?catalog_match=all')).toThrow('Invalid inventory filter')
    expect(()=>demoRequest('get','/extensions/inventory?install_source=store,magic')).toThrow('Invalid install source')
    expect(()=>demoRequest('get','/extensions/inventory?sort_by=inventory_key')).toThrow('Invalid sort')
    expect(()=>demoRequest('get','/extensions/inventory?sort_order=sideways')).toThrow('Invalid sort')
    expect(()=>demoRequest('get','/extensions/version-changes?since=soon')).toThrow('Invalid version change window')
  })
  it('exports matching synthetic installations behind the warning and records the export', ()=>{
    const csv = demoRequest('post','/exports/extension-inventory?format=csv&browser=chrome&sort_by=browser&sort_order=asc') as string
    expect(csv.startsWith('# WARNING: Synthetic demo export.')).toBe(true)
    expect(csv.split('\r\n')).toHaveLength(7)
    const entry = (demoRequest('get','/audit/logs') as Array<{action:string; details:{count:number; filters:Record<string,string>}}>)[0]
    expect(entry.action).toBe('export_extension_inventory')
    expect(entry.details).toEqual({format:'csv', count:6, filters:{browser:'chrome'}})
    resetDemo()
    expect(demoRequest('get','/audit/logs')).toHaveLength(0)
  })
})
describe('CSV evidence export', ()=>{
  it.each(['=1+1', '+1+1', '-2+3', '@SUM(A1)', '\tx', '\rx', '\nx', '\uff1d1+1', '\uff0b1+1', '\uff0d2+3', '\uff20SUM(A1)'])('neutralises formula and control prefixes (%j)', value=>{
    expect(csvCell(value)).toBe("\"'" + value + '"')
  })
  it('escapes quotes, separators and multiline strings',()=>{
    expect(csvCell('=SUM("1","2")')).toBe('"\'=SUM(""1"",""2"")"')
    expect(csvCell('a,b\nc')).toBe('"a,b\nc"')
    expect(csvCell(null)).toBe('""')
  })
})
