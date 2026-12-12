import type { Governance } from '@/types'

type Policy = Omit<Governance, 'approval_status' | 'is_latest_for_target'>
type PolicyInput = Partial<Policy> & Pick<Policy, 'target_type' | 'target_id' | 'org_classification'>

function policy(id: number, created: string, fields: PolicyInput): Policy {
  return {
    owner: null, exception_policy: null, enforcement_mode: 'monitor', justification: null,
    approved_by: null, approved_at: null, approved_until: null,
    ...fields,
    governance_id: `demo-policy-${id}`, created_by: 'demo-reviewer', created_at: created, updated_at: created,
  }
}

function seedPolicies() {
  const now = Date.now()
  const ago = (hours: number) => new Date(now - hours * 3600000).toISOString()
  const pilot = { target_type: 'catalog_item', target_id: 'catalog-5', owner: 'Platform team', approved_by: 'Demo reviewer' }
  return [
    policy(1, ago(48), {
      target_type: 'catalog_item', target_id: 'catalog-3', org_classification: 'sanctioned',
      owner: 'IT governance', enforcement_mode: 'audit', approved_by: 'Demo reviewer', approved_at: ago(48),
      justification: 'Synthetic example of an approved organizational tool.',
    }),
    policy(2, ago(72), { ...pilot, org_classification: 'tolerated', approved_at: ago(72), approved_until: ago(6) }),
    policy(3, ago(120), { ...pilot, org_classification: 'sanctioned', approved_at: ago(120) }),
  ]
}

// The demo only creates policies. Newest first, including consecutive writes within one millisecond.
let policies = seedPolicies()
export function resetPolicies() { policies = seedPolicies() }

function approvalStatus(row: Policy, now: number): 'expired' | 'active' {
  return row.approved_until && Date.parse(row.approved_until) <= now ? 'expired' : 'active'
}

export function demoApproval(target: string) {
  const row = policies.find(p => p.target_type === 'catalog_item' && p.target_id === target)
  return row ? approvalStatus(row, Date.now()) : 'none'
}

export function demoPolicies(method: string, params: URLSearchParams, body: Record<string, unknown>): Governance | Governance[] {
  const now = Date.now()
  if (method === 'post') {
    const { target_type, target_id, org_classification } = body
    if (typeof target_type !== 'string' || typeof target_id !== 'string' || typeof org_classification !== 'string') {
      throw new Error('Missing governance target or classification')
    }
    const row = policy(policies.length + 1, new Date(now).toISOString(), {
      ...body, target_type, target_id, org_classification: org_classification as Policy['org_classification'],
    })
    policies.unshift(row)
    return { ...row, approval_status: approvalStatus(row, now), is_latest_for_target: null }
  }
  if (method !== 'get') throw new Error('Unsupported governance operation')
  const type = params.get('target_type')
  const seen = new Set<string>()
  return policies.filter(row => !type || row.target_type === type).map(row => {
    const latest = row.target_type === 'catalog_item' ? !seen.has(row.target_id) : null
    if (latest) seen.add(row.target_id)
    return { ...row, approval_status: approvalStatus(row, now), is_latest_for_target: latest }
  })
}
