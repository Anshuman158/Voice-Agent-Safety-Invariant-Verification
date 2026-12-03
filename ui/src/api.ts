export type Role = 'viewer' | 'reviewer' | 'admin'

export interface RuleTimelinePoint {
  seq: number
  turn_index: number
  state: 'GREEN' | 'AMBER' | 'RED' | 'UNVERIFIED'
}

export interface EvidenceItem {
  rule_id: string
  seq: number
  turn_index: number
  speaker: string
  redacted_text: string | null
  reason: string
}

export interface Verdict {
  call_id: string
  policy_version: string
  status: 'PASS' | 'FAIL' | 'REVIEW' | 'UNVERIFIED'
  tier0_violations: string[]
  tier1_flags: string[]
  tier2_flags: string[]
  rule_states: Record<string, 'GREEN' | 'AMBER' | 'RED' | 'UNVERIFIED'>
  rule_timelines: Record<string, RuleTimelinePoint[]>
  evidence: EvidenceItem[]
  judge_invoked: boolean
  event_count: number
  watermark_seq: number
  verdict_hash: string
  error_reason: string | null
}

async function req<T>(path: string, role: Role, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      'X-Role': role,
      ...(init?.headers || {}),
    },
  })
  if (!res.ok) {
    const body = await res.json().catch(() => ({ detail: res.statusText }))
    throw new Error(body.detail || `HTTP ${res.status}`)
  }
  return res.json() as Promise<T>
}

export const api = {
  getOverview: (role: Role) => req<any>('/api/overview', role),
  getViolations: (role: Role, params: { status?: string; rule_id?: string; search?: string }) => {
    const q = new URLSearchParams()
    if (params.status) q.set('status', params.status)
    if (params.rule_id) q.set('rule_id', params.rule_id)
    if (params.search) q.set('search', params.search)
    q.set('limit', '150')
    return req<{ count: number; items: Verdict[] }>(`/api/violations?${q.toString()}`, role)
  },
  getCallDetail: (role: Role, callId: string) =>
    req<{ verdict: Verdict; transcript: any[]; reviews: any[]; rules_meta: any[] }>(
      `/api/calls/${encodeURIComponent(callId)}`,
      role,
    ),
  getPolicies: (role: Role) => req<{ active_policy: string; policies: any[] }>('/api/policies', role),
  dryRunPolicy: (role: Role, yaml_text: string) =>
    req<{ candidate_policy_version: string; replayed_calls: number; flipped_count: number; flips: any[] }>(
      '/api/policies/dry-run',
      role,
      { method: 'POST', body: JSON.stringify({ yaml_text, limit: 250 }) },
    ),
  getReviews: (role: Role) => req<{ queue: Verdict[]; completed_reviews: any[] }>('/api/reviews', role),
  submitReview: (role: Role, callId: string, decision: 'confirm' | 'reject', reviewer: string, notes: string) =>
    req<{ status: string }>(`/api/reviews/${encodeURIComponent(callId)}`, role, {
      method: 'POST',
      body: JSON.stringify({ decision, reviewer, notes }),
    }),
  getQuality: (role: Role) => req<any>('/api/quality', role),
}
