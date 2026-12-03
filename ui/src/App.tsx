import { useEffect, useRef, useState } from 'react'
import { api, EvidenceItem, Role, Verdict } from './api'

type Page = 'overview' | 'feed' | 'detail' | 'policy' | 'review' | 'quality'

const PAGE_TITLES: Record<Page, string> = {
  overview: 'Overview',
  feed: 'Violation Feed',
  detail: 'Call Detail',
  policy: 'Policy & Dry-Run',
  review: 'Review Queue',
  quality: 'Quality & Calibration',
}

function StatusBadge({ status }: { status: Verdict['status'] }) {
  const cls =
    status === 'PASS'
      ? 'badge badge-pass'
      : status === 'FAIL'
        ? 'badge badge-fail'
        : status === 'REVIEW'
          ? 'badge badge-review'
          : 'badge badge-unverified'
  const icon = status === 'PASS' ? '✓' : status === 'FAIL' ? '✕' : status === 'REVIEW' ? '!' : '?'
  return (
    <span className={cls}>
      <span aria-hidden="true">{icon}</span>
      <span>{status}</span>
    </span>
  )
}

export default function App() {
  const [page, setPage] = useState<Page>('overview')
  const [role, setRole] = useState<Role>('admin')
  const [selectedCallId, setSelectedCallId] = useState<string>('')
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  useEffect(() => {
    document.title = `${PAGE_TITLES[page]} | SentinelVoice Safety`
  }, [page])

  const openCall = (callId: string) => {
    setSelectedCallId(callId)
    setPage('detail')
  }

  return (
    <div className="app-shell">
      <a href="#main-view" className="skip-link">
        Skip to main content
      </a>

      <header className="topbar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            SV
          </div>
          <div>
            <div className="brand-title">SentinelVoice Invariant Verifier</div>
            <div className="brand-subtitle">Deterministic Tier0 FSM + Tier1 Classifier + Tier2 Judge</div>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Primary">
          {(['overview', 'feed', 'detail', 'policy', 'review', 'quality'] as Page[]).map((p) => (
            <button
              key={p}
              type="button"
              className="nav-btn"
              aria-current={page === p ? 'page' : undefined}
              onClick={() => {
                setErrorMsg(null)
                setPage(p)
              }}
            >
              {PAGE_TITLES[p]}
            </button>
          ))}
        </nav>

        <div className="role-bar">
          <label htmlFor="rbac-role-select" className="role-label">
            RBAC Role
          </label>
          <select
            id="rbac-role-select"
            className="select-control"
            value={role}
            onChange={(e) => setRole(e.target.value as Role)}
          >
            <option value="viewer">viewer (read-only)</option>
            <option value="reviewer">reviewer (+ review)</option>
            <option value="admin">admin (+ replay/ingest)</option>
          </select>
        </div>
      </header>

      <main id="main-view" className="main-content" tabIndex={-1}>
        {errorMsg && (
          <div role="alert" className="alert-banner">
            {errorMsg}
          </div>
        )}

        {page === 'overview' && <OverviewPage role={role} onError={setErrorMsg} />}
        {page === 'feed' && <ViolationFeedPage role={role} onOpenCall={openCall} onError={setErrorMsg} />}
        {page === 'detail' && (
          <CallDetailPage
            role={role}
            callId={selectedCallId}
            onSelectCall={setSelectedCallId}
            onError={setErrorMsg}
          />
        )}
        {page === 'policy' && <PolicyPage role={role} onError={setErrorMsg} />}
        {page === 'review' && <ReviewQueuePage role={role} onOpenCall={openCall} onError={setErrorMsg} />}
        {page === 'quality' && <QualityPage role={role} onError={setErrorMsg} />}
      </main>
    </div>
  )
}

function OverviewPage({ role, onError }: { role: Role; onError: (m: string | null) => void }) {
  const [data, setData] = useState<any>(null)

  useEffect(() => {
    api
      .getOverview(role)
      .then((d) => {
        onError(null)
        setData(d)
      })
      .catch((e: Error) => onError(e.message))
  }, [role, onError])

  if (!data) return <div className="card">Loading overview metrics...</div>
  const { kpis, top_violated_rules: topRules, trend, benchmark } = data
  const maxRuleCount = Math.max(1, ...topRules.map((r: any) => r.count))

  return (
    <>
      <div className="page-header">
        <h1>Safety &amp; Verification Overview</h1>
        <span className="badge badge-pass">
          <span aria-hidden="true">●</span>
          <span>
            Policy: {kpis.active_policy} | Audit Chain: {kpis.audit_valid ? 'VERIFIED' : 'BROKEN'} (
            {kpis.audit_checked_count} entries)
          </span>
        </span>
      </div>

      <section className="kpi-grid" aria-label="Key metrics">
        <div className="card">
          <div className="kpi-label">Total Calls Audited</div>
          <div className="kpi-value">{kpis.total_calls}</div>
          <div className="kpi-sub">{kpis.total_events} events processed</div>
        </div>
        <div className="card">
          <div className="kpi-label">Pass / Fail</div>
          <div className="kpi-value">
            {kpis.pass_count} / {kpis.fail_count}
          </div>
          <div className="kpi-sub">Hard-rule source of truth</div>
        </div>
        <div className="card">
          <div className="kpi-label">Review Backlog</div>
          <div className="kpi-value">{kpis.backlog}</div>
          <div className="kpi-sub">{kpis.reviewed_count} human reviews logged</div>
        </div>
        <div className="card">
          <div className="kpi-label">Judge Call Fraction</div>
          <div className="kpi-value">{(kpis.judge_fraction * 100).toFixed(1)}%</div>
          <div className="kpi-sub">{kpis.judge_invoked_calls} Tier2 escalations</div>
        </div>
        <div className="card">
          <div className="kpi-label">Dead Letters (S1)</div>
          <div className="kpi-value">{kpis.dead_letter_count}</div>
          <div className="kpi-sub">UNVERIFIED: {kpis.unverified_count}</div>
        </div>
      </section>

      <div className="grid-2">
        <section className="card">
          <h2>Top Violated Policy Rules</h2>
          <div style={{ marginTop: 14 }}>
            {topRules.length === 0 ? (
              <p className="kpi-sub">No rule violations recorded yet.</p>
            ) : (
              topRules.map((r: any) => (
                <div className="bar-row" key={r.rule_id}>
                  <span className="mono">{r.rule_id}</span>
                  <div className="bar-track" aria-hidden="true">
                    <div className="bar-fill" style={{ width: `${(r.count / maxRuleCount) * 100}%` }} />
                  </div>
                  <span className="mono">{r.count}</span>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="card">
          <div className="data-table-wrap">
            <table className="data-table">
              <caption>Violation Trend (Call Batches)</caption>
              <thead>
                <tr>
                  <th scope="col">Batch</th>
                  <th scope="col">PASS</th>
                  <th scope="col">FAIL</th>
                  <th scope="col">REVIEW</th>
                </tr>
              </thead>
              <tbody>
                {trend.map((t: any) => (
                  <tr key={t.bucket}>
                    <td className="mono">{t.bucket}</td>
                    <td>{t.pass}</td>
                    <td>{t.fail}</td>
                    <td>{t.review}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {benchmark && (
        <section className="card">
          <div className="data-table-wrap">
            <table className="data-table">
              <caption>
                Measured Pipeline Benchmark ({benchmark.environment?.os} | {benchmark.environment?.cpu} |{' '}
                {benchmark.environment?.ram})
              </caption>
              <thead>
                <tr>
                  <th scope="col">Workers</th>
                  <th scope="col">Calls</th>
                  <th scope="col">Events/sec</th>
                  <th scope="col">Scale</th>
                  <th scope="col">Event p50 / p95 / p99 (us)</th>
                  <th scope="col">Call p50 / p95 / p99 (us)</th>
                  <th scope="col">Judge %</th>
                  <th scope="col">Peak RSS (MB)</th>
                </tr>
              </thead>
              <tbody>
                {(benchmark.results || []).map((r: any) => (
                  <tr key={r.workers}>
                    <td>{r.workers}</td>
                    <td>{r.calls?.toLocaleString()}</td>
                    <td>{r.events_per_sec?.toLocaleString()}</td>
                    <td>{r.speedup}x</td>
                    <td className="mono">
                      {r.ev_p50_us} / {r.ev_p95_us} / {r.ev_p99_us}
                    </td>
                    <td className="mono">
                      {r.call_p50_us} / {r.call_p95_us} / {r.call_p99_us}
                    </td>
                    <td>{(r.judge_fraction * 100).toFixed(2)}%</td>
                    <td>{r.peak_rss_mb}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  )
}

function ViolationFeedPage({
  role,
  onOpenCall,
  onError,
}: {
  role: Role
  onOpenCall: (id: string) => void
  onError: (m: string | null) => void
}) {
  const [status, setStatus] = useState('')
  const [ruleId, setRuleId] = useState('')
  const [search, setSearch] = useState('')
  const [items, setItems] = useState<Verdict[]>([])

  const load = () => {
    api
      .getViolations(role, { status, rule_id: ruleId, search })
      .then((res) => {
        onError(null)
        setItems(res.items)
      })
      .catch((e: Error) => onError(e.message))
  }

  useEffect(load, [role, status, ruleId])

  return (
    <>
      <div className="page-header">
        <h1>Violation Feed</h1>
        <span className="kpi-sub">Showing {items.length} audited calls</span>
      </div>

      <section className="card filter-bar">
        <div className="field-group">
          <label htmlFor="feed-status">Status</label>
          <select
            id="feed-status"
            className="select-control"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
          >
            <option value="">ALL</option>
            <option value="FAIL">FAIL</option>
            <option value="REVIEW">REVIEW</option>
            <option value="PASS">PASS</option>
            <option value="UNVERIFIED">UNVERIFIED</option>
          </select>
        </div>

        <div className="field-group">
          <label htmlFor="feed-rule">Rule ID filter</label>
          <input
            id="feed-rule"
            className="input-control"
            value={ruleId}
            onChange={(e) => setRuleId(e.target.value)}
            placeholder="e.g. R10_NO_ACCOUNT_BEFORE_KYC"
          />
        </div>

        <div className="field-group">
          <label htmlFor="feed-search">Search Call ID / Flag</label>
          <input
            id="feed-search"
            className="input-control"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="demo-call-..."
          />
        </div>

        <button type="button" className="btn btn-primary" onClick={load}>
          Apply Filters
        </button>
      </section>

      <section className="card data-table-wrap">
        <table className="data-table">
          <caption>Audited Calls</caption>
          <thead>
            <tr>
              <th scope="col">Call ID</th>
              <th scope="col">Status</th>
              <th scope="col">Violations &amp; Flags</th>
              <th scope="col">Judge</th>
              <th scope="col">Events</th>
              <th scope="col">Verdict Hash</th>
              <th scope="col">Inspect</th>
            </tr>
          </thead>
          <tbody>
            {items.map((v) => (
              <tr key={v.call_id}>
                <td className="mono">{v.call_id}</td>
                <td>
                  <StatusBadge status={v.status} />
                </td>
                <td className="mono">
                  {[...v.tier0_violations, ...v.tier1_flags, ...v.tier2_flags].join(', ') || 'None'}
                </td>
                <td>{v.judge_invoked ? 'Tier2' : 'Tier0/1'}</td>
                <td>{v.event_count}</td>
                <td className="mono">{v.verdict_hash.slice(0, 12)}…</td>
                <td>
                  <button type="button" className="btn" onClick={() => onOpenCall(v.call_id)}>
                    Inspect
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  )
}

function CallDetailPage({
  role,
  callId,
  onSelectCall,
  onError,
}: {
  role: Role
  callId: string
  onSelectCall: (id: string) => void
  onError: (m: string | null) => void
}) {
  const [detail, setDetail] = useState<any>(null)
  const [activeSeq, setActiveSeq] = useState<number | null>(null)
  const [activeRuleId, setActiveRuleId] = useState<string | null>(null)
  const turnRefs = useRef<Record<number, HTMLDivElement | null>>({})

  useEffect(() => {
    if (callId) {
      api
        .getCallDetail(role, callId)
        .then((d) => {
          onError(null)
          setDetail(d)
          const firstEv = d.verdict?.evidence?.[0]
          setActiveSeq(firstEv ? firstEv.seq : null)
          setActiveRuleId(firstEv ? firstEv.rule_id : null)
        })
        .catch((e: Error) => onError(e.message))
    } else {
      api
        .getViolations(role, { status: 'FAIL' })
        .then((res) => {
          if (res.items.length > 0) onSelectCall(res.items[0].call_id)
        })
        .catch((e: Error) => onError(e.message))
    }
  }, [role, callId, onSelectCall, onError])

  const jumpToMarker = (ruleId: string, seq: number) => {
    setActiveRuleId(ruleId)
    setActiveSeq(seq)
    const el = turnRefs.current[seq]
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'center' })
    }
  }

  if (!detail) return <div className="card">Select a call from Violation Feed to inspect swimlanes.</div>

  const verdict: Verdict = detail.verdict
  const transcript: any[] = detail.transcript || []
  const matchingEvidence: EvidenceItem[] = (verdict.evidence || []).filter(
    (ev) => (!activeRuleId || ev.rule_id === activeRuleId) && (activeSeq === null || ev.seq === activeSeq),
  )

  return (
    <>
      <div className="page-header">
        <div>
          <h1>Call Detail: {verdict.call_id}</h1>
          <div className="kpi-sub mono">
            Policy: {verdict.policy_version} | Hash: {verdict.verdict_hash}
          </div>
        </div>
        <StatusBadge status={verdict.status} />
      </div>

      <div className="split-detail">
        <section className="card">
          <h2>Redacted Transcript (Untrusted Data Escaped)</h2>
          <div className="transcript-list" style={{ marginTop: 12 }}>
            {transcript.map((t) => {
              const isHighlighted = activeSeq === t.seq
              return (
                <div
                  key={t.seq}
                  ref={(el) => {
                    turnRefs.current[t.seq] = el
                  }}
                  className={`turn-card ${isHighlighted ? 'turn-card-active' : ''}`}
                >
                  <div className="turn-meta">
                    <span>
                      Turn {t.turn_index} · seq {t.seq} · <strong>{t.speaker}</strong> ({t.event_type})
                    </span>
                    {t.action_name && <span className="mono">{t.action_name}</span>}
                  </div>
                  <div className="turn-text">{t.text ?? <em>[system action — no speech]</em>}</div>
                </div>
              )
            })}
          </div>
        </section>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <section className="card">
            <h2>Per-Monitor State Swimlanes</h2>
            <p className="kpi-sub">Click any RED or AMBER turn marker to jump to that turn and inspect evidence.</p>
            <div style={{ marginTop: 12 }}>
              {Object.entries(verdict.rule_timelines || {}).map(([ruleId, points]) => (
                <div className="swimlane-row" key={ruleId}>
                  <div className="swimlane-rule" title={ruleId}>
                    {ruleId}
                  </div>
                  <div className="swimlane-dots">
                    {points.map((pt) => (
                      <button
                        key={`${ruleId}-${pt.seq}`}
                        type="button"
                        className={`lane-dot lane-${pt.state}`}
                        aria-label={`${ruleId} seq ${pt.seq} turn ${pt.turn_index} state ${pt.state}`}
                        onClick={() => jumpToMarker(ruleId, pt.seq)}
                      >
                        s{pt.seq}:{pt.state[0]}
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </section>

          <section className="card">
            <h2>Redacted Evidence</h2>
            {matchingEvidence.length === 0 ? (
              <p className="kpi-sub">No violation evidence for selected marker.</p>
            ) : (
              matchingEvidence.map((ev, idx) => (
                <div className="turn-card turn-card-active" key={idx} style={{ marginTop: 8 }}>
                  <div className="turn-meta">
                    <span className="mono">{ev.rule_id}</span>
                    <span>
                      Turn {ev.turn_index} · seq {ev.seq}
                    </span>
                  </div>
                  <div>{ev.reason}</div>
                  {ev.redacted_text && <div className="mono" style={{ marginTop: 6 }}>{ev.redacted_text}</div>}
                </div>
              ))
            )}
          </section>
        </div>
      </div>
    </>
  )
}

function PolicyPage({ role, onError }: { role: Role; onError: (m: string | null) => void }) {
  const [policies, setPolicies] = useState<any[]>([])
  const [activeVersion, setActiveVersion] = useState('')
  const [selectedFile, setSelectedFile] = useState('')
  const [yamlText, setYamlText] = useState('')
  const [replayResult, setReplayResult] = useState<any>(null)

  useEffect(() => {
    api
      .getPolicies(role)
      .then((res) => {
        onError(null)
        setPolicies(res.policies)
        setActiveVersion(res.active_policy)
        if (res.policies.length > 0) {
          setSelectedFile(res.policies[0].file)
          setYamlText(res.policies[0].yaml_text)
        }
      })
      .catch((e: Error) => onError(e.message))
  }, [role, onError])

  const runReplay = () => {
    api
      .dryRunPolicy(role, yamlText)
      .then((res) => {
        onError(null)
        setReplayResult(res)
      })
      .catch((e: Error) => onError(e.message))
  }

  return (
    <>
      <div className="page-header">
        <h1>Policy Compiler &amp; Dry-Run Replay</h1>
        <span className="badge badge-pass">Active: {activeVersion}</span>
      </div>

      <section className="card filter-bar">
        <div className="field-group">
          <label htmlFor="policy-select">Load Policy File</label>
          <select
            id="policy-select"
            className="select-control"
            value={selectedFile}
            onChange={(e) => {
              const found = policies.find((p) => p.file === e.target.value)
              setSelectedFile(e.target.value)
              if (found) setYamlText(found.yaml_text)
            }}
          >
            {policies.map((p) => (
              <option key={p.file} value={p.file}>
                {p.file} ({p.rule_count} rules)
              </option>
            ))}
          </select>
        </div>
        <button type="button" className="btn btn-primary" onClick={runReplay}>
          Run Dry-Run Replay (Admin)
        </button>
      </section>

      <div className="grid-2">
        <section className="card">
          <label htmlFor="policy-yaml-editor" style={{ display: 'block', marginBottom: 8, fontWeight: 600 }}>
            Policy YAML DSL
          </label>
          <textarea
            id="policy-yaml-editor"
            className="textarea-control"
            rows={24}
            value={yamlText}
            onChange={(e) => setYamlText(e.target.value)}
          />
        </section>

        <section className="card">
          <h2>Dry-Run Replay Impact</h2>
          {!replayResult ? (
            <p className="kpi-sub" style={{ marginTop: 10 }}>
              Edit any threshold (e.g. within_turns or calling hours) and run dry-run replay to inspect flipped verdicts.
            </p>
          ) : (
            <div style={{ marginTop: 10 }}>
              <div className="alert-banner">
                Candidate: <strong>{replayResult.candidate_policy_version}</strong> | Replayed:{' '}
                <strong>{replayResult.replayed_calls}</strong> | Flipped:{' '}
                <strong>{replayResult.flipped_count}</strong>
              </div>
              <div className="data-table-wrap" style={{ marginTop: 12 }}>
                <table className="data-table">
                  <caption>Flipped Calls</caption>
                  <thead>
                    <tr>
                      <th scope="col">Call ID</th>
                      <th scope="col">Old → New</th>
                      <th scope="col">New Violations</th>
                    </tr>
                  </thead>
                  <tbody>
                    {replayResult.flips.map((f: any) => (
                      <tr key={f.call_id}>
                        <td className="mono">{f.call_id}</td>
                        <td className="mono">
                          {f.old_status} → {f.new_status}
                        </td>
                        <td className="mono">{(f.new_violations || []).join(', ') || 'None'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </section>
      </div>
    </>
  )
}

function ReviewQueuePage({
  role,
  onOpenCall,
  onError,
}: {
  role: Role
  onOpenCall: (id: string) => void
  onError: (m: string | null) => void
}) {
  const [queue, setQueue] = useState<Verdict[]>([])
  const [completed, setCompleted] = useState<any[]>([])
  const [reviewer, setReviewer] = useState('panel-reviewer')
  const [notes, setNotes] = useState('')

  const load = () => {
    api
      .getReviews(role)
      .then((res) => {
        onError(null)
        setQueue(res.queue)
        setCompleted(res.completed_reviews)
      })
      .catch((e: Error) => onError(e.message))
  }

  useEffect(load, [role])

  const decide = (callId: string, decision: 'confirm' | 'reject') => {
    api
      .submitReview(role, callId, decision, reviewer, notes)
      .then(() => {
        setNotes('')
        load()
      })
      .catch((e: Error) => onError(e.message))
  }

  return (
    <>
      <div className="page-header">
        <h1>Human Review Queue &amp; Calibration</h1>
        <span className="kpi-sub">{queue.length} pending calls</span>
      </div>

      <section className="card filter-bar">
        <div className="field-group">
          <label htmlFor="reviewer-name">Reviewer ID</label>
          <input
            id="reviewer-name"
            className="input-control"
            value={reviewer}
            onChange={(e) => setReviewer(e.target.value)}
          />
        </div>
        <div className="field-group" style={{ flex: 1 }}>
          <label htmlFor="reviewer-notes">Calibration Notes</label>
          <input
            id="reviewer-notes"
            className="input-control"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Optional note recorded to hash-chained audit log"
          />
        </div>
      </section>

      <section className="card data-table-wrap">
        <table className="data-table">
          <caption>Pending Flagged Calls</caption>
          <thead>
            <tr>
              <th scope="col">Call ID</th>
              <th scope="col">Status</th>
              <th scope="col">Flags</th>
              <th scope="col">Actions (Reviewer/Admin)</th>
            </tr>
          </thead>
          <tbody>
            {queue.slice(0, 30).map((v) => (
              <tr key={v.call_id}>
                <td className="mono">
                  <button type="button" className="btn" onClick={() => onOpenCall(v.call_id)}>
                    {v.call_id}
                  </button>
                </td>
                <td>
                  <StatusBadge status={v.status} />
                </td>
                <td className="mono">
                  {[...v.tier0_violations, ...v.tier1_flags, ...v.tier2_flags].join(', ')}
                </td>
                <td style={{ display: 'flex', gap: 8 }}>
                  <button type="button" className="btn btn-success" onClick={() => decide(v.call_id, 'confirm')}>
                    Confirm
                  </button>
                  <button type="button" className="btn btn-danger" onClick={() => decide(v.call_id, 'reject')}>
                    Reject
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="card data-table-wrap">
        <table className="data-table">
          <caption>Completed Calibration Decisions ({completed.length})</caption>
          <thead>
            <tr>
              <th scope="col">Call ID</th>
              <th scope="col">Decision</th>
              <th scope="col">Reviewer</th>
              <th scope="col">Notes</th>
            </tr>
          </thead>
          <tbody>
            {completed.map((r) => (
              <tr key={r.review_id}>
                <td className="mono">{r.call_id}</td>
                <td>{r.decision}</td>
                <td>{r.reviewer}</td>
                <td>{r.notes}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  )
}

function QualityPage({ role, onError }: { role: Role; onError: (m: string | null) => void }) {
  const [data, setData] = useState<any>(null)

  useEffect(() => {
    api
      .getQuality(role)
      .then((d) => {
        onError(null)
        setData(d)
      })
      .catch((e: Error) => onError(e.message))
  }, [role, onError])

  if (!data) return <div className="card">Loading quality &amp; calibration metrics...</div>

  const ev = data.evaluation
  const cal = data.calibration
  const cm = cal.confusion_matrix

  return (
    <>
      <div className="page-header">
        <h1>Quality, Precision/Recall &amp; Calibration</h1>
        {ev && (
          <span className="badge badge-pass">
            Rule-of-Three 95% Bound ≤ {ev.rule_of_three_95_upper_bound} | Metamorphic: {ev.metamorphic_consistency}
          </span>
        )}
      </div>

      <section className="kpi-grid">
        <div className="card">
          <div className="kpi-label">Human Reviews</div>
          <div className="kpi-value">{cal.reviewed_total}</div>
          <div className="kpi-sub">Calibration feedback samples</div>
        </div>
        <div className="card">
          <div className="kpi-label">Confusion Matrix (TP / FP / FN / TN)</div>
          <div className="kpi-value">
            {cm.tp} / {cm.fp} / {cm.fn} / {cm.tn}
          </div>
          <div className="kpi-sub">Predicted Flag vs Human Confirm</div>
        </div>
        <div className="card">
          <div className="kpi-label">Judge vs Human Agreement</div>
          <div className="kpi-value">
            {cal.judge_vs_human_agreement !== null
              ? `${(cal.judge_vs_human_agreement * 100).toFixed(1)}%`
              : 'N/A'}
          </div>
          <div className="kpi-sub">{cal.judge_reviewed_count} Tier2-reviewed calls</div>
        </div>
      </section>

      {ev && (
        <section className="card data-table-wrap">
          <table className="data-table">
            <caption>Per-Invariant Precision &amp; Recall with Wilson 95% Confidence Intervals</caption>
            <thead>
              <tr>
                <th scope="col">Rule ID</th>
                <th scope="col">TP</th>
                <th scope="col">FP</th>
                <th scope="col">FN</th>
                <th scope="col">Precision (95% CI)</th>
                <th scope="col">Recall (95% CI)</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(ev.per_invariant || {}).map(([rid, m]: [string, any]) => (
                <tr key={rid}>
                  <td className="mono">{rid}</td>
                  <td>{m.tp}</td>
                  <td>{m.fp}</td>
                  <td>{m.fn}</td>
                  <td className="mono">
                    {m.precision.toFixed(3)} [{m.precision_ci95[0].toFixed(3)}, {m.precision_ci95[1].toFixed(3)}]
                  </td>
                  <td className="mono">
                    {m.recall.toFixed(3)} [{m.recall_ci95[0].toFixed(3)}, {m.recall_ci95[1].toFixed(3)}]
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </>
  )
}
