import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Check, Download, FileText, GitPullRequest, Play, Plus, RefreshCw, RotateCcw, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { api, downloadReport } from '../api';
import { useAuth } from '../auth';
import { Badge, Card, ErrorBox, KeyVals, Modal, Notice, PageHeader, Pagination, Score, Spinner, Stat, Table, Tabs, fmtDate, labelize, riskTone, statusTone, useFetch } from '../ui';

export function Remediation() {
  const { can, user } = useAuth();
  const [params, setParams] = useSearchParams();
  const [tab, setTab] = useState(params.get('tab') || 'proposals');
  const [page, setPage] = useState(1);
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [note, setNote] = useState('');
  const proposals = useFetch(() => api(`/api/v1/proposals?page=${page}&page_size=15`), [page]);
  const approvals = useFetch(() => api('/api/v1/approvals?page=1&page_size=25'), []);
  const policy = useFetch(() => api('/api/v1/policy'));
  const proposalId = params.get('proposal');
  const detail = useFetch(() => (proposalId ? api(`/api/v1/proposals/${proposalId}`) : Promise.resolve(null)), [proposalId]);
  const open = (id: number) => { setNote(''); setErr(null); setParams({ proposal: String(id) }); };
  const close = () => { params.delete('proposal'); setParams(params); };
  const refresh = () => { proposals.reload(); approvals.reload(); detail.reload(); };

  const act = async (label: string, fn: () => Promise<any>) => {
    setBusy(label);
    setErr(null);
    try {
      await fn();
      refresh();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(null);
    }
  };

  const decide = (approvalId: number, decision: 'approved' | 'rejected') => act(decision, () => api(`/api/v1/approvals/${approvalId}/decision`, { method: 'POST', body: { decision, note: note.trim() || null } }));

  const p = detail.data;
  const counts = proposals.data?.counts || {};
  const approvalCounts = approvals.data?.counts || {};
  return (
    <div>
      <PageHeader
        eyebrow="Autonomous Remediation Center"
        title="Proposals, approvals and verified closure"
        subtitle="Agents propose trusted-template changes. A Remediation Approver must approve. The requester cannot approve their own work. Implementation and verification are separate steps."
        actions={<button className="btn btn-sm" onClick={refresh}><RefreshCw size={14} /> Refresh</button>}
      />
      {policy.data && (
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <Badge tone="violet">Autonomy mode: {labelize(policy.data.policy.mode)}</Badge>
          <Badge tone={policy.data.policy.kill_switch ? 'crit' : 'ok'}>Kill switch: {policy.data.policy.kill_switch ? 'engaged' : 'released'}</Badge>
          <span className="text-xs muted">Policy v{policy.data.policy.version} · risk threshold {policy.data.policy.risk_threshold} · max blast radius {policy.data.policy.max_blast_radius}</span>
        </div>
      )}
      <Tabs
        active={tab}
        onChange={(k) => { setTab(k); setPage(1); }}
        tabs={[
          { key: 'proposals', label: 'Proposals', count: Object.values(counts).reduce((a: any, b: any) => a + b, 0) as number },
          { key: 'approvals', label: 'Approval queue', count: approvalCounts.pending || 0 },
        ]}
      />
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}
      {tab === 'proposals' && (
        proposals.error ? <ErrorBox message={proposals.error} onRetry={proposals.reload} /> : proposals.loading && !proposals.data ? <Spinner /> : (
          <Card padded={false}>
            <Table
              onRowClick={(r) => open(r.id)}
              rows={proposals.data?.items || []}
              empty="No remediation proposals yet."
              columns={[
                { key: 'id', label: 'Proposal', render: (r) => <span className="mono text-xs">#{r.id}</span> },
                { key: 'title', label: 'Title & finding', render: (r) => (<div><div className="font-medium">{r.title}</div><div className="text-xs muted">{r.finding_code ? `${r.finding_code} · ${r.finding_title}` : r.alert_title || 'Response action'}</div></div>) },
                { key: 'proposal_type', label: 'Type', render: (r) => <Badge tone={r.proposal_type === 'containment' ? 'crit' : 'muted'}>{labelize(r.proposal_type)}</Badge> },
                { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
                { key: 'blast_radius', label: 'Blast radius', render: (r) => labelize(r.blast_radius) },
                { key: 'created_by', label: 'Created by', render: (r) => <div><div>{r.created_by}</div><div className="text-xs muted">{fmtDate(r.created_at)}</div></div> },
              ]}
            />
            <div className="px-4 pb-4"><Pagination pagination={proposals.data?.pagination} onPage={setPage} /></div>
          </Card>
        )
      )}
      {tab === 'approvals' && (
        approvals.error ? <ErrorBox message={approvals.error} onRetry={approvals.reload} /> : approvals.loading && !approvals.data ? <Spinner /> : (
          <div className="space-y-3">
            <Notice>Separation of duties: only a user with the Remediation Approver role can decide, and never on a request they raised. Signed-in user: {user?.name} ({user?.role_label || user?.role}).</Notice>
            <Card padded={false}>
              <Table
                rows={approvals.data?.items || []}
                empty="No approvals in the queue."
                columns={[
                  { key: 'id', label: 'Request', render: (r) => <span className="mono text-xs">#{r.id}</span> },
                  { key: 'item', label: 'Item', render: (r) => (<div><div className="font-medium">{r.proposal?.title || 'Proposal'}</div><div className="text-xs muted">{r.finding_code ? `${r.finding_code} · ${r.finding_title}` : 'Containment response'} · requested by {r.requested_by}</div></div>) },
                  { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
                  { key: 'decided', label: 'Decision', render: (r) => r.decided_by ? <div><div>{r.decided_by}</div><div className="text-xs muted">{fmtDate(r.decided_at)}</div></div> : <span className="muted text-xs">Pending</span> },
                  { key: 'note', label: 'Note', render: (r) => <span className="text-xs muted">{r.decision_note || '—'}</span> },
                  {
                    key: 'actions',
                    label: '',
                    render: (r) => r.status === 'pending' ? (
                      <div className="flex gap-1.5 flex-wrap">
                        <button className="btn btn-sm" disabled={!r.can_decide} onClick={() => open(r.proposal_id)}>Open</button>
                        <button className="btn btn-primary btn-sm" disabled={busy !== null || !r.can_decide} onClick={() => decide(r.id, 'approved')}><Check size={13} /> Approve</button>
                        <button className="btn btn-danger btn-sm" disabled={busy !== null || !r.can_decide} onClick={() => decide(r.id, 'rejected')}><X size={13} /> Reject</button>
                      </div>
                    ) : (
                      <button className="btn btn-sm" onClick={() => open(r.proposal_id)}>Open</button>
                    ),
                  },
                ]}
              />
            </Card>
            <div className="text-xs muted">Approve and Reject buttons are disabled unless the signed-in user is the Remediation Approver and is not the requester. Switch role in the top bar to test separation of duties.</div>
          </div>
        )
      )}

      <Modal open={Boolean(proposalId)} onClose={close} title={p ? `Proposal #${p.id} · ${p.title}` : 'Proposal'} wide>
        {detail.loading && !p ? <Spinner /> : detail.error ? <ErrorBox message={detail.error} onRetry={detail.reload} /> : p && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={statusTone(p.status)}>{labelize(p.status)}</Badge>
              <Badge tone={p.proposal_type === 'containment' ? 'crit' : 'muted'}>{labelize(p.proposal_type)}</Badge>
              <span className="text-xs muted">Created by {p.created_by} · {fmtDate(p.created_at)}</span>
              {p.finding && <Link className="btn btn-sm" to={`/findings/${p.finding.id}`} onClick={close}>Open finding</Link>}
            </div>
            {p.status === 'pending_approval' && p.approval && (
              <div className="card-soft p-3 space-y-2">
                <div className="text-sm font-semibold">Human approval required</div>
                <div className="text-xs muted">Approval #{p.approval.id} is pending. Requested by {p.approval.requested_by}. Approver role: {labelize(p.approval.approver_role)}.</div>
                {can('approval:decide') && p.approval.status === 'pending' && user?.name?.trim().toLowerCase() !== p.approval.requested_by?.trim().toLowerCase() && user?.role === p.approval.approver_role ? (
                  <div className="flex flex-col sm:flex-row gap-2">
                    <input className="input" placeholder="Decision note (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
                    <button className="btn btn-primary btn-sm" disabled={busy !== null} onClick={() => decide(p.approval.id, 'approved')}><Check size={13} /> Approve</button>
                    <button className="btn btn-danger btn-sm" disabled={busy !== null} onClick={() => decide(p.approval.id, 'rejected')}><X size={13} /> Reject</button>
                  </div>
                ) : (
                  <div className="text-xs muted">You cannot decide this request. Only a Remediation Approver who is not the requester can approve or reject.</div>
                )}
              </div>
            )}
            {p.approvals?.length > 0 && (
              <div>
                <div className="eyebrow mb-2">Approval records</div>
                {p.approvals.map((a: any) => (
                  <div key={a.id} className="card-soft p-2.5 text-xs mb-1.5 flex flex-wrap items-center gap-2">
                    <Badge tone={statusTone(a.status)}>{labelize(a.status)}</Badge>
                    <span>requested by {a.requested_by}</span>
                    {a.decided_by && <span>· decided by {a.decided_by} at {fmtDate(a.decided_at)}</span>}
                    {a.decision_note && <span className="muted">· “{a.decision_note}”</span>}
                  </div>
                ))}
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              {can('remediation:implement') && p.status === 'approved' && (
                <button className="btn btn-primary btn-sm" disabled={busy !== null} onClick={() => act('implement', () => api(`/api/v1/proposals/${p.id}/implement`, { method: 'POST' }))}><Play size={13} /> {busy === 'implement' ? 'Implementing…' : 'Implement approved change'}</button>
              )}
              {can('remediation:verify') && ['implemented', 'verification_failed'].includes(p.status) && (
                <button className="btn btn-primary btn-sm" disabled={busy !== null} onClick={() => act('verify', () => api(`/api/v1/proposals/${p.id}/verify`, { method: 'POST' }))}><ShieldCheck size={13} /> {busy === 'verify' ? 'Verifying…' : 'Verify fix and regression'}</button>
              )}
              {can('remediation:implement') && ['implemented', 'verification_failed'].includes(p.status) && (
                <button className="btn btn-sm" disabled={busy !== null} onClick={() => act('rollback', () => api(`/api/v1/proposals/${p.id}/rollback`, { method: 'POST' }))}><RotateCcw size={13} /> {busy === 'rollback' ? 'Rolling back…' : 'Roll back change'}</button>
              )}
              {p.proposal_type === 'containment' && p.status === 'approved' && can('remediation:contain') && (
                <button className="btn btn-danger btn-sm" disabled={busy !== null} onClick={() => act('execute', () => api(`/api/v1/containment/${p.id}/execute`, { method: 'POST' }))}>{busy === 'execute' ? 'Executing…' : 'Execute containment (demo only)'}</button>
              )}
            </div>
            <KeyVals
              rows={[
                ['Root cause', p.root_cause],
                ['Proposed change', p.proposed_change],
                ['Affected resources', (p.affected_resources || []).join(', ') || '—'],
                ['Expected improvement', p.expected_improvement],
                ['Operational impact', p.operational_impact],
                ['Blast radius', labelize(p.blast_radius)],
                ['Required approvals', (p.required_approvals || []).map(labelize).join(', ') || '—'],
                ['Verification plan', p.verification_plan],
                ['Rollback plan', p.rollback_plan],
                ['Implemented at', fmtDate(p.implemented_at)],
                ['Verified at', fmtDate(p.verified_at)],
              ]}
            />
            {p.patch_diff && (
              <div>
                <div className="eyebrow mb-1.5">Patch diff</div>
                <pre className="pre card-soft p-3 overflow-x-auto">{p.patch_diff}</pre>
              </div>
            )}
            {p.sandbox_test && Object.keys(p.sandbox_test).length > 0 && (
              <div>
                <div className="eyebrow mb-1.5">Sandbox test evidence</div>
                <div className="card-soft p-3 space-y-2 text-xs">
                  <div className="flex flex-wrap gap-1.5">
                    <Badge tone={statusTone(p.sandbox_test.status)}>Sandbox {labelize(p.sandbox_test.status)}</Badge>
                    {p.sandbox_test.sandbox && <Badge tone="muted">Isolation: {labelize(p.sandbox_test.sandbox.isolation)}</Badge>}
                    {p.sandbox_test.sandbox && <Badge tone={p.sandbox_test.sandbox.production_write_access ? 'crit' : 'ok'}>Production write: {p.sandbox_test.sandbox.production_write_access ? 'yes' : 'no'}</Badge>}
                    {p.sandbox_test.demo_only && <Badge tone="high">Demo only</Badge>}
                  </div>
                  {(p.sandbox_test.tests || []).map((t: any, i: number) => (
                    <div key={i}><span style={{ color: t.passed ? 'var(--ok)' : 'var(--crit)', fontWeight: 700 }}>{t.passed ? 'PASS' : 'FAIL'}</span> {t.name} — <span className="muted">{t.detail}</span></div>
                  ))}
                  {(p.sandbox_test.verification?.checks || []).map((c: any, i: number) => (
                    <div key={`v${i}`}><span style={{ color: c.passed ? 'var(--ok)' : 'var(--crit)', fontWeight: 700 }}>{c.passed ? 'PASS' : 'FAIL'}</span> {c.label} — <span className="muted">{c.detail}</span></div>
                  ))}
                  {p.sandbox_test.sandbox?.notice && <div className="muted">{p.sandbox_test.sandbox.notice}</div>}
                </div>
              </div>
            )}
            {p.workflow && (
              <div>
                <div className="eyebrow mb-1.5">Workflow</div>
                <Link className="btn btn-sm" to={`/operations?id=${p.workflow.id}`} onClick={close}>Open workflow run #{p.workflow.id} · {labelize(p.workflow.status)}</Link>
              </div>
            )}
            {p.pull_request && (
              <div className="text-xs muted">Local draft package {p.pull_request.number} · branch {p.pull_request.branch} · nothing was pushed or merged.</div>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}

export function PullRequests() {
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/pull-requests?page_size=50'));
  const [selected, setSelected] = useState<any>(null);
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  return (
    <div>
      <PageHeader eyebrow="Pull Request & Patch Management" title="Draft patch packages" subtitle={data.provider_status} actions={<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>} />
      <div className="mb-4"><Notice tone="warn">No source-control provider is connected. CoadBeat never merges code automatically. Draft packages stay local until an operator enables and authorises a connector.</Notice></div>
      <Card padded={false}>
        <Table
          onRowClick={setSelected}
          rows={data.items || []}
          empty="No patch packages yet."
          columns={[
            { key: 'number', label: 'Package', render: (r) => <span className="mono text-xs">{r.number}</span> },
            { key: 'title', label: 'Title', render: (r) => (<div><div className="font-medium">{r.title}</div><div className="text-xs muted">{r.proposal?.remediation_key} · branch {r.branch}</div></div>) },
            { key: 'finding', label: 'Finding', render: (r) => r.finding_code ? <Link className="link mono text-xs" to={`/findings/${r.proposal?.finding_id}`} onClick={(e) => e.stopPropagation()}>{r.finding_code}</Link> : '—' },
            { key: 'diff_stat', label: 'Diff', render: (r) => <span className="text-xs muted">{r.diff_stat}</span> },
            { key: 'provider', label: 'Provider', render: (r) => <Badge tone="muted">{r.provider} (local)</Badge> },
            { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
            { key: 'created', label: 'Created', render: (r) => <div><div>{r.created_by}</div><div className="text-xs muted">{fmtDate(r.created_at)}</div></div> },
          ]}
        />
      </Card>
      <Modal open={Boolean(selected)} onClose={() => setSelected(null)} title={selected ? `${selected.number} · ${selected.title}` : ''} wide>
        {selected && (
          <div className="space-y-4">
            <KeyVals rows={[['Branch', selected.branch], ['Provider', `${selected.provider} — not connected, nothing pushed or merged`], ['Status', labelize(selected.status)], ['Finding', selected.finding_code ? `${selected.finding_code} · ${selected.finding_title}` : '—'], ['Note', selected.note]]} />
            {selected.proposal?.patch_diff && (<div><div className="eyebrow mb-1.5">Patch diff</div><pre className="pre card-soft p-3 overflow-x-auto">{selected.proposal.patch_diff}</pre></div>)}
            {(!selected.proposal?.patch_diff) && <Notice>This proposal is a manual configuration change plan. No code diff exists for it.</Notice>}
          </div>
        )}
      </Modal>
    </div>
  );
}

export function Compliance() {
  const { can } = useAuth();
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/compliance'));
  const [framework, setFramework] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const generate = async () => {
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const res = await api('/api/v1/compliance/evidence', { method: 'POST' });
      await downloadReport(res.download_url, `compliance-evidence-${res.report_id}.json`);
      setMsg(`Evidence package #${res.report_id} generated and downloaded. It is also listed in Reports & Analytics.`);
      reload();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  const s = data.summary;
  const controls = (data.controls || []).filter((c: any) => !framework || c.framework === framework);
  return (
    <div>
      <PageHeader
        eyebrow="Compliance & Evidence"
        title="Framework mapping and evidence package"
        subtitle={data.notice}
        actions={<>{can('compliance:evidence') && <button className="btn btn-primary btn-sm" onClick={generate} disabled={busy}><Download size={14} /> {busy ? 'Generating…' : 'Generate evidence package'}</button>}<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button></>}
      />
      {msg && <div className="mb-4"><Notice tone="ok">{msg}</Notice></div>}
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 mb-4">
        <Stat label="Frameworks" value={s.frameworks} />
        <Stat label="Controls mapped" value={s.controls} />
        <Stat label="Implemented" value={s.implemented} tone="text-acid-600 dark:text-acid-400" />
        <Stat label="Partial" value={s.partial} tone="text-signal-amber" />
        <Stat label="Weighted coverage" value={`${s.coverage_percent}%`} hint="Partial controls count as half; not a certification" />
      </div>
      <div className="flex flex-wrap gap-1.5 mb-4">
        <button className={`btn btn-sm ${!framework ? 'btn-primary' : ''}`} onClick={() => setFramework('')}>All frameworks</button>
        {(data.frameworks || []).map((f: any) => (
          <button key={f.framework} className={`btn btn-sm ${framework === f.framework ? 'btn-primary' : ''}`} onClick={() => setFramework(f.framework)}>{f.framework} · {f.coverage_percent}%</button>
        ))}
      </div>
      <div className="grid lg:grid-cols-[340px_1fr] gap-4">
        <Card title="Framework coverage">
          <div className="space-y-2.5">
            {(data.frameworks || []).map((f: any) => (
              <div key={f.framework}>
                <div className="flex items-center justify-between text-sm"><span className="font-medium">{f.framework}</span><span className="tabular-nums muted text-xs">{f.coverage_percent}%</span></div>
                <div className="h-1.5 rounded-full overflow-hidden mt-1" style={{ background: 'var(--line)' }}><div className="h-full rounded-full" style={{ width: `${f.coverage_percent}%`, background: f.coverage_percent >= 70 ? 'var(--ok)' : f.coverage_percent >= 40 ? 'var(--alarm)' : 'var(--crit)' }} /></div>
                <div className="text-[11px] muted mt-1">{f.implemented} implemented · {f.partial} partial · {f.not_implemented} not implemented</div>
              </div>
            ))}
          </div>
          <div className="text-[11px] muted mt-4">{data.retention}</div>
        </Card>
        <Card title={`Controls${framework ? ` · ${framework}` : ''}`} padded={false}>
          <Table
            rows={controls}
            columns={[
              { key: 'control_id', label: 'Control', render: (r) => (<div><div className="mono text-xs font-semibold">{r.control_id}</div><div className="text-[11px] muted">{r.framework}</div></div>) },
              { key: 'title', label: 'Title', render: (r) => (<div><div>{r.title}</div><div className="text-xs muted">{(r.evidence || []).map((e: any) => e.evidence || JSON.stringify(e)).join('; ')}</div></div>) },
              { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
              { key: 'owner', label: 'Owner', render: (r) => <div><div className="text-xs">{r.owner}</div><div className="text-[11px] muted">{fmtDate(r.last_checked_at)}</div></div> },
            ]}
          />
        </Card>
      </div>
    </div>
  );
}

export function Exceptions() {
  const { can, user } = useAuth();
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(1);
  const [busy, setBusy] = useState<number | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [note, setNote] = useState('');
  const { data, loading, error, reload } = useFetch(() => api(`/api/v1/exceptions?page=${page}&page_size=15${status ? `&status=${status}` : ''}`), [page, status]);
  const decide = async (id: number, decision: 'approved' | 'rejected') => {
    setBusy(id);
    setErr(null);
    try {
      await api(`/api/v1/exceptions/${id}/decision`, { method: 'POST', body: { decision, note: note.trim() || null } });
      setNote('');
      reload();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(null);
    }
  };
  const counts = data?.counts || {};
  const tabs = [{ key: '', label: 'All' }, ...['pending_approval', 'approved', 'rejected', 'expired'].map((k) => ({ key: k, label: labelize(k), count: counts[k] || 0 }))];
  return (
    <div>
      <PageHeader eyebrow="Risk Register & Exceptions" title="Time-limited risk acceptance" subtitle="Request an exception from any open finding. A Remediation Approver must decide. Approved exceptions move the finding to Accepted and expire automatically." actions={<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>} />
      <Tabs tabs={tabs} active={status} onChange={(k) => { setStatus(k); setPage(1); }} />
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}
      {error && <ErrorBox message={error} onRetry={reload} />}
      {loading && !data ? <Spinner /> : (
        <Card padded={false}>
          <Table
            rows={data?.items || []}
            empty="No risk exceptions."
            columns={[
              { key: 'id', label: 'Exception', render: (r) => <span className="mono text-xs">#{r.id}</span> },
              { key: 'finding', label: 'Finding', render: (r) => r.finding_id ? (<div><Link className="link mono text-xs" to={`/findings/${r.finding_id}`}>{r.finding_code}</Link><div className="text-xs muted">{r.finding_title}</div></div>) : '—' },
              { key: 'reason', label: 'Justification', render: (r) => <span className="text-xs">{r.reason}</span> },
              { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
              { key: 'expires_at', label: 'Expires', render: (r) => fmtDate(r.expires_at) },
              { key: 'requested', label: 'Requested by', render: (r) => <div><div>{r.requested_by}</div>{r.approved_by && <div className="text-xs muted">decided by {r.approved_by}</div>}</div> },
              {
                key: 'actions',
                label: '',
                render: (r) => r.can_decide ? (
                  <div className="flex gap-1.5">
                    <button className="btn btn-primary btn-sm" disabled={busy !== null} onClick={() => decide(r.id, 'approved')}><Check size={13} /> Approve</button>
                    <button className="btn btn-danger btn-sm" disabled={busy !== null} onClick={() => decide(r.id, 'rejected')}><X size={13} /> Reject</button>
                  </div>
                ) : r.status === 'pending_approval' ? <span className="text-[11px] muted">Awaiting {data.approver_role_label}{can('approval:decide') && user?.role !== 'remediation_approver' ? '' : ''}</span> : null,
              },
            ]}
          />
          <div className="px-4 pb-4 flex flex-col sm:flex-row sm:items-center gap-2">
            {can('approval:decide') && <input className="input max-w-sm" placeholder="Optional decision note for Approve / Reject" value={note} onChange={(e) => setNote(e.target.value)} />}
            <Pagination pagination={data?.pagination} onPage={setPage} />
          </div>
        </Card>
      )}
    </div>
  );
}

const ALL_ACTIONS = ['apply_change', 'execute_remediation', 'sandbox_test', 'create_pr_draft', 'create_ticket', 'contain_asset', 'isolate_identity', 'block_network'];

export function Policy() {
  const { can } = useAuth();
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/policy'));
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [killReason, setKillReason] = useState('');
  const [form, setForm] = useState<any>(null);
  const editable = can('policy:manage');
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  const p = form || data.policy;

  const save = async () => {
    setSaving(true);
    setErr(null);
    setMsg(null);
    try {
      const res = await api('/api/v1/policy', {
        method: 'PATCH',
        body: {
          mode: p.mode,
          risk_threshold: Number(p.risk_threshold),
          max_blast_radius: Number(p.max_blast_radius),
          rollback_required: Boolean(p.rollback_required),
          allowed_actions: p.allowed_actions,
          authorized_assets: String(p.assetsText ?? '').trim() === '*' ? ['*'] : String(p.assetsText ?? '').split(',').map((x: string) => x.trim()).filter(Boolean),
          execution_window: p.execution_window,
        },
      });
      setMsg(`Policy saved as version ${res.policy.version}. ${Object.keys(res.changed || {}).length} field(s) changed.`);
      setForm(null);
      reload();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setSaving(false);
    }
  };

  const killSwitch = async (engaged: boolean) => {
    setSaving(true);
    setErr(null);
    setMsg(null);
    try {
      await api('/api/v1/policy/kill-switch', { method: 'POST', body: { engaged, reason: killReason.trim() || (engaged ? 'Emergency stop engaged from console.' : 'Kill switch released from console.') } });
      setMsg(engaged ? 'Emergency kill switch engaged. All execution is blocked.' : 'Kill switch released.');
      setKillReason('');
      reload();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setSaving(false);
    }
  };

  const current = { ...p, assetsText: form?.assetsText ?? (Array.isArray(data.policy.authorized_assets) ? data.policy.authorized_assets.join(',') : '*') };
  const update = (patch: any) => setForm({ ...current, ...patch });

  return (
    <div>
      <PageHeader
        eyebrow="Security Policy Management"
        title="Autonomy policy and guardrails"
        subtitle={data.immutable_notice}
        actions={<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>}
      />
      {msg && <div className="mb-4"><Notice tone="ok">{msg}</Notice></div>}
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <Badge tone={data.policy.kill_switch ? 'crit' : 'ok'}>Kill switch: {data.policy.kill_switch ? 'ENGAGED' : 'released'}</Badge>
        <Badge tone="violet">Version {data.policy.version}</Badge>
        <span className="text-xs muted">Last changed by {data.policy.updated_by} · {fmtDate(data.policy.updated_at)}</span>
        {!editable && <Badge tone="high">Read-only for your role</Badge>}
      </div>
      {data.policy.kill_switch && (
        <div className="mb-4">
          <Notice tone="warn">The emergency kill switch is active. Workflows, implementation and containment are blocked until it is released.</Notice>
        </div>
      )}
      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <Card className="lg:col-span-2" title="Autonomy mode" subtitle="Choose how far CoadBeat may act without a human">
          <div className="grid sm:grid-cols-2 gap-2">
            {(data.modes || []).map((m: any) => (
              <button key={m.key} disabled={!editable} onClick={() => update({ mode: m.key })} className="card-soft p-3 text-left" style={{ borderColor: current.mode === m.key ? 'var(--accent)' : undefined, cursor: editable ? 'pointer' : 'default' }}>
                <div className="flex items-center justify-between"><span className="font-semibold text-sm">{m.name}</span>{current.mode === m.key && <Badge tone="ok">Selected</Badge>}</div>
                <div className="text-xs muted mt-1">{m.summary}</div>
              </button>
            ))}
          </div>
        </Card>
        <Card title="Emergency stop" subtitle="Immediate, audited and tenant-wide">
          <p className="text-xs muted mb-3">Engaging the kill switch blocks all agent and policy-driven execution. It does not delete data or cancel recorded approvals; execution simply stays blocked until release.</p>
          {editable ? (
            <>
              <input className="input mb-2" placeholder="Reason (required to engage)" value={killReason} onChange={(e) => setKillReason(e.target.value)} />
              {data.policy.kill_switch ? (
                <button className="btn btn-primary w-full" disabled={saving} onClick={() => killSwitch(false)}>Release kill switch</button>
              ) : (
                <button className="btn btn-danger w-full" disabled={saving || killReason.trim().length < 3} onClick={() => killSwitch(true)}>{saving ? 'Working…' : 'Engage emergency stop'}</button>
              )}
            </>
          ) : (
            <div className="text-xs muted">Only Security Architect and Platform Administrator roles can change policy.</div>
          )}
        </Card>
      </div>
      <div className="grid lg:grid-cols-3 gap-4">
        <Card className="lg:col-span-2" title="Guardrail settings" right={editable && form ? <><button className="btn btn-sm" onClick={() => setForm(null)}>Discard</button><button className="btn btn-primary btn-sm" disabled={saving} onClick={save}>{saving ? 'Saving…' : 'Save policy'}</button></> : undefined}>
          <div className="grid sm:grid-cols-2 gap-4 mb-4">
            <div><label className="label">Risk threshold (0–100) — enforce mode only applies low-risk changes at or below this score</label><input className="input" type="number" min={0} max={100} disabled={!editable} value={current.risk_threshold} onChange={(e) => update({ risk_threshold: e.target.value })} /></div>
            <div><label className="label">Max blast radius (resources)</label><input className="input" type="number" min={0} max={25} disabled={!editable} value={current.max_blast_radius} onChange={(e) => update({ max_blast_radius: e.target.value })} /></div>
            <div><label className="label">Authorised assets — “*” for all, or comma-separated asset IDs</label><input className="input" disabled={!editable} value={current.assetsText} onChange={(e) => update({ assetsText: e.target.value })} /></div>
            <div><label className="label">Rollback plan required</label><select className="select" disabled={!editable} value={String(current.rollback_required)} onChange={(e) => update({ rollback_required: e.target.value === 'true' })}><option value="true">Required</option><option value="false">Not required</option></select></div>
          </div>
          <div className="mb-4">
            <label className="label">Execution window (UTC) {!editable && '— read only'}</label>
            <div className="flex flex-wrap gap-2 items-center">
              {['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'].map((d) => {
                const days: string[] = current.execution_window?.days || [];
                const on = days.includes(d);
                return (
                  <button key={d} type="button" disabled={!editable} className={`btn btn-sm ${on ? 'btn-primary' : ''}`} onClick={() => update({ execution_window: { ...current.execution_window, days: on ? days.filter((x) => x !== d) : [...days, d] } })}>{labelize(d)}</button>
                );
              })}
              <input className="input !w-28" type="time" disabled={!editable} value={current.execution_window?.start || '06:00'} onChange={(e) => update({ execution_window: { ...current.execution_window, start: e.target.value } })} />
              <span className="muted text-xs">to</span>
              <input className="input !w-28" type="time" disabled={!editable} value={current.execution_window?.end || '20:00'} onChange={(e) => update({ execution_window: { ...current.execution_window, end: e.target.value } })} />
            </div>
          </div>
          <div>
            <label className="label">Allowed actions</label>
            <div className="flex flex-wrap gap-1.5">
              {ALL_ACTIONS.map((a) => {
                const on = (current.allowed_actions || []).includes(a);
                return (
                  <button key={a} type="button" disabled={!editable} className={`btn btn-sm ${on ? 'btn-primary' : ''}`} onClick={() => update({ allowed_actions: on ? current.allowed_actions.filter((x: string) => x !== a) : [...current.allowed_actions, a] })}>{labelize(a)}</button>
                );
              })}
            </div>
          </div>
        </Card>
        <div className="space-y-4">
          <Card title="Immutable rules" subtitle="Always enforced by the API engine; cannot be removed">
            <div className="eyebrow mb-1.5">Prohibited actions</div>
            <div className="flex flex-wrap gap-1.5 mb-3">{(data.mandatory_prohibitions || []).map((a: string) => <Badge key={a} tone="crit">{labelize(a)}</Badge>)}</div>
            <div className="eyebrow mb-1.5">Always require approval</div>
            <div className="flex flex-wrap gap-1.5">{(data.mandatory_approvals || []).map((a: string) => <Badge key={a} tone="high">{labelize(a)}</Badge>)}</div>
          </Card>
          <Card title="Risk scoring policy" subtitle={`v${data.risk_policy.version} · ${data.risk_policy.name}`}>
            <KeyVals rows={[['Missing input default', data.risk_policy.missing_default], ['Active', data.risk_policy.active ? 'Yes' : 'No'], ['Created by', data.risk_policy.created_by]]} />
          </Card>
        </div>
      </div>
    </div>
  );
}

export function Agents() {
  const { can } = useAuth();
  const [busy, setBusy] = useState<number | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const agents = useFetch(() => api('/api/v1/agents'));
  const runs = useFetch(() => api('/api/v1/agent-runs?page=1&page_size=20'));
  const toggle = async (a: any) => {
    setBusy(a.id);
    setErr(null);
    try {
      await api(`/api/v1/agents/${a.id}`, { method: 'PATCH', body: { enabled: !a.enabled, reason: !a.enabled ? 'Resumed from Agent Management.' : 'Paused from Agent Management.' } });
      agents.reload();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(null);
    }
  };
  if (agents.loading && !agents.data) return <Spinner />;
  if (agents.error) return <ErrorBox message={agents.error} onRetry={agents.reload} />;
  const s = agents.data.summary;
  return (
    <div>
      <PageHeader eyebrow="Agent Management" title="Twelve specialist agents" subtitle={agents.data.notice} actions={<button className="btn btn-sm" onClick={() => { agents.reload(); runs.reload(); }}><RefreshCw size={14} /> Refresh</button>} />
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 mb-4">
        <Stat label="Agents" value={`${s.enabled} / ${s.total}`} hint={`${s.paused} paused`} />
        <Stat label="Runs" value={s.runs_total} hint={`${s.runs_failed} failed`} />
        <Stat label="Autonomy mode" value={labelize(s.autonomy_mode)} />
        <Stat label="Kill switch" value={s.kill_switch ? 'Engaged' : 'Released'} tone={s.kill_switch ? 'text-signal-red' : 'text-acid-600 dark:text-acid-400'} />
        <Stat label="AI cost" value={`$${Number(s.total_cost_usd).toFixed(4)}`} hint="Deterministic mode · zero tokens" />
      </div>
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}
      <div className="grid lg:grid-cols-2 gap-4 mb-4">
        {agents.data.items.map((a: any) => (
          <Card key={a.id} title={<span className="flex items-center gap-2"><span className="mono text-xs muted">{String(a.ordinal).padStart(2, '0')}</span>{a.name}</span>} subtitle={a.description} right={<><Badge tone={a.enabled ? 'ok' : 'high'}>{a.enabled ? 'Active' : 'Paused'}</Badge>{can('agent:manage') && <button className="btn btn-sm" disabled={busy !== null} onClick={() => toggle(a)}>{a.enabled ? 'Pause' : 'Resume'}</button>}</>}>
            <div className="flex flex-wrap gap-1.5 mb-3">{(a.permissions || []).map((perm: string) => <Badge key={perm} tone="muted">{perm}</Badge>)}</div>
            <KeyVals rows={[['Runs', `${a.runs_total} · ${a.runs_succeeded} succeeded · ${a.runs_failed} failed`], ['Success rate', a.success_rate != null ? `${a.success_rate}%` : 'No runs yet'], ['Last run', fmtDate(a.last_run_at)], ['Last action', a.last_action ? `${a.last_action} — ${a.last_summary}` : '—'], ['Permissions editable', 'No — fixed tool scope, subset of the acting user']]} />
          </Card>
        ))}
      </div>
      <Card title="Recent agent runs" padded={false}>
        {runs.error && <ErrorBox message={runs.error} onRetry={runs.reload} />}
        <Table
          rows={runs.data?.items || []}
          columns={[
            { key: 'created_at', label: 'Time', render: (r) => <span className="text-xs">{fmtDate(r.created_at)}</span> },
            { key: 'agent_name', label: 'Agent' },
            { key: 'action', label: 'Action', render: (r) => <span className="mono text-xs">{r.action}</span> },
            { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{r.status}</Badge> },
            { key: 'input_summary', label: 'Input', render: (r) => <span className="text-xs muted">{r.input_summary}</span> },
            { key: 'output_summary', label: 'Output', render: (r) => <span className="text-xs">{r.output_summary}</span> },
            { key: 'cost', label: 'Tokens / cost', render: (r) => <span className="text-xs tabular-nums">{r.tokens} / ${Number(r.cost_usd).toFixed(4)}</span> },
          ]}
        />
      </Card>
    </div>
  );
}

export function Integrations() {
  const { can } = useAuth();
  const [category, setCategory] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/integrations'));
  const act = async (id: number, action: 'check' | 'sync') => {
    setBusy(`${id}-${action}`);
    setErr(null);
    setMsg(null);
    try {
      const res = await api(`/api/v1/integrations/${id}/${action}`, { method: 'POST' });
      setMsg(res.message || `${res.integration?.name}: ${labelize(res.integration?.health?.last_result)}`);
      reload();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(null);
    }
  };
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  const items = (data.items || []).filter((i: any) => !category || i.category === category);
  const s = data.summary;
  return (
    <div>
      <PageHeader eyebrow="Integration Management" title="Connectors and data feeds" subtitle={data.notice} actions={<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>} />
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
        <Stat label="Connectors" value={s.total} />
        <Stat label="Demo feeds active" value={s.demo_feed} />
        <Stat label="Credentials present" value={s.configured} hint={`${s.verified ?? 0} verified live ${s.verified === 1 ? 'connector' : 'connectors'}`} />
        <Stat label="Not configured" value={s.not_configured} />
      </div>
      {msg && <div className="mb-4"><Notice tone="ok">{msg}</Notice></div>}
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}
      <div className="flex flex-wrap gap-1.5 mb-4">
        <button className={`btn btn-sm ${!category ? 'btn-primary' : ''}`} onClick={() => setCategory('')}>All</button>
        {(data.categories || []).map((c: any) => <button key={c.category} className={`btn btn-sm ${category === c.category ? 'btn-primary' : ''}`} onClick={() => setCategory(c.category)}>{c.category} · {c.count}</button>)}
      </div>
      <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-3">
        {items.map((i: any) => (
          <Card key={i.id} title={<span className="flex items-center gap-2">{i.name}</span>} subtitle={`${i.category} · mode ${labelize(i.mode)}`} right={<Badge tone={i.status === 'demo_feed' || i.status === 'configured' ? 'ok' : i.status === 'configured_env_present' ? 'med' : 'muted'}>{labelize(i.status)}</Badge>}>
            <p className="text-xs muted mb-3">{i.description}</p>
            {i.required_env?.length > 0 && (
              <div className="mb-3">
                <div className="eyebrow mb-1.5">Required environment variables (server-side)</div>
                <div className="flex flex-wrap gap-1.5">
                  {i.required_env.map((env: string) => <Badge key={env} tone={i.env_present.includes(env) ? 'ok' : 'muted'} className="mono !normal-case">{env} {i.env_present.includes(env) ? '· set' : '· not set'}</Badge>)}
                </div>
              </div>
            )}
            <div className="text-[11px] muted mb-3">{i.live_connector ? 'Live read-only connector. ' : ''}Last checked: {fmtDate(i.last_checked_at)} · last sync: {fmtDate(i.last_sync_at)}{i.health?.detail ? ` · ${i.health.detail}` : ''}</div>
            {can('integration:manage') && (
              <div className="flex gap-2">
                <button className="btn btn-sm" disabled={busy !== null} onClick={() => act(i.id, 'check')}>{busy === `${i.id}-check` ? 'Checking…' : 'Check readiness'}</button>
                <button className="btn btn-sm" disabled={busy !== null} onClick={() => act(i.id, 'sync')}>{busy === `${i.id}-sync` ? 'Syncing…' : i.status === 'demo_feed' ? 'Refresh demo feed' : 'Sync'}</button>
              </div>
            )}
          </Card>
        ))}
      </div>
    </div>
  );
}

export function Reports() {
  const { can } = useAuth();
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/reports'));
  const [reportType, setReportType] = useState('Executive Security Risk Report');
  const [format, setFormat] = useState('pdf');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const generate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const rep = await api('/api/v1/reports', { method: 'POST', body: { report_type: reportType, format } });
      await downloadReport(rep.download_url);
      setMsg(`Generated '${reportType}' (${format.toUpperCase()}) and downloaded it.`);
      reload();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };
  const download = async (r: any) => {
    setErr(null);
    try {
      await downloadReport(r.download_url);
    } catch (e: any) {
      setErr(e.message);
    }
  };
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  return (
    <div>
      <PageHeader eyebrow="Reports & Analytics" title="Report generation" subtitle={data.notice} actions={<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>} />
      {msg && <div className="mb-4"><Notice tone="ok">{msg}</Notice></div>}
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}
      <div className="grid lg:grid-cols-[360px_1fr] gap-4">
        <Card title="Generate a report" subtitle="Built from stored tenant records at generation time">
          {can('report:generate') ? (
            <form className="space-y-3" onSubmit={generate}>
              <div><label className="label">Report type</label><select className="select" value={reportType} onChange={(e) => setReportType(e.target.value)}>{(data.report_types || []).map((t: string) => <option key={t} value={t}>{t}</option>)}</select></div>
              <div><label className="label">Format</label><select className="select" value={format} onChange={(e) => setFormat(e.target.value)}>{(data.formats || []).map((f: string) => <option key={f} value={f}>{f.toUpperCase()}</option>)}</select></div>
              <div className="text-xs muted">PDF, HTML, CSV, JSON and SARIF 2.1.0 are rendered locally on the server. SARIF excludes validated false positives and marks verified closures as suppressed.</div>
              <button className="btn btn-primary w-full" disabled={busy}><FileText size={14} /> {busy ? 'Generating…' : 'Generate and download'}</button>
            </form>
          ) : (
            <Notice>Your role can view and download reports but not generate them. Sign in as a Security Analyst, Security Architect, Compliance Auditor or Platform Administrator to generate reports.</Notice>
          )}
        </Card>
        <Card title="Generated reports" padded={false}>
          <Table
            rows={data.items || []}
            empty="No reports yet."
            columns={[
              { key: 'title', label: 'Report', render: (r) => (<div><div className="font-medium">{r.title}</div><div className="text-xs muted">{r.report_type}</div></div>) },
              { key: 'format', label: 'Format', render: (r) => <Badge tone="muted">{String(r.format).toUpperCase()}</Badge> },
              { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
              { key: 'generated_by', label: 'Generated by', render: (r) => <div><div>{r.generated_by}</div><div className="text-xs muted">{fmtDate(r.created_at)}</div></div> },
              { key: 'download', label: '', render: (r) => <button className="btn btn-sm" onClick={() => download(r)}><Download size={13} /> Download</button> },
            ]}
          />
        </Card>
      </div>
    </div>
  );
}

export function Audit() {
  const [q, setQ] = useState('');
  const [action, setAction] = useState('');
  const [page, setPage] = useState(1);
  const [busy, setBusy] = useState(false);
  const [verify, setVerify] = useState<any>(null);
  const query = new URLSearchParams({ page: String(page), page_size: '25' });
  if (q.trim()) query.set('q', q.trim());
  if (action) query.set('action', action);
  const { data, loading, error, reload } = useFetch(() => api(`/api/v1/audit?${query.toString()}`), [page, q, action]);
  const runVerify = async () => {
    setBusy(true);
    try {
      setVerify(await api('/api/v1/audit/verify'));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div>
      <PageHeader
        eyebrow="Audit Logs"
        title="Append-only, hash-chained activity"
        subtitle={data?.notice || 'Each audit event stores the previous hash. Any edit to an earlier record breaks the chain.'}
        actions={<><button className="btn btn-primary btn-sm" onClick={runVerify} disabled={busy}><ShieldCheck size={14} /> {busy ? 'Verifying…' : 'Verify chain'}</button><button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button></>}
      />
      {verify && (
        <div className="mb-4">
          {verify.valid ? (
            <Notice tone="ok"><strong>Chain valid.</strong> {verify.checked} events checked. Head hash <span className="mono">{String(verify.head || '').slice(0, 16)}…</span></Notice>
          ) : (
            <Notice tone="warn"><strong>Chain INVALID.</strong> First invalid event: #{verify.first_invalid_id} (index {verify.index}) of {verify.checked}. Investigate immediately.</Notice>
          )}
        </div>
      )}
      <div className="flex flex-wrap gap-2 mb-4">
        <input className="input max-w-xs" placeholder="Search action, actor, summary…" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
        <select className="select !w-auto" value={action} onChange={(e) => { setAction(e.target.value); setPage(1); }}>
          <option value="">All actions</option>
          {(data?.actions || []).map((a: string) => <option key={a} value={a}>{a}</option>)}
        </select>
      </div>
      {error && <ErrorBox message={error} onRetry={reload} />}
      {loading && !data ? <Spinner /> : (
        <Card padded={false}>
          <Table
            rows={data?.items || []}
            columns={[
              { key: 'created_at', label: 'Time', render: (r) => <span className="text-xs whitespace-nowrap">{fmtDate(r.created_at)}</span> },
              { key: 'actor', label: 'Actor', render: (r) => <div><div>{r.actor_name}</div><div className="text-[11px] muted">{labelize(r.actor_role)}</div></div> },
              { key: 'action', label: 'Action', render: (r) => <Badge tone="muted" className="mono !normal-case">{r.action}</Badge> },
              { key: 'resource', label: 'Resource', render: (r) => <span className="text-xs">{labelize(r.resource_type)} #{r.resource_id}</span> },
              { key: 'summary', label: 'Summary', render: (r) => <span className="text-xs">{r.summary}</span> },
              { key: 'hash', label: 'Hash', render: (r) => <span className="mono text-[11px] muted" title={r.hash}>{String(r.hash).slice(0, 12)}…</span> },
            ]}
          />
          <div className="px-4 pb-4"><Pagination pagination={data?.pagination} onPage={setPage} /></div>
        </Card>
      )}
    </div>
  );
}

export function Admin() {
  const { can, user } = useAuth();
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/admin/overview'));
  const [busy, setBusy] = useState<number | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [form, setForm] = useState({ name: '', email: '', role: 'security_analyst', password: '' });
  const [formErr, setFormErr] = useState<string | null>(null);

  const patchUser = async (id: number, body: any) => {
    setBusy(id);
    setErr(null);
    setMsg(null);
    try {
      await api(`/api/v1/admin/users/${id}`, { method: 'PATCH', body });
      reload();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(null);
    }
  };
  const createUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormErr(null);
    try {
      const created = await api('/api/v1/admin/users', { method: 'POST', body: form });
      setMsg(`User ${created.email} created with role ${created.role_label}. They can now sign in with email and password.`);
      setCreating(false);
      setForm({ name: '', email: '', role: 'security_analyst', password: '' });
      reload();
    } catch (e: any) {
      setFormErr(e.message);
    }
  };
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  const c = data.counts;
  return (
    <div>
      <PageHeader
        eyebrow="Administration & Access Management"
        title={data.tenant.name}
        subtitle={data.notice}
        actions={<>{can('admin:manage') && <button className="btn btn-primary btn-sm" onClick={() => { setFormErr(null); setCreating(true); }}><Plus size={14} /> New user</button>}<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button></>}
      />
      {msg && <div className="mb-4"><Notice tone="ok">{msg}</Notice></div>}
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}
      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-2.5 mb-4">
        {([['Users', c.users], ['Active users', c.active_users], ['Assets', c.assets], ['Findings', c.findings], ['Agents', c.agents], ['Integrations', c.integrations], ['Reports', c.reports], ['Audit events', c.audit_events]] as [string, number][]).map(([k, v]) => (
          <div key={k} className="card p-3"><div className="eyebrow">{k}</div><div className="text-xl font-bold tabular-nums mt-1">{v}</div></div>
        ))}
      </div>
      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <Card title="Tenant" className="lg:col-span-1">
          <KeyVals rows={[['Name', data.tenant.name], ['Slug', data.tenant.slug], ['Plan', data.tenant.plan], ['Demo tenant', data.tenant.is_demo ? 'Yes — synthetic data' : 'No'], ['Policy mode', `${labelize(data.policy.mode)} · v${data.policy.version}`], ['Kill switch', data.policy.kill_switch ? 'Engaged' : 'Released']]} />
        </Card>
        <Card title="Platform profile" className="lg:col-span-2">
          <KeyVals
            rows={[
              ['Version', data.system.version],
              ['Environment', data.system.environment],
              ['Demo mode', data.system.demo_mode ? 'Enabled' : 'Disabled'],
              ['Database backend', data.system.database_backend],
              ['Audit chain', data.system.audit_chain_algorithm],
              ['Session TTL', `${data.system.jwt_ttl_minutes} minutes`],
              ['SSO (OIDC / SAML)', `${labelize(data.system.sso.oidc)} / ${labelize(data.system.sso.saml)}`],
            ]}
          />
        </Card>
      </div>
      <div className="grid lg:grid-cols-[1fr_360px] gap-4">
        <Card title="Users" padded={false}>
          <Table
            rows={data.users || []}
            columns={[
              { key: 'name', label: 'User', render: (r) => <div><div className="font-medium">{r.name}{r.id === user?.id ? ' (you)' : ''}</div><div className="text-xs muted">{r.email}</div></div> },
              { key: 'role', label: 'Role', render: (r) => can('admin:manage') ? (<select className="select !w-auto !py-1 text-xs" value={r.role} disabled={busy !== null || r.id === user?.id} onChange={(e) => patchUser(r.id, { role: e.target.value })}>{data.roles.map((role: any) => <option key={role.key} value={role.key}>{role.label}</option>)}</select>) : (r.role_label || r.role) },
              { key: 'is_active', label: 'Status', render: (r) => <Badge tone={r.is_active ? 'ok' : 'crit'}>{r.is_active ? 'Active' : 'Inactive'}</Badge> },
              { key: 'created_at', label: 'Created', render: (r) => <span className="text-xs">{fmtDate(r.created_at)}</span> },
              { key: 'actions', label: '', render: (r) => can('admin:manage') ? (<button className="btn btn-sm" disabled={busy !== null || r.id === user?.id} onClick={() => patchUser(r.id, { is_active: !r.is_active })}>{r.is_active ? 'Deactivate' : 'Activate'}</button>) : null },
            ]}
          />
          <div className="px-4 py-3 text-[11px] muted hr">The last active Platform Administrator cannot be deactivated or demoted. You cannot change your own role or deactivate yourself.</div>
        </Card>
        <Card title="Roles and permissions" subtitle="Fixed role definitions">
          <div className="space-y-3 max-h-[520px] overflow-y-auto">
            {(data.roles || []).map((role: any) => (
              <div key={role.key}>
                <div className="text-sm font-semibold">{role.label} <span className="mono text-[10px] muted">{role.key}</span></div>
                <div className="flex flex-wrap gap-1 mt-1">{role.permissions.length > 30 ? <Badge tone="violet">All permissions (*)</Badge> : role.permissions.map((perm: string) => <Badge key={perm} tone="muted" className="!text-[9.5px]">{perm}</Badge>)}</div>
              </div>
            ))}
          </div>
        </Card>
      </div>
      <Modal open={creating} onClose={() => setCreating(false)} title="Create user">
        <form className="space-y-4" onSubmit={createUser}>
          <div><label className="label">Name</label><input className="input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required minLength={2} /></div>
          <div><label className="label">Email</label><input className="input" type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required /></div>
          <div><label className="label">Role</label><select className="select" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>{(data.roles || []).map((role: any) => <option key={role.key} value={role.key}>{role.label}</option>)}</select></div>
          <div><label className="label">Initial password (at least 8 characters)</label><input className="input" type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required minLength={8} autoComplete="new-password" /></div>
          {formErr && <ErrorBox message={formErr} />}
          <div className="flex justify-end gap-2"><button type="button" className="btn" onClick={() => setCreating(false)}>Cancel</button><button className="btn btn-primary" disabled={busy !== null}>Create user</button></div>
        </form>
      </Modal>
    </div>
  );
}

export const _governIcons = { GitPullRequest, ShieldAlert, Score };
