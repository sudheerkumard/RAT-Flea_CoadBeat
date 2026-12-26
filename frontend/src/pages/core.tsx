import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { Area, AreaChart, Bar as RBar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ArrowRight, ExternalLink, FilePlus2, Play, Plus, RefreshCw, ShieldCheck, Sparkles, Workflow as WorkflowIcon } from 'lucide-react';
import { api } from '../api';
import { useAuth } from '../auth';
import { Badge, Card, ErrorBox, KeyVals, MiniBar, Modal, Notice, PageHeader, Pagination, Score, Spinner, Stat, Table, Tabs, fmtDate, fmtDateOnly, labelize, riskTone, statusTone, useFetch } from '../ui';

const RISK_COLORS: Record<string, string> = { critical: '#e8707f', high: '#f3b14a', medium: '#5fb0f0', low: '#5cc08a', informational: '#8494a3' };

export function AICopilot() {
  const [status, setStatus] = useState<any>(null);
  const [summary, setSummary] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadStatus = async () => {
    try { setStatus(await api('/api/v1/ai/status')); } catch (e: any) { setError(e.message); }
  };
  useEffect(() => { void loadStatus(); }, []);

  const runSummary = async () => {
    setBusy('summary'); setError(null);
    try { const res = await api('/api/v1/ai/executive-summary', { method: 'POST' }); setSummary(res.summary); }
    catch (e: any) { setError(e.message); }
    finally { setBusy(null); }
  };

  return (
    <div>
      <PageHeader eyebrow="AI Copilot" title="AI-assisted explanations" subtitle="AI only explains. It never changes scores, priorities, approvals or actions." />
      {error && <ErrorBox message={error} />}
      <Card title="Provider status">
        <KeyVals rows={[
          ['Available', status ? (status.available ? 'Yes' : 'No') : '—'],
          ['Model', status?.model || '—'],
          ['Base URL configured', status ? String(status.base_url_configured) : '—'],
        ]} />
        {!status?.available && <Notice tone="warn">Set COADBEAT_NARRATIVE_ENABLED=true and provide COADBEAT_NARRATIVE_BASE_URL and COADBEAT_NARRATIVE_API_KEY to enable AI features.</Notice>}
      </Card>
      <div className="mt-4">
        <Card title="Executive posture summary" right={<button className="btn btn-sm btn-primary" onClick={runSummary} disabled={busy !== null}>{busy === 'summary' ? 'Generating…' : 'Generate'}</button>}>
          {summary ? <div className="text-sm leading-relaxed whitespace-pre-wrap">{summary}</div> : <div className="text-sm muted">No summary generated yet.</div>}
        </Card>
      </div>
    </div>
  );
}

export function Login() {
  const { login, loginDemo, demoUsers, demoMode, verifyMfa, requestPasswordReset, confirmPasswordReset, startOidc } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [mfaCode, setMfaCode] = useState('');
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [resetEmail, setResetEmail] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [resetMode, setResetMode] = useState<'request' | 'confirm' | null>(null);
  const [resetMsg, setResetMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [mode, setMode] = useState<'demo' | 'password'>('demo');

  const doDemo = async (role: string) => {
    setBusy(role);
    setError(null);
    try {
      await loginDemo(role);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setBusy(null);
    }
  };

  const doLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy('password');
    setError(null);
    try {
      const res = await login(email.trim(), password);
      if (res?.mfa_required) setMfaToken(res.mfa_token);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(null);
    }
  };

  const doMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaToken) return;
    setBusy('mfa');
    setError(null);
    try {
      await verifyMfa(mfaToken, mfaCode.trim());
      setMfaToken(null);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(null);
    }
  };

  const doResetRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy('reset');
    setError(null);
    setResetMsg(null);
    try {
      const res = await requestPasswordReset(resetEmail.trim());
      setResetMsg(res?.message || 'If an account exists, a reset link has been sent.');
      if (res?.dev_reset_token) setResetToken(res.dev_reset_token);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(null);
    }
  };

  const doResetConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy('reset');
    setError(null);
    try {
      await confirmPasswordReset(resetToken.trim(), newPassword);
      setResetMsg('Password updated. Sign in with the new password.');
      setResetMode(null);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="rf-ops min-h-full flex items-center justify-center p-4 sm:p-8" style={{ background: '#0c1218', color: '#eaf0f5' }}>
      <div className="w-full max-w-5xl grid lg:grid-cols-[1.05fr_1fr] gap-0 card overflow-hidden">
        <div className="p-8 sm:p-10 flex flex-col justify-between" style={{ background: 'linear-gradient(160deg, #121b24 0%, #0c1218 70%)', color: '#eaf0f5', borderRight: '1px solid #22303d' }}>
          <div>
            <div className="flex flex-col gap-2">
              <img src="/brand/rat-flea-wordmark.svg" alt="RAT Flea" className="h-[34px] w-auto self-start" />
              <div className="flex items-center justify-between gap-2 pl-0.5">
                <span className="mono text-[11px] font-semibold uppercase tracking-[0.2em]" style={{ color: '#5fb0f0' }}>CoadBeat</span>
                <span className="mono text-[9.5px] uppercase tracking-[0.14em]" style={{ color: '#6f8294' }}>RAT Flea Cyber</span>
              </div>
            </div>
            <h1 className="text-3xl sm:text-4xl font-bold leading-[1.05] mt-10" style={{ fontFamily: 'var(--display)', textTransform: 'uppercase' }}>
              Autonomous security engineering.
              <br />
              <span style={{ color: '#5fb0f0' }}>Discover. Reason. Validate. Remediate. Verify.</span>
            </h1>
            <p className="mt-4 text-sm leading-relaxed" style={{ color: '#b6c3cf' }}>
              Twelve deterministic agents turn scattered signals into explainable risk, safe validation, approval-gated remediation and verified closure.
            </p>
            <ul className="mt-8 space-y-2.5 text-sm" style={{ color: '#c3d4e3' }}>
              {['Contextual risk scoring with evidence, not guesses', 'Approval-gated remediation with rollback and audit trail', 'Tenant-isolated data with hash-chained audit logs', '24 console modules in one operating picture'].map((x) => (
                <li key={x} className="flex gap-2.5">
                  <ShieldCheck size={16} style={{ color: '#5fb0f0' }} className="shrink-0 mt-0.5" /> {x}
                </li>
              ))}
            </ul>
          </div>
          <div className="text-xs mt-10" style={{ color: '#8494a3' }}>
            <a href="https://ratfleacyber.com" target="_blank" rel="noreferrer" style={{ color: '#5fb0f0' }}>
              ratfleacyber.com <ExternalLink size={11} className="inline" />
            </a>
            <div className="mt-1">Autonomous security risk validation and remediation platform.</div>
          </div>
        </div>
        <div className="p-8 sm:p-10" style={{ background: '#121b24' }}>
          <div className="flex gap-1 mb-6">
            <button className={`btn btn-sm ${mode === 'demo' ? 'btn-primary' : ''}`} onClick={() => setMode('demo')} disabled={!demoMode}>
              Demo workspace
            </button>
            <button className={`btn btn-sm ${mode === 'password' ? 'btn-primary' : ''}`} onClick={() => setMode('password')}>
              Email & password
            </button>
          </div>
          {error && <div className="mb-4 text-sm rounded-lg p-3" style={{ background: 'rgba(240,140,152,0.12)', color: '#f08c98' }}>{error}</div>}
          {mode === 'demo' ? (
            demoMode ? (
              <div>
                <h2 className="font-semibold text-lg" style={{ color: '#eaf0f5' }}>Enter the demonstration workspace</h2>
                <p className="text-sm muted mt-1 mb-4">Pick a role to test separation of duties. Every record is synthetic demo data.</p>
                <div className="grid sm:grid-cols-2 gap-2">
                  {demoUsers.map((u) => (
                    <button key={u.role} className="card-soft p-3 text-left hover:border-[var(--accent)] transition-colors" onClick={() => doDemo(u.role)} disabled={busy !== null} style={{ cursor: 'pointer' }}>
                      <div className="text-sm font-semibold">{u.role_label}</div>
                      <div className="text-xs muted mt-0.5">{u.name}</div>
                      {busy === u.role && <div className="text-[11px] mt-1">Opening session…</div>}
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              <Notice>Demo mode is disabled in this environment. Sign in with an account created by an administrator.</Notice>
            )
          ) : (
            <div className="space-y-4">
              {mfaToken ? (
                <form onSubmit={doMfa} className="space-y-4">
                  <div>
                    <h2 className="font-semibold text-lg" style={{ color: '#eaf0f5' }}>Multi-factor verification</h2>
                    <p className="text-sm muted mt-1">Enter the code from your authenticator app.</p>
                  </div>
                  <div>
                    <label className="label">Authenticator code</label>
                    <input className="input" inputMode="numeric" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} required minLength={6} maxLength={8} autoFocus />
                  </div>
                  <button className="btn btn-primary w-full" disabled={busy !== null}>{busy === 'mfa' ? 'Verifying…' : 'Verify code'}</button>
                  <button type="button" className="btn btn-sm w-full" onClick={() => setMfaToken(null)}>Back</button>
                </form>
              ) : resetMode === 'request' ? (
                <form onSubmit={doResetRequest} className="space-y-4">
                  <div>
                    <h2 className="font-semibold text-lg" style={{ color: '#eaf0f5' }}>Reset password</h2>
                    <p className="text-sm muted mt-1">Enter your account email. A reset link will be sent if the account exists.</p>
                  </div>
                  <div>
                    <label className="label">Email</label>
                    <input className="input" type="email" value={resetEmail} onChange={(e) => setResetEmail(e.target.value)} required />
                  </div>
                  <button className="btn btn-primary w-full" disabled={busy !== null}>{busy === 'reset' ? 'Sending…' : 'Send reset link'}</button>
                  {resetMsg && <div className="text-sm" style={{ color: '#5cc08a' }}>{resetMsg}</div>}
                  {resetToken && <div className="text-xs mono break-all" style={{ color: '#f3b14a' }}>Dev token: {resetToken}</div>}
                  <button type="button" className="btn btn-sm w-full" onClick={() => setResetMode(null)}>Back to sign in</button>
                </form>
              ) : resetMode === 'confirm' ? (
                <form onSubmit={doResetConfirm} className="space-y-4">
                  <div>
                    <h2 className="font-semibold text-lg" style={{ color: '#eaf0f5' }}>Set new password</h2>
                  </div>
                  <div>
                    <label className="label">Reset token</label>
                    <input className="input" value={resetToken} onChange={(e) => setResetToken(e.target.value)} required />
                  </div>
                  <div>
                    <label className="label">New password</label>
                    <input className="input" type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required minLength={8} />
                  </div>
                  <button className="btn btn-primary w-full" disabled={busy !== null}>{busy === 'reset' ? 'Updating…' : 'Update password'}</button>
                  {resetMsg && <div className="text-sm" style={{ color: '#5cc08a' }}>{resetMsg}</div>}
                  <button type="button" className="btn btn-sm w-full" onClick={() => setResetMode(null)}>Back to sign in</button>
                </form>
              ) : (
                <form onSubmit={doLogin} className="space-y-4">
                  <div>
                    <h2 className="font-semibold text-lg" style={{ color: '#eaf0f5' }}>Sign in</h2>
                    <p className="text-sm muted mt-1">Use an account created in Administration &amp; Access.</p>
                  </div>
                  <div>
                    <label className="label">Email</label>
                    <input className="input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="username" />
                  </div>
                  <div>
                    <label className="label">Password</label>
                    <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={8} autoComplete="current-password" />
                  </div>
                  <button className="btn btn-primary w-full" disabled={busy !== null}>
                    {busy === 'password' ? 'Signing in…' : 'Sign in'}
                  </button>
                  <div className="flex gap-2">
                    <button type="button" className="btn btn-sm" onClick={() => setResetMode('request')}>Forgot password</button>
                    <button type="button" className="btn btn-sm" onClick={() => setResetMode('confirm')}>Have a reset token</button>
                    <button type="button" className="btn btn-sm" onClick={() => startOidc()}>OIDC SSO</button>
                  </div>
                </form>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function Executive() {
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/dashboard'));
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  const m = data.metrics;
  const trend = (data.risk_trend || []).map((t: any) => ({ ...t, date: String(t.date).slice(5) }));
  const sev = [
    { name: 'Critical', value: m.open_critical, color: RISK_COLORS.critical },
    { name: 'High', value: m.open_high ?? Math.max(0, m.open_critical_high - m.open_critical), color: RISK_COLORS.high },
    { name: 'Medium', value: m.open_medium ?? 0, color: RISK_COLORS.medium },
    { name: 'Low', value: m.open_low ?? 0, color: RISK_COLORS.low },
    { name: 'Informational', value: m.open_informational ?? 0, color: RISK_COLORS.informational },
  ];
  const cloud = data.cloud_posture || [];
  return (
    <div>
      <PageHeader
        eyebrow={`Executive Command Center · ${labelize(data.autonomy_mode)} mode`}
        title="Security posture at a glance"
        subtitle={`Live picture for ${data.tenant.name}. Data source: ${data.data_source === 'demo_records' ? 'synthetic demonstration records' : 'live tenant records'}.`}
        actions={
          <>
            <button className="btn btn-sm" onClick={reload}>
              <RefreshCw size={14} /> Refresh
            </button>
            <Link className="btn btn-primary btn-sm" to="/operations">
              <WorkflowIcon size={14} /> Operations
            </Link>
          </>
        }
      />
      {data.tenant.is_demo && (
        <div className="mb-4">
          <Notice tone="warn">Demonstration workspace. Assets, findings, alerts and evidence are synthetic and labelled demo data.</Notice>
        </div>
      )}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
        <Stat label="Overall contextual risk" value={<Score value={m.overall_risk} category={m.overall_category} />} hint={`${m.open_risks_total} open risks · ${m.open_critical_high} critical/high`} />
        <Stat label="Internet-exposed assets" value={`${m.assets_internet_exposed} / ${m.assets_total}`} hint={`${m.confirmed_exploitable} confirmed exploitable · ${m.awaiting_validation} awaiting validation`} />
        <Stat label="Pending approvals" value={m.pending_approvals} hint={`${m.pending_proposal_approvals} change · ${m.pending_exception_approvals} exception`} tone={m.pending_approvals ? 'text-signal-amber' : ''} />
        <Stat label="Verified closures" value={m.verified_closures} hint={`False positives: ${m.false_positives} · risk down ${m.risk_reduction_points} pts over 14 days`} tone="text-acid-600 dark:text-acid-400" />
      </div>
      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <Card className="lg:col-span-2" title="Contextual risk trend" subtitle="Mean score of open findings, daily snapshots (14 days)">
          <div style={{ height: 240 }}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trend} margin={{ top: 6, right: 8, left: -18, bottom: 0 }}>
                <defs>
                  <linearGradient id="riskFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#5fb0f0" stopOpacity={0.45} />
                    <stop offset="100%" stopColor="#5fb0f0" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--line)" vertical={false} />
                <XAxis dataKey="date" tickLine={false} axisLine={false} />
                <YAxis domain={[0, 100]} tickLine={false} axisLine={false} />
                <Tooltip />
                <Area type="monotone" dataKey="score" name="Overall risk" stroke="#5fb0f0" strokeWidth={2} fill="url(#riskFill)" isAnimationActive={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>
        <Card title="Open risk by band" subtitle="Contextual risk categories">
          <div style={{ height: 160 }}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={sev.filter((s) => s.value > 0)} dataKey="value" nameKey="name" innerRadius={44} outerRadius={68} paddingAngle={3} isAnimationActive={false}>
                  {sev.map((s) => (
                    <Cell key={s.name} fill={s.color} />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="space-y-1.5 text-xs">
            {sev.map((s) => (
              <div key={s.name} className="flex items-center justify-between">
                <span className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full" style={{ background: s.color }} /> {s.name}
                </span>
                <span className="font-semibold tabular-nums">{s.value}</span>
              </div>
            ))}
            <div className="flex items-center justify-between pt-1 muted">
              <span>Confirmed exploitable</span>
              <span className="font-semibold" style={{ color: '#e8707f' }}>{m.confirmed_exploitable}</span>
            </div>
            <div className="flex items-center justify-between muted">
              <span>False positives</span>
              <span className="font-semibold">{m.false_positives}</span>
            </div>
          </div>
        </Card>
      </div>
      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <Card className="lg:col-span-2" title="Top contextual risks" right={<Link className="btn btn-sm" to="/findings">All findings <ArrowRight size={13} /></Link>}>
          <Table
            columns={[
              { key: 'code', label: 'Finding', render: (r) => <Link className="link mono text-xs" to={`/findings/${r.id}`}>{r.code}</Link> },
              { key: 'title', label: 'Title', render: (r) => (<div><div className="font-medium">{r.title}</div><div className="text-xs muted">{r.asset_name} · {labelize(r.validation_status)}</div></div>) },
              { key: 'risk', label: 'Contextual risk', render: (r) => <Badge tone={riskTone(r.risk_category)}>{r.risk_score} · {r.risk_category}</Badge> },
            ]}
            rows={data.top_risks || []}
          />
        </Card>
        <Card title="Response and evidence">
          <KeyVals
            rows={[
              ['MTTD (hours)', m.mttd_hours ?? '—'],
              ['MTTV (hours)', m.mttv_hours ?? '—'],
              ['MTTR (hours)', m.mttr_hours ?? '—'],
              ['MTT verify (hours)', m.mtt_verify_hours ?? '—'],
              ['Validated findings', `${data.evidence_coverage.validated_findings} / ${data.evidence_coverage.findings_total}`],
              ['Verified closures', data.evidence_coverage.with_verified_closure],
              ['Open high/critical unvalidated', data.evidence_coverage.open_high_without_validation],
              ['Compliance coverage', `${data.compliance.coverage_percent}% (weighted; not a certification)`],
              ['AI cost (USD)', `$${Number(m.ai_cost_usd).toFixed(4)}`],
              ['AI tokens', m.ai_tokens],
            ]}
          />
        </Card>
      </div>
      <div className="grid lg:grid-cols-3 gap-4">
        <Card title="Cloud & platform posture" subtitle="From imported read-only configuration snapshots">
          <div className="space-y-3">
            {cloud.length === 0 && <div className="text-sm muted">No posture checks recorded.</div>}
            {cloud.map((c: any) => (
              <div key={c.provider}>
                <div className="flex items-center justify-between text-sm mb-1">
                  <span className="font-medium uppercase text-xs tracking-wide">{c.provider}</span>
                  <span className="muted text-xs">{c.pass}/{c.checks} checks · {c.pass_rate ?? '—'}%</span>
                </div>
                <MiniBar value={c.pass_rate ?? 0} tone={c.fail > 0 ? 'var(--alarm)' : 'var(--ok)'} />
              </div>
            ))}
          </div>
        </Card>
        <Card title="Remediation activity" right={<Link className="btn btn-sm" to="/remediation">Open <ArrowRight size={13} /></Link>}>
          <div className="space-y-2">
            {(data.workflow_feed || []).length === 0 && <div className="text-sm muted">No workflow runs yet.</div>}
            {(data.workflow_feed || []).map((w: any) => (
              <div key={w.id} className="flex items-start justify-between gap-2 text-sm">
                <div className="min-w-0">
                  <div className="font-medium truncate">{w.finding_code ? `${w.finding_code} · ` : ''}{w.finding_title || 'Containment'}</div>
                  <div className="text-xs muted">{labelize(w.current_stage)} · {w.initiated_by} · {fmtDate(w.updated_at)}</div>
                </div>
                <Badge tone={statusTone(w.status)}>{labelize(w.status)}</Badge>
              </div>
            ))}
          </div>
        </Card>
        <Card title="Agent health" subtitle="Deterministic mode · no model provider called">
          <KeyVals
            rows={[
              ['Agents enabled', `${data.agent_health.agents_enabled} / ${data.agent_health.agents_total}`],
              ['Runs', `${data.agent_health.runs_total} · ${data.agent_health.runs_failed} failed`],
              ['Success rate', data.agent_health.success_rate != null ? `${data.agent_health.success_rate}%` : '—'],
              ['Kill switch', <Badge tone={data.agent_health.kill_switch ? 'crit' : 'ok'}>{data.agent_health.kill_switch ? 'Engaged' : 'Released'}</Badge>],
              ['Total cost', `$${Number(data.agent_health.total_cost_usd || 0).toFixed(4)}`],
              ['Last run', fmtDate(data.agent_health.last_run_at)],
            ]}
          />
        </Card>
      </div>
    </div>
  );
}

export function Operations() {
  const [params, setParams] = useSearchParams();
  const { can } = useAuth();
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(1);
  const { data, loading, error, reload } = useFetch(() => api(`/api/v1/workflows?page=${page}&page_size=15${status ? `&status=${status}` : ''}`), [page, status]);
  const selectedId = params.get('id');
  const selected = useMemo(() => data?.items?.find((w: any) => String(w.id) === selectedId), [data, selectedId]);
  const openWorkflow = (w: any) => setParams({ id: String(w.id) });
  const close = () => {
    params.delete('id');
    setParams(params);
  };
  const counts = data?.counts || {};
  const tabs = [{ key: '', label: 'All', count: Object.values(counts).reduce((a: any, b: any) => a + b, 0) as number }, ...Object.keys(counts).map((k) => ({ key: k, label: labelize(k), count: counts[k] }))];

  return (
    <div>
      <PageHeader
        eyebrow="Autonomous Security Operations"
        title="Workflow runs"
        subtitle="Every remediation run moves through 12 persistent stages: context, enrichment, risk, validation, proposal, policy gate, sandbox, draft PR, approval, implement, verify, evidence."
        actions={<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>}
      />
      <Tabs tabs={tabs} active={status} onChange={(k) => { setStatus(k); setPage(1); }} />
      {error && <ErrorBox message={error} onRetry={reload} />}
      {loading && !data ? (
        <Spinner />
      ) : (
        <Card padded={false}>
          <Table
            onRowClick={openWorkflow}
            rows={data?.items || []}
            columns={[
              { key: 'id', label: 'Run', render: (r) => <span className="mono text-xs">#{r.id}</span> },
              { key: 'finding', label: 'Finding', render: (r) => r.finding ? (<div><Link to={`/findings/${r.finding.id}`} className="link font-medium" onClick={(e) => e.stopPropagation()}>{r.finding.code}</Link><div className="text-xs muted truncate max-w-[320px]">{r.finding.title}</div></div>) : <span className="muted">Containment / response</span> },
              { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
              { key: 'stage', label: 'Stage', render: (r) => labelize(r.current_stage) },
              { key: 'proposal', label: 'Proposal', render: (r) => r.proposal ? `#${r.proposal.id} · ${labelize(r.proposal.status)}` : '—' },
              { key: 'initiated_by', label: 'Initiated by' },
              { key: 'updated_at', label: 'Updated', render: (r) => fmtDate(r.updated_at) },
            ]}
          />
          <div className="px-4 pb-4">
            <Pagination pagination={data?.pagination} onPage={setPage} />
          </div>
        </Card>
      )}
      <Modal open={Boolean(selectedId)} onClose={close} title={selected ? `Workflow run #${selected.id}` : 'Workflow run'} wide>
        {selected ? (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={statusTone(selected.status)}>{labelize(selected.status)}</Badge>
              <span className="text-xs muted">Started {fmtDate(selected.created_at)} by {selected.initiated_by}</span>
              {selected.finding && <Link className="btn btn-sm" to={`/findings/${selected.finding.id}`} onClick={close}>Open finding</Link>}
            </div>
            {selected.error && <Notice tone="warn">{selected.error}</Notice>}
            <div>
              <div className="eyebrow mb-2">Pipeline</div>
              <div className="grid sm:grid-cols-2 gap-2">
                {(selected.stages || []).map((s: any) => (
                  <div key={s.key} className="card-soft p-2.5 flex items-start gap-2.5">
                    <span className="mt-1 w-2 h-2 rounded-full shrink-0" style={{ background: s.status === 'succeeded' ? '#5cc08a' : s.status === 'failed' ? '#e8707f' : s.status === 'waiting' ? '#f3b14a' : 'var(--line)' }} />
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-sm font-medium">
                        {s.label} <Badge tone={statusTone(s.status === 'waiting' ? 'pending' : s.status)}>{labelize(s.status)}</Badge>
                      </div>
                      {s.summary && <div className="text-xs muted mt-0.5 break-words">{s.summary}</div>}
                    </div>
                  </div>
                ))}
              </div>
            </div>
            {selected.proposal && (
              <div>
                <div className="eyebrow mb-2">Proposal</div>
                <KeyVals rows={[['Title', selected.proposal.title], ['Type', labelize(selected.proposal.proposal_type)], ['Status', <Badge tone={statusTone(selected.proposal.status)}>{labelize(selected.proposal.status)}</Badge>], ['Blast radius', labelize(selected.proposal.blast_radius)], ['Approval', selected.approval ? <span><Badge tone={statusTone(selected.approval.status)}>{labelize(selected.approval.status)}</Badge> {selected.approval.decided_by ? `by ${selected.approval.decided_by}` : ''}</span> : 'Not requested yet'], ['Pull request', selected.pull_request ? `${selected.pull_request.number} · ${labelize(selected.pull_request.status)} (local draft, not pushed)` : 'None']]} />
              </div>
            )}
            <div>
              <div className="eyebrow mb-2">Agent runs in this workflow</div>
              <Table
                rows={selected.agent_runs || []}
                empty="No agent runs recorded."
                columns={[
                  { key: 'agent_name', label: 'Agent' },
                  { key: 'action', label: 'Action', render: (r) => <span className="mono text-xs">{r.action}</span> },
                  { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{r.status}</Badge> },
                  { key: 'tokens', label: 'Tokens / cost', render: (r) => `${r.tokens} / $${Number(r.cost_usd).toFixed(4)}` },
                ]}
              />
            </div>
          </div>
        ) : (
          <div className="text-sm muted">Select a workflow run.</div>
        )}
      </Modal>
    </div>
  );
}

export function Assets() {
  const [params] = useSearchParams();
  const [q, setQ] = useState('');
  const [assetType, setAssetType] = useState('');
  const [env, setEnv] = useState('');
  const [cloud, setCloud] = useState('');
  const [page, setPage] = useState(1);
  const [focusId, setFocusId] = useState<string | null>(params.get('focus'));
  const query = new URLSearchParams({ page: String(page), page_size: '25' });
  if (q.trim()) query.set('q', q.trim());
  if (assetType) query.set('asset_type', assetType);
  if (env) query.set('environment', env);
  if (cloud) query.set('cloud_provider', cloud);
  const { data, loading, error, reload } = useFetch(() => api(`/api/v1/assets?${query.toString()}`), [page, q, assetType, env, cloud]);
  const detail = useFetch(() => (focusId ? api(`/api/v1/assets/${focusId}`) : Promise.resolve(null)), [focusId]);
  const facets = data?.facets || { types: [], environments: [], clouds: [] };

  return (
    <div>
      <PageHeader eyebrow="Unified Asset Inventory" title="Assets, owners and exposure" subtitle="Services, repositories, identities, data stores, AI assets and cloud resources in one tenant-scoped inventory. Missing context is shown as unknown, never assumed safe." actions={<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>} />
      <div className="flex flex-wrap gap-2 mb-4">
        <input className="input max-w-xs" placeholder="Search name, owner, process…" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
        <select className="select !w-auto" value={assetType} onChange={(e) => { setAssetType(e.target.value); setPage(1); }}>
          <option value="">All types</option>
          {facets.types.map((t: string) => <option key={t} value={t}>{labelize(t)}</option>)}
        </select>
        <select className="select !w-auto" value={env} onChange={(e) => { setEnv(e.target.value); setPage(1); }}>
          <option value="">All environments</option>
          {facets.environments.map((t: string) => <option key={t} value={t}>{labelize(t)}</option>)}
        </select>
        <select className="select !w-auto" value={cloud} onChange={(e) => { setCloud(e.target.value); setPage(1); }}>
          <option value="">All platforms</option>
          {facets.clouds.map((t: string) => <option key={t} value={t}>{labelize(t)}</option>)}
        </select>
      </div>
      {error && <ErrorBox message={error} onRetry={reload} />}
      {loading && !data ? (
        <Spinner />
      ) : (
        <Card padded={false}>
          <Table
            onRowClick={(r) => setFocusId(String(r.id))}
            rows={data?.items || []}
            columns={[
              { key: 'name', label: 'Asset', render: (r) => (<div><div className="font-semibold">{r.name}</div><div className="text-xs muted">{labelize(r.asset_type)} · {labelize(r.environment)} · {labelize(r.cloud_provider)}{r.region ? ` · ${r.region}` : ''}</div></div>) },
              { key: 'owner', label: 'Owner', render: (r) => <div><div>{r.owner}</div>{r.owner_email && <div className="text-xs muted">{r.owner_email}</div>}</div> },
              { key: 'criticality', label: 'Criticality', render: (r) => r.criticality ? <span className="font-semibold">{r.criticality}/5</span> : <span className="muted">Unknown</span> },
              { key: 'exposed', label: 'Exposure', render: (r) => <Badge tone={r.internet_exposed ? 'high' : r.internet_exposed === false ? 'low' : 'muted'}>{r.internet_exposed ? 'Internet exposed' : r.internet_exposed === false ? 'Not exposed' : 'Unknown'}</Badge> },
              { key: 'data', label: 'Data', render: (r) => labelize(r.data_classification) },
              { key: 'risk', label: 'Open risk', render: (r) => r.finding_counts.max_risk != null ? <Badge tone={riskTone(r.finding_counts.risk_category)}>{r.finding_counts.max_risk} · {r.finding_counts.open} open</Badge> : <span className="muted text-xs">{r.finding_counts.open} open</span> },
            ]}
          />
          <div className="px-4 pb-4"><Pagination pagination={data?.pagination} onPage={setPage} /></div>
        </Card>
      )}
      <Modal open={Boolean(focusId)} onClose={() => setFocusId(null)} title={detail.data?.asset?.name || 'Asset'} wide>
        {detail.loading && <Spinner />}
        {detail.error && <ErrorBox message={detail.error} />}
        {detail.data && (
          <div className="space-y-4">
            <KeyVals
              rows={[
                ['Type / environment', `${labelize(detail.data.asset.asset_type)} · ${labelize(detail.data.asset.environment)}`],
                ['Platform / region', `${labelize(detail.data.asset.cloud_provider)} · ${detail.data.asset.region || '—'}`],
                ['Owner', `${detail.data.asset.owner}${detail.data.asset.owner_email ? ` · ${detail.data.asset.owner_email}` : ''}`],
                ['Business process', detail.data.asset.business_process || 'Not mapped'],
                ['Criticality', detail.data.asset.criticality ? `${detail.data.asset.criticality} of 5` : 'Unknown'],
                ['Internet exposed', detail.data.asset.internet_exposed === null ? 'Unknown' : detail.data.asset.internet_exposed ? 'Yes' : 'No'],
                ['Data classification', labelize(detail.data.asset.data_classification)],
                ['Regulatory scope', (detail.data.asset.regulatory_scope || []).join(', ') || 'None recorded'],
                ['Source', detail.data.asset.source],
              ]}
            />
            <div>
              <div className="eyebrow mb-2">Security checks</div>
              <Table rows={detail.data.asset.security_checks || []} empty="No configuration checks imported for this asset."
                columns={[{ key: 'id', label: 'Check', render: (r) => <span className="mono text-xs">{r.id}</span> }, { key: 'title', label: 'Title', render: (r) => <div><div>{r.title}</div><div className="text-xs muted">{r.evidence}</div></div> }, { key: 'framework', label: 'Framework' }, { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> }]} />
            </div>
            <div>
              <div className="eyebrow mb-2">Findings</div>
              <Table rows={detail.data.findings || []} empty="No findings on this asset."
                columns={[{ key: 'code', label: 'Code', render: (r) => <Link className="link mono text-xs" to={`/findings/${r.id}`}>{r.code}</Link> }, { key: 'title', label: 'Title' }, { key: 'risk', label: 'Risk', render: (r) => <Badge tone={riskTone(r.risk_category)}>{r.risk_score} · {r.risk_category}</Badge> }, { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> }]} />
            </div>
            <div>
              <div className="eyebrow mb-2">Controls</div>
              <Table rows={detail.data.controls || []} empty="No controls mapped to this asset."
                columns={[{ key: 'name', label: 'Control' }, { key: 'control_type', label: 'Type', render: (r) => labelize(r.control_type) }, { key: 'effectiveness', label: 'Effectiveness', render: (r) => <div className="w-28"><div className="text-xs mb-1">{r.effectiveness}%</div><MiniBar value={r.effectiveness} /></div> }, { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> }]} />
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}

export function Findings() {
  const [q, setQ] = useState('');
  const [risk, setRisk] = useState('');
  const [status, setStatus] = useState('');
  const [validation, setValidation] = useState('');
  const [sort, setSort] = useState('risk');
  const [page, setPage] = useState(1);
  const query = new URLSearchParams({ page: String(page), page_size: '20', sort });
  if (q.trim()) query.set('q', q.trim());
  if (risk) query.set('risk_category', risk);
  if (status) query.set('status', status);
  if (validation) query.set('validation_status', validation);
  const { data, loading, error, reload } = useFetch(() => api(`/api/v1/findings?${query.toString()}`), [page, q, risk, status, validation, sort]);
  const s = data?.summary;
  const nav = useNavigate();

  return (
    <div>
      <PageHeader eyebrow="Security Findings" title="Findings and disposition" subtitle="Technical findings stay separate from contextual risk. Every row shows its validation state so unvalidated scanner output is never treated as confirmed." actions={<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>} />
      {s && (
        <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-2.5 mb-4">
          {[
            ['Total', s.total], ['Open', s.open], ['Critical', s.critical], ['High', s.high], ['Confirmed', s.confirmed], ['Awaiting validation', s.awaiting_validation], ['Resolved', s.resolved], ['False positives', s.false_positive],
          ].map(([label, value]) => (
            <button key={String(label)} className="card p-3 text-left" onClick={() => { if (label === 'False positives') { setStatus('false_positive'); setPage(1); } else if (label === 'Resolved') { setStatus('resolved'); setPage(1); } else if (label === 'Open') { setStatus('open,in_progress'); setPage(1); } else if (label === 'Critical' || label === 'High') { setRisk(String(label).toLowerCase()); setStatus('open,in_progress'); setPage(1); } else if (label === 'Awaiting validation') { setValidation('not_tested'); setStatus('open,in_progress'); setPage(1); } else if (label === 'Confirmed') { setValidation('confirmed'); setPage(1); } else { setStatus(''); setRisk(''); setValidation(''); setPage(1); } }}>
              <div className="eyebrow">{label}</div>
              <div className="text-xl font-bold tabular-nums mt-1">{value}</div>
            </button>
          ))}
        </div>
      )}
      <div className="flex flex-wrap gap-2 mb-4">
        <input className="input max-w-xs" placeholder="Search code, title, CVE, component…" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
        <select className="select !w-auto" value={risk} onChange={(e) => { setRisk(e.target.value); setPage(1); }}>
          <option value="">All risk bands</option>
          {['critical', 'high', 'medium', 'low', 'informational'].map((x) => <option key={x} value={x}>{labelize(x)}</option>)}
        </select>
        <select className="select !w-auto" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
          <option value="">All statuses</option>
          {['open', 'in_progress', 'resolved', 'false_positive', 'accepted'].map((x) => <option key={x} value={x}>{labelize(x)}</option>)}
        </select>
        <select className="select !w-auto" value={validation} onChange={(e) => { setValidation(e.target.value); setPage(1); }}>
          <option value="">All validation states</option>
          {(data?.facets?.validations || []).map((x: string) => <option key={x} value={x}>{labelize(x)}</option>)}
        </select>
        <select className="select !w-auto" value={sort} onChange={(e) => { setSort(e.target.value); setPage(1); }}>
          <option value="risk">Sort: highest risk</option>
          <option value="score_asc">Sort: lowest risk</option>
          <option value="cvss">Sort: CVSS</option>
          <option value="newest">Sort: newest</option>
        </select>
      </div>
      {error && <ErrorBox message={error} onRetry={reload} />}
      {loading && !data ? (
        <Spinner />
      ) : (
        <Card padded={false}>
          <Table
            onRowClick={(r) => nav(`/findings/${r.id}`)}
            rows={data?.items || []}
            columns={[
              { key: 'code', label: 'Finding', render: (r) => (<div><div className="mono text-xs font-semibold">{r.code}</div><div className="text-[11px] muted">{labelize(r.category)} · {r.source}</div></div>) },
              { key: 'title', label: 'Title', render: (r) => (<div><div className="font-medium">{r.title}</div><div className="text-xs muted">{r.asset?.name} · {r.cve || r.cwe || labelize(r.category)}</div></div>) },
              { key: 'risk', label: 'Contextual risk', render: (r) => r.status === 'false_positive' ? <Badge tone="ok">False positive · 0</Badge> : <Badge tone={riskTone(r.risk_category)}>{r.risk_score ?? '—'} · {r.risk_category || 'unscored'}</Badge> },
              { key: 'technical', label: 'Original severity', render: (r) => <Badge tone={riskTone(r.original_severity)}>{labelize(r.original_severity)}</Badge> },
              { key: 'validation', label: 'Validation', render: (r) => <Badge tone={statusTone(r.validation_status)}>{labelize(r.validation_status)}</Badge> },
              { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
              { key: 'owner', label: 'Owner', render: (r) => <span className="text-xs">{r.owner}</span> },
            ]}
          />
          <div className="px-4 pb-4"><Pagination pagination={data?.pagination} onPage={setPage} /></div>
        </Card>
      )}
    </div>
  );
}

export function FindingDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const nav = useNavigate();
  const { data, loading, error, reload } = useFetch(() => api(`/api/v1/findings/${id}`), [id]);
  const [busy, setBusy] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [exceptionOpen, setExceptionOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [expires, setExpires] = useState(() => new Date(Date.now() + 14 * 86400000).toISOString().slice(0, 10));
  const [tab, setTab] = useState('overview');

  const run = async (label: string, fn: () => Promise<any>) => {
    setBusy(label);
    setActionError(null);
    try {
      await fn();
      reload();
    } catch (e: any) {
      setActionError(e.message);
    } finally {
      setBusy(null);
    }
  };

  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  if (!data) return <ErrorBox message="Finding not found." />;
  const f = data.finding;
  const latest = data.risk?.latest;
  const canValidate = can('validation:run') && !['resolved', 'accepted'].includes(f.status);
  const canWorkflow = can('workflow:run') && !['resolved', 'false_positive', 'accepted'].includes(f.status);
  const canException = can('exception:create') && !['resolved', 'false_positive', 'accepted'].includes(f.status);

  return (
    <div>
      <PageHeader
        eyebrow={`${f.code} · ${labelize(f.category)} · ${f.source}`}
        title={f.title}
        subtitle={`${f.asset?.name || 'Unknown asset'} · ${labelize(f.asset?.asset_type)} · Owner ${f.owner}`}
        actions={
          <>
            <Link className="btn btn-sm" to="/findings">Back to findings</Link>
            {canValidate && (
              <button className="btn btn-sm" disabled={busy !== null} onClick={() => run('validate', () => api(`/api/v1/findings/${f.id}/validate`, { method: 'POST' }))}>
                <Sparkles size={14} /> {busy === 'validate' ? 'Validating…' : f.validation_status === 'not_tested' ? 'Validate evidence' : 'Re-validate'}
              </button>
            )}
            {canWorkflow && (
              <button className="btn btn-primary btn-sm" disabled={busy !== null} onClick={() => run('workflow', async () => { const wf = await api('/api/v1/workflows', { method: 'POST', body: { finding_id: f.id } }); nav(`/operations?id=${wf.id}`); })}>
                <Play size={14} /> {busy === 'workflow' ? 'Running…' : 'Run autonomous workflow'}
              </button>
            )}
            {canException && (
              <button className="btn btn-sm" disabled={busy !== null} onClick={() => setExceptionOpen(true)}>
                <FilePlus2 size={14} /> Request exception
              </button>
            )}
          </>
        }
      />
      {actionError && <div className="mb-4"><ErrorBox message={actionError} /></div>}
      <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 mb-4">
        <div className="card p-4">
          <div className="eyebrow">Contextual risk</div>
          <div className="mt-2"><Score value={f.risk_score} category={f.risk_category} /></div>
          <div className="text-xs muted mt-2">Confidence {f.risk_confidence ?? '—'}% · Uncertainty {f.risk_uncertainty ?? '—'}%</div>
        </div>
        <div className="card p-4">
          <div className="eyebrow">Original severity</div>
          <div className="mt-2 flex items-center gap-2"><Badge tone={riskTone(f.original_severity)}>{labelize(f.original_severity)}</Badge><span className="text-sm muted">CVSS {f.cvss ?? '—'} · EPSS {f.epss ?? '—'} · KEV {f.kev === null || f.kev === undefined ? 'unknown' : f.kev ? 'yes' : 'no'}</span></div>
          <div className="text-xs muted mt-3">Severity is one input. It does not set the contextual score alone.</div>
        </div>
        <div className="card p-4">
          <div className="eyebrow">Disposition</div>
          <div className="mt-2 flex flex-wrap items-center gap-2"><Badge tone={statusTone(f.status)}>{labelize(f.status)}</Badge><Badge tone={statusTone(f.validation_status)}>{labelize(f.validation_status)}</Badge></div>
          <div className="text-xs muted mt-3">SLA {f.remediation_sla_days} days · Validated {fmtDate(f.validated_at)}</div>
        </div>
        <div className="card p-4">
          <div className="eyebrow">Residual risk</div>
          <div className="mt-2 text-2xl font-bold tabular-nums">{f.residual_risk ?? 'Pending'}</div>
          <div className="text-xs muted mt-2">Set only after verified closure. Closed {fmtDate(f.resolved_at)}</div>
        </div>
      </div>

      <Tabs
        active={tab}
        onChange={setTab}
        tabs={[
          { key: 'overview', label: 'Overview' },
          { key: 'rationale', label: 'Risk rationale' },
          { key: 'validation', label: 'Validation', count: data.validations?.length || 0 },
          { key: 'remediation', label: 'Remediation', count: data.proposals?.length || 0 },
          { key: 'evidence', label: 'Evidence & asset', count: f.evidence?.length || 0 },
        ]}
      />

      {tab === 'overview' && (
        <div className="grid lg:grid-cols-3 gap-4">
          <Card className="lg:col-span-2" title="Finding detail">
            <div className="text-sm leading-relaxed mb-4">{f.description}</div>
            <KeyVals
              rows={[
                ['Affected asset', f.asset ? <Link className="link" to={`/assets?focus=${f.asset.id}`}>{f.asset.name}</Link> : '—'],
                ['Component', f.component || '—'],
                ['Installed / fixed version', `${f.installed_version || '—'} → ${f.fixed_version || '—'}`],
                ['CVE / CWE', `${f.cve || '—'} / ${f.cwe || '—'}`],
                ['Source reference', f.source_ref || '—'],
                ['First seen / created', `${fmtDate(f.first_seen_at)} · ${fmtDate(f.created_at)}`],
                ['Implemented / verified', `${fmtDate(f.implemented_at)} · ${fmtDate(f.verified_at)}`],
              ]}
            />
            {data.exceptions?.length > 0 && (
              <div className="mt-4">
                <div className="eyebrow mb-2">Risk exceptions</div>
                {data.exceptions.map((ex: any) => (
                  <div key={ex.id} className="card-soft p-3 text-xs mb-2">
                    <div className="flex items-center gap-2 mb-1"><Badge tone={statusTone(ex.status)}>{labelize(ex.status)}</Badge><span className="muted">Expires {fmtDateOnly(ex.expires_at)} · requested by {ex.requested_by}</span></div>
                    <div>{ex.reason}</div>
                  </div>
                ))}
              </div>
            )}
          </Card>
          <Card title="Asset context">
            {data.asset ? (
              <KeyVals
                rows={[
                  ['Name', data.asset.name],
                  ['Type', labelize(data.asset.asset_type)],
                  ['Environment', labelize(data.asset.environment)],
                  ['Platform', labelize(data.asset.cloud_provider)],
                  ['Criticality', data.asset.criticality ? `${data.asset.criticality}/5` : 'Unknown'],
                  ['Internet exposed', data.asset.internet_exposed === null ? 'Unknown' : data.asset.internet_exposed ? 'Yes' : 'No'],
                  ['Data classification', labelize(data.asset.data_classification)],
                  ['Business process', data.asset.business_process || 'Not mapped'],
                  ['Regulatory scope', (data.asset.regulatory_scope || []).join(', ') || '—'],
                ]}
              />
            ) : (
              <div className="text-sm muted">Asset not found.</div>
            )}
          </Card>
        </div>
      )}

      {tab === 'rationale' && (
        <Card title="Explainable risk assessment" subtitle={latest ? `Policy v${latest.policy_version} · deterministic model. Missing evidence uses the conservative default and raises uncertainty.` : 'Not scored yet.'}>
          {!latest && <div className="text-sm muted">No risk assessment recorded for this finding.</div>}
          {latest && (
            <div className="space-y-4">
              {latest.override_reason && <Notice tone="ok">{latest.override_reason}</Notice>}
              <div className="space-y-3">
                {(latest.rationale || []).map((r: any) => (
                  <div key={r.key}>
                    <div className="flex items-center justify-between gap-3 text-sm mb-1">
                      <span className="font-medium">{r.label} {r.missing && <Badge tone="high">Missing input · default used</Badge>}</span>
                      <span className="tabular-nums text-xs muted">score {r.score} × weight {r.weight} → contribution {r.contribution}</span>
                    </div>
                    <MiniBar value={r.score} tone={r.missing ? 'var(--alarm)' : undefined} />
                    <div className="text-xs muted mt-1">{r.reason}</div>
                  </div>
                ))}
              </div>
              <div className="text-xs muted">Historical assessments: {data.risk?.history?.length || 0}. Earlier scores are kept for audit.</div>
            </div>
          )}
        </Card>
      )}

      {tab === 'validation' && (
        <Card title="Validation runs" subtitle="Safe, evidence-driven checks against the authorised workspace or imported snapshots only." padded={false}>
          <Table
            rows={data.validations || []}
            empty="No validation runs yet."
            columns={[
              { key: 'id', label: 'Run', render: (r) => <span className="mono text-xs">#{r.id}</span> },
              { key: 'mode', label: 'Mode', render: (r) => <div><div>{labelize(r.mode)}</div><div className="text-xs muted">{r.executed_by} · {fmtDate(r.finished_at)}</div></div> },
              { key: 'classification', label: 'Classification', render: (r) => <Badge tone={statusTone(r.classification)}>{labelize(r.classification)}</Badge> },
              { key: 'checks', label: 'Checks', render: (r) => (<ul className="text-xs space-y-1">{(r.checks || []).map((c: any, i: number) => (<li key={i}>                        <span style={{ color: c.passed ? '#2b7a4b' : '#b93b4c' }}>{c.passed ? 'PASS' : 'FAIL'}</span> {c.label} — <span className="muted">{c.detail}</span></li>))}</ul>) },
              { key: 'limitations', label: 'Limitations', render: (r) => <ul className="text-xs muted list-disc pl-4">{(r.limitations || []).map((l: string, i: number) => <li key={i}>{l}</li>)}</ul> },
            ]}
          />
        </Card>
      )}

      {tab === 'remediation' && (
        <div className="space-y-4">
          {(data.proposals || []).length === 0 && <Card><div className="text-sm muted">No remediation proposal yet. Run the autonomous workflow to generate one from a trusted template.</div></Card>}
          {(data.proposals || []).map((p: any) => (
            <Card key={p.id} title={`Proposal #${p.id} · ${p.title}`} right={<><Badge tone={statusTone(p.status)}>{labelize(p.status)}</Badge><Link className="btn btn-sm" to="/remediation">Open in Remediation Center</Link></>}>
              <KeyVals
                rows={[
                  ['Type', labelize(p.proposal_type)],
                  ['Root cause', p.root_cause],
                  ['Proposed change', p.proposed_change],
                  ['Affected resources', (p.affected_resources || []).join(', ')],
                  ['Expected improvement', p.expected_improvement],
                  ['Operational impact', p.operational_impact],
                  ['Blast radius', labelize(p.blast_radius)],
                  ['Verification plan', p.verification_plan],
                  ['Rollback plan', p.rollback_plan],
                  ['Created by', `${p.created_by} · ${fmtDate(p.created_at)}`],
                ]}
              />
              {p.patch_diff && (
                <div className="mt-3">
                  <div className="eyebrow mb-1">Patch diff</div>
                  <pre className="pre card-soft p-3 overflow-x-auto">{p.patch_diff}</pre>
                </div>
              )}
            </Card>
          ))}
          {(data.approvals || []).length > 0 && (
            <Card title="Approvals" padded={false}>
              <Table
                rows={data.approvals}
                columns={[
                  { key: 'id', label: 'Approval', render: (r) => `#${r.id}` },
                  { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
                  { key: 'requested_by', label: 'Requested by' },
                  { key: 'approver_role', label: 'Approver role', render: (r) => labelize(r.approver_role) },
                  { key: 'decided_by', label: 'Decided by', render: (r) => r.decided_by ? `${r.decided_by} · ${fmtDate(r.decided_at)}` : '—' },
                  { key: 'note', label: 'Note', render: (r) => r.decision_note || '—' },
                ]}
              />
            </Card>
          )}
        </div>
      )}

      {tab === 'evidence' && (
        <div className="grid lg:grid-cols-2 gap-4">
          <Card title="Evidence records" subtitle="Collected by scanners, validation checks and verification runs">
            {(f.evidence || []).length === 0 && <div className="text-sm muted">No evidence records.</div>}
            <div className="space-y-2">
              {(f.evidence || []).map((ev: any, i: number) => (
                <div key={i} className="card-soft p-3 text-sm">
                  <div className="flex items-center justify-between gap-2 mb-1"><Badge tone="muted">{labelize(ev.type)}</Badge><span className="text-[11px] muted">{fmtDate(ev.captured_at)}</span></div>
                  <div>{ev.summary}</div>
                  {ev.source && <div className="text-xs muted mt-1">Source: {ev.source}</div>}
                </div>
              ))}
            </div>
          </Card>
          <Card title="Mapped controls">
            {(data.controls || []).length === 0 && <div className="text-sm muted">No controls mapped.</div>}
            <div className="space-y-2">
              {(data.controls || []).map((c: any) => (
                <div key={c.id} className="card-soft p-3">
                  <div className="flex items-center justify-between gap-2 text-sm"><span className="font-medium">{c.name}</span><span className="text-xs muted">{c.effectiveness}% effective</span></div>
                  <div className="text-xs muted mt-1">{c.description}</div>
                  <div className="mt-2"><MiniBar value={c.effectiveness} /></div>
                </div>
              ))}
            </div>
          </Card>
        </div>
      )}

      <Modal open={exceptionOpen} onClose={() => setExceptionOpen(false)} title={`Request risk exception · ${f.code}`}>
        <form
          className="space-y-4"
          onSubmit={async (e) => {
            e.preventDefault();
            await run('exception', () => api('/api/v1/exceptions', { method: 'POST', body: { finding_id: f.id, reason, expires_at: new Date(expires + 'T23:59:59Z').toISOString() } }));
            setExceptionOpen(false);
            setReason('');
          }}
        >
          <Notice>A risk exception needs approval from a Remediation Approver. The requester cannot approve their own exception. Open findings move to “Accepted” only after approval and reopen when the exception expires.</Notice>
          <div>
            <label className="label">Business justification (at least 20 characters)</label>
            <textarea className="textarea" value={reason} onChange={(e) => setReason(e.target.value)} minLength={20} required placeholder="Explain why the risk can be accepted for a limited time and what compensating controls exist." />
          </div>
          <div>
            <label className="label">Expiry date</label>
            <input className="input" type="date" value={expires} onChange={(e) => setExpires(e.target.value)} required />
          </div>
          {actionError && <ErrorBox message={actionError} />}
          <div className="flex justify-end gap-2">
            <button type="button" className="btn" onClick={() => setExceptionOpen(false)}>Cancel</button>
            <button className="btn btn-primary" disabled={busy !== null}>{busy === 'exception' ? 'Submitting…' : 'Submit for approval'}</button>
          </div>
        </form>
      </Modal>
    </div>
  );
}

export function Validation() {
  const [classification, setClassification] = useState('');
  const [page, setPage] = useState(1);
  const { data, loading, error, reload } = useFetch(() => api(`/api/v1/validations?page=${page}&page_size=20${classification ? `&classification=${classification}` : ''}`), [page, classification]);
  const counts = data?.counts || {};
  const tabs = [{ key: '', label: 'All' }, ...(data?.classifications || []).map((c: string) => ({ key: c, label: labelize(c), count: counts[c] || 0 }))];
  return (
    <div>
      <PageHeader eyebrow="Security Validation Center" title="Evidence over assumptions" subtitle={data?.notice || 'Active validation is limited to authorised workspaces.'} actions={<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>} />
      <Tabs tabs={tabs} active={classification} onChange={(k) => { setClassification(k); setPage(1); }} />
      {error && <ErrorBox message={error} onRetry={reload} />}
      {loading && !data ? (
        <Spinner />
      ) : (
        <Card padded={false}>
          <Table
            rows={data?.items || []}
            columns={[
              { key: 'id', label: 'Run', render: (r) => <span className="mono text-xs">#{r.id}</span> },
              { key: 'finding', label: 'Finding', render: (r) => (<div><Link className="link mono text-xs" to={`/findings/${r.finding_id}`}>{r.finding_code}</Link><div className="text-xs muted">{r.finding_title}</div></div>) },
              { key: 'asset_name', label: 'Asset' },
              { key: 'classification', label: 'Classification', render: (r) => <Badge tone={statusTone(r.classification)}>{labelize(r.classification)}</Badge> },
              { key: 'mode', label: 'Method', render: (r) => labelize(r.mode) },
              { key: 'risk', label: 'Current risk', render: (r) => <Badge tone={riskTone(r.risk_category)}>{r.risk_score ?? '—'}</Badge> },
              { key: 'executed_by', label: 'Executed by', render: (r) => <div><div>{r.executed_by}</div><div className="text-xs muted">{fmtDate(r.finished_at)}</div></div> },
            ]}
          />
          <div className="px-4 pb-4"><Pagination pagination={data?.pagination} onPage={setPage} /></div>
        </Card>
      )}
    </div>
  );
}
