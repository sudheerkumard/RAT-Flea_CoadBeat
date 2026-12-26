import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { AlertOctagon, ArrowRight, Network, Play, RefreshCw, ScanSearch, ShieldCheck, Sparkles } from 'lucide-react';
import { api } from '../api';
import { useAuth } from '../auth';
import { Badge, Card, ErrorBox, KeyVals, MiniBar, Modal, Notice, PageHeader, Pagination, Score, Spinner, Stat, Table, Tabs, fmtDate, labelize, riskTone, statusTone, useFetch } from '../ui';

export function Risk() {
  const policy = useFetch(() => api('/api/v1/risk/policy'));
  const findings = useFetch(() => api('/api/v1/findings?page_size=12&sort=risk&status=open,in_progress'));
  if (policy.loading && !policy.data) return <Spinner />;
  if (policy.error) return <ErrorBox message={policy.error} onRetry={policy.reload} />;
  const active = policy.data.active;
  const weights: Record<string, number> = active.weights || {};
  const bands: Record<string, number[]> = active.category_bands || {};
  return (
    <div>
      <PageHeader eyebrow="Contextual Risk Intelligence" title="Explainable 0–100 contextual risk" subtitle="Deterministic rules are the authoritative baseline. Severity, likelihood, confidence and business impact stay separate. No LLM adjustment is applied." actions={<button className="btn btn-sm" onClick={() => { policy.reload(); findings.reload(); }}><RefreshCw size={14} /> Refresh</button>} />
      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <Card title="Active model" subtitle={`${active.name} · policy v${active.version}`}>
          <div className="space-y-3">
            {Object.entries(weights).map(([k, w]) => (
              <div key={k}>
                <div className="flex justify-between text-sm mb-1"><span>{policy.data.dimension_labels[k] || labelize(k)}</span><span className="tabular-nums muted">{Math.round(Number(w) * 100)}%</span></div>
                <MiniBar value={Number(w) * 100} />
              </div>
            ))}
            <div className="text-xs muted pt-2">Missing dimension default: {active.missing_default}. A missing value uses the conservative default and raises uncertainty; it is never zero risk.</div>
          </div>
        </Card>
        <Card title="Risk bands">
          <div className="space-y-2">
            {['critical', 'high', 'medium', 'low', 'informational'].map((band) => (
              <div key={band} className="flex items-center justify-between card-soft px-3 py-2">
                <Badge tone={riskTone(band)}>{labelize(band)}</Badge>
                <span className="text-sm tabular-nums muted">{bands[band]?.[0]} – {bands[band]?.[1]}</span>
              </div>
            ))}
          </div>
          <div className="mt-4">
            <Notice>A validated false positive is the only rule that sets the contextual score to zero. Overrides are recorded in the assessment rationale.</Notice>
          </div>
        </Card>
        <Card title="Model notes" subtitle="Stored policy versions">
          <ul className="text-sm space-y-2 list-disc pl-4">
            {(policy.data.notes || []).map((n: string, i: number) => <li key={i}>{n}</li>)}
          </ul>
          <div className="mt-4 text-xs muted">Versions recorded: {policy.data.versions?.length || 1}. Historical assessments keep the policy version used at the time.</div>
        </Card>
      </div>
      <Card title="Highest open contextual risks" subtitle="Ranked by contextual risk, not by scanner severity" right={<Link className="btn btn-sm" to="/findings">All findings <ArrowRight size={13} /></Link>}>
        {findings.error && <ErrorBox message={findings.error} onRetry={findings.reload} />}
        {findings.loading && !findings.data ? <Spinner /> : (
          <Table
            rows={findings.data?.items || []}
            columns={[
              { key: 'code', label: 'Finding', render: (r) => <Link className="link mono text-xs" to={`/findings/${r.id}`}>{r.code}</Link> },
              { key: 'title', label: 'Title', render: (r) => (<div><div className="font-medium">{r.title}</div><div className="text-xs muted">{r.asset?.name} · original severity {r.original_severity} · validation {labelize(r.validation_status)}</div></div>) },
              { key: 'risk', label: 'Contextual risk', render: (r) => <Score value={r.risk_score} category={r.risk_category} small /> },
              { key: 'conf', label: 'Confidence', render: (r) => <span className="text-sm tabular-nums">{r.risk_confidence ?? '—'}%</span> },
              { key: 'open', label: '', render: (r) => <Link className="btn btn-sm" to={`/findings/${r.id}`}>Explain <ArrowRight size={12} /></Link> },
            ]}
          />
        )}
      </Card>
    </div>
  );
}

export function Graph() {
  const { can } = useAuth();
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/graph'));
  const [typeFilter, setTypeFilter] = useState('');
  const [selected, setSelected] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [busy, setBusy] = useState(false);

  const nodes = data?.nodes || [];
  const edges = data?.edges || [];
  const types = Object.keys(data?.summary?.types || {});
  const filteredNodes = useMemo(() => nodes.filter((n: any) => (!typeFilter || n.type === typeFilter) && (!search.trim() || String(n.label).toLowerCase().includes(search.trim().toLowerCase()))), [nodes, typeFilter, search]);
  const selectedNode = nodes.find((n: any) => n.id === selected);
  const relatedEdges = selected ? edges.filter((e: any) => e.source === selected || e.target === selected) : [];
  const labelOf = (id: string) => nodes.find((n: any) => n.id === id)?.label || id;
  const rebuild = async () => {
    setBusy(true);
    try {
      await api('/api/v1/graph/rebuild', { method: 'POST' });
      reload();
    } finally {
      setBusy(false);
    }
  };
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  return (
    <div>
      <PageHeader
        eyebrow="Security Knowledge Graph"
        title="Entities, relationships and provenance"
        subtitle={data.notice}
        actions={
          <>
            {can('asset:write') && <button className="btn btn-sm" onClick={rebuild} disabled={busy}>{busy ? 'Rebuilding…' : 'Rebuild graph'}</button>}
            <button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>
          </>
        }
      />
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
        <Stat label="Nodes" value={data.summary.nodes} />
        <Stat label="Edges" value={data.summary.edges} />
        <Stat label="Entity types" value={types.length} hint={types.map(labelize).join(' · ')} />
        <Stat label="Provenance" value="Every edge tagged" hint="Origin, source system, confidence and timestamp are stored on each edge." />
      </div>
      <div className="mb-4"><Notice><strong>Origin legend.</strong> {(Object.entries(data.legend || {}) as [string, string][]).map(([k, v]) => <span key={k} className="mr-3"><Badge tone={k === 'observed' ? 'ok' : k === 'derived' ? 'med' : 'high'}>{k}</Badge> {v}</span>)}</Notice></div>
      <div className="grid lg:grid-cols-[1fr_380px] gap-4">
        <Card title="Nodes" subtitle="Select a node to inspect its relationships" padded={false}>
          <div className="flex flex-wrap gap-2 px-4 pb-3">
            <input className="input max-w-xs" placeholder="Filter nodes by name…" value={search} onChange={(e) => setSearch(e.target.value)} />
            <select className="select !w-auto" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
              <option value="">All types</option>
              {types.map((t) => <option key={t} value={t}>{labelize(t)} ({data.summary.types[t]})</option>)}
            </select>
          </div>
          <div className="max-h-[520px] overflow-y-auto px-4 pb-4 space-y-1.5">
            {filteredNodes.map((n: any) => (
              <button key={n.id} onClick={() => setSelected(n.id)} className="w-full text-left card-soft px-3 py-2 flex items-center justify-between gap-2 hover:border-[var(--accent)]" style={{ borderColor: selected === n.id ? 'var(--accent)' : undefined }}>
                <span className="min-w-0">
                  <span className="block text-sm font-medium truncate">{n.label}</span>
                  <span className="block text-[11px] muted mono truncate">{n.id}</span>
                </span>
                <span className="flex items-center gap-1.5 shrink-0">
                  {n.risk_category && <Badge tone={riskTone(n.risk_category)}>{n.risk_score} · {n.risk_category}</Badge>}
                  <Badge tone="muted">{n.type}</Badge>
                </span>
              </button>
            ))}
            {filteredNodes.length === 0 && <div className="text-sm muted py-6 text-center">No nodes match.</div>}
          </div>
        </Card>
        <div className="space-y-4">
          <Card title={selectedNode ? selectedNode.label : 'Node inspector'} subtitle={selectedNode ? selectedNode.id : 'Select a node in the list to see its provenance-tagged edges.'}>
            {!selectedNode && <div className="text-sm muted flex items-center gap-2"><Network size={15} /> Nothing selected.</div>}
            {selectedNode && (
              <div className="space-y-3">
                <KeyVals rows={[['Type', labelize(selectedNode.type)], ...(selectedNode.asset_id ? [['Asset', <Link className="link" to={`/assets?focus=${selectedNode.asset_id}`}>Open asset</Link>]] : []), ...(selectedNode.finding_id ? [['Finding', <Link className="link" to={`/findings/${selectedNode.finding_id}`}>Open finding</Link>]] : []), ...(selectedNode.risk_score != null ? [['Risk', `${selectedNode.risk_score} · ${selectedNode.risk_category}`]] : [])]} />
                <div className="eyebrow">Edges ({relatedEdges.length})</div>
                <div className="space-y-2 max-h-[320px] overflow-y-auto">
                  {relatedEdges.map((e: any) => (
                    <div key={e.id} className="card-soft p-2.5 text-xs">
                      <div className="flex items-center gap-1.5 flex-wrap font-medium text-[12.5px]">
                        <span>{labelOf(e.source)}</span><span className="muted">— {e.relation} →</span><span>{labelOf(e.target)}</span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5 muted">
                        <Badge tone={e.origin === 'observed' ? 'ok' : e.origin === 'derived' ? 'med' : 'high'}>{e.origin}</Badge>
                        <span>Source: {e.source_system}</span><span>· Confidence {Math.round((e.confidence ?? 0) * 100)}%</span><span>· {fmtDate(e.observed_at)}</span>
                      </div>
                    </div>
                  ))}
                  {relatedEdges.length === 0 && <div className="text-xs muted">No edges recorded for this node.</div>}
                </div>
              </div>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
}

export function AttackPaths() {
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/attack-paths'));
  const [selected, setSelected] = useState<any>(null);
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  return (
    <div>
      <PageHeader eyebrow="Attack Path & Blast Radius" title="Defensive hypotheses from observed edges" subtitle={data.notice} actions={<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>} />
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
        <Stat label="Computed paths" value={data.summary.paths} />
        <Stat label="Internet-originated" value={data.summary.internet_originated} />
        <Stat label="Identity-originated" value={data.summary.identity_originated} />
        <Stat label="Highest contextual score" value={data.summary.highest_score ?? '—'} />
      </div>
      {(data.items || []).length === 0 ? (
        <Card><div className="text-sm muted">No attack paths were computed from the current graph.</div></Card>
      ) : (
        <div className="grid lg:grid-cols-2 gap-4">
          {data.items.map((p: any) => (
            <Card key={p.id} title={<span>{p.finding_code} · {p.title}</span>} subtitle={`Origin: ${p.origin} · ${p.hop_count} network hop(s) · remediation ${labelize(p.remediation_status)}`} right={<Badge tone={riskTone(p.risk_category)}>{p.risk_score} · {p.risk_category}</Badge>}>
              <div className="space-y-1 mb-3">
                {(p.steps || []).map((s: any, i: number) => (
                  <div key={i} className="flex items-center gap-2 text-sm">
                    <span className="w-5 h-5 rounded-md grid place-items-center text-[10px] font-bold shrink-0" style={{ background: 'var(--accent-soft)' }}>{i + 1}</span>
                    <span className="font-medium">{s.label}</span>
                    <Badge tone="muted">{s.type}</Badge>
                    <span className="text-[11px] muted">confidence {Math.round((s.confidence ?? 0) * 100)}%</span>
                  </div>
                ))}
              </div>
              <div className="card-soft p-3 text-xs muted mb-3">{p.business_impact}</div>
              <KeyVals rows={[['Blast radius assets', p.blast_radius.assets], ['Data classes', (p.blast_radius.data_classes || []).join(', ') || 'None identified'], ['Business processes', (p.blast_radius.business_processes || []).join(', ') || 'Unmapped']]} />
              <div className="mt-3 flex flex-wrap gap-2">
                <Link className="btn btn-sm" to={`/findings/${p.finding_id}`}>Open finding</Link>
                <button className="btn btn-sm" onClick={() => setSelected(p)}>Why this path?</button>
              </div>
            </Card>
          ))}
        </div>
      )}
      <Modal open={Boolean(selected)} onClose={() => setSelected(null)} title={selected?.title || ''} wide>
        {selected && (
          <div className="space-y-4">
            <Notice>The path is built from observed exposure, network and permission edges plus documented deterministic rules. It is not proof of exploitation. Inferred edges are never presented as observed.</Notice>
            <div className="space-y-1">
              {(selected.steps || []).map((s: any, i: number) => (
                <div key={i} className="flex items-start gap-2 card-soft p-2.5 text-sm">
                  <span className="mono text-xs muted mt-0.5">{i + 1}.</span>
                  <div><div className="font-medium">{s.label} <Badge tone="muted">{s.type}</Badge></div><div className="text-xs muted">relation: {s.relation} · confidence {Math.round((s.confidence ?? 0) * 100)}%</div></div>
                </div>
              ))}
            </div>
            <KeyVals rows={[['Finding', selected.finding_code], ['Risk', `${selected.risk_score} / 100 (${selected.risk_category})`], ['Remediation status', labelize(selected.remediation_status)], ['Hop count', selected.hop_count]]} />
          </div>
        )}
      </Modal>
    </div>
  );
}

export function Cloud() {
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/cloud'));
  const [providerFilter, setProviderFilter] = useState('');
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  const providers = (data.providers || []).filter((p: any) => !providerFilter || p.provider === providerFilter);
  const s = data.summary;
  return (
    <div>
      <PageHeader eyebrow="Multi-Cloud Security Posture" title="AWS, Azure, GCP and platform configuration" subtitle={data.notice} actions={<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>} />
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 mb-4">
        <Stat label="Providers in scope" value={s.providers} />
        <Stat label="Checks assessed" value={s.total_checks} />
        <Stat label="Passed" value={s.passed} tone="text-acid-600 dark:text-acid-400" />
        <Stat label="Failed" value={s.failed} tone="text-signal-red" />
        <Stat label="Pass rate" value={s.pass_rate != null ? `${s.pass_rate}%` : '—'} hint={`${s.not_assessed} check(s) not assessed`} />
      </div>
      <div className="mb-4"><Notice tone="warn">Posture uses imported read-only configuration snapshots. Cloud connectors default to read-only and no live cloud API was contacted for this view.</Notice></div>
      <div className="flex flex-wrap gap-1 mb-4">
        <button className={`btn btn-sm ${!providerFilter ? 'btn-primary' : ''}`} onClick={() => setProviderFilter('')}>All providers</button>
        {(data.providers || []).map((p: any) => <button key={p.provider} className={`btn btn-sm ${providerFilter === p.provider ? 'btn-primary' : ''}`} onClick={() => setProviderFilter(p.provider)}>{labelize(p.provider)}</button>)}
      </div>
      <div className="space-y-4">
        {providers.map((p: any) => (
          <Card key={p.provider} title={labelize(p.provider)} subtitle={`${p.assets.length} asset(s) · ${p.pass} pass · ${p.fail} fail · ${p.not_assessed} not assessed`} right={<Badge tone={p.fail > 0 ? 'high' : p.pass_rate === 100 ? 'ok' : 'muted'}>{p.pass_rate != null ? `${p.pass_rate}% pass` : 'No checks'}</Badge>}>
            <div className="space-y-3">
              {p.assets.map((a: any) => (
                <div key={a.id} className="card-soft p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                    <div><Link className="link font-semibold" to={`/assets?focus=${a.id}`}>{a.name}</Link><span className="text-xs muted"> · {labelize(a.asset_type)} · {labelize(a.environment)}{a.region ? ` · ${a.region}` : ''} · owner {a.owner}</span></div>
                    <span className="flex items-center gap-1.5">{a.internet_exposed && <Badge tone="high">Internet exposed</Badge>}{a.open_findings.map((f: any) => <Link key={f.id} to={`/findings/${f.id}`} className="no-underline"><Badge tone={riskTone(f.risk_category)}>{f.code} · {f.risk_score}</Badge></Link>)}</span>
                  </div>
                  <div className="scroll-x">
                    <table className="cb">
                      <thead><tr><th>Check</th><th>Framework</th><th>Title</th><th>Status</th><th>Evidence</th></tr></thead>
                      <tbody>
                        {(a.checks || []).map((c: any, i: number) => (
                          <tr key={i}><td className="mono text-xs">{c.id}</td><td className="text-xs">{c.framework}</td><td>{c.title}</td><td><Badge tone={statusTone(c.status)}>{labelize(c.status)}</Badge></td><td className="text-xs muted">{c.evidence}</td></tr>
                        ))}
                        {(a.checks || []).length === 0 && <tr><td colSpan={5} className="text-xs muted">No checks imported for this asset.</td></tr>}
                      </tbody>
                    </table>
                  </div>
                </div>
              ))}
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}

export function AppSec() {
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/appsec'));
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  const s = data.summary;
  return (
    <div>
      <PageHeader eyebrow="Application Security" title="Code, dependencies, secrets and DAST signals" subtitle={data.notice} actions={<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button>} />
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 mb-4">
        <Stat label="AppSec findings" value={s.total} />
        <Stat label="Open" value={s.open} />
        <Stat label="High / critical open" value={s.high_or_critical_open} tone="text-signal-red" />
        <Stat label="Validated" value={s.validated} />
        <Stat label="False positives" value={s.false_positives} />
      </div>
      <div className="grid lg:grid-cols-[320px_1fr] gap-4">
        <div className="space-y-4">
          <Card title="By category">
            <div className="space-y-2">
              {(data.by_category || []).length === 0 && <div className="text-sm muted">No application findings.</div>}
              {(data.by_category || []).map((c: any) => (
                <div key={c.category} className="flex items-center justify-between text-sm card-soft px-3 py-2">
                  <span className="font-medium">{labelize(c.category)}</span>
                  <span className="text-xs muted">{c.open} open · {c.validated} validated · {c.total} total</span>
                </div>
              ))}
            </div>
          </Card>
          <Card title="Repositories" subtitle="Branch and review controls from imported snapshots">
            {(data.repositories || []).length === 0 && <div className="text-sm muted">No repositories in inventory.</div>}
            <div className="space-y-3">
              {(data.repositories || []).map((r: any) => (
                <div key={r.id} className="card-soft p-3">
                  <div className="font-medium text-sm">{r.name}</div>
                  <div className="text-xs muted mb-2">{r.owner} · default branch {r.default_branch || '—'} · {r.open_findings} open finding(s)</div>
                  <div className="flex flex-wrap gap-1.5">
                    <Badge tone={r.branch_protection ? 'ok' : 'high'}>Branch protection: {r.branch_protection === true ? 'on' : r.branch_protection === false ? 'off' : 'unknown'}</Badge>
                    <Badge tone={r.signed_commits ? 'ok' : 'high'}>Signed commits: {r.signed_commits === true ? 'on' : r.signed_commits === false ? 'off' : 'unknown'}</Badge>
                  </div>
                </div>
              ))}
            </div>
          </Card>
          <Card title="Scanner sources">
            <div className="flex flex-wrap gap-1.5">{(data.scanners || []).map((sc: string) => <Badge key={sc} tone="muted">{sc}</Badge>)}</div>
            <div className="text-xs muted mt-3">Only the bundled RAT Flea DevSec demo feed is active. Other connectors are not configured.</div>
          </Card>
        </div>
        <Card title="Application findings" padded={false}>
          <Table
            rows={data.findings || []}
            empty="No application security findings."
            columns={[
              { key: 'code', label: 'Finding', render: (r) => <Link className="link mono text-xs" to={`/findings/${r.id}`}>{r.code}</Link> },
              { key: 'title', label: 'Title', render: (r) => (<div><div className="font-medium">{r.title}</div><div className="text-xs muted">{r.asset?.name} · {r.component || '—'} · {r.cve || r.cwe || ''}</div></div>) },
              { key: 'risk', label: 'Risk', render: (r) => <Badge tone={riskTone(r.risk_category)}>{r.risk_score} · {r.risk_category}</Badge> },
              { key: 'validation', label: 'Validation', render: (r) => <Badge tone={statusTone(r.validation_status)}>{labelize(r.validation_status)}</Badge> },
              { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
            ]}
          />
        </Card>
      </div>
    </div>
  );
}

export function SupplyChain() {
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/supply-chain'));
  const [showSbom, setShowSbom] = useState(false);
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  const s = data.summary;
  const d = data.release_decision;
  return (
    <div>
      <PageHeader eyebrow="Software Supply Chain Security" title="SBOM, licenses and release risk" subtitle={data.notice} actions={<><button className="btn btn-sm" onClick={() => setShowSbom(true)}>View CycloneDX SBOM</button><button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button></>} />
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 mb-4">
        <Stat label="Components" value={s.components} hint={`${s.direct} direct · ${s.transitive} transitive`} />
        <Stat label="Vulnerable components" value={s.vulnerable_components} tone={s.vulnerable_components ? 'text-signal-red' : ''} />
        <Stat label="Checks passed" value={s.checks_passed} tone="text-acid-600 dark:text-acid-400" />
        <Stat label="Checks failed" value={s.checks_failed} tone="text-signal-red" />
        <Stat label="Not assessed" value={s.checks_not_assessed} hint="Unknown controls are never shown as passed" />
      </div>
      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <Card title="Release gate decision" subtitle={`Policy: ${d.policy}`} right={<Badge tone={d.decision === 'pass' ? 'ok' : d.decision === 'block' ? 'crit' : 'high'}>{String(d.decision).toUpperCase()}</Badge>}>
          <ul className="text-sm list-disc pl-4 space-y-1.5">{(d.reasons || []).map((r: string, i: number) => <li key={i}>{r}</li>)}</ul>
        </Card>
        <Card className="lg:col-span-2" title="Supply-chain checks" padded={false}>
          <Table rows={data.checks || []} columns={[{ key: 'label', label: 'Check' }, { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> }, { key: 'detail', label: 'Detail', render: (r) => <span className="text-xs muted">{r.detail}</span> }]} />
        </Card>
      </div>
      <Card title="SBOM components" subtitle="Correlated against imported dependency findings" padded={false}>
        <Table
          rows={data.components || []}
          empty="No SBOM components were discovered."
          columns={[
            { key: 'name', label: 'Component', render: (r) => <div><div className="font-semibold">{r.name}</div><div className="text-xs muted mono">{r.purl || r.relationship}</div></div> },
            { key: 'version', label: 'Version', render: (r) => <span className="mono text-xs">{r.version}</span> },
            { key: 'relationship', label: 'Relationship', render: (r) => labelize(r.relationship) },
            { key: 'license', label: 'License', render: (r) => <div>{r.license || 'unknown'} <Badge tone={r.license_status === 'approved' ? 'ok' : r.license_status === 'review' ? 'high' : 'muted'}>{labelize(r.license_status)}</Badge></div> },
            { key: 'provenance', label: 'Provenance', render: (r) => <Badge tone={r.provenance === 'missing' ? 'high' : 'muted'}>{labelize(r.provenance)}</Badge> },
            { key: 'findings', label: 'Correlated findings', render: (r) => r.findings?.length ? r.findings.map((f: any) => <Link key={f.id} to={`/findings/${f.id}`} className="link mr-2 mono text-xs">{f.code}</Link>) : <span className="muted text-xs">None</span> },
          ]}
        />
      </Card>
      <Modal open={showSbom} onClose={() => setShowSbom(false)} title="CycloneDX 1.5 SBOM" wide>
        <pre className="pre card-soft p-4 overflow-auto max-h-[65vh]">{JSON.stringify(data.sbom, null, 2)}</pre>
      </Modal>
    </div>
  );
}

export function ThreatModeling() {
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/threat-models'));
  const modelId = params.get('model');
  const detail = useFetch(() => (modelId ? api(`/api/v1/threat-models/${modelId}`) : Promise.resolve(null)), [modelId]);
  const [form, setForm] = useState({ name: '', input_text: '', methodology: 'STRIDE + MITRE ATT&CK + OWASP' });
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFormError(null);
    try {
      const created = await api('/api/v1/threat-models', { method: 'POST', body: form });
      setCreating(false);
      setForm({ name: '', input_text: '', methodology: 'STRIDE + MITRE ATT&CK + OWASP' });
      reload();
      setParams({ model: String(created.id) });
    } catch (err: any) {
      setFormError(err.message);
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  const m = detail.data;
  return (
    <div>
      <PageHeader
        eyebrow="Threat Modeling"
        title="Architecture to threats and requirements"
        subtitle="Deterministic STRIDE analysis with MITRE ATT&CK and OWASP mappings. No model provider is called; output is reproducible from the input text."
        actions={<>{can('threatmodel:write') && <button className="btn btn-primary btn-sm" onClick={() => setCreating(true)}><Sparkles size={14} /> New threat model</button>}<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button></>}
      />
      <div className="grid grid-cols-3 gap-3 mb-4">
        <Stat label="Threat models" value={data.summary.models} />
        <Stat label="Threats identified" value={data.summary.threats} />
        <Stat label="Security requirements" value={data.summary.requirements} />
      </div>
      <div className="grid lg:grid-cols-[360px_1fr] gap-4">
        <Card title="Models" padded={false}>
          <div className="p-2 space-y-1">
            {(data.items || []).map((item: any) => (
              <button key={item.id} className="w-full text-left card-soft p-3 hover:border-[var(--accent)]" style={{ borderColor: String(item.id) === modelId ? 'var(--accent)' : undefined }} onClick={() => setParams({ model: String(item.id) })}>
                <div className="font-medium text-sm">{item.name}</div>
                <div className="text-xs muted mt-1">{item.threat_count} threats · {item.requirement_count} requirements · {item.created_by}</div>
                <div className="text-[11px] muted mt-1">{item.methodology} · {fmtDate(item.created_at)}</div>
              </button>
            ))}
            {(data.items || []).length === 0 && <div className="text-sm muted p-3">No threat models yet.</div>}
          </div>
        </Card>
        <Card title={m ? m.name : 'Select a threat model'} subtitle={m ? `${m.methodology} · created by ${m.created_by} · ${fmtDate(m.created_at)}` : 'Choose a model from the list.'}>
          {detail.loading && <Spinner />}
          {detail.error && <ErrorBox message={detail.error} />}
          {m && (
            <div className="space-y-5">
              <div><div className="eyebrow mb-1.5">Architecture description</div><div className="text-sm card-soft p-3 whitespace-pre-wrap">{m.input_text}</div></div>
              <div>
                <div className="eyebrow mb-2">Threats ({m.threats?.length || 0})</div>
                <div className="space-y-2">
                  {(m.threats || []).map((t: any, i: number) => (
                    <div key={i} className="card-soft p-3">
                      <div className="flex flex-wrap items-center gap-2 mb-1">
                        <Badge tone={riskTone(String(t.severity || 'medium').toLowerCase())}>{labelize(t.severity || 'medium')}</Badge>
                        <span className="font-semibold text-sm">{t.title}</span>
                        {t.stride && <Badge tone="violet">{t.stride}</Badge>}
                        {t.attack && <Badge tone="muted">{t.attack}</Badge>}
                      </div>
                      <div className="text-sm">{t.description}</div>
                      {t.mitigation && <div className="text-xs muted mt-1.5"><strong>Mitigation:</strong> {t.mitigation}</div>}
                    </div>
                  ))}
                </div>
              </div>
              <div>
                <div className="eyebrow mb-2">Security requirements</div>
                <ul className="text-sm list-disc pl-4 space-y-1.5">{(m.requirements || []).map((r: any, i: number) => <li key={i}>{typeof r === 'string' ? r : JSON.stringify(r)}</li>)}</ul>
              </div>
            </div>
          )}
        </Card>
      </div>
      <Modal open={creating} onClose={() => setCreating(false)} title="New threat model" wide>
        <form className="space-y-4" onSubmit={create}>
          <div><label className="label">Name</label><input className="input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required minLength={3} placeholder="e.g. Customer checkout service" /></div>
          <div><label className="label">Methodology</label><input className="input" value={form.methodology} onChange={(e) => setForm({ ...form, methodology: e.target.value })} maxLength={80} /></div>
          <div><label className="label">Architecture description (at least 20 characters)</label><textarea className="textarea" style={{ minHeight: 180 }} value={form.input_text} onChange={(e) => setForm({ ...form, input_text: e.target.value })} required minLength={20} placeholder="Describe components, data flows, trust boundaries, users, data stores, external services and AI components." /></div>
          {formError && <ErrorBox message={formError} />}
          <div className="flex justify-end gap-2"><button type="button" className="btn" onClick={() => setCreating(false)}>Cancel</button><button className="btn btn-primary" disabled={busy}>{busy ? 'Analyzing…' : 'Analyze architecture'}</button></div>
        </form>
      </Modal>
    </div>
  );
}

export function AISecurity() {
  const { can } = useAuth();
  const { data, loading, error, reload } = useFetch(() => api('/api/v1/ai-security'));
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const scan = async () => {
    setBusy(true);
    setMsg(null);
    try {
      await api('/api/v1/ai-security/scan', { method: 'POST' });
      reload();
    } catch (e: any) {
      setMsg(e.message);
    } finally {
      setBusy(false);
    }
  };
  if (loading && !data) return <Spinner />;
  if (error) return <ErrorBox message={error} onRetry={reload} />;
  const s = data.summary;
  const inv = data.inventory;
  return (
    <div>
      <PageHeader
        eyebrow="AI Agent Security"
        title="AI inventory, tools and governance checks"
        subtitle={data.governance_notice}
        actions={<>{can('ai:scan') && <button className="btn btn-primary btn-sm" onClick={scan} disabled={busy}><ScanSearch size={14} /> {busy ? 'Scanning…' : 'Run AI governance scan'}</button>}<button className="btn btn-sm" onClick={reload}><RefreshCw size={14} /> Refresh</button></>}
      />
      {msg && <div className="mb-4"><ErrorBox message={msg} /></div>}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 mb-4">
        <Stat label="AI assets" value={s.ai_assets} hint={`${inv.ai_applications} app(s) · ${inv.ai_agents} agent(s)`} />
        <Stat label="Checks passed" value={s.checks_passed} tone="text-acid-600 dark:text-acid-400" />
        <Stat label="Checks failed" value={s.checks_failed} tone="text-signal-red" />
        <Stat label="Not assessed" value={s.checks_not_assessed} hint="Reported as unknown, never passed" />
        <Stat label="Open AI findings" value={s.open_ai_findings} hint={`${s.high_or_critical_open} high/critical`} />
      </div>
      <div className="grid lg:grid-cols-3 gap-4 mb-4">
        <Card title="AI inventory" className="lg:col-span-2">
          <KeyVals
            rows={[
              ['MCP servers', (inv.mcp_servers || []).join(', ') || 'None recorded'],
              ['Tools exposed', (inv.tools || []).join(', ') || 'None recorded'],
              ['Vector stores', (inv.vector_stores || []).join(', ') || 'None recorded'],
              ['Model endpoints', (inv.model_endpoints || []).join(', ') || 'None recorded'],
              ['Model providers', (inv.providers || []).join(', ') || 'None recorded'],
            ]}
          />
        </Card>
        <Card title="Frameworks">
          <div className="space-y-3">{(data.frameworks || []).map((f: any) => (<div key={f.name}><div className="text-sm font-semibold">{f.name}</div><div className="text-xs muted">{f.coverage}</div></div>))}</div>
          <div className="text-[11px] muted mt-3">Last scanned: {fmtDate(data.scanned_at)}</div>
        </Card>
      </div>
      <div className="space-y-4 mb-4">
        {(data.assets || []).map((item: any) => (
          <Card key={item.asset.id} title={<Link to={`/assets?focus=${item.asset.id}`} className="link">{item.asset.name}</Link>} subtitle={`${labelize(item.asset.asset_type)} · ${labelize(item.asset.environment)} · criticality ${item.asset.criticality ?? 'unknown'} · ${item.open_findings} open finding(s)`} padded={false}>
            <Table
              rows={item.checks || []}
              columns={[
                { key: 'label', label: 'Check', render: (r) => <div><div className="font-medium">{r.label}</div><div className="text-xs muted">{r.framework}</div></div> },
                { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
                { key: 'detail', label: 'Detail', render: (r) => <span className="text-xs muted">{r.detail}</span> },
              ]}
            />
            {item.findings?.length > 0 && (
              <div className="px-4 py-3 hr flex flex-wrap gap-2">
                {item.findings.map((f: any) => <Link key={f.id} to={`/findings/${f.id}`} className="no-underline"><Badge tone={riskTone(f.risk_category)}>{f.code} · {f.title}</Badge></Link>)}
              </div>
            )}
          </Card>
        ))}
      </div>
      <Card title="AI security findings" padded={false}>
        <Table
          rows={data.findings || []}
          empty="No AI security findings."
          columns={[
            { key: 'code', label: 'Finding', render: (r) => <Link className="link mono text-xs" to={`/findings/${r.id}`}>{r.code}</Link> },
            { key: 'title', label: 'Title', render: (r) => <div><div className="font-medium">{r.title}</div><div className="text-xs muted">{r.asset?.name}</div></div> },
            { key: 'risk', label: 'Risk', render: (r) => <Badge tone={riskTone(r.risk_category)}>{r.risk_score} · {r.risk_category}</Badge> },
            { key: 'validation', label: 'Validation', render: (r) => <Badge tone={statusTone(r.validation_status)}>{labelize(r.validation_status)}</Badge> },
            { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
          ]}
        />
      </Card>
    </div>
  );
}

export function Investigation() {
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [justification, setJustification] = useState('');
  const list = useFetch(() => api(`/api/v1/alerts?page=${page}&page_size=15`), [page]);
  const alertId = params.get('alert');
  const detail = useFetch(() => (alertId ? api(`/api/v1/alerts/${alertId}`) : Promise.resolve(null)), [alertId]);
  const select = (id: number) => setParams({ alert: String(id) });
  const close = () => { params.delete('alert'); setParams(params); };
  const run = async (label: string, fn: () => Promise<any>) => {
    setBusy(label);
    setErr(null);
    try {
      await fn();
      list.reload();
      detail.reload();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(null);
    }
  };
  const a = detail.data;
  return (
    <div>
      <PageHeader eyebrow="Threat Investigation & Response" title="Alerts, timelines and approval-gated containment" subtitle={list.data?.notice || 'CoadBeat enriches and correlates alerts. It does not replace a SIEM or EDR platform.'} actions={<button className="btn btn-sm" onClick={() => { list.reload(); detail.reload(); }}><RefreshCw size={14} /> Refresh</button>} />
      {err && <div className="mb-4"><ErrorBox message={err} /></div>}
      {list.loading && !list.data ? <Spinner /> : list.error ? <ErrorBox message={list.error} onRetry={list.reload} /> : (
        <Card title="Alerts" padded={false}>
          <Table
            onRowClick={(r) => select(r.id)}
            rows={list.data?.items || []}
            columns={[
              { key: 'external_id', label: 'Alert', render: (r) => <div><div className="mono text-xs font-semibold">{r.external_id}</div><div className="text-[11px] muted">{r.source}</div></div> },
              { key: 'title', label: 'Title', render: (r) => <div><div className="font-medium">{r.title}</div><div className="text-xs muted">{r.asset_name || 'No asset linked'}</div></div> },
              { key: 'severity', label: 'Severity', render: (r) => <Badge tone={riskTone(r.severity)}>{labelize(r.severity)}</Badge> },
              { key: 'status', label: 'Status', render: (r) => <Badge tone={statusTone(r.status)}>{labelize(r.status)}</Badge> },
              { key: 'containment', label: 'Containment', render: (r) => r.containment ? <Badge tone={statusTone(r.containment.status)}>{labelize(r.containment.status)}</Badge> : <span className="muted text-xs">—</span> },
              { key: 'created_at', label: 'Received', render: (r) => fmtDate(r.created_at) },
            ]}
          />
          <div className="px-4 pb-4"><Pagination pagination={list.data?.pagination} onPage={setPage} /></div>
        </Card>
      )}
      <Modal open={Boolean(alertId)} onClose={close} title={a ? `${a.external_id} · ${a.title}` : 'Alert'} wide>
        {detail.loading && !a ? <Spinner /> : detail.error ? <ErrorBox message={detail.error} onRetry={detail.reload} /> : a && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={riskTone(a.severity)}>{labelize(a.severity)}</Badge>
              <Badge tone={statusTone(a.status)}>{labelize(a.status)}</Badge>
              <span className="text-xs muted">{a.source} · received {fmtDate(a.created_at)}</span>
              {can('alert:investigate') && !['contained', 'closed'].includes(a.status) && (
                <button className="btn btn-sm" disabled={busy !== null} onClick={() => run('investigate', () => api(`/api/v1/alerts/${a.id}/investigate`, { method: 'POST' }))}>
                  <AlertOctagon size={14} /> {busy === 'investigate' ? 'Investigating…' : 'Enrich investigation'}
                </button>
              )}
            </div>
            <div className="text-sm">{a.description}</div>
            <div className="grid lg:grid-cols-2 gap-4">
              <div>
                <div className="eyebrow mb-2">Context</div>
                <KeyVals
                  rows={[
                    ['Asset', a.asset ? <Link className="link" to={`/assets?focus=${a.asset.id}`}>{a.asset.name}</Link> : 'None linked'],
                    ['Related finding', a.related_finding ? <Link className="link mono" to={`/findings/${a.related_finding.id}`}>{a.related_finding.code} · {a.related_finding.title}</Link> : 'None'],
                    ['Details', <pre className="pre card-soft p-2 overflow-auto max-h-40">{JSON.stringify(a.details || {}, null, 2)}</pre>],
                  ]}
                />
              </div>
              <div>
                <div className="eyebrow mb-2">Response posture</div>
                {a.response_posture && (
                  <div className="space-y-2">
                    <div className="flex flex-wrap gap-1.5">
                      <Badge tone={a.response_posture.mode_ready ? 'ok' : 'high'}>Mode: {labelize(a.response_posture.mode)}</Badge>
                      <Badge tone={a.response_posture.kill_switch ? 'crit' : 'ok'}>Kill switch: {a.response_posture.kill_switch ? 'engaged' : 'released'}</Badge>
                      <Badge tone="muted">Max blast radius: {a.response_posture.max_blast_radius}</Badge>
                    </div>
                    <div className="text-xs muted">{a.response_posture.notice}</div>
                  </div>
                )}
                {a.containment && (
                  <div className="card-soft p-3 mt-3 text-sm">
                    <div className="font-semibold mb-1">Containment request</div>
                    <div className="text-xs muted mb-2">Proposal #{a.containment.proposal_id} · action {labelize(a.containment.action_key)} · status {labelize(a.containment.status)}</div>
                    <div className="text-xs">{a.containment.justification}</div>
                    {a.containment.approval && <div className="mt-2"><Badge tone={statusTone(a.containment.approval.status)}>Approval {labelize(a.containment.approval.status)}</Badge></div>}
                    {a.containment.status === 'approved' && can('remediation:contain') && (
                      <button className="btn btn-danger btn-sm mt-3" disabled={busy !== null} onClick={() => run('execute', () => api(`/api/v1/containment/${a.containment.proposal_id}/execute`, { method: 'POST' }))}>
                        {busy === 'execute' ? 'Executing…' : 'Execute approved containment (demo only)'}
                      </button>
                    )}
                  </div>
                )}
              </div>
            </div>
            <div>
              <div className="eyebrow mb-2">Recommended actions</div>
              <div className="space-y-2">
                {(a.recommended_actions || []).map((act: any) => (
                  <div key={act.key} className="card-soft p-3">
                    <div className="flex flex-wrap items-center gap-2 mb-1"><span className="font-semibold text-sm">{act.title}</span><Badge tone={act.requires_approval ? 'high' : 'muted'}>{act.requires_approval ? 'Needs approval' : 'No approval required'}</Badge><Badge tone="muted">Blast radius {act.blast_radius}</Badge></div>
                    <div className="text-xs muted">{act.rationale}</div>
                    {act.requires_approval && can('alert:investigate') && !a.containment && !['contained', 'closed'].includes(a.status) && (
                      <div className="mt-3 flex flex-col sm:flex-row gap-2">
                        <input className="input" placeholder="Justification (required)" value={justification} onChange={(e) => setJustification(e.target.value)} />
                        <button
                          className="btn btn-sm btn-primary"
                          disabled={busy !== null || justification.trim().length < 10}
                          onClick={() => run('contain', () => api(`/api/v1/alerts/${a.id}/containment`, { method: 'POST', body: { action_key: act.key, justification } }))}
                        >
                          <Play size={13} /> Request containment
                        </button>
                      </div>
                    )}
                  </div>
                ))}
                {(a.recommended_actions || []).length === 0 && <div className="text-sm muted">No playbook actions are recorded for this alert.</div>}
              </div>
            </div>
            <div>
              <div className="eyebrow mb-2">Timeline (append-only)</div>
              <div className="space-y-2">
                {(a.timeline || []).map((ev: any, i: number) => (
                  <div key={i} className="flex gap-3 text-sm">
                    <div className="text-[11px] muted mono w-36 shrink-0 pt-0.5">{fmtDate(ev.at)}</div>
                    <div><div className="font-medium">{ev.event}</div><div className="text-xs muted">{ev.detail}</div></div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}

export const _intelIcons = { ShieldCheck };
