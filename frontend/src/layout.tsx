import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity, AlertOctagon, BarChart3, Bot, BrainCircuit, Building2, Cloud, FileCheck2, FileSearch, FileText,
  GitPullRequest, Globe2, LayoutDashboard, LogOut, Menu, Moon, Network, Package, Plug, Radar, ScrollText,
  Search, Settings, ShieldAlert, ShieldCheck, Sparkles, Sun, Users, Workflow, Wrench, X, Layers, FlaskConical, Blocks,
} from 'lucide-react';
import { useAuth } from './auth';
import { api, downloadReport } from './api';
import { Badge, useDebounced } from './ui';

const NAV: Array<{ group: string; items: Array<{ to: string; label: string; icon: any }> }> = [
  {
    group: 'Command',
    items: [
      { to: '/', label: 'Executive Command Center', icon: LayoutDashboard },
      { to: '/operations', label: 'Autonomous Security Operations', icon: Workflow },
    ],
  },
  {
    group: 'Discover',
    items: [
      { to: '/assets', label: 'Unified Asset Inventory', icon: Layers },
      { to: '/findings', label: 'Security Findings', icon: ShieldAlert },
    ],
  },
  {
    group: 'Reason',
    items: [
      { to: '/risk', label: 'Contextual Risk Intelligence', icon: BrainCircuit },
      { to: '/graph', label: 'Security Knowledge Graph', icon: Network },
      { to: '/attack-paths', label: 'Attack Paths & Blast Radius', icon: Radar },
      { to: '/threat-modeling', label: 'Threat Modeling', icon: FileSearch },
    ],
  },
  {
    group: 'Validate & Remediate',
    items: [
      { to: '/validation', label: 'Security Validation Center', icon: FlaskConical },
      { to: '/remediation', label: 'Autonomous Remediation Center', icon: Wrench },
      { to: '/pull-requests', label: 'Pull Request & Patch Management', icon: GitPullRequest },
    ],
  },
  {
    group: 'Security Domains',
    items: [
      { to: '/cloud', label: 'Multi-Cloud Security Posture', icon: Cloud },
      { to: '/appsec', label: 'Application Security', icon: Blocks },
      { to: '/supply-chain', label: 'Software Supply Chain', icon: Package },
      { to: '/ai-security', label: 'AI Agent Security', icon: Sparkles },
      { to: '/investigation', label: 'Threat Investigation & Response', icon: AlertOctagon },
    ],
  },
  {
    group: 'Govern',
    items: [
      { to: '/compliance', label: 'Compliance & Evidence', icon: FileCheck2 },
      { to: '/exceptions', label: 'Risk Register & Exceptions', icon: FileText },
      { to: '/policy', label: 'Security Policy Management', icon: ShieldCheck },
    ],
  },
  {
    group: 'Platform',
    items: [
      { to: '/agents', label: 'Agent Management', icon: Bot },
      { to: '/integrations', label: 'Integration Management', icon: Plug },
      { to: '/reports', label: 'Reports & Analytics', icon: BarChart3 },
      { to: '/audit', label: 'Audit Logs', icon: ScrollText },
      { to: '/admin', label: 'Administration & Access', icon: Settings },
    ],
  },
];

function SearchBox() {
  const [q, setQ] = useState('');
  const [results, setResults] = useState<any>(null);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const debounced = useDebounced(q, 250);
  const nav = useNavigate();
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (debounced.trim().length < 2) {
      setResults(null);
      return;
    }
    setBusy(true);
    api(`/api/v1/search?q=${encodeURIComponent(debounced.trim())}`)
      .then((res) => {
        setResults(res);
        setOpen(true);
      })
      .catch(() => setResults(null))
      .finally(() => setBusy(false));
  }, [debounced]);

  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', onClick);
    return () => document.removeEventListener('mousedown', onClick);
  }, []);

  const go = (path: string) => {
    setOpen(false);
    setQ('');
    nav(path);
  };

  const section = (title: string, items: any[], to: (x: any) => string, label: (x: any) => ReactNode, sub: (x: any) => string) =>
    items?.length ? (
      <div className="py-1">
        <div className="eyebrow px-3 py-1">{title}</div>
        {items.map((item) => (
          <button key={item.id} className="w-full text-left px-3 py-1.5 hover:bg-[var(--panel2)] flex items-center justify-between gap-2 text-sm" onClick={() => go(to(item))}>
            <span className="truncate">{label(item)}</span>
            <span className="text-[11px] muted shrink-0">{sub(item)}</span>
          </button>
        ))}
      </div>
    ) : null;

  return (
    <div className="relative w-full max-w-md" ref={ref}>
      <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 muted" />
      <input
        className="input pl-9"
        placeholder="Search assets, findings, proposals, alerts…"
        value={q}
        onChange={(e) => setQ(e.target.value)}
        onFocus={() => results && setOpen(true)}
      />
      {open && results && (
        <div className="card absolute left-0 right-0 mt-2 z-40 max-h-[70vh] overflow-y-auto" style={{ boxShadow: '0 24px 60px -20px rgba(0,0,0,0.7)' }}>
          {results.total === 0 && <div className="p-4 text-sm muted">{busy ? 'Searching…' : 'No matches in this tenant.'}</div>}
          {section('Findings', results.findings, (f) => `/findings/${f.id}`, (f) => `${f.code} · ${f.title}`, (f) => f.risk_category || '')}
          {section('Assets', results.assets, (a) => `/assets?focus=${a.id}`, (a) => a.name, (a) => a.asset_type)}
          {section('Remediation proposals', results.proposals, (p) => `/remediation?proposal=${p.id}`, (p) => p.title, (p) => p.status)}
          {section('Alerts', results.alerts, (a) => `/investigation?alert=${a.id}`, (a) => `${a.external_id} · ${a.title}`, (a) => a.status)}
          {section('Threat models', results.threat_models, (m) => `/threat-modeling?model=${m.id}`, (m) => m.name, (m) => m.status)}
        </div>
      )}
    </div>
  );
}

function ThemeToggle() {
  const [dark, setDark] = useState(() => !document.documentElement.classList.contains('light'));
  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
    document.documentElement.classList.toggle('light', !dark);
    localStorage.setItem('coadbeat_theme', dark ? 'dark' : 'light');
  }, [dark]);
  return (
    <button className="btn btn-ghost btn-sm" onClick={() => setDark((d) => !d)} title={dark ? 'Switch to light theme' : 'Switch to dark theme'}>
      {dark ? <Sun size={16} /> : <Moon size={16} />}
    </button>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  const { user, tenant, logout, demoMode, demoUsers, loginDemo } = useAuth();
  const [open, setOpen] = useState(false);
  const [switching, setSwitching] = useState(false);
  const loc = useLocation();

  useEffect(() => {
    setOpen(false);
  }, [loc.pathname]);

  useEffect(() => {
    const saved = localStorage.getItem('coadbeat_theme');
    if (saved === 'light') {
      document.documentElement.classList.remove('dark');
      document.documentElement.classList.add('light');
    } else {
      document.documentElement.classList.add('dark');
      document.documentElement.classList.remove('light');
    }
  }, []);

  const switchRole = async (role: string) => {
    if (!role || role === user?.role) return;
    setSwitching(true);
    try {
      await loginDemo(role);
    } finally {
      setSwitching(false);
    }
  };

  return (
    <div className="flex h-full">
      {open && <div className="fixed inset-0 bg-black/50 z-40 md:hidden" onClick={() => setOpen(false)} />}
      <aside className={`rf-ops sidebar w-[304px] shrink-0 h-full overflow-y-auto border-r px-3 py-4 ${open ? 'open' : ''}`} style={{ background: '#0c1218', borderColor: '#22303d' }}>
        <div className="flex items-start justify-between px-1 mb-4 pb-3 border-b" style={{ borderColor: '#22303d' }}>
          <NavLink to="/" className="flex-1 flex flex-col gap-2 no-underline" style={{ color: '#eaf0f5' }}>
            <img src="/brand/rat-flea-wordmark.svg" alt="RAT Flea" className="h-[29px] w-auto" />
            <span className="flex items-center justify-between gap-2 w-full pl-0.5">
              <span className="mono text-[10px] font-semibold uppercase tracking-[0.2em]" style={{ color: '#5fb0f0' }}>CoadBeat</span>
              <span className="mono text-[9px] uppercase tracking-[0.14em]" style={{ color: '#6f8294' }}>RAT Flea Cyber</span>
            </span>
          </NavLink>
          <button className="btn btn-ghost btn-sm md:hidden" onClick={() => setOpen(false)} aria-label="Close navigation">
            <X size={16} />
          </button>
        </div>
        {tenant?.is_demo && (
          <div className="mb-3 px-2.5 py-2 rounded-lg text-[11px] font-semibold" style={{ background: 'var(--accent-soft)', color: 'var(--ink)' }}>
            DEMO WORKSPACE · synthetic data
          </div>
        )}
        <nav className="space-y-4 pb-6">
          {NAV.map((group) => (
            <div key={group.group}>
              <div className="eyebrow px-2 mb-1.5">{group.group}</div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink key={item.to} to={item.to} end={item.to === '/'} className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                      <Icon size={15} className="shrink-0" />
                      <span className="truncate">{item.label}</span>
                    </NavLink>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>
        <div className="px-2 pt-3 mono text-[10px] uppercase tracking-[0.1em]" style={{ color: '#6f8294', borderTop: '1px solid #22303d' }}>
          <a className="link" href="https://ratfleacyber.com" target="_blank" rel="noreferrer" style={{ color: '#5fb0f0' }}>
            ratfleacyber.com
          </a>
          <div className="mt-1 leading-relaxed normal-case tracking-normal text-[10.5px]" style={{ color: '#8494a3' }}>Discover. Reason. Validate. Remediate. Verify.</div>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col h-full">
        <header className="rf-ops flex items-center gap-2 px-3 sm:px-5 py-2.5 border-b shrink-0" style={{ background: '#0c1218', borderColor: '#22303d' }}>
          <button className="btn btn-ghost btn-sm md:hidden" onClick={() => setOpen(true)} aria-label="Open navigation">
            <Menu size={18} />
          </button>
          <SearchBox />
          <div className="flex-1" />
          {demoMode && demoUsers.length > 0 && (
            <label className="hidden sm:flex items-center gap-1.5 text-xs muted">
              <Users size={14} />
              <select className="select !w-auto !py-1.5 text-xs" value={user?.role || ''} onChange={(e) => void switchRole(e.target.value)} disabled={switching}>
                {demoUsers.map((u) => (
                  <option key={u.role} value={u.role}>
                    {u.role_label} · {u.name}
                  </option>
                ))}
              </select>
            </label>
          )}
          <ThemeToggle />
          <div className="hidden lg:block text-right leading-tight mr-1">
            <div className="text-xs font-semibold">{user?.name}</div>
            <div className="text-[10.5px] muted">{user?.role_label || user?.role}</div>
          </div>
          <button className="btn btn-ghost btn-sm" onClick={logout} title="Sign out">
            <LogOut size={16} />
          </button>
        </header>
        <main className="flex-1 overflow-y-auto p-4 sm:p-6" style={{ maxWidth: 1600, width: '100%', margin: '0 auto' }}>
          {children}
        </main>
      </div>
    </div>
  );
}

export function QuickReportButton() {
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  return (
    <span className="inline-flex items-center gap-2">
      <button
        className="btn btn-sm"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setMsg(null);
          try {
            const rep = await api('/api/v1/reports', { method: 'POST', body: { report_type: 'Executive Security Risk Report', format: 'pdf' } });
            await downloadReport(rep.download_url);
            setMsg('Downloaded');
          } catch (e: any) {
            setMsg(e.message);
          } finally {
            setBusy(false);
          }
        }}
      >
        <FileText size={14} /> {busy ? 'Generating…' : 'Executive PDF'}
      </button>
      {msg && <span className="text-[11px] muted">{msg}</span>}
    </span>
  );
}

export const icons = { Activity, Globe2, Building2, ShieldAlert, AlertOctagon };
export type { ReactNode };
