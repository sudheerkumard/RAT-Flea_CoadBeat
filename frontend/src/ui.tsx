import { useCallback, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { AlertTriangle, ChevronLeft, ChevronRight, Loader2, RefreshCw, X } from 'lucide-react';

export function cn(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ');
}

export function fmtDate(value?: string | null): string {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}

export function fmtDateOnly(value?: string | null): string {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: '2-digit' });
}

export function labelize(value?: string | null): string {
  if (!value) return '—';
  return String(value).replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

export function useFetch<T = any>(loader: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const run = useCallback(loader, deps);
  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError(null);
    run()
      .then((res) => {
        if (alive) setData(res);
      })
      .catch((err: any) => {
        if (alive) setError(err?.message || 'Request failed.');
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [run, tick]);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  const setLocal = useCallback((updater: (prev: T | null) => T | null) => setData((p) => updater(p)), []);
  return { data, loading, error, reload, setLocal };
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 py-8 justify-center muted text-sm">
      <Loader2 size={16} className="animate-spin" /> {label || 'Loading…'}
    </div>
  );
}

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="card p-4 flex items-start gap-3" style={{ borderColor: 'rgba(255,107,107,0.45)' }}>
      <AlertTriangle size={18} className="text-signal-red shrink-0 mt-0.5" />
      <div className="flex-1">
        <div className="font-semibold text-sm">Request failed</div>
        <div className="text-sm muted break-words">{message}</div>
      </div>
      {onRetry && (
        <button className="btn btn-sm" onClick={onRetry}>
          <RefreshCw size={13} /> Retry
        </button>
      )}
    </div>
  );
}

export function Card({ title, subtitle, right, children, className, padded = true }: { title?: ReactNode; subtitle?: ReactNode; right?: ReactNode; children?: ReactNode; className?: string; padded?: boolean }) {
  return (
    <section className={cn('card', className)}>
      {(title || right) && (
        <header className="flex items-start justify-between gap-3 px-4 pt-4 pb-3">
          <div>
            {title && <h2 className="text-[15px] font-semibold leading-tight">{title}</h2>}
            {subtitle && <p className="text-xs muted mt-1">{subtitle}</p>}
          </div>
          {right && <div className="flex items-center gap-2 shrink-0">{right}</div>}
        </header>
      )}
      <div className={cn(padded && (title || right ? 'px-4 pb-4' : 'p-4'))}>{children}</div>
    </section>
  );
}

export function PageHeader({ title, subtitle, actions, eyebrow }: { title: string; subtitle?: ReactNode; actions?: ReactNode; eyebrow?: string }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 mb-5">
      <div className="min-w-0">
        {eyebrow && <div className="eyebrow mb-1">{eyebrow}</div>}
        <h1 className="text-[22px] font-bold leading-tight tracking-tight">{title}</h1>
        {subtitle && <p className="text-sm muted mt-1 max-w-3xl">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Badge({ children, tone = 'muted', className }: { children: ReactNode; tone?: string; className?: string }) {
  return <span className={cn('badge', `badge-${tone}`, className)}>{children}</span>;
}

export function riskTone(category?: string | null): string {
  switch (category) {
    case 'critical':
      return 'crit';
    case 'high':
      return 'high';
    case 'medium':
      return 'med';
    case 'low':
      return 'low';
    case 'informational':
      return 'muted';
    default:
      return 'muted';
  }
}

export function statusTone(status?: string | null): string {
  if (!status) return 'muted';
  const s = status.toLowerCase();
  if (['pass', 'passed', 'approved', 'resolved', 'verified', 'implemented', 'contained', 'confirmed', 'succeeded', 'ready', 'closed_verified', 'ok', 'false_positive_id'].includes(s)) return 'ok';
  if (['fail', 'failed', 'rejected', 'blocked', 'critical', 'error', 'expired'].includes(s)) return 'crit';
  if (['pending', 'pending_approval', 'awaiting_approval', 'awaiting_implementation', 'awaiting_verification', 'open', 'in_progress', 'investigating', 'pending_containment', 'running', 'partial', 'not_tested', 'draft'].includes(s)) return 'high';
  return 'muted';
}

export function Score({ value, category, small }: { value?: number | null; category?: string | null; small?: boolean }) {
  if (value === null || value === undefined) return <span className="muted text-sm">Not scored</span>;
  const color = category === 'critical' ? '#e8707f' : category === 'high' ? '#f3b14a' : category === 'medium' ? '#5fb0f0' : category === 'low' ? '#5cc08a' : 'var(--muted)';
  return (
    <span className="inline-flex items-baseline gap-1.5">
      <span className={cn('font-bold tabular-nums', small ? 'text-base' : 'text-2xl')} style={{ color }}>
        {Math.round(value * 10) / 10}
      </span>
      <span className="text-[11px] muted">/100 · {labelize(category)}</span>
    </span>
  );
}

export type Column<T = any> = { key: string; label: ReactNode; render?: (row: T) => ReactNode; className?: string };
export function Table<T = any>({ columns, rows, onRowClick, empty = 'No records.' }: { columns: Column<T>[]; rows: T[]; onRowClick?: (row: T) => void; empty?: string }) {
  return (
    <div className="scroll-x">
      <table className="cb">
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.key} className={c.className}>
                {c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 && (
            <tr>
              <td colSpan={columns.length} className="muted text-sm py-6 text-center">
                {empty}
              </td>
            </tr>
          )}
          {rows.map((row, i) => (
            <tr key={(row as any)?.id ?? i} className={cn(onRowClick && 'clickable')} onClick={onRowClick ? () => onRowClick(row) : undefined}>
              {columns.map((c) => (
                <td key={c.key} className={c.className}>
                  {c.render ? c.render(row) : ((row as any)?.[c.key] ?? '—')}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function KeyVals({ rows }: { rows: Array<ReactNode[]> }) {
  return (
    <dl className="grid grid-cols-1 sm:grid-cols-[190px_1fr] gap-x-4 gap-y-2 text-sm">
      {rows.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="muted text-xs font-semibold pt-0.5">{k}</dt>
          <dd className="min-w-0 break-words">{v ?? '—'}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Stat({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: ReactNode; tone?: string }) {
  return (
    <div className="card p-4">
      <div className="eyebrow">{label}</div>
      <div className={cn('mt-1.5 text-2xl font-bold tabular-nums leading-none', tone)}>{value}</div>
      {hint && <div className="text-xs muted mt-2">{hint}</div>}
    </div>
  );
}

export function Tabs({ tabs, active, onChange }: { tabs: Array<{ key: string; label: string; count?: number }>; active: string; onChange: (key: string) => void }) {
  return (
    <div className="flex flex-wrap gap-1 mb-4">
      {tabs.map((t) => (
        <button
          key={t.key}
          onClick={() => onChange(t.key)}
          className={cn('btn btn-sm', active === t.key ? 'btn-primary' : '')}
          type="button"
        >
          {t.label}
          {t.count !== undefined && <span className="opacity-70">· {t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function Modal({ open, onClose, title, children, wide }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; wide?: boolean }) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/60 p-4 sm:p-8" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={cn('card w-full animate-rise', wide ? 'max-w-5xl' : 'max-w-2xl')} style={{ boxShadow: '0 30px 80px -20px rgba(0,0,0,0.7)' }}>
        <header className="flex items-center justify-between gap-3 px-5 py-4 hr" style={{ borderTop: 'none' }}>
          <h3 className="font-semibold text-base">{title}</h3>
          <button className="btn btn-ghost btn-sm" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </header>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}

export function Notice({ children, tone = 'muted' }: { children: ReactNode; tone?: 'muted' | 'warn' | 'ok' }) {
  const border = tone === 'warn' ? 'rgba(246,184,75,0.5)' : tone === 'ok' ? 'rgba(124,181,28,0.5)' : 'var(--line)';
  return <div className="card-soft p-3 text-xs muted" style={{ borderColor: border }}>{children}</div>;
}

export function Pagination({ pagination, onPage }: { pagination?: { page: number; pages: number; total: number; page_size: number }; onPage: (page: number) => void }) {
  if (!pagination || pagination.pages <= 1) return null;
  return (
    <div className="flex items-center justify-between gap-3 pt-3 text-xs muted">
      <span>
        Page {pagination.page} of {pagination.pages} · {pagination.total} records
      </span>
      <div className="flex gap-1">
        <button className="btn btn-sm" disabled={pagination.page <= 1} onClick={() => onPage(pagination.page - 1)}>
          <ChevronLeft size={14} /> Prev
        </button>
        <button className="btn btn-sm" disabled={pagination.page >= pagination.pages} onClick={() => onPage(pagination.page + 1)}>
          Next <ChevronRight size={14} />
        </button>
      </div>
    </div>
  );
}

export function MiniBar({ value, tone = 'var(--accent)' }: { value: number; tone?: string }) {
  const pct = Math.max(0, Math.min(100, value));
  return (
    <div className="h-1.5 w-full rounded-full overflow-hidden" style={{ background: 'var(--line)' }}>
      <div className="h-full rounded-full" style={{ width: `${pct}%`, background: tone }} />
    </div>
  );
}

export function useDebounced<T>(value: T, delay = 250): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), delay);
    return () => clearTimeout(t);
  }, [value, delay]);
  return v;
}

export function useQueryState(initial: Record<string, string>) {
  const [state, setState] = useState(initial);
  return useMemo(() => ({ state, setState }), [state]);
}
