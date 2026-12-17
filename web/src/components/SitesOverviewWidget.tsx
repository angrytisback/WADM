import { useEffect, useMemo, useState } from 'react';
import { FaGlobe } from 'react-icons/fa';
import type { Site } from '../types';

interface Props {
  onNavigate: (tab: string) => void;
  /** Milliseconds between refreshes. */
  refreshMs?: number;
}

/** Active/stopped counts and runtime breakdown of the panel's sites, for the dashboard. */
export default function SitesOverviewWidget({ onNavigate, refreshMs = 15000 }: Props) {
  const [sites, setSites] = useState<Site[] | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const res = await fetch('/api/sites');
        if (!res.ok) throw new Error('sites request failed');
        const data: unknown = await res.json();
        if (cancelled) return;
        setSites(Array.isArray(data) ? (data as Site[]) : []);
        setFailed(false);
      } catch {
        if (!cancelled) setFailed(true);
      }
    };
    void load();
    const timer = setInterval(() => void load(), refreshMs);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [refreshMs]);

  const summary = useMemo(() => {
    const list = sites ?? [];
    const php = new Map<string, number>();
    for (const s of list) {
      if (s.runtime_kind === 'php_nginx' && s.php_version) {
        php.set(s.php_version, (php.get(s.php_version) ?? 0) + 1);
      }
    }
    return {
      total: list.length,
      running: list.filter((s) => s.status === 'running').length,
      stopped: list.filter((s) => s.status === 'stopped').length,
      attention: list.filter((s) => s.status === 'error').length,
      busy: list.filter((s) => s.status === 'creating' || s.status === 'updating').length,
      staticSites: list.filter((s) => s.runtime_kind === 'static').length,
      php: [...php.entries()].sort(([a], [b]) => a.localeCompare(b, undefined, { numeric: true })),
    };
  }, [sites]);

  return (
    <div
      className="glass-panel"
      role="button"
      tabIndex={0}
      aria-label="Sites overview"
      onClick={() => onNavigate('sites')}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onNavigate('sites');
        }
      }}
      style={{ padding: '2rem', cursor: 'pointer', display: 'flex', flexDirection: 'column', gap: '1rem', alignItems: 'center', justifyContent: 'center' }}
    >
      <div style={{ padding: '1rem', background: 'rgba(122, 162, 196, 0.12)', borderRadius: '50%', color: 'var(--accent-color)' }}>
        <FaGlobe size={24} />
      </div>
      {sites === null ? (
        <div style={{ color: 'var(--text-secondary)' }}>{failed ? 'Sites unavailable' : 'Loading sites…'}</div>
      ) : (
        <>
          <div style={{ fontSize: '3.5rem', fontWeight: 700, lineHeight: 1 }} aria-label="Running sites">
            {summary.running}
          </div>
          <div style={{ textAlign: 'center' }}>
            <div style={{ fontSize: '1.1rem', fontWeight: 600 }}>Sites Running</div>
            <div style={{ fontSize: '0.9rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
              {summary.total === 0
                ? 'No sites yet'
                : `${summary.total} total · ${summary.stopped} stopped${summary.busy ? ` · ${summary.busy} busy` : ''}`}
            </div>
            {summary.attention > 0 && (
              <div style={{ fontSize: '0.9rem', color: 'var(--danger)', marginTop: '0.25rem' }}>
                {summary.attention} need attention
              </div>
            )}
            {(summary.php.length > 0 || summary.staticSites > 0) && (
              <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: '0.5rem' }}>
                {[...summary.php.map(([v, n]) => `PHP ${v} ×${n}`), ...(summary.staticSites ? [`static ×${summary.staticSites}`] : [])].join(' · ')}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
