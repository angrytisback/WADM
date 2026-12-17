import React, { useCallback, useEffect, useId, useState } from 'react';
import { useToast } from '../context/ToastContext';
import { DialogShell } from './DialogShell';
import type { Site, SiteConfig, SiteLogKind } from '../types';

type Tab = 'php' | 'nginx' | 'logs';

interface ConfigError {
  message: string;
  line?: number | null;
}

const LOG_KINDS: Array<{ value: SiteLogKind; label: string }> = [
  { value: 'error', label: 'Nginx error log' },
  { value: 'access', label: 'Nginx access log' },
  { value: 'php-fpm', label: 'PHP error log' },
];
const LINE_CHOICES = [100, 200, 500, 1000];

const gridStyle: React.CSSProperties = {
  display: 'grid',
  gridTemplateColumns: '12rem 1fr',
  gap: '0.6rem 0.75rem',
  alignItems: 'center',
};

interface Props {
  site: Site;
  hasPhp: boolean;
  onClose: () => void;
}

export const SiteConfigDialog: React.FC<Props> = ({ site, hasPhp, onClose }) => {
  const { addToast } = useToast();
  const titleId = useId();
  const baseId = useId();
  const [tab, setTab] = useState<Tab>(hasPhp ? 'php' : 'nginx');
  const [config, setConfig] = useState<SiteConfig | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<ConfigError | null>(null);

  const [logKind, setLogKind] = useState<SiteLogKind>('error');
  const [logLines, setLogLines] = useState(200);
  const [logText, setLogText] = useState('');
  const [logLoading, setLogLoading] = useState(false);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch(`/api/sites/${site.id}/config`);
        if (!res.ok) throw new Error('load failed');
        const data: SiteConfig = await res.json();
        if (!cancelled) setConfig(data);
      } catch {
        if (!cancelled) setError({ message: 'Failed to load the site configuration' });
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [site.id]);

  const loadLogs = useCallback(async () => {
    setLogLoading(true);
    try {
      const res = await fetch(`/api/sites/${site.id}/logs?kind=${logKind}&lines=${logLines}`);
      if (!res.ok) throw new Error('logs failed');
      const data: { content: string } = await res.json();
      setLogText(data.content);
    } catch {
      setLogText('');
      addToast('Failed to load logs', 'error');
    } finally {
      setLogLoading(false);
    }
  }, [site.id, logKind, logLines, addToast]);

  useEffect(() => {
    if (tab !== 'logs') return;
    void loadLogs();
  }, [tab, loadLogs]);

  const save = async () => {
    if (!config || saving) return;
    setSaving(true);
    setError(null);
    try {
      const res = await fetch(`/api/sites/${site.id}/config`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(config),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError({
          message: data?.detail || data?.error || 'Failed to save configuration',
          line: typeof data?.line === 'number' ? data.line : null,
        });
        return;
      }
      setConfig(data as SiteConfig);
      addToast(`Configuration of ${site.domain} applied`, 'success');
    } catch {
      setError({ message: 'Failed to save configuration' });
    } finally {
      setSaving(false);
    }
  };

  const setPhp = (patch: Partial<SiteConfig['php']>) =>
    setConfig((c) => (c ? { ...c, php: { ...c.php, ...patch } } : c));

  const tabs: Array<{ id: Tab; label: string }> = [
    ...(hasPhp ? [{ id: 'php' as const, label: 'PHP settings' }] : []),
    { id: 'nginx', label: 'Nginx rules' },
    { id: 'logs', label: 'Logs' },
  ];
  const logOptions = hasPhp ? LOG_KINDS : LOG_KINDS.filter((k) => k.value !== 'php-fpm');

  return (
    <DialogShell title={`Configure ${site.domain}`} titleId={titleId} onClose={onClose} wide>
      <div role="tablist" style={{ display: 'flex', gap: '0.5rem', marginBottom: '1rem' }}>
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            className={tab === t.id ? 'btn-primary' : 'btn secondary'}
            onClick={() => setTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </div>

      {error && (
        <div role="alert" style={{ color: 'var(--danger, #ef4444)', marginBottom: '0.75rem', whiteSpace: 'pre-wrap' }}>
          {error.line ? `Line ${error.line}: ` : ''}
          {error.message}
        </div>
      )}

      {tab !== 'logs' && !config && !error && <div>Loading configuration…</div>}

      {tab === 'php' && config && (
        <div style={gridStyle}>
          <label htmlFor={`${baseId}-mem`}>memory_limit</label>
          <input
            id={`${baseId}-mem`}
            value={config.php.memory_limit}
            onChange={(e) => setPhp({ memory_limit: e.target.value })}
          />
          <label htmlFor={`${baseId}-up`}>upload_max_filesize</label>
          <input
            id={`${baseId}-up`}
            value={config.php.upload_max_filesize}
            onChange={(e) => setPhp({ upload_max_filesize: e.target.value })}
          />
          <label htmlFor={`${baseId}-post`}>post_max_size</label>
          <input
            id={`${baseId}-post`}
            value={config.php.post_max_size}
            onChange={(e) => setPhp({ post_max_size: e.target.value })}
          />
          <label htmlFor={`${baseId}-exec`}>max_execution_time (s)</label>
          <input
            id={`${baseId}-exec`}
            type="number"
            min={0}
            max={3600}
            value={config.php.max_execution_time}
            onChange={(e) => setPhp({ max_execution_time: Math.max(0, Math.floor(Number(e.target.value) || 0)) })}
          />
          <label htmlFor={`${baseId}-disp`}>display_errors</label>
          <input
            id={`${baseId}-disp`}
            type="checkbox"
            checked={config.php.display_errors}
            onChange={(e) => setPhp({ display_errors: e.target.checked })}
          />
        </div>
      )}

      {tab === 'nginx' && config && (
        <>
          <p style={{ marginTop: 0, color: 'var(--text-secondary)', fontSize: '0.85rem' }}>
            Extra directives inside this site&apos;s <code>server</code> block. They are tested with{' '}
            <code>nginx -t</code> before anything is reloaded; a failing change is rolled back automatically.
          </p>
          <textarea
            aria-label="Custom Nginx rules"
            value={config.custom_nginx}
            rows={12}
            spellCheck={false}
            style={{ width: '100%', fontFamily: 'monospace' }}
            onChange={(e) => setConfig({ ...config, custom_nginx: e.target.value })}
            placeholder={'location /api {\n    proxy_pass http://127.0.0.1:3000;\n}'}
          />
        </>
      )}

      {tab === 'logs' && (
        <>
          <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '0.5rem', alignItems: 'center' }}>
            <select aria-label="Log file" value={logKind} onChange={(e) => setLogKind(e.target.value as SiteLogKind)}>
              {logOptions.map((k) => (
                <option key={k.value} value={k.value}>
                  {k.label}
                </option>
              ))}
            </select>
            <select aria-label="Lines" value={logLines} onChange={(e) => setLogLines(Number(e.target.value))}>
              {LINE_CHOICES.map((n) => (
                <option key={n} value={n}>
                  {n} lines
                </option>
              ))}
            </select>
            <button type="button" className="btn secondary" disabled={logLoading} onClick={() => void loadLogs()}>
              Refresh
            </button>
          </div>
          <pre
            aria-label="Log output"
            style={{
              maxHeight: '22rem',
              overflow: 'auto',
              margin: 0,
              padding: '0.75rem',
              fontSize: '0.78rem',
              background: 'rgba(0,0,0,0.35)',
              whiteSpace: 'pre-wrap',
              wordBreak: 'break-all',
            }}
          >
            {logLoading ? 'Loading…' : logText || '(log is empty)'}
          </pre>
        </>
      )}

      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '1.25rem' }}>
        <button type="button" className="btn secondary" onClick={onClose}>
          Close
        </button>
        {tab !== 'logs' && (
          <button type="button" className="btn-primary" disabled={!config || saving} onClick={save}>
            Save &amp; Apply
          </button>
        )}
      </div>
    </DialogShell>
  );
};
