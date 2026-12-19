import React, { useCallback, useEffect, useId, useState } from 'react';
import { FaExchangeAlt, FaPlus, FaSpinner, FaSyncAlt, FaTrash } from 'react-icons/fa';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useModal } from '../context/ModalContext';
import { DialogShell } from './DialogShell';

export interface ProxyRoute {
  id: string;
  app_id: string;
  domain: string | null;
  path_prefix: string | null;
  target_url: string;
  websocket_support: boolean;
  created_at: string;
}

const badgeStyle: React.CSSProperties = {
  display: 'inline-block',
  padding: '0.1rem 0.5rem',
  borderRadius: '999px',
  fontSize: '0.72rem',
  fontWeight: 600,
  border: '1px solid var(--border-color, rgba(148,163,184,0.35))',
};

const formGrid: React.CSSProperties = {
  display: 'grid',
  gridTemplateColumns: '9.5rem 1fr',
  gap: '0.65rem 0.75rem',
  alignItems: 'center',
};

const cellStyle: React.CSSProperties = {
  padding: '0.65rem 0.75rem',
  borderBottom: '1px solid var(--glass-border, rgba(148,163,184,0.15))',
  verticalAlign: 'middle',
};

const headerCellStyle: React.CSSProperties = {
  padding: '0.6rem 0.75rem',
  borderBottom: '1px solid var(--glass-border, rgba(148,163,184,0.25))',
  fontSize: '0.78rem',
  textTransform: 'uppercase',
  letterSpacing: '0.04em',
  color: 'var(--text-secondary)',
  fontWeight: 600,
};

async function readError(res: Response, fallback: string): Promise<string> {
  try {
    const data = await res.json();
    if (typeof data === 'string') return data;
    return data?.error || data?.message || fallback;
  } catch {
    return fallback;
  }
}

function formatCreatedAt(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value || '—';
  return date.toLocaleString();
}

function validateRouteInput(
  appId: string,
  domain: string,
  pathPrefix: string,
  targetUrl: string,
): string | null {
  if (!appId.trim()) {
    return 'App ID is required.';
  }
  const trimmedUrl = targetUrl.trim();
  if (!trimmedUrl.startsWith('http://') && !trimmedUrl.startsWith('https://')) {
    return 'Target URL must start with http:// or https://.';
  }
  if (!domain.trim() && !pathPrefix.trim()) {
    return 'At least one of Domain or Path Prefix is required.';
  }
  return null;
}

interface CreateRouteDialogProps {
  onClose: () => void;
  onSubmit: (route: ProxyRoute) => Promise<boolean>;
}

const CreateRouteDialog: React.FC<CreateRouteDialogProps> = ({ onClose, onSubmit }) => {
  const titleId = useId();
  const appIdInputId = useId();
  const domainInputId = useId();
  const pathPrefixInputId = useId();
  const targetUrlInputId = useId();
  const wsInputId = useId();

  const [appId, setAppId] = useState('');
  const [domain, setDomain] = useState('');
  const [pathPrefix, setPathPrefix] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [websocketSupport, setWebsocketSupport] = useState(true);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;

    const err = validateRouteInput(appId, domain, pathPrefix, targetUrl);
    if (err) {
      setValidationError(err);
      return;
    }

    setValidationError(null);
    setSubmitting(true);
    try {
      const trimmedDomain = domain.trim();
      const trimmedPrefix = pathPrefix.trim();
      const ok = await onSubmit({
        id: crypto.randomUUID(),
        app_id: appId.trim(),
        domain: trimmedDomain || null,
        path_prefix: trimmedPrefix || null,
        target_url: targetUrl.trim(),
        websocket_support: websocketSupport,
        created_at: new Date().toISOString(),
      });
      if (ok) {
        onClose();
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <DialogShell title="New Reverse Proxy Route" titleId={titleId} onClose={onClose}>
      <form onSubmit={handleSubmit} noValidate>
        <div style={formGrid}>
          <label htmlFor={appIdInputId}>App ID</label>
          <input
            id={appIdInputId}
            type="text"
            value={appId}
            placeholder="nextcloud"
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => {
              setAppId(e.target.value);
              if (validationError) setValidationError(null);
            }}
          />

          <label htmlFor={domainInputId}>Domain</label>
          <input
            id={domainInputId}
            type="text"
            value={domain}
            placeholder="cloud.example.com"
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => {
              setDomain(e.target.value);
              if (validationError) setValidationError(null);
            }}
          />

          <label htmlFor={pathPrefixInputId}>Path Prefix</label>
          <input
            id={pathPrefixInputId}
            type="text"
            value={pathPrefix}
            placeholder="/apps/nextcloud"
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => {
              setPathPrefix(e.target.value);
              if (validationError) setValidationError(null);
            }}
          />

          <label htmlFor={targetUrlInputId}>Target URL</label>
          <input
            id={targetUrlInputId}
            type="text"
            value={targetUrl}
            placeholder="http://127.0.0.1:18080"
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => {
              setTargetUrl(e.target.value);
              if (validationError) setValidationError(null);
            }}
          />

          <label htmlFor={wsInputId}>WebSocket Support</label>
          <label
            htmlFor={wsInputId}
            style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer' }}
          >
            <input
              id={wsInputId}
              type="checkbox"
              checked={websocketSupport}
              onChange={(e) => setWebsocketSupport(e.target.checked)}
            />
            <span>Enable WebSocket proxying</span>
          </label>
        </div>

        {validationError && (
          <div
            role="alert"
            style={{
              marginTop: '0.9rem',
              padding: '0.55rem 0.75rem',
              borderRadius: '6px',
              fontSize: '0.85rem',
              color: 'var(--danger, #ef4444)',
              border: '1px solid var(--danger, #ef4444)',
              background: 'rgba(239, 68, 68, 0.08)',
            }}
          >
            {validationError}
          </div>
        )}

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '1.25rem' }}>
          <button type="button" className="btn secondary" onClick={onClose} disabled={submitting}>
            Cancel
          </button>
          <button type="submit" className="btn-primary" disabled={submitting}>
            {submitting ? 'Creating…' : 'Create Route'}
          </button>
        </div>
      </form>
    </DialogShell>
  );
};

export const ReverseProxy: React.FC = () => {
  const { isAdmin, canOperate } = useAuth();
  const { addToast } = useToast();
  const { confirm } = useModal();

  const admin = isAdmin();
  const operator = canOperate();

  const [routes, setRoutes] = useState<ProxyRoute[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  const fetchRoutes = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/proxy/routes');
      if (!res.ok) {
        const msg = await readError(res, 'Failed to load reverse proxy routes');
        setError(msg);
        addToast(msg, 'error');
        return;
      }
      const data = await res.json();
      setRoutes(Array.isArray(data) ? data : []);
    } catch {
      const msg = 'Failed to load reverse proxy routes';
      setError(msg);
      addToast(msg, 'error');
    } finally {
      setLoading(false);
    }
  }, [addToast]);

  useEffect(() => {
    void fetchRoutes();
  }, [fetchRoutes]);

  const handleCreate = async (route: ProxyRoute): Promise<boolean> => {
    try {
      const res = await fetch('/api/proxy/routes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(route),
      });
      if (!res.ok) {
        const msg = await readError(res, 'Failed to create proxy route');
        addToast(msg, 'error');
        return false;
      }
      addToast(`Proxy route for ${route.app_id} created`, 'success');
      await fetchRoutes();
      return true;
    } catch {
      addToast('Failed to create proxy route', 'error');
      return false;
    }
  };

  const handleDelete = async (route: ProxyRoute) => {
    const confirmed = await confirm({
      title: 'Delete Reverse Proxy Route',
      message: `Are you sure you want to delete the reverse proxy route for "${route.app_id}"?`,
      confirmText: 'Delete',
      cancelText: 'Cancel',
      type: 'danger',
    });
    if (!confirmed) return;

    try {
      const res = await fetch(`/api/proxy/routes/${encodeURIComponent(route.app_id)}`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        const msg = await readError(res, 'Failed to delete proxy route');
        addToast(msg, 'error');
        return;
      }
      addToast(`Proxy route for ${route.app_id} deleted`, 'success');
      await fetchRoutes();
    } catch {
      addToast('Failed to delete proxy route', 'error');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
        <FaExchangeAlt />
        <h2 style={{ margin: 0, fontSize: '1.1rem' }}>Reverse Proxy</h2>
        <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <button
            type="button"
            className="btn secondary"
            onClick={() => void fetchRoutes()}
            disabled={loading}
            aria-label="Refresh routes"
            style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}
          >
            <FaSyncAlt /> Refresh
          </button>
          {admin && (
            <button
              type="button"
              className="btn-primary"
              onClick={() => setCreating(true)}
              style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}
            >
              <FaPlus /> New Route
            </button>
          )}
        </div>
      </div>

      {!admin && operator && (
        <div
          className="glass-panel"
          role="status"
          style={{
            padding: '0.75rem 1rem',
            fontSize: '0.88rem',
            color: 'var(--text-secondary)',
          }}
        >
          Read-only access: Operator users can view reverse proxy routes. Admin access is required to create or delete routes.
        </div>
      )}

      {error && (
        <div
          className="glass-panel"
          role="alert"
          style={{ padding: '0.75rem 1rem', color: 'var(--danger, #ef4444)' }}
        >
          {error}
        </div>
      )}

      <div className="glass-panel" style={{ padding: '0.5rem', overflowX: 'auto' }}>
        {loading ? (
          <div style={{ padding: '1.5rem', textAlign: 'center' }}>
            <FaSpinner className="spin" /> Loading proxy routes…
          </div>
        ) : routes.length === 0 ? (
          <div style={{ padding: '1.5rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
            No reverse proxy routes configured.
          </div>
        ) : (
          <table style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr style={{ textAlign: 'left' }}>
                <th style={headerCellStyle}>App / Route ID</th>
                <th style={headerCellStyle}>Domain</th>
                <th style={headerCellStyle}>Path Prefix</th>
                <th style={headerCellStyle}>Target URL</th>
                <th style={headerCellStyle}>WebSocket</th>
                <th style={headerCellStyle}>Created</th>
                {admin && <th style={{ ...headerCellStyle, textAlign: 'right' }}>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {routes.map((route) => (
                <tr key={route.id} data-testid={`proxy-row-${route.app_id}`}>
                  <td style={cellStyle}>
                    <div style={{ fontWeight: 600 }}>{route.app_id}</div>
                    <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', fontFamily: 'monospace' }}>
                      {route.id}
                    </div>
                  </td>
                  <td style={cellStyle}>{route.domain || <span style={{ color: 'var(--text-secondary)' }}>—</span>}</td>
                  <td style={cellStyle}>
                    {route.path_prefix ? (
                      <code style={{ fontSize: '0.84rem' }}>{route.path_prefix}</code>
                    ) : (
                      <span style={{ color: 'var(--text-secondary)' }}>—</span>
                    )}
                  </td>
                  <td style={cellStyle}>
                    <code style={{ fontSize: '0.84rem' }}>{route.target_url}</code>
                  </td>
                  <td style={cellStyle}>
                    <span
                      style={{
                        ...badgeStyle,
                        color: route.websocket_support
                          ? 'var(--success, #22c55e)'
                          : 'var(--text-secondary, #94a3b8)',
                        borderColor: route.websocket_support
                          ? 'var(--success, #22c55e)'
                          : 'var(--border-color, rgba(148,163,184,0.35))',
                      }}
                    >
                      {route.websocket_support ? 'Enabled' : 'Disabled'}
                    </span>
                  </td>
                  <td style={{ ...cellStyle, fontSize: '0.84rem', color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                    {formatCreatedAt(route.created_at)}
                  </td>
                  {admin && (
                    <td style={{ ...cellStyle, textAlign: 'right', whiteSpace: 'nowrap' }}>
                      <button
                        type="button"
                        className="btn danger"
                        aria-label={`Delete ${route.app_id}`}
                        onClick={() => void handleDelete(route)}
                      >
                        <FaTrash />
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {creating && admin && (
        <CreateRouteDialog onClose={() => setCreating(false)} onSubmit={handleCreate} />
      )}
    </div>
  );
};

export default ReverseProxy;
