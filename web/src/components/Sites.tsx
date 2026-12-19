import React, { useCallback, useEffect, useId, useMemo, useState } from 'react';
import { FaGlobe, FaPlay, FaStop, FaSyncAlt, FaTrash, FaPlus, FaSlidersH, FaSpinner, FaCog, FaCloud, FaLock, FaFolderOpen } from 'react-icons/fa';
import { useToast } from '../context/ToastContext';
import { useJobs } from '../context/JobContext';
import { useAuth } from '../context/AuthContext';
import { useModal } from '../context/ModalContext';
import { DialogShell } from './DialogShell';
import { SiteConfigDialog } from './SiteConfigDialog';
import DnsSetupOffer from './DnsSetupOffer';
import type {
  Site,
  SiteCreateRequest,
  SiteRuntimeCatalog,
  SiteRuntimeKind,
  SiteRuntimeUpdate,
  SiteStatusValue,
} from '../types';

const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;

const RAM_PRESETS = [
  { label: '256 MB', value: 256 },
  { label: '512 MB', value: 512 },
  { label: '1 GB', value: 1024 },
  { label: '2 GB', value: 2048 },
];
const CPU_PRESETS = [
  { label: '0.5 CPU', value: 0.5 },
  { label: '1 CPU', value: 1 },
  { label: '2 CPU', value: 2 },
];

const STATUS_COLORS: Record<SiteStatusValue, string> = {
  running: 'var(--success, #22c55e)',
  stopped: 'var(--text-secondary, #94a3b8)',
  creating: 'var(--warning, #f59e0b)',
  updating: 'var(--warning, #f59e0b)',
  error: 'var(--danger, #ef4444)',
};

const badgeStyle: React.CSSProperties = {
  display: 'inline-block',
  padding: '0.1rem 0.5rem',
  borderRadius: '999px',
  fontSize: '0.72rem',
  fontWeight: 600,
  border: '1px solid var(--border-color, rgba(148,163,184,0.35))',
};

async function readError(res: Response, fallback: string): Promise<string> {
  try {
    const data = await res.json();
    return data?.error || data?.message || fallback;
  } catch {
    return fallback;
  }
}

function isBusy(site: Site): boolean {
  return site.status === 'creating' || site.status === 'updating';
}

function parseAliases(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

interface RuntimeFieldsProps {
  catalog: SiteRuntimeCatalog;
  kind: SiteRuntimeKind;
  nginx: string;
  php: string;
  memory: number;
  cpus: number;
  onNginx: (v: string) => void;
  onPhp: (v: string) => void;
  onMemory: (v: number) => void;
  onCpus: (v: number) => void;
}

const RuntimeFields: React.FC<RuntimeFieldsProps> = (p) => {
  const id = useId();
  return (
    <>
      <label htmlFor={`${id}-nginx`}>Nginx version</label>
      <select id={`${id}-nginx`} value={p.nginx} onChange={(e) => p.onNginx(e.target.value)}>
        {p.catalog.nginx.map((v) => (
          <option key={v} value={v}>
            {v}
          </option>
        ))}
      </select>
      {p.kind === 'php_nginx' && (
        <>
          <label htmlFor={`${id}-php`}>PHP version</label>
          <select id={`${id}-php`} value={p.php} onChange={(e) => p.onPhp(e.target.value)}>
            {p.catalog.php.map((v) => (
              <option key={v} value={v}>
                {v}
              </option>
            ))}
          </select>
        </>
      )}
      <label htmlFor={`${id}-ram`}>Memory limit</label>
      <select id={`${id}-ram`} value={p.memory} onChange={(e) => p.onMemory(Number(e.target.value))}>
        {RAM_PRESETS.map((r) => (
          <option key={r.value} value={r.value}>
            {r.label}
          </option>
        ))}
        {!RAM_PRESETS.some((r) => r.value === p.memory) && <option value={p.memory}>{p.memory} MB</option>}
      </select>
      <label htmlFor={`${id}-cpu`}>CPU limit</label>
      <select id={`${id}-cpu`} value={p.cpus} onChange={(e) => p.onCpus(Number(e.target.value))}>
        {CPU_PRESETS.map((c) => (
          <option key={c.value} value={c.value}>
            {c.label}
          </option>
        ))}
        {!CPU_PRESETS.some((c) => c.value === p.cpus) && <option value={p.cpus}>{p.cpus} CPU</option>}
      </select>
    </>
  );
};

const formGrid: React.CSSProperties = {
  display: 'grid',
  gridTemplateColumns: '10rem 1fr',
  gap: '0.6rem 0.75rem',
  alignItems: 'center',
};

interface CreateDialogProps {
  catalog: SiteRuntimeCatalog;
  admin: boolean;
  onClose: () => void;
  onSubmit: (req: SiteCreateRequest, openDns: boolean) => Promise<void>;
}

const CreateSiteDialog: React.FC<CreateDialogProps> = ({ catalog, admin, onClose, onSubmit }) => {
  const titleId = useId();
  const domainId = useId();
  const aliasesId = useId();
  const kindId = useId();
  const [domain, setDomain] = useState('');
  const [aliasesInput, setAliasesInput] = useState('');
  const [kind, setKind] = useState<SiteRuntimeKind>('php_nginx');
  const [nginx, setNginx] = useState(catalog.default_nginx);
  const [php, setPhp] = useState(catalog.default_php);
  const [memory, setMemory] = useState(256);
  const [cpus, setCpus] = useState(0.5);
  const [openDns, setOpenDns] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const parsedAliases = useMemo(() => parseAliases(aliasesInput), [aliasesInput]);
  const domainValid = DOMAIN_RE.test(domain.trim());
  const aliasesValid = parsedAliases.every((a) => DOMAIN_RE.test(a));

  const submit = async () => {
    if (!domainValid || !aliasesValid || submitting) return;
    setSubmitting(true);
    try {
      await onSubmit(
        {
          domain: domain.trim(),
          ...(parsedAliases.length > 0 ? { aliases: parsedAliases } : {}),
          runtime_kind: kind,
          nginx_version: nginx,
          php_version: kind === 'php_nginx' ? php : undefined,
          memory_limit_mb: memory,
          cpus,
        },
        openDns,
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <DialogShell title="Create Site" titleId={titleId} onClose={onClose}>
      <div style={formGrid}>
        <label htmlFor={domainId}>Domain</label>
        <input
          id={domainId}
          value={domain}
          placeholder="example.com"
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => setDomain(e.target.value)}
        />
        <label htmlFor={aliasesId}>Aliases</label>
        <input
          id={aliasesId}
          value={aliasesInput}
          placeholder="www.example.com, shop.example.com"
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => setAliasesInput(e.target.value)}
        />
        <label htmlFor={kindId}>Runtime</label>
        <select id={kindId} value={kind} onChange={(e) => setKind(e.target.value as SiteRuntimeKind)}>
          <option value="php_nginx">Nginx + PHP-FPM</option>
          <option value="static">Static (Nginx only)</option>
        </select>
        <RuntimeFields
          catalog={catalog}
          kind={kind}
          nginx={nginx}
          php={php}
          memory={memory}
          cpus={cpus}
          onNginx={setNginx}
          onPhp={setPhp}
          onMemory={setMemory}
          onCpus={setCpus}
        />
        {admin && (
          <>
            <span />
            <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer' }}>
              <input type="checkbox" checked={openDns} onChange={(e) => setOpenDns(e.target.checked)} />
              Open DNS setup after creating
            </label>
          </>
        )}
      </div>
      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '1.25rem' }}>
        <button type="button" className="btn secondary" onClick={onClose}>
          Cancel
        </button>
        <button
          type="button"
          className="btn-primary"
          disabled={!domainValid || !aliasesValid || submitting}
          onClick={submit}
        >
          Create Site
        </button>
      </div>
    </DialogShell>
  );
};

interface SwitchDialogProps {
  site: Site;
  catalog: SiteRuntimeCatalog;
  onClose: () => void;
  onSubmit: (update: SiteRuntimeUpdate) => Promise<void>;
}

const SwitchRuntimeDialog: React.FC<SwitchDialogProps> = ({ site, catalog, onClose, onSubmit }) => {
  const titleId = useId();
  const aliasesId = useId();
  const [nginx, setNginx] = useState(site.nginx_version);
  const [php, setPhp] = useState(site.php_version ?? catalog.default_php);
  const [memory, setMemory] = useState(site.memory_limit_mb);
  const [cpus, setCpus] = useState(site.cpus);
  const [aliasesInput, setAliasesInput] = useState((site.aliases ?? []).join(', '));
  const [submitting, setSubmitting] = useState(false);

  const parsedAliases = useMemo(() => parseAliases(aliasesInput), [aliasesInput]);
  const aliasesValid = parsedAliases.every((a) => DOMAIN_RE.test(a));

  const update = useMemo(() => {
    const u: SiteRuntimeUpdate = {};
    if (nginx !== site.nginx_version) u.nginx_version = nginx;
    if (site.runtime_kind === 'php_nginx' && php !== site.php_version) u.php_version = php;
    if (memory !== site.memory_limit_mb) u.memory_limit_mb = memory;
    if (cpus !== site.cpus) u.cpus = cpus;
    const prev = site.aliases ?? [];
    if (parsedAliases.length !== prev.length || parsedAliases.some((a, i) => a !== prev[i])) {
      u.aliases = parsedAliases;
    }
    return u;
  }, [nginx, php, memory, cpus, parsedAliases, site]);
  const changed = Object.keys(update).length > 0;

  const submit = async () => {
    if (!changed || !aliasesValid || submitting) return;
    setSubmitting(true);
    try {
      await onSubmit(update);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <DialogShell title={`Switch Runtime — ${site.domain}`} titleId={titleId} onClose={onClose}>
      <p style={{ marginTop: 0, color: 'var(--text-secondary)', fontSize: '0.85rem' }}>
        The new runtime is pulled and validated first; if it fails the site is rolled back automatically.
      </p>
      <div style={formGrid}>
        <RuntimeFields
          catalog={catalog}
          kind={site.runtime_kind}
          nginx={nginx}
          php={php}
          memory={memory}
          cpus={cpus}
          onNginx={setNginx}
          onPhp={setPhp}
          onMemory={setMemory}
          onCpus={setCpus}
        />
        <label htmlFor={aliasesId}>Aliases</label>
        <input
          id={aliasesId}
          value={aliasesInput}
          placeholder="www.example.com, shop.example.com"
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => setAliasesInput(e.target.value)}
        />
      </div>
      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem', marginTop: '1.25rem' }}>
        <button type="button" className="btn secondary" onClick={onClose}>
          Cancel
        </button>
        <button type="button" className="btn-primary" disabled={!changed || !aliasesValid || submitting} onClick={submit}>
          Apply Runtime
        </button>
      </div>
    </DialogShell>
  );
};

interface SitesProps {
  pollMs?: number;
  /** Switches the panel to another tab (e.g. `ssl`). */
  onNavigate?: (tab: string) => void;
  /** Opens the file explorer at an absolute path. */
  onOpenFiles?: (path: string) => void;
}

export const Sites: React.FC<SitesProps> = ({ pollMs = 5000, onNavigate, onOpenFiles }) => {
  const { addToast } = useToast();
  const { trackJob } = useJobs();
  const { canOperate, isAdmin } = useAuth();
  const { confirm } = useModal();
  const operator = canOperate() || isAdmin();

  const [sites, setSites] = useState<Site[]>([]);
  const [catalog, setCatalog] = useState<SiteRuntimeCatalog | null>(null);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [switching, setSwitching] = useState<Site | null>(null);
  const [configuring, setConfiguring] = useState<Site | null>(null);
  const [dnsFor, setDnsFor] = useState<Site | null>(null);
  const admin = isAdmin();

  const refresh = useCallback(async () => {
    try {
      const res = await fetch('/api/sites');
      if (!res.ok) throw new Error('list failed');
      setSites(await res.json());
    } catch {
      addToast('Failed to load sites', 'error');
    } finally {
      setLoading(false);
    }
  }, [addToast]);

  useEffect(() => {
    void refresh();
    (async () => {
      try {
        const res = await fetch('/api/sites/runtimes');
        if (res.ok) setCatalog(await res.json());
      } catch {
        addToast('Failed to load runtime catalog', 'error');
      }
    })();
  }, [refresh, addToast]);

  const anyBusy = sites.some(isBusy);
  useEffect(() => {
    if (!anyBusy) return;
    const t = setInterval(() => void refresh(), pollMs);
    return () => clearInterval(t);
  }, [anyBusy, pollMs, refresh]);

  /** Sends a mutating request and hands the resulting job to the progress modal. */
  const runJob = async (
    url: string,
    init: RequestInit,
    jobTitle: string,
    failure: string,
  ): Promise<{ job_id?: string; site?: Site } | null> => {
    try {
      const res = await fetch(url, init);
      if (!res.ok) {
        addToast(await readError(res, failure), 'error');
        return null;
      }
      const data = await res.json();
      if (data?.job_id) trackJob(data.job_id, jobTitle);
      await refresh();
      return data;
    } catch {
      addToast(failure, 'error');
      return null;
    }
  };

  const jsonInit = (method: string, body?: unknown): RequestInit => ({
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  const createSite = async (req: SiteCreateRequest, openDns: boolean) => {
    const data = await runJob('/api/sites', jsonInit('POST', req), `Creating ${req.domain}`, 'Failed to create site');
    if (data) {
      setCreating(false);
      if (openDns && data.site) {
        setDnsFor(data.site);
      }
    }
  };

  const switchRuntime = async (site: Site, update: SiteRuntimeUpdate) => {
    const data = await runJob(
      `/api/sites/${site.id}/runtime`,
      jsonInit('PATCH', update),
      `Switching runtime of ${site.domain}`,
      'Failed to switch runtime',
    );
    if (data) setSwitching(null);
  };

  const action = (site: Site, name: 'start' | 'stop' | 'restart') =>
    runJob(
      `/api/sites/${site.id}/${name}`,
      { method: 'POST' },
      `${name[0].toUpperCase()}${name.slice(1)} ${site.domain}`,
      `Failed to ${name} site`,
    );

  const deleteSite = async (site: Site) => {
    const confirmed = await confirm({
      title: `Delete ${site.domain}`,
      message: `Stop and remove the containers and proxy route of ${site.domain}? Site files are kept unless you also purge them.`,
      confirmText: 'Delete',
      type: 'danger',
    });
    if (!confirmed) return;
    const purge = await confirm({
      title: 'Delete site files too?',
      message: `Permanently delete all files of ${site.domain}? This cannot be undone.`,
      confirmText: 'Delete files',
      cancelText: 'Keep files',
      type: 'danger',
    });
    await runJob(
      `/api/sites/${site.id}${purge ? '?purge=true' : ''}`,
      { method: 'DELETE' },
      `Deleting ${site.domain}`,
      'Failed to delete site',
    );
  };

  const dockerMissing = catalog !== null && !catalog.docker_available;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
        <FaGlobe />
        <h2 style={{ margin: 0, fontSize: '1.1rem' }}>Sites</h2>
        <div style={{ marginLeft: 'auto' }}>
          {operator && (
            <button
              type="button"
              className="btn-primary"
              disabled={!catalog || dockerMissing}
              onClick={() => setCreating(true)}
              style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}
            >
              <FaPlus /> New Site
            </button>
          )}
        </div>
      </div>

      {dockerMissing && (
        <div className="glass-panel" role="alert" style={{ padding: '0.75rem 1rem' }}>
          Docker is not available on this host, so sites cannot be created or started.
        </div>
      )}

      <div className="glass-panel" style={{ padding: '0.5rem', overflowX: 'auto' }}>
        {loading ? (
          <div style={{ padding: '1.5rem', textAlign: 'center' }}>
            <FaSpinner className="spin" /> Loading sites…
          </div>
        ) : sites.length === 0 ? (
          <div style={{ padding: '1.5rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
            No sites yet. Create one to get a dedicated Nginx/PHP runtime.
          </div>
        ) : (
          <table style={{ width: '100%', borderCollapse: 'collapse' }}>
            <thead>
              <tr style={{ textAlign: 'left' }}>
                <th>Domain</th>
                <th>Status</th>
                <th>Nginx</th>
                <th>PHP</th>
                <th>Port</th>
                <th>Resources</th>
                {operator && <th style={{ textAlign: 'right' }}>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {sites.map((site) => (
                <tr key={site.id} data-testid={`site-row-${site.domain}`}>
                  <td style={{ fontWeight: 600 }}>
                    <div>{site.domain}</div>
                    {site.aliases && site.aliases.length > 0 && (
                      <div style={{ fontSize: '0.78rem', fontWeight: 400, color: 'var(--text-secondary)' }}>
                        {site.aliases.join(', ')}
                      </div>
                    )}
                  </td>
                  <td>
                    <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem', flexWrap: 'wrap' }}>
                      <span
                        title={site.last_error ?? undefined}
                        style={{ ...badgeStyle, color: STATUS_COLORS[site.status], borderColor: STATUS_COLORS[site.status] }}
                      >
                        {site.status}
                      </span>
                      <span
                        style={{
                          ...badgeStyle,
                          color: site.ssl_enabled ? 'var(--success, #22c55e)' : 'var(--text-secondary, #94a3b8)',
                          borderColor: site.ssl_enabled ? 'var(--success, #22c55e)' : 'var(--border-color, rgba(148,163,184,0.35))',
                        }}
                      >
                        {site.ssl_enabled ? 'HTTPS' : 'HTTP'}
                      </span>
                    </div>
                  </td>
                  <td>
                    <span style={badgeStyle}>nginx {site.nginx_version}</span>
                  </td>
                  <td>
                    {site.php_version ? <span style={badgeStyle}>php {site.php_version}</span> : <span>static</span>}
                  </td>
                  <td>127.0.0.1:{site.local_port}</td>
                  <td>
                    {site.memory_limit_mb} MB · {site.cpus} CPU
                  </td>
                  {operator && (
                    <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                      {site.status === 'running' ? (
                        <button
                          type="button"
                          className="btn secondary"
                          aria-label={`Stop ${site.domain}`}
                          disabled={isBusy(site)}
                          onClick={() => void action(site, 'stop')}
                        >
                          <FaStop />
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn secondary"
                          aria-label={`Start ${site.domain}`}
                          disabled={isBusy(site)}
                          onClick={() => void action(site, 'start')}
                        >
                          <FaPlay />
                        </button>
                      )}{' '}
                      <button
                        type="button"
                        className="btn secondary"
                        aria-label={`Restart ${site.domain}`}
                        disabled={isBusy(site)}
                        onClick={() => void action(site, 'restart')}
                      >
                        <FaSyncAlt />
                      </button>{' '}
                      <button
                        type="button"
                        className="btn secondary"
                        aria-label={`Switch runtime of ${site.domain}`}
                        disabled={isBusy(site) || !catalog}
                        onClick={() => setSwitching(site)}
                      >
                        <FaSlidersH />
                      </button>{' '}
                      {site.docroot && onOpenFiles && (
                      <button
                          type="button"
                          className="btn secondary"
                          aria-label={`Open files of ${site.domain}`}
                          onClick={() => onOpenFiles(site.docroot!)}
                        >
                          <FaFolderOpen />
                        </button>
                      )}{' '}
                      {admin && (
                        <button
                          type="button"
                          className="btn secondary"
                          aria-label={`Configure DNS for ${site.domain}`}
                          onClick={() => setDnsFor(site)}
                        >
                          <FaCloud />
                        </button>
                      )}{' '}
                      {admin && onNavigate && (
                        <button
                          type="button"
                          className="btn secondary"
                          aria-label={`Manage SSL certificates for ${site.domain}`}
                          onClick={() => onNavigate('ssl')}
                        >
                          <FaLock />
                        </button>
                      )}{' '}
                      <button
                        type="button"
                        className="btn secondary"
                        aria-label={`Configure ${site.domain}`}
                        disabled={isBusy(site)}
                        onClick={() => setConfiguring(site)}
                      >
                        <FaCog />
                      </button>{' '}
                      <button
                        type="button"
                        className="btn danger"
                        aria-label={`Delete ${site.domain}`}
                        disabled={isBusy(site)}
                        onClick={() => void deleteSite(site)}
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

      {creating && catalog && (
        <CreateSiteDialog catalog={catalog} admin={admin} onClose={() => setCreating(false)} onSubmit={createSite} />
      )}
      {dnsFor && (
        <DnsSetupOffer appId={`site-${dnsFor.id}`} kind="host" domain={dnsFor.domain} onClose={() => setDnsFor(null)} />
      )}
      {configuring && (
        <SiteConfigDialog
          site={configuring}
          hasPhp={configuring.runtime_kind === 'php_nginx'}
          onClose={() => setConfiguring(null)}
        />
      )}
      {switching && catalog && (
        <SwitchRuntimeDialog
          site={switching}
          catalog={catalog}
          onClose={() => setSwitching(null)}
          onSubmit={(u) => switchRuntime(switching, u)}
        />
      )}
    </div>
  );
};

export default Sites;
