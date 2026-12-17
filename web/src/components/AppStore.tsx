import AppIcon from './AppIcon';
import React, { useEffect, useState, useCallback, useRef, useId } from 'react';
import {
  FaPlay,
  FaSpinner,
  FaKey,
  FaTrash,
  FaTimes,
  FaCopy,
  FaCheck,
  FaExternalLinkAlt,
  FaShieldAlt,
  FaExclamationTriangle,
  FaNetworkWired,
  FaGlobe,
  FaFolder
} from 'react-icons/fa';
import { useToast } from '../context/ToastContext';
import { useJobs } from '../context/JobContext';
import { useAuth } from '../context/AuthContext';
import { useModal } from '../context/ModalContext';
import type { AppTemplate, AppInstallRequest } from '../types';
import DnsSetupOffer from './DnsSetupOffer';

// A real mail domain: at least two labels, letters/digits/hyphens.
const MAIL_DOMAIN = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;

interface AppStatus {
  installed: boolean;
  access_url?: string | null;
  access_mode?: string | null;
  internal_port?: number | null;
}

interface CredentialState {
  appId: string;
  appName: string;
  credentials: string;
  accessUrl?: string | null;
  internalPort?: number | null;
}

export const AppStore: React.FC<{ jobPollMs?: number }> = ({ jobPollMs = 2000 }) => {
  const [apps, setApps] = useState<AppTemplate[]>([]);
  const [statusMap, setStatusMap] = useState<Record<string, AppStatus>>({});
  const [loading, setLoading] = useState(true);
  const [installing, setInstalling] = useState<Record<string, boolean>>({});
  const [activeCreds, setActiveCreds] = useState<CredentialState | null>(null);
  const [copied, setCopied] = useState(false);

  // Install Modal State
  const [installModalApp, setInstallModalApp] = useState<AppTemplate | null>(null);
  const [accessMode, setAccessMode] = useState<'path' | 'subdomain'>('path');
  const [customDomain, setCustomDomain] = useState('');
  const [allowExposedPorts, setAllowExposedPorts] = useState(false);
  const [mailDomain, setMailDomain] = useState('');
  const [offerDns, setOfferDns] = useState<{ appId: string; domain: string } | null>(null);
  const { confirm } = useModal();
  const installDialogRef = useRef<HTMLDialogElement>(null);
  const credsDialogRef = useRef<HTMLDialogElement>(null);
  const installTitleId = useId();
  const mailDomainId = useId();
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const credsTitleId = useId();

  useEffect(() => {
    const dlg = installDialogRef.current;
    if (!dlg) return;
    if (installModalApp && !dlg.open) {
      dlg.showModal();
    } else if (!installModalApp && dlg.open) {
      dlg.close();
    }
  }, [installModalApp]);

  useEffect(() => {
    const dlg = credsDialogRef.current;
    if (!dlg) return;
    if (activeCreds && !dlg.open) {
      dlg.showModal();
    } else if (!activeCreds && dlg.open) {
      dlg.close();
    }
  }, [activeCreds]);

  const { addToast } = useToast();
  const { trackJob } = useJobs();
  const { canOperate, isAdmin } = useAuth();

  const fetchApps = useCallback(async () => {
    try {
      const [appsRes, statusRes] = await Promise.all([
        fetch('/api/apps'),
        fetch('/api/apps/status'),
      ]);
      if (!appsRes.ok) throw new Error('Failed to fetch apps');
      const data: AppTemplate[] = await appsRes.json();
      setApps(data);

      // One request for every app's install state (readable by all roles).
      const newStatusMap: Record<string, AppStatus> = {};
      if (statusRes.ok) {
        const statuses: Array<AppStatus & { id: string }> = await statusRes.json();
        statuses.forEach((st) => {
          newStatusMap[st.id] = {
            installed: Boolean(st.installed),
            access_url: st.access_url ?? null,
            access_mode: st.access_mode ?? null,
            internal_port: st.internal_port ?? null,
          };
        });
      }
      setStatusMap(newStatusMap);
    } catch {
      addToast('Failed to fetch apps', 'error');
    } finally {
      setLoading(false);
    }
  }, [addToast]);

  useEffect(() => {
    fetchApps();
  }, [fetchApps]);

  const openInstallModal = (app: AppTemplate) => {
    setInstallModalApp(app);
    setAccessMode(app.default_access_mode || 'path');
    setCustomDomain('');
    setMailDomain('');
    setAllowExposedPorts(false);
  };

  const isMailInstall = installModalApp?.id === 'mailserver';
  const mailDomainInvalid = isMailInstall && !MAIL_DOMAIN.test(mailDomain.trim());

  /** Waits for an install job and offers one-click DNS once the service is up. */
  const offerDnsWhenDone = async (jobId: string, appId: string, domain: string) => {
    for (let attempt = 0; attempt < 450 && mounted.current; attempt++) {
      await new Promise((r) => setTimeout(r, jobPollMs));
      if (!mounted.current) return;
      try {
        const res = await fetch(`/api/jobs/${jobId}`);
        if (!res.ok) return;
        const job: { status?: string } = await res.json();
        if (job.status === 'completed') {
          setOfferDns({ appId, domain });
          return;
        }
        if (job.status === 'failed') return;
      } catch {
        // keep trying; a brief network blip must not lose the offer
      }
    }
  };

  const handleConfirmInstall = async () => {
    if (!installModalApp) return;

    const hasExposedPorts = installModalApp.ports.exposed_network_ports.length > 0;
    if (hasExposedPorts && !allowExposedPorts) {
      addToast('Firewall port authorization is required to install this service', 'error');
      return;
    }

    if (mailDomainInvalid) {
      addToast('Please enter the domain your mail will use (e.g. example.com)', 'error');
      return;
    }

    if (!isMailInstall && accessMode === 'subdomain' && !customDomain.trim()) {
      addToast('Please enter a valid subdomain (e.g. cloud.example.com)', 'error');
      return;
    }

    const appId = installModalApp.id;
    const appName = installModalApp.name;
    const approvedPorts = installModalApp.ports.exposed_network_ports.map((p) => p.port);

    const payload: AppInstallRequest = {
      id: appId,
      // The mail server is always reached through the path route; its domain is the mail domain.
      access_mode: isMailInstall ? 'path' : accessMode,
      domain: isMailInstall ? mailDomain.trim() : accessMode === 'subdomain' ? customDomain.trim() : undefined,
      allow_exposed_ports: allowExposedPorts,
      approved_ports: approvedPorts,
    };

    setInstalling((prev) => ({ ...prev, [appId]: true }));
    setInstallModalApp(null);

    try {
      const res = await fetch('/api/apps/install', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (res.ok) {
        if (data && data.job_id) {
          trackJob(data.job_id, `Deploying ${appName}`);
          const dnsDomain = isMailInstall
            ? mailDomain.trim()
            : accessMode === 'subdomain'
              ? customDomain.trim()
              : '';
          if (dnsDomain && isAdmin()) {
            void offerDnsWhenDone(data.job_id, appId, dnsDomain);
          }
        }
        addToast(typeof data === 'string' ? data : `${appName} deployment started`, 'success');

        // Refresh install state, then show the credentials modal (Admin only)
        await fetchApps();
        if (isAdmin()) showCredentials(appId, appName);
      } else {
        const errorMsg = data?.message || data?.error || (typeof data === 'string' ? data : `Failed to install ${appName}`);
        addToast(errorMsg, 'error');
      }
    } catch {
      addToast(`Failed to install ${appName}`, 'error');
    } finally {
      setInstalling((prev) => ({ ...prev, [appId]: false }));
    }
  };

  const uninstallApp = async (id: string, name: string) => {
    const confirmed = await confirm({
      title: `Uninstall ${name}`,
      message: `Are you sure you want to uninstall and remove ${name}? This will stop and remove its containers and reverse proxy routes.`,
      confirmText: 'Uninstall',
      type: 'danger',
    });
    if (!confirmed) return;

    setInstalling((prev) => ({ ...prev, [id]: true }));
    try {
      let res = await fetch(`/api/apps/${id}/uninstall`, {
        method: 'POST',
      });
      if (!res.ok && res.status === 500) {
        // Container teardown failed; the server kept the files. Offer a forced removal.
        const forceConfirmed = await confirm({
          title: `Force Remove ${name}`,
          message: `Containers of ${name} could not be stopped, so the app was kept. Remove its files anyway? Running containers may be left behind.`,
          confirmText: 'Force Remove',
          type: 'danger',
        });
        if (forceConfirmed) {
          res = await fetch(`/api/apps/${id}/uninstall?force=true`, {
            method: 'POST',
          });
        }
      }
      if (res.ok) {
        addToast(`${name} has been removed.`, 'success');
        setStatusMap((prev) => ({ ...prev, [id]: { installed: false } }));
      } else {
        addToast(`Failed to uninstall ${name}`, 'error');
      }
    } catch {
      addToast(`Failed to uninstall ${name}`, 'error');
    } finally {
      setInstalling((prev) => ({ ...prev, [id]: false }));
    }
  };

  const showCredentials = async (id: string, name: string) => {
    try {
      const res = await fetch(`/api/apps/${id}/credentials`);
      if (res.ok) {
        const data = await res.json();
        if (data.credentials) {
          setActiveCreds({
            appId: id,
            appName: name,
            credentials: data.credentials,
            accessUrl: data.access_url ?? null,
            internalPort: data.internal_port ?? null,
          });
          setCopied(false);
          return;
        }
      }
      addToast(`No stored credentials found for ${name}`, 'warning');
    } catch {
      addToast('Failed to retrieve credentials', 'error');
    }
  };

  const copyToClipboard = () => {
    if (activeCreds) {
      navigator.clipboard.writeText(activeCreds.credentials);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }} className="fade-in">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
        <p style={{ color: 'var(--text-secondary)', fontSize: '0.92rem', margin: 0 }}>
          1-Click isolated applications routed strictly through WADM&apos;s internal reverse proxy. Web services never bind to external ports; firewall rules require explicit consent.
        </p>
        <span style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: '0.35rem',
          background: 'rgba(124, 196, 160, 0.12)',
          border: '1px solid rgba(124, 196, 160, 0.28)',
          color: 'var(--success)',
          padding: '3px 10px',
          borderRadius: '16px',
          fontSize: '0.75rem',
          fontWeight: 600,
          whiteSpace: 'nowrap',
        }}>
          <FaShieldAlt style={{ fontSize: '0.7rem' }} /> Zero External Port Exposure
        </span>
      </div>

      {loading ? (
        <div style={{ display: 'flex', justifyContent: 'center', padding: '3rem' }}>
          <FaSpinner className="animate-spin" style={{ fontSize: '2rem', color: 'var(--accent-color)' }} />
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(320px, 1fr))', gap: '1.5rem' }}>
          {apps.map((app) => {
            const status = statusMap[app.id] || { installed: false };
            const isInstalled = status.installed;
            const isBusy = installing[app.id];
            const hasExposedPorts = app.ports.exposed_network_ports && app.ports.exposed_network_ports.length > 0;
            const hasWebProxy = Boolean(app.ports.internal_web_port);

            return (
              <div
                key={app.id}
                className="glass-panel"
                style={{
                  padding: '1.5rem',
                  display: 'flex',
                  flexDirection: 'column',
                  alignItems: 'center',
                  textAlign: 'center',
                  position: 'relative',
                }}
              >
                {isInstalled && (
                  <span
                    style={{
                      position: 'absolute',
                      top: '12px',
                      right: '12px',
                      background: 'rgba(16, 185, 129, 0.2)',
                      color: 'var(--success)',
                      border: '1px solid var(--success)',
                      padding: '2px 8px',
                      borderRadius: '12px',
                      fontSize: '0.75rem',
                      fontWeight: 600,
                    }}
                  >
                    Installed
                  </span>
                )}

                <AppIcon icon={app.icon} name={app.name} size={64} style={{ marginBottom: '1rem' }} />
                <h3 style={{ fontSize: '1.2rem', fontWeight: 700, color: 'var(--text-primary)', marginBottom: '0.35rem' }}>
                  {app.name}
                </h3>

                {/* Security & Network Badges */}
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', justifyContent: 'center', marginBottom: '0.75rem' }}>
                  {hasWebProxy && (
                    <span
                      title="Bound exclusively to 127.0.0.1. Traffic routed via internal reverse proxy."
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '0.3rem',
                        fontSize: '0.7rem',
                        color: 'var(--success)',
                        background: 'rgba(52, 211, 153, 0.1)',
                        border: '1px solid rgba(52, 211, 153, 0.3)',
                        borderRadius: '6px',
                        padding: '2px 6px',
                        fontFamily: 'monospace',
                      }}
                    >
                      <FaShieldAlt style={{ fontSize: '0.65rem' }} /> Reverse Proxy (127.0.0.1)
                    </span>
                  )}
                  {hasExposedPorts &&
                    app.ports.exposed_network_ports.map((p) => (
                      <span
                        key={p.port}
                        title={p.reason}
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '0.3rem',
                          fontSize: '0.7rem',
                          color: 'var(--warning)',
                          background: 'rgba(251, 191, 36, 0.12)',
                          border: '1px solid rgba(251, 191, 36, 0.35)',
                          borderRadius: '6px',
                          padding: '2px 6px',
                          fontFamily: 'monospace',
                        }}
                      >
                        <FaNetworkWired style={{ fontSize: '0.65rem' }} /> {p.port}/{p.protocol}
                      </span>
                    ))}
                </div>

                <p style={{ fontSize: '0.9rem', color: 'var(--text-secondary)', marginBottom: '1.25rem', flexGrow: 1 }}>
                  {app.description}
                </p>

                {/* Action Buttons */}
                <div style={{ width: '100%', display: 'flex', gap: '0.5rem', flexDirection: 'column' }}>
                  {!isInstalled ? (
                    <button
                      onClick={() => openInstallModal(app)}
                      disabled={isBusy || !canOperate()}
                      className="btn primary"
                      title={!canOperate() ? 'Operator role required to install applications' : 'Configure & Install'}
                      style={{
                        width: '100%',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        gap: '0.5rem',
                        padding: '0.6rem 1rem',
                        opacity: !canOperate() ? 0.5 : 1,
                      }}
                    >
                      {isBusy ? (
                        <>
                          <FaSpinner className="animate-spin" />
                          <span>Installing...</span>
                        </>
                      ) : (
                        <>
                          <FaPlay style={{ fontSize: '0.8rem' }} />
                          <span>Deploy / Install</span>
                        </>
                      )}
                    </button>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', width: '100%' }}>
                      {status.access_url && (
                        <a
                          href={status.access_url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="btn primary"
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                            gap: '0.5rem',
                            padding: '0.55rem 0.75rem',
                            fontSize: '0.85rem',
                            textDecoration: 'none',
                          }}
                          title="Open application in a new tab"
                        >
                          <FaExternalLinkAlt style={{ fontSize: '0.75rem' }} />
                          <span>Open App</span>
                        </a>
                      )}
                      <div style={{ display: 'flex', gap: '0.5rem', width: '100%' }}>
                        <button
                          onClick={() => showCredentials(app.id, app.name)}
                          disabled={!isAdmin()}
                          className="btn secondary"
                          style={{
                            flex: 1,
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                            gap: '0.4rem',
                            padding: '0.55rem 0.75rem',
                            fontSize: '0.85rem',
                            opacity: !isAdmin() ? 0.5 : 1,
                          }}
                          title={!isAdmin() ? 'Admin role required to view credentials' : 'View generated login credentials'}
                        >
                          <FaKey />
                          <span>Credentials</span>
                        </button>
                        <button
                          onClick={() => uninstallApp(app.id, app.name)}
                          disabled={isBusy || !isAdmin()}
                          className="btn danger"
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                            gap: '0.4rem',
                            padding: '0.55rem 0.75rem',
                            fontSize: '0.85rem',
                            opacity: !isAdmin() ? 0.5 : 1,
                          }}
                          title={!isAdmin() ? 'Admin role required to uninstall application' : 'Uninstall and remove container'}
                        >
                          {isBusy ? <FaSpinner className="animate-spin" /> : <FaTrash />}
                          <span>Remove</span>
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Install & Network Consent Modal */}
      {installModalApp && (
        <dialog
          ref={installDialogRef}
          className="korgan-modal"
          aria-labelledby={installTitleId}
          onCancel={(e) => {
            e.preventDefault();
            setInstallModalApp(null);
          }}
          onClick={(e) => {
            if (e.target === installDialogRef.current) setInstallModalApp(null);
          }}
          style={{
            width: 'min(92vw, 560px)',
            maxHeight: '88vh',
            padding: '1.65rem',
            overflowY: 'auto',
          }}
        >
          {/* Modal Header */}
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: '1.25rem',
              borderBottom: '1px solid var(--glass-border)',
              paddingBottom: '0.75rem',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
              <AppIcon icon={installModalApp.icon} name={installModalApp.name} size={36} />
              <div>
                <h3 id={installTitleId} style={{ margin: 0, fontSize: '1.15rem', color: 'var(--text-primary)' }}>
                  Deploy {installModalApp.name}
                </h3>
                <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                  Container Deployment &amp; Network Routing
                </span>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setInstallModalApp(null)}
              aria-label="Close"
              style={{
                background: 'transparent',
                  border: 'none',
                  color: 'var(--text-secondary)',
                  cursor: 'pointer',
                  fontSize: '1.1rem',
                }}
              >
                <FaTimes />
              </button>
            </div>

            {/* Reverse Proxy Routing Configuration */}
            {isMailInstall && (
              <div style={{ marginBottom: '1.5rem' }}>
                <label htmlFor={mailDomainId} style={{ display: 'block', fontSize: '0.95rem', fontWeight: 600, color: 'var(--text-primary)', marginBottom: '0.5rem' }}>
                  Mail domain
                </label>
                <input
                  id={mailDomainId}
                  type="text"
                  placeholder="example.com"
                  value={mailDomain}
                  onChange={(e) => setMailDomain(e.target.value)}
                  style={{ width: '100%', background: '#020617', border: '1px solid rgba(255, 255, 255, 0.15)', borderRadius: '6px', color: '#fff', padding: '0.45rem 0.65rem', fontSize: '0.85rem', boxSizing: 'border-box' }}
                />
                <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
                  The domain your email addresses will use. After the install, WADM can set up its DNS records for you.
                </div>
              </div>
            )}

            {installModalApp.ports.internal_web_port && !isMailInstall && (
              <div style={{ marginBottom: '1.5rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.5rem' }}>
                  <FaShieldAlt style={{ color: 'var(--success)' }} />
                  <span style={{ fontSize: '0.95rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                    Reverse Proxy Access Mode
                  </span>
                </div>
                <div
                  style={{
                    background: 'rgba(52, 211, 153, 0.08)',
                    border: '1px solid rgba(52, 211, 153, 0.25)',
                    borderRadius: '8px',
                    padding: '0.75rem',
                    fontSize: '0.8rem',
                    color: '#a7f3d0',
                    marginBottom: '0.75rem',
                  }}
                >
                  <strong>Zero External Port Exposure:</strong> This container will bind exclusively to{' '}
                  <code>127.0.0.1</code> on an isolated internal port and routes through WADM&apos;s TLS termination.
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                  <label
                    style={{
                      display: 'flex',
                      alignItems: 'flex-start',
                      gap: '0.75rem',
                      padding: '0.75rem',
                      background: accessMode === 'path' ? 'rgba(56, 189, 248, 0.1)' : 'rgba(255, 255, 255, 0.02)',
                      border: `1px solid ${accessMode === 'path' ? 'var(--accent-color)' : 'rgba(255, 255, 255, 0.08)'}`,
                      borderRadius: '8px',
                      cursor: 'pointer',
                    }}
                  >
                    <input
                      type="radio"
                      name="accessMode"
                      value="path"
                      checked={accessMode === 'path'}
                      onChange={() => setAccessMode('path')}
                      style={{ marginTop: '3px' }}
                    />
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontWeight: 600, fontSize: '0.88rem', color: '#f8fafc' }}>
                        <FaFolder style={{ color: 'var(--accent-color)' }} />
                        <span>Subpath Access (<code>/apps/{installModalApp.id}</code>)</span>
                      </div>
                      <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginTop: '2px' }}>
                        Accessible immediately through WADM on the current domain without any DNS configuration.
                      </div>
                    </div>
                  </label>

                  <label
                    style={{
                      display: 'flex',
                      alignItems: 'flex-start',
                      gap: '0.75rem',
                      padding: '0.75rem',
                      background: accessMode === 'subdomain' ? 'rgba(56, 189, 248, 0.1)' : 'rgba(255, 255, 255, 0.02)',
                      border: `1px solid ${accessMode === 'subdomain' ? 'var(--accent-color)' : 'rgba(255, 255, 255, 0.08)'}`,
                      borderRadius: '8px',
                      cursor: 'pointer',
                    }}
                  >
                    <input
                      type="radio"
                      name="accessMode"
                      value="subdomain"
                      checked={accessMode === 'subdomain'}
                      onChange={() => setAccessMode('subdomain')}
                      style={{ marginTop: '3px' }}
                    />
                    <div style={{ width: '100%' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontWeight: 600, fontSize: '0.88rem', color: '#f8fafc' }}>
                        <FaGlobe style={{ color: 'var(--accent-color)' }} />
                        <span>Dedicated Subdomain</span>
                      </div>
                      <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginTop: '2px', marginBottom: accessMode === 'subdomain' ? '0.5rem' : 0 }}>
                        Requires pointing a DNS A/CNAME record to this server&apos;s public IP.
                      </div>
                      {accessMode === 'subdomain' && (
                        <input
                          type="text"
                          placeholder="e.g. cloud.yourdomain.com"
                          value={customDomain}
                          onChange={(e) => setCustomDomain(e.target.value)}
                          style={{
                            width: '100%',
                            background: '#020617',
                            border: '1px solid rgba(255, 255, 255, 0.15)',
                            borderRadius: '6px',
                            color: '#fff',
                            padding: '0.45rem 0.65rem',
                            fontSize: '0.85rem',
                            boxSizing: 'border-box',
                          }}
                        />
                      )}
                    </div>
                  </label>
                </div>
              </div>
            )}

            {/* Strict Port Authorization & Firewall Consent */}
            {installModalApp.ports.exposed_network_ports.length > 0 && (
              <div
                style={{
                  background: 'rgba(239, 68, 68, 0.08)',
                  border: '1px solid rgba(239, 68, 68, 0.3)',
                  borderRadius: '10px',
                  padding: '1rem',
                  marginBottom: '1.5rem',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: 'var(--danger)', marginBottom: '0.5rem' }}>
                  <FaExclamationTriangle style={{ fontSize: '1rem' }} />
                  <strong style={{ fontSize: '0.9rem' }}>External Port Authorization Required</strong>
                </div>
                <p style={{ fontSize: '0.8rem', color: '#fca5a5', margin: '0 0 0.75rem 0', lineHeight: 1.4 }}>
                  This application requires opening external network port(s) in your system firewall (UFW) to accept non-HTTP incoming traffic:
                </p>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem', marginBottom: '0.85rem' }}>
                  {installModalApp.ports.exposed_network_ports.map((p) => (
                    <div
                      key={p.port}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        background: 'rgba(0, 0, 0, 0.3)',
                        borderRadius: '6px',
                        padding: '0.4rem 0.65rem',
                        fontSize: '0.8rem',
                      }}
                    >
                      <span style={{ fontFamily: 'monospace', fontWeight: 600, color: '#f8fafc' }}>
                        Port {p.port}/{p.protocol}
                      </span>
                      <span style={{ color: 'var(--text-secondary)', fontSize: '0.75rem' }}>
                        {p.reason}
                      </span>
                    </div>
                  ))}
                </div>

                <label
                  style={{
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: '0.5rem',
                    cursor: 'pointer',
                    fontSize: '0.82rem',
                    color: '#f8fafc',
                    fontWeight: 500,
                  }}
                >
                  <input
                    type="checkbox"
                    checked={allowExposedPorts}
                    onChange={(e) => setAllowExposedPorts(e.target.checked)}
                    style={{ marginTop: '2px' }}
                  />
                  <span>
                    I explicitly authorize opening these port(s) in the host firewall (UFW) and creating audited security rules.
                  </span>
                </label>
              </div>
            )}

            {/* Modal Actions */}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem', borderTop: '1px solid rgba(255,255,255,0.08)', paddingTop: '1rem' }}>
              <button
                onClick={() => setInstallModalApp(null)}
                className="btn secondary"
                style={{ padding: '0.5rem 1rem' }}
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmInstall}
                disabled={
                  (installModalApp.ports.exposed_network_ports.length > 0 && !allowExposedPorts) ||
                  mailDomainInvalid ||
                  (!isMailInstall && accessMode === 'subdomain' && !customDomain.trim())
                }
                className="btn-primary"
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.5rem',
                  padding: '0.5rem 1.25rem',
                  opacity:
                    (installModalApp.ports.exposed_network_ports.length > 0 && !allowExposedPorts) ||
                    mailDomainInvalid ||
                    (!isMailInstall && accessMode === 'subdomain' && !customDomain.trim())
                      ? 0.5
                      : 1,
                }}
              >
                <FaPlay style={{ fontSize: '0.75rem' }} />
                <span>Confirm &amp; Deploy</span>
              </button>
            </div>
        </dialog>
      )}

      {offerDns && (
        <DnsSetupOffer appId={offerDns.appId} domain={offerDns.domain} onClose={() => setOfferDns(null)} />
      )}

      {/* Credentials Modal */}
      {activeCreds && (
        <dialog
          ref={credsDialogRef}
          className="korgan-modal"
          aria-labelledby={credsTitleId}
          onCancel={(e) => {
            e.preventDefault();
            setActiveCreds(null);
          }}
          onClick={(e) => {
            if (e.target === credsDialogRef.current) setActiveCreds(null);
          }}
          style={{
            width: 'min(92vw, 520px)',
            maxHeight: '88vh',
            padding: '1.5rem',
            overflowY: 'auto',
          }}
        >
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: '1rem',
              borderBottom: '1px solid var(--glass-border)',
              paddingBottom: '0.75rem',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <FaKey style={{ color: 'var(--accent-color)' }} />
              <h3 id={credsTitleId} style={{ margin: 0, fontSize: '1.1rem', color: 'var(--text-primary)' }}>
                {activeCreds.appName} - Credentials &amp; Routing
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setActiveCreds(null)}
              aria-label="Close"
              style={{
                background: 'transparent',
                border: 'none',
                color: 'var(--text-secondary)',
                cursor: 'pointer',
                fontSize: '1.1rem',
              }}
            >
              <FaTimes />
            </button>
          </div>

          {activeCreds.accessUrl && (
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                background: 'rgba(122, 162, 196, 0.1)',
                border: '1px solid rgba(122, 162, 196, 0.28)',
                borderRadius: '8px',
                padding: '0.65rem 0.85rem',
                marginBottom: '1rem',
                fontSize: '0.85rem',
              }}
            >
              <div>
                <span style={{ color: 'var(--text-secondary)', fontSize: '0.75rem', display: 'block' }}>
                  Reverse Proxy URL
                </span>
                <a
                  href={activeCreds.accessUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  style={{ color: 'var(--accent-color)', fontWeight: 600, textDecoration: 'none' }}
                >
                  {activeCreds.accessUrl}
                </a>
              </div>
              {activeCreds.internalPort && (
                <span
                  style={{
                    fontSize: '0.75rem',
                    fontFamily: 'monospace',
                    color: 'var(--text-secondary)',
                  }}
                >
                  127.0.0.1:{activeCreds.internalPort}
                </span>
              )}
            </div>
          )}

          <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '1rem' }}>
            Secure credentials generated by WADM during initial setup. Keep these safe:
          </p>

          <pre
            style={{
              background: 'var(--bg-dark)',
              border: '1px solid var(--glass-border)',
              borderRadius: '8px',
              padding: '1rem',
              color: 'var(--accent-color)',
              fontFamily: 'monospace',
              fontSize: '0.88rem',
              overflowX: 'auto',
              whiteSpace: 'pre-wrap',
              marginBottom: '1.25rem',
            }}
          >
            {activeCreds.credentials}
          </pre>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.75rem' }}>
            <button
              type="button"
              onClick={copyToClipboard}
              className="btn-primary"
              style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', padding: '0.5rem 1rem' }}
            >
              {copied ? <FaCheck /> : <FaCopy />}
              <span>{copied ? 'Copied!' : 'Copy to Clipboard'}</span>
            </button>
            <button
              type="button"
              autoFocus
              onClick={() => setActiveCreds(null)}
              className="btn-secondary"
              style={{ padding: '0.5rem 1rem' }}
            >
              Close
            </button>
          </div>
        </dialog>
      )}
    </div>
  );
};
