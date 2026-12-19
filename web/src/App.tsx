import { Component, useState, useEffect, lazy, Suspense, useCallback, type ReactNode } from 'react';
import SystemInfo from './components/SystemInfo';
import Login from './components/Login';
import Setup from './components/Setup';
import Dashboard from './components/Dashboard';
import SystemUsage from './components/SystemUsage';
import { PluginContainer } from './components/PluginContainer';
import { isValidPluginId } from './utils/pluginId';
import type { PluginRuntimeInfo } from './types';
import { DependencyModal } from './components/DependencyModal';
import { DependencyWarning } from './components/DependencyWarning';
import { RootWarningModal } from './components/RootWarningModal';
import { ModalProvider } from './context/ModalContext';
import { JobProvider } from './context/JobContext';
import { JobProgressModal } from './components/JobProgressModal';
import { ToastProvider, useToast } from './context/ToastContext';
import { AuthProvider, useAuth } from './context/AuthContext';
import { KorganAuthProvider, useKorganAuth } from './context/KorganAuthContext';
import StepUpModal from './components/korgan/StepUpModal';
import { DependencyProvider } from './context/DependencyContext';
import { StatsProvider, useStats } from './context/StatsContext';
import { SystemProvider, useSystem } from './context/SystemContext';
import { TerminalProvider } from './context/TerminalContext';
import { ServerStatusProvider } from './context/ServerStatusContext';
import { ServerStatusOverlay } from './components/ServerStatusOverlay';
import { ClusterProvider } from './context/ClusterContext';
import { LayoutProvider, useLayout } from './context/LayoutContext';
import { SidebarNav } from './components/SidebarNav';
import { DEFAULT_NAV_GROUPS, PINNED_GROUP_ID } from './utils/layout';
import { HeaderNodeSwitcher } from './components/HeaderNodeSwitcher';
import { checkAndSyncServerCache } from './utils/cacheSync';

class ModuleErrorBoundary extends Component<
  { resetKey: string; children: ReactNode },
  { hasError: boolean; message: string }
> {
  constructor(props: { resetKey: string; children: ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    return { hasError: true, message };
  }

  componentDidUpdate(prevProps: { resetKey: string }) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.hasError) {
      this.setState({ hasError: false, message: '' });
    }
  }

  componentDidCatch(error: unknown) {
    const msg = error instanceof Error ? error.message : String(error);
    const isChunkError =
      /Loading chunk|ChunkLoadError|Failed to fetch dynamically imported module|Importing a module script failed/i.test(msg);
    if (isChunkError && !sessionStorage.getItem('wadm_chunk_reloaded')) {
      sessionStorage.setItem('wadm_chunk_reloaded', '1');
      window.location.reload();
    }
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="glass-panel" style={{ padding: '2.5rem', textAlign: 'center', maxWidth: '520px', margin: '2rem auto' }}>
          <h3 style={{ marginTop: 0, color: 'var(--warning)' }}>Module failed to load</h3>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.9rem' }}>
            {this.state.message || 'An unexpected error occurred while rendering this view.'}
          </p>
          <button
            type="button"
            className="btn-primary"
            onClick={() => window.location.reload()}
          >
            Reload Page
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

// Code-split heavy administrative & IAM tab panels to optimize initial bundle size & TTI
const Packages = lazy(() => import('./components/Packages'));
const Services = lazy(() => import('./components/Services'));
const Docker = lazy(() => import('./components/Docker'));
const Database = lazy(() => import('./components/Database'));
const SystemManagement = lazy(() => import('./components/SystemManagement'));
const Firewall = lazy(() => import('./components/Firewall'));
const Settings = lazy(() => import('./components/Settings'));
const Terminal = lazy(() => import('./components/Terminal'));
const Logs = lazy(() => import('./components/Logs'));
const AuditLogs = lazy(() => import('./components/AuditLogs'));
const UserManagement = lazy(() => import('./components/UserManagement'));
const SSLManagement = lazy(() => import('./components/SSLManagement'));
const DnsManagement = lazy(() => import('./components/DnsManagement'));
const Sites = lazy(() => import('./components/Sites').then(m => ({ default: m.Sites })));
const ReverseProxy = lazy(() => import('./components/ReverseProxy'));
const AppStore = lazy(() => import('./components/AppStore').then(m => ({ default: m.AppStore })));
const FileExplorer = lazy(() => import('./components/FileExplorer').then(m => ({ default: m.FileExplorer })));
const GpuMonitor = lazy(() => import('./components/GpuMonitor'));
const ClusterOverview = lazy(() => import('./components/ClusterOverview').then(m => ({ default: m.ClusterOverview })));
const HealthCheck = lazy(() => import('./components/HealthCheck'));
const PluginsManagement = lazy(() => import('./components/PluginsManagement').then(m => ({ default: m.PluginsManagement })));
const AccountSecurity = lazy(() => import('./components/korgan/AccountSecurity'));
const VerifyEmailView = lazy(() => import('./components/korgan/VerifyEmailView'));
const ResetPasswordView = lazy(() => import('./components/korgan/ResetPasswordView'));
const OAuthCallbackView = lazy(() => import('./components/korgan/OAuthCallbackView'));

import {
  FaTachometerAlt, FaChartPie, FaInfoCircle, FaBoxOpen,
  FaCogs, FaShieldAlt, FaDocker, FaDatabase, FaTerminal,
  FaCog, FaSignOutAlt, FaBars, FaTimes, FaExclamationTriangle,
  FaListUl, FaLayerGroup, FaStore, FaGlobe, FaFolderOpen, FaPuzzlePiece, FaPlug,
  FaHistory, FaUsers, FaLock, FaNetworkWired, FaMicrochip,
  FaUserShield, FaCloud, FaPen, FaCheck, FaUndo, FaExchangeAlt, FaHeartbeat
} from 'react-icons/fa';

function getTabFromHash(): string {
  const raw = window.location.hash.replace(/^#\/?/, '').trim();
  return raw || 'dashboard';
}

function isOAuthCallbackPath(pathname: string): boolean {
  return (
    pathname === '/oauth/callback' ||
    pathname.startsWith('/oauth/callback/') ||
    /^\/auth\/oauth\/[^/]+\/callback$/.test(pathname)
  );
}

function MainContent() {
  const { isAuthenticated: wadmAuthenticated, isLoading, setupRequired, logout: wadmLogout, user: authUser, role, isAdmin, canOperate } = useAuth();
  const {
    isAuthenticated: korganAuthenticated,
    isLoading: korganLoading,
    user: korganUser,
    pendingDeletion,
    logout: korganLogout,
    clearError,
  } = useKorganAuth();
  const { stats } = useStats();
  const { systemInfo } = useSystem();
  const [activeTab, setActiveTab] = useState<string>(() => getTabFromHash());
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [plugins, setPlugins] = useState<PluginRuntimeInfo[]>([]);
  const [filesPath, setFilesPath] = useState<string | undefined>(undefined);
  const [routePath, setRoutePath] = useState<string>(() => window.location.pathname);
  const { addToast } = useToast();
  const {
    editMode, setEditMode, navGroups, moveNavItem, togglePinNavItem, toggleHideNavItem, resetLayout,
  } = useLayout();

  const selectTab = useCallback((tab: string) => {
    setActiveTab(tab);
    const targetHash = `#/${tab}`;
    if (window.location.hash !== targetHash) {
      window.location.hash = targetHash;
    }
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setRoutePath(window.location.pathname);
    };
    const onHashChange = () => {
      setActiveTab(getTabFromHash());
    };
    window.addEventListener('popstate', onPopState);
    window.addEventListener('hashchange', onHashChange);
    return () => {
      window.removeEventListener('popstate', onPopState);
      window.removeEventListener('hashchange', onHashChange);
    };
  }, []);

  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMobileMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  const navigate = useCallback((to: string) => {
    window.history.pushState({}, '', to);
    setRoutePath(window.location.pathname);
  }, []);

  const navigateHome = useCallback(() => {
    clearError();
    navigate('/');
  }, [clearError, navigate]);

  useEffect(() => {
    if (!wadmAuthenticated) return;
    const fetchPlugins = () => {
      fetch('/api/plugins')
        .then(res => res.json())
        .then(data => {
          if (Array.isArray(data)) {
            setPlugins(data);
          }
        })
        .catch(() => {});
    };
    fetchPlugins();
    // Plugin list rarely changes: poll slowly and never while the tab is hidden.
    const interval = setInterval(() => {
      if (!document.hidden) fetchPlugins();
    }, 30000);
    return () => clearInterval(interval);
  }, [wadmAuthenticated]);

  const effectiveTab = !korganAuthenticated && activeTab === 'account-security' ? 'dashboard' : activeTab;

  const handleLogout = useCallback(async () => {
    if (korganAuthenticated) {
      await korganLogout();
    } else {
      clearError();
    }
    if (wadmAuthenticated) {
      await wadmLogout();
    }
  }, [clearError, korganAuthenticated, korganLogout, wadmAuthenticated, wadmLogout]);

  const routeFallback = (
    <div style={{
      display: 'flex',
      justifyContent: 'center',
      alignItems: 'center',
      height: '100vh',
      width: '100%',
      background: 'var(--bg-dark, #0f172a)',
      color: 'var(--text-secondary, #94a3b8)',
    }}>
      <div className="spinner" />
    </div>
  );

  // Public URL routes MUST intercept before setupRequired / auth gates
  if (routePath === '/verify-email') {
    return (
      <Suspense fallback={routeFallback}>
        <VerifyEmailView onNavigateLogin={navigateHome} />
      </Suspense>
    );
  }

  if (routePath === '/reset-password') {
    return (
      <Suspense fallback={routeFallback}>
        <ResetPasswordView onNavigateLogin={navigateHome} />
      </Suspense>
    );
  }

  if (isOAuthCallbackPath(routePath)) {
    return (
      <Suspense fallback={routeFallback}>
        <OAuthCallbackView onSuccess={navigateHome} onNavigateLogin={navigateHome} />
      </Suspense>
    );
  }

  const renderContent = () => {
    return (
      <div style={{ position: 'relative', height: '100%' }}>
        <div style={{ 
          display: effectiveTab === 'terminal' ? 'block' : 'none',
          position: effectiveTab === 'terminal' ? 'relative' : 'absolute',
          visibility: effectiveTab === 'terminal' ? 'visible' : 'hidden',
          top: 0, left: 0, right: 0, bottom: 0,
          zIndex: effectiveTab === 'terminal' ? 1 : -1,
          pointerEvents: effectiveTab === 'terminal' ? 'auto' : 'none'
        }}>
          <Terminal visible={effectiveTab === 'terminal'} />
        </div>

        <div style={{ display: effectiveTab === 'terminal' ? 'none' : 'block' }}>
          {(() => {
            if (effectiveTab === 'plugins') {
              return <PluginsManagement onSelectPlugin={(id) => selectTab(`plugin-${id}`)} />;
            }
            if (effectiveTab.startsWith('plugin-')) {
              const pluginId = effectiveTab.replace('plugin-', '');
              if (!isValidPluginId(pluginId)) {
                return <PluginsManagement onSelectPlugin={(id) => selectTab(`plugin-${id}`)} />;
              }
              return <PluginContainer pluginId={pluginId} onBack={() => selectTab('plugins')} />;
            }
            switch (effectiveTab) {
              case 'account-security': return <AccountSecurity />;
              case 'iam-overview':
              case 'korgan-users':
                return isAdmin() ? <UserManagement /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Admin access required</div>;
              case 'cluster': return <ClusterOverview onSelectNodeAndNavigate={() => selectTab('dashboard')} />;
              case 'health-check': return <HealthCheck onNavigate={selectTab} />;
              case 'management': return <SystemManagement />;
              case 'info': return <SystemInfo />;
              case 'usage': return <SystemUsage />;
              case 'gpu': return <GpuMonitor />;
              case 'packages': return <Packages />;
              case 'services': return <Services />;
              case 'firewall': return <Firewall />;
              case 'docker': return <Docker />;
              case 'database': return (canOperate() || isAdmin()) ? <Database /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Operator access required</div>;
              case 'logs': return (canOperate() || isAdmin()) ? <Logs /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Operator access required</div>;
              case 'audit': return (canOperate() || isAdmin()) ? <AuditLogs /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Operator access required</div>;
              case 'users': return isAdmin() ? <UserManagement /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Admin access required</div>;
              case 'dns': return isAdmin() ? <DnsManagement /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Admin access required</div>;
              case 'ssl': return isAdmin() ? <SSLManagement /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Admin access required</div>;
              case 'settings': return <Settings />;
              case 'appstore': return <AppStore />;
              case 'sites': return (
                <Sites
                  onNavigate={selectTab}
                  onOpenFiles={(path) => { setFilesPath(path); selectTab('files'); }}
                />
              );
              case 'proxy': return (canOperate() || isAdmin()) ? <ReverseProxy /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Operator access required</div>;
              case 'files': return (canOperate() || isAdmin()) ? <FileExplorer key={filesPath ?? '/'} initialPath={filesPath} /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Operator access required</div>;
              default: return <Dashboard stats={stats} onNavigate={selectTab} />;
            }
          })()}
        </div>
      </div>
    );
  };

  if (isLoading || korganLoading) {
    return (
      <div style={{
        display: 'flex',
        justifyContent: 'center',
        alignItems: 'center',
        height: '100vh',
        width: '100%',
        background: 'var(--bg-dark, #0f172a)',
        color: 'var(--text-secondary, #94a3b8)',
        fontFamily: 'monospace',
      }}>
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '1rem' }}>
          <div className="spinner" style={{
            width: '36px',
            height: '36px',
            borderWidth: '3px',
            borderTopColor: 'var(--accent-color)'
          }} />
          <span style={{ fontSize: '0.9rem', letterSpacing: '0.05em' }}>Loading WADM session...</span>
        </div>
      </div>
    );
  }

  if (setupRequired && !korganAuthenticated) {
    return <Setup />;
  }

  if (!wadmAuthenticated && !korganAuthenticated) {
    return <Login />;
  }

  // Streamlined Korgan Self-Service Shell when only Korgan user is authenticated
  if (!wadmAuthenticated && korganAuthenticated) {
    const accountStatus = pendingDeletion?.status || korganUser?.status || 'active';
    return (
      <div style={{ display: 'flex', minHeight: '100vh', width: '100%', position: 'relative' }}>
        <div
          className={`mobile-overlay ${mobileMenuOpen ? 'open' : ''}`}
          onClick={() => setMobileMenuOpen(false)}
        />
        <aside className={`sidebar ${mobileMenuOpen ? 'open' : ''}`}>
          <div style={{
            display: 'flex', justifyContent: 'space-between', alignItems: 'center',
            paddingBottom: '1.5rem', borderBottom: '1px solid var(--glass-border)', marginBottom: '1rem'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.8rem' }}>
              <div style={{
                width: '32px', height: '32px',
                borderRadius: '6px', display: 'flex', alignItems: 'center', justifyContent: 'center',
                overflow: 'hidden', border: '1px solid var(--glass-border)',
                padding: '3px', background: 'var(--surface-2)'
              }}>
                <img src="/logo.png" alt="WADM" style={{ width: '100%', height: '100%', objectFit: 'contain' }} />
              </div>
              <h1 style={{ fontSize: '1.25rem', fontWeight: 700, letterSpacing: '-0.02em', color: 'var(--text-primary)' }}>Korgan IAM</h1>
            </div>
            <button type="button" className="mobile-menu-btn" onClick={() => setMobileMenuOpen(false)} aria-label="Close navigation" style={{ fontSize: '1.2rem' }}>
              <FaTimes />
            </button>
          </div>

          <nav style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '0.2rem', overflowY: 'auto' }} className="custom-scroll">
            <div style={{ fontSize: '0.68rem', color: 'var(--text-secondary)', fontWeight: 700, padding: '0.35rem 0.75rem', marginTop: '0.35rem', letterSpacing: '0.05em' }}>ACCOUNT</div>
            <button
              type="button"
              className="nav-link active"
              onClick={() => {
                selectTab('account-security');
                setMobileMenuOpen(false);
              }}
              style={{ width: '100%', textAlign: 'left' }}
            >
              <FaUserShield style={{ fontSize: '1.1rem', minWidth: '20px' }} />
              <span style={{ fontSize: '0.9rem' }}>Account &amp; Security</span>
            </button>
          </nav>

          <div style={{ padding: '1rem', borderTop: '1px solid var(--glass-border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div style={{ display: 'flex', flexDirection: 'column' }}>
              <span style={{ color: 'var(--text-primary)', fontSize: '0.85rem', fontWeight: 600 }}>Korgan IAM</span>
              <span style={{ color: 'var(--text-secondary)', fontSize: '0.75rem' }}>Self-Service</span>
            </div>
            <button
              type="button"
              className="btn-text danger"
              onClick={handleLogout}
              aria-label="Sign Out"
              title="Sign Out"
              style={{ fontSize: '0.85rem', padding: '0.5rem 0.75rem', display: 'flex', gap: '0.45rem', alignItems: 'center' }}
            >
              <FaSignOutAlt />
              <span>Sign Out</span>
            </button>
          </div>
        </aside>

        <main className="main-content">
          <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem', flexWrap: 'wrap', gap: '1rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
              <button type="button" className="mobile-menu-btn" onClick={() => setMobileMenuOpen(true)} aria-label="Open navigation" aria-expanded={mobileMenuOpen}>
                <FaBars />
              </button>
              <h2 style={{ fontSize: '1.75rem', fontWeight: 700, margin: 0 }}>Account &amp; Security</h2>
            </div>
            <div className="glass-panel" style={{ padding: '0.45rem 0.85rem', fontSize: '0.85rem', display: 'flex', alignItems: 'center', gap: '0.6rem', borderRadius: '10px' }}>
              <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                {korganUser?.username || korganUser?.email || 'Account'}
              </span>
              <span className={`badge ${accountStatus === 'active' ? 'success' : 'warning'}`}>
                {accountStatus}
              </span>
            </div>
          </header>

          <div style={{ flex: 1, minHeight: 0, minWidth: 0, width: '100%' }}>
            <Suspense fallback={<div className="glass-panel" style={{ padding: '3rem', textAlign: 'center', color: 'var(--text-secondary)' }}><div className="spinner" /></div>}>
              <AccountSecurity />
            </Suspense>
          </div>
        </main>
      </div>
    );
  }

  const canManage = systemInfo?.is_root || systemInfo?.has_sudo;

  interface NavItem {
    id: string;
    label: string;
    icon: React.ComponentType<{ style?: React.CSSProperties }>;
    privileged?: boolean;
    adminOnly?: boolean;
    operatorOnly?: boolean;
  }

  const renderNavItem = (item: NavItem) => {
    const isPrivilegedDisabled = item.privileged && !canManage && !isAdmin();
    const isAdminDisabled = item.adminOnly && !isAdmin();
    const isOperatorDisabled = item.operatorOnly && !canOperate() && !isAdmin();
    const isDisabled = isPrivilegedDisabled || isAdminDisabled || isOperatorDisabled;

    const disabledReason = isAdminDisabled
      ? "Admin role required"
      : isOperatorDisabled
      ? "Operator role required"
      : isPrivilegedDisabled
      ? "Root or Sudo privileges required"
      : "";

    return (
      <button
        type="button"
        key={item.id}
        className={`nav-link ${effectiveTab === item.id ? 'active' : ''} ${isDisabled ? 'disabled' : ''}`}
        onClick={() => { 
          if (isDisabled) {
            addToast(`This section requires ${disabledReason}`, "warning");
            return;
          }
          selectTab(item.id); 
          setMobileMenuOpen(false); 
        }}
        style={{ 
          opacity: isDisabled ? 0.45 : 1,
          cursor: isDisabled ? 'not-allowed' : 'pointer',
          width: '100%',
          textAlign: 'left',
          background: effectiveTab === item.id ? undefined : 'transparent'
        }}
        title={disabledReason}
      >
        <item.icon style={{ fontSize: '1rem', minWidth: '18px' }} />
        <span style={{ fontSize: '0.86rem' }}>{item.label}</span>
        {isAdminDisabled ? (
          <FaLock style={{ marginLeft: 'auto', fontSize: '0.75rem', color: 'var(--text-secondary)' }} />
        ) : isPrivilegedDisabled ? (
          <FaExclamationTriangle style={{ marginLeft: 'auto', fontSize: '0.8rem', color: 'var(--warning)' }} />
        ) : null}
      </button>
    );
  };

  const NAV_ITEMS: NavItem[] = [
    { id: 'dashboard', label: 'Dashboard', icon: FaTachometerAlt },
    { id: 'health-check', label: 'Health Check', icon: FaHeartbeat },
    { id: 'cluster', label: 'Cluster / Nodes', icon: FaNetworkWired, privileged: true },
    { id: 'usage', label: 'System Usage', icon: FaChartPie },
    ...(stats?.gpus && stats.gpus.length > 0 ? [{ id: 'gpu', label: 'GPU Monitor', icon: FaMicrochip }] : []),
    { id: 'info', label: 'System Info', icon: FaInfoCircle },
    { id: 'management', label: 'System', icon: FaCogs },
    { id: 'packages', label: 'Packages', icon: FaBoxOpen, privileged: true },
    { id: 'services', label: 'Services', icon: FaLayerGroup, privileged: true },
    { id: 'firewall', label: 'Firewall', icon: FaShieldAlt, privileged: true },
    { id: 'docker', label: 'Docker', icon: FaDocker, privileged: true },
    { id: 'database', label: 'Database', icon: FaDatabase, privileged: true, operatorOnly: true },
    { id: 'sites', label: 'Sites / Web', icon: FaGlobe },
    { id: 'proxy', label: 'Reverse Proxy', icon: FaExchangeAlt, operatorOnly: true },
    { id: 'appstore', label: 'App Store', icon: FaStore },
    { id: 'files', label: 'File Explorer', icon: FaFolderOpen, operatorOnly: true },
    { id: 'terminal', label: 'Terminal', icon: FaTerminal, adminOnly: true },
    { id: 'logs', label: 'Logs', icon: FaListUl, operatorOnly: true },
    { id: 'audit', label: 'Audit Logs', icon: FaHistory, operatorOnly: true },
    { id: 'users', label: 'Users', icon: FaUsers, adminOnly: true },
    { id: 'dns', label: 'DNS', icon: FaCloud, adminOnly: true },
    { id: 'ssl', label: 'SSL / TLS', icon: FaLock, adminOnly: true },
    { id: 'plugins', label: 'Plugins', icon: FaPuzzlePiece, privileged: true },
    { id: 'settings', label: 'Settings', icon: FaCog },
    ...(korganAuthenticated ? [{ id: 'account-security', label: 'Account & Security', icon: FaUserShield }] : []),
  ];

  const getHeaderTitle = () => {
    if (effectiveTab.startsWith('plugin-')) {
      const pId = effectiveTab.replace('plugin-', '');
      const p = plugins.find(x => x.manifest.id === pId);
      return p ? (p.manifest.ui.title || p.manifest.name) : 'Plugin';
    }
    const item = NAV_ITEMS.find(i => i.id === effectiveTab);
    if (item) return item.label;
    return effectiveTab.charAt(0).toUpperCase() + effectiveTab.slice(1);
  };

  const navById = new Map(NAV_ITEMS.map((i) => [i.id, i]));
  const extensionPluginTabs = plugins.filter((p) => p.state === 'running');
  const visibleNavGroups = navGroups
    .map((g) => ({
      ...g,
      items: g.items.filter((i) => navById.has(i.id) && (editMode || !i.hidden)),
    }))
    .filter((g) => {
      if (g.items.length > 0) return true;
      if (g.id === 'extensions') return extensionPluginTabs.length > 0;
      if (g.id === PINNED_GROUP_ID) return false;
      // In Edit Mode keep drop targets for groups that normally have visible entries.
      const def = DEFAULT_NAV_GROUPS.find((d) => d.id === g.id);
      return editMode && !!def && def.items.some((id) => navById.has(id));
    });

  const runningPluginTabs = extensionPluginTabs.map(p => (
    <button
      type="button"
      key={`plugin-${p.manifest.id}`}
      className={`nav-link ${effectiveTab === `plugin-${p.manifest.id}` ? 'active' : ''}`}
      onClick={() => { selectTab(`plugin-${p.manifest.id}`); setMobileMenuOpen(false); }}
      style={{
        width: '100%',
        textAlign: 'left',
        background: effectiveTab === `plugin-${p.manifest.id}` ? undefined : 'transparent'
      }}
      title={`Running plugin: ${p.manifest.name}`}
    >
      <FaPlug style={{ fontSize: '1rem', minWidth: '18px', color: 'var(--accent-color)' }} />
      <span style={{ fontSize: '0.86rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
        {p.manifest.ui.title || p.manifest.name}
      </span>
      <span style={{ marginLeft: 'auto', width: '7px', height: '7px', borderRadius: '50%', background: 'var(--success)' }} />
    </button>
  ));

  return (
    <div style={{ display: 'flex', minHeight: '100vh', width: '100%', position: 'relative' }}>
      <DependencyModal />
      <DependencyWarning />
      {systemInfo && <RootWarningModal isRoot={systemInfo.is_root} hasSudo={systemInfo.has_sudo} />}
      <JobProgressModal />
      <div
        className={`mobile-overlay ${mobileMenuOpen ? 'open' : ''}`}
        onClick={() => setMobileMenuOpen(false)}
      />

      <aside className={`sidebar ${mobileMenuOpen ? 'open' : ''}`}>
        <div style={{
          display: 'flex', justifyContent: 'space-between', alignItems: 'center',
          paddingBottom: '0.9rem', borderBottom: '1px solid var(--glass-border)', marginBottom: '0.25rem'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
            <div style={{
              width: '32px', height: '32px',
              borderRadius: '6px', display: 'flex', alignItems: 'center', justifyContent: 'center',
              overflow: 'hidden', border: '1px solid var(--glass-border)',
              padding: '3px', background: 'var(--surface-2)'
            }}>
              <img src="/logo.png" alt="WADM" style={{ width: '100%', height: '100%', objectFit: 'contain' }} />
            </div>
            <h1 style={{ fontSize: '1.3rem', fontWeight: 700, letterSpacing: '-0.02em', color: 'var(--text-primary)' }}>WADM</h1>
          </div>
          <button type="button" className="mobile-menu-btn" onClick={() => setMobileMenuOpen(false)} aria-label="Close navigation" style={{ fontSize: '1.2rem' }}>
            <FaTimes />
          </button>
        </div>

        <nav style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '0.15rem', overflowY: 'auto' }} className="custom-scroll" aria-label="Main navigation">
          <SidebarNav
            layoutGroups={navGroups}
            visibleGroups={visibleNavGroups}
            editMode={editMode}
            labelOf={(id) => navById.get(id)?.label ?? id}
            renderItem={(id) => {
              const item = navById.get(id);
              return item ? renderNavItem(item) : null;
            }}
            renderGroupFooter={(groupId) => groupId === 'extensions' ? runningPluginTabs : null}
            onMove={(drop) => moveNavItem(drop.id, drop.toGroupId, drop.toIndex)}
            onTogglePin={togglePinNavItem}
            onToggleHide={toggleHideNavItem}
          />
        </nav>

        <div style={{ padding: '0.75rem 0.25rem 0.25rem', borderTop: '1px solid var(--glass-border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            <span style={{ color: 'var(--text-primary)', fontSize: '0.82rem', fontWeight: 600 }}>v0.99.0</span>
            <span style={{ color: 'var(--text-secondary)', fontSize: '0.72rem' }}>Stable Build</span>
          </div>
          <button
            type="button"
            className="btn-text danger"
            onClick={handleLogout}
            aria-label="Sign Out"
            title="Sign Out"
            style={{ fontSize: '0.82rem', padding: '0.45rem 0.65rem', display: 'flex', gap: '0.4rem', alignItems: 'center' }}
          >
            <FaSignOutAlt />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      <main className="main-content">
        <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', paddingBottom: '0.75rem', borderBottom: '1px solid var(--glass-border)', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.85rem', flexWrap: 'wrap' }}>
            <button type="button" className="mobile-menu-btn" onClick={() => setMobileMenuOpen(true)} aria-label="Open navigation" aria-expanded={mobileMenuOpen}>
              <FaBars />
            </button>
            <h2 style={{ fontSize: '1.5rem', fontWeight: 700, margin: 0 }}>{getHeaderTitle()}</h2>
            <HeaderNodeSwitcher onOpenClusterTab={() => selectTab('cluster')} />
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem', flexWrap: 'wrap' }}>
            {editMode && (
              <button
                type="button"
                className="btn-text"
                onClick={resetLayout}
                title="Restore the default sidebar and dashboard layout"
                style={{ fontSize: '0.82rem', padding: '0.4rem 0.7rem', display: 'flex', gap: '0.4rem', alignItems: 'center' }}
              >
                <FaUndo aria-hidden="true" />
                <span>Reset Layout</span>
              </button>
            )}
            <button
              type="button"
              className={editMode ? 'btn-primary' : 'btn-text'}
              aria-pressed={editMode}
              onClick={() => setEditMode(!editMode)}
              title={editMode ? 'Finish customizing the layout' : 'Rearrange the sidebar and dashboard'}
              style={{ fontSize: '0.82rem', padding: '0.4rem 0.7rem', display: 'flex', gap: '0.4rem', alignItems: 'center' }}
            >
              {editMode ? <FaCheck aria-hidden="true" /> : <FaPen aria-hidden="true" />}
              <span>{editMode ? 'Done' : 'Edit Layout'}</span>
            </button>
            {/* RBAC Session Badge */}
            {authUser && (
              <div className="glass-panel" style={{
                padding: '0.4rem 0.75rem',
                fontSize: '0.82rem',
                display: 'flex',
                alignItems: 'center',
                gap: '0.45rem',
                borderRadius: '8px'
              }}>
                <span style={{ color: 'var(--text-secondary)' }}>Session:</span>
                <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{authUser.username}</span>
                <span style={{
                  padding: '1px 6px',
                  borderRadius: '4px',
                  fontSize: '0.68rem',
                  fontWeight: 700,
                  textTransform: 'uppercase',
                  background: role === 'admin' ? 'rgba(217, 130, 130, 0.16)' : role === 'operator' ? 'rgba(122, 162, 196, 0.16)' : 'rgba(165, 154, 209, 0.16)',
                  color: role === 'admin' ? '#e39a9a' : role === 'operator' ? '#9bc0de' : '#beb4e3',
                  border: `1px solid ${role === 'admin' ? 'rgba(217, 130, 130, 0.35)' : role === 'operator' ? 'rgba(122, 162, 196, 0.35)' : 'rgba(165, 154, 209, 0.35)'}`
                }}>
                  {role}
                </span>
              </div>
            )}

            {/* Host System User */}
            <div className="glass-panel" style={{
              padding: '0.4rem 0.75rem',
              fontSize: '0.82rem',
              display: 'flex',
              alignItems: 'center',
              borderRadius: '8px',
              borderColor: systemInfo && !systemInfo.is_root ? 'rgba(217, 181, 116, 0.4)' : 'var(--glass-border)'
            }}>
              {systemInfo ? (
                <span style={{ display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
                  {!systemInfo.is_root && (
                    <span title="Running without root privileges" style={{ color: 'var(--warning)', display: 'flex', alignItems: 'center' }}>
                      <FaExclamationTriangle />
                    </span>
                  )}
                  <span style={{ color: 'var(--text-secondary)' }}>Host:</span>
                  <span style={{
                    fontWeight: 600,
                    color: systemInfo.is_root ? 'var(--text-primary)' : 'var(--warning)',
                  }}>{systemInfo.username}</span>
                </span>
              ) : 'Loading...'}
            </div>
          </div>
        </header>

        <div style={{ flex: 1, minHeight: 0, minWidth: 0, width: '100%' }}>
          <ModuleErrorBoundary resetKey={effectiveTab}>
            <Suspense fallback={
              <div className="glass-panel" style={{ padding: '3rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                <div className="spinner" style={{
                  width: '28px',
                  height: '28px',
                  borderWidth: '3px',
                  borderTopColor: 'var(--accent-color)',
                  margin: '0 auto 1rem auto',
                  display: 'block'
                }} />
                <span>Loading module...</span>
              </div>
            }>
              {renderContent()}
            </Suspense>
          </ModuleErrorBoundary>
        </div>

      </main>
    </div>
  );
}

function App() {
  useEffect(() => {
    void checkAndSyncServerCache();
    const onFocusOrVisible = () => {
      if (document.visibilityState === 'visible') {
        void checkAndSyncServerCache();
      }
    };
    const interval = window.setInterval(() => {
      void checkAndSyncServerCache();
    }, 15_000);
    window.addEventListener('focus', onFocusOrVisible);
    document.addEventListener('visibilitychange', onFocusOrVisible);
    return () => {
      window.clearInterval(interval);
      window.removeEventListener('focus', onFocusOrVisible);
      document.removeEventListener('visibilitychange', onFocusOrVisible);
    };
  }, []);

  return (
    <ToastProvider>
      <ModalProvider>
        <AuthProvider>
          <KorganAuthProvider>
            <ServerStatusProvider>
              <DependencyProvider>
                <ClusterProvider>
                  <SystemProvider>
                    <StatsProvider>
                      <TerminalProvider>
                        <JobProvider>
                          <LayoutProvider>
                            <ServerStatusOverlay />
                            <StepUpModal />
                            <MainContent />
                          </LayoutProvider>
                        </JobProvider>
                      </TerminalProvider>
                    </StatsProvider>
                  </SystemProvider>
                </ClusterProvider>
              </DependencyProvider>
            </ServerStatusProvider>
          </KorganAuthProvider>
        </AuthProvider>
      </ModalProvider>
    </ToastProvider>
  );
}

export default App;
