import { useState, useEffect, lazy, Suspense, useCallback } from 'react';
import SystemInfo from './components/SystemInfo';
import Login from './components/Login';
import Setup from './components/Setup';
import Dashboard from './components/Dashboard';
import SystemUsage from './components/SystemUsage';
import { PluginContainer } from './components/PluginContainer';
import type { PluginRuntimeInfo } from './types';
import { DependencyModal } from './components/DependencyModal';
import { DependencyWarning } from './components/DependencyWarning';
import { RootWarningModal } from './components/RootWarningModal';
import { ModalProvider, useModal } from './context/ModalContext';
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
import { ServerStatusProvider, useServerStatus } from './context/ServerStatusContext';
import { ServerStatusOverlay } from './components/ServerStatusOverlay';
import { ClusterProvider } from './context/ClusterContext';
import { HeaderNodeSwitcher } from './components/HeaderNodeSwitcher';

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
const AppStore = lazy(() => import('./components/AppStore').then(m => ({ default: m.AppStore })));
const FileExplorer = lazy(() => import('./components/FileExplorer').then(m => ({ default: m.FileExplorer })));
const GpuMonitor = lazy(() => import('./components/GpuMonitor'));
const ClusterOverview = lazy(() => import('./components/ClusterOverview').then(m => ({ default: m.ClusterOverview })));
const PluginsManagement = lazy(() => import('./components/PluginsManagement').then(m => ({ default: m.PluginsManagement })));
const AccountSecurity = lazy(() => import('./components/korgan/AccountSecurity'));
const KorganUsersAdmin = lazy(() => import('./components/korgan/KorganUsersAdmin'));
const IamOverview = lazy(() => import('./components/korgan/IamOverview'));
const VerifyEmailView = lazy(() => import('./components/korgan/VerifyEmailView'));
const ResetPasswordView = lazy(() => import('./components/korgan/ResetPasswordView'));
const OAuthCallbackView = lazy(() => import('./components/korgan/OAuthCallbackView'));

import {
  FaTachometerAlt, FaChartPie, FaInfoCircle, FaBoxOpen,
  FaCogs, FaShieldAlt, FaDocker, FaDatabase, FaTerminal,
  FaCog, FaSignOutAlt, FaBars, FaTimes, FaExclamationTriangle,
  FaListUl, FaLayerGroup, FaStore, FaFolderOpen, FaPuzzlePiece, FaPlug,
  FaHistory, FaUsers, FaLock, FaNetworkWired, FaMicrochip, FaPowerOff, FaSync,
  FaUserShield
} from 'react-icons/fa';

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
  const { confirm } = useModal();
  const { triggerReboot, triggerShutdown } = useServerStatus();
  const [activeTab, setActiveTab] = useState('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [plugins, setPlugins] = useState<PluginRuntimeInfo[]>([]);
  const [routePath, setRoutePath] = useState<string>(() => window.location.pathname);
  const { addToast } = useToast();

  useEffect(() => {
    const onPopState = () => {
      setRoutePath(window.location.pathname);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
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
              return <PluginsManagement onSelectPlugin={(id) => setActiveTab(`plugin-${id}`)} />;
            }
            if (effectiveTab.startsWith('plugin-')) {
              const pluginId = effectiveTab.replace('plugin-', '');
              return <PluginContainer pluginId={pluginId} onBack={() => setActiveTab('plugins')} />;
            }
            switch (effectiveTab) {
              case 'account-security': return <AccountSecurity />;
              case 'iam-overview': return isAdmin() ? <IamOverview /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Admin access required</div>;
              case 'korgan-users': return isAdmin() ? <KorganUsersAdmin /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Admin access required</div>;
              case 'cluster': return <ClusterOverview onSelectNodeAndNavigate={() => setActiveTab('dashboard')} />;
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
              case 'ssl': return isAdmin() ? <SSLManagement /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Admin access required</div>;
              case 'settings': return <Settings />;
              case 'appstore': return <AppStore />;
              case 'files': return (canOperate() || isAdmin()) ? <FileExplorer /> : <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center' }}>Operator access required</div>;
              default: return <Dashboard stats={stats} onNavigate={setActiveTab} />;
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
            borderTopColor: 'var(--accent-color, #3b82f6)'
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
                width: '36px', height: '36px',
                borderRadius: '8px', display: 'flex', alignItems: 'center', justifyContent: 'center',
                overflow: 'hidden', boxShadow: '0 0 15px rgba(56, 189, 248, 0.2)', border: '1px solid var(--glass-border)',
                padding: '4px'
              }}>
                <img src="/logo.png" alt="WADM" style={{ width: '100%', height: '100%', objectFit: 'contain' }} />
              </div>
              <h1 style={{ fontSize: '1.35rem', fontWeight: 800, letterSpacing: '-0.02em', background: 'linear-gradient(to right, #fff, #94a3b8)', WebkitBackgroundClip: 'text', WebkitTextFillColor: 'transparent' }}>Korgan IAM</h1>
            </div>
            <button type="button" className="mobile-menu-btn" onClick={() => setMobileMenuOpen(false)} aria-label="Close navigation" style={{ fontSize: '1.2rem' }}>
              <FaTimes />
            </button>
          </div>

          <nav style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '0.25rem', overflowY: 'auto' }} className="custom-scroll">
            <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 700, padding: '0.5rem 1rem', marginTop: '0.5rem', letterSpacing: '0.05em' }}>ACCOUNT</div>
            <button
              type="button"
              className="nav-link active"
              onClick={() => {
                setActiveTab('account-security');
                setMobileMenuOpen(false);
              }}
              style={{ padding: '0.6rem 1rem', width: '100%', textAlign: 'left' }}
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

          <div style={{ flex: 1, minHeight: 0 }}>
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
          setActiveTab(item.id); 
          setMobileMenuOpen(false); 
        }}
        style={{ 
          opacity: isDisabled ? 0.4 : 1,
          cursor: isDisabled ? 'not-allowed' : 'pointer',
          padding: '0.6rem 1rem',
          width: '100%',
          textAlign: 'left',
          background: effectiveTab === item.id ? undefined : 'transparent'
        }}
        title={disabledReason}
      >
        <item.icon style={{ fontSize: '1.1rem', minWidth: '20px' }} />
        <span style={{ fontSize: '0.9rem' }}>{item.label}</span>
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
    { id: 'cluster', label: 'Cluster / Nodes', icon: FaNetworkWired, privileged: true },
    { id: 'usage', label: 'System Usage', icon: FaChartPie },
    ...(stats?.gpus && stats.gpus.length > 0 ? [{ id: 'gpu', label: 'GPU Takip Paneli', icon: FaMicrochip }] : []),
    { id: 'info', label: 'System Info', icon: FaInfoCircle },
    { id: 'management', label: 'System', icon: FaCogs },
    { id: 'packages', label: 'Packages', icon: FaBoxOpen, privileged: true },
    { id: 'services', label: 'Services', icon: FaLayerGroup, privileged: true },
    { id: 'firewall', label: 'Firewall', icon: FaShieldAlt, privileged: true },
    { id: 'docker', label: 'Docker', icon: FaDocker, privileged: true },
    { id: 'database', label: 'Database', icon: FaDatabase, privileged: true, operatorOnly: true },
    { id: 'appstore', label: 'App Store', icon: FaStore },
    { id: 'files', label: 'File Explorer', icon: FaFolderOpen, operatorOnly: true },
    { id: 'terminal', label: 'Terminal', icon: FaTerminal, adminOnly: true },
    { id: 'logs', label: 'Logs', icon: FaListUl, operatorOnly: true },
    { id: 'audit', label: 'Audit Logs', icon: FaHistory, operatorOnly: true },
    { id: 'users', label: 'Users', icon: FaUsers, adminOnly: true },
    { id: 'ssl', label: 'SSL / TLS', icon: FaLock, adminOnly: true },
    { id: 'plugins', label: 'Plugins', icon: FaPuzzlePiece, privileged: true },
    { id: 'settings', label: 'Settings', icon: FaCog },
    { id: 'iam-overview', label: 'IAM Overview', icon: FaUserShield, adminOnly: true },
    { id: 'korgan-users', label: 'IAM Users', icon: FaUsers, adminOnly: true },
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
          paddingBottom: '1.5rem', borderBottom: '1px solid var(--glass-border)', marginBottom: '1rem'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.8rem' }}>
            <div style={{
              width: '36px', height: '36px',
              borderRadius: '8px', display: 'flex', alignItems: 'center', justifyContent: 'center',
              overflow: 'hidden', boxShadow: '0 0 15px rgba(56, 189, 248, 0.2)', border: '1px solid var(--glass-border)',
              padding: '4px'
            }}>
              <img src="/logo.png" alt="WADM" style={{ width: '100%', height: '100%', objectFit: 'contain' }} />
            </div>
            <h1 style={{ fontSize: '1.5rem', fontWeight: 800, letterSpacing: '-0.02em', background: 'linear-gradient(to right, #fff, #94a3b8)', WebkitBackgroundClip: 'text', WebkitTextFillColor: 'transparent' }}>WADM</h1>
          </div>
          <button type="button" className="mobile-menu-btn" onClick={() => setMobileMenuOpen(false)} aria-label="Close navigation" style={{ fontSize: '1.2rem' }}>
            <FaTimes />
          </button>
        </div>

        <nav style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '0.25rem', overflowY: 'auto' }} className="custom-scroll">
          <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 700, padding: '0.5rem 1rem', marginTop: '0.5rem', letterSpacing: '0.05em' }}>MAIN</div>
          {NAV_ITEMS.filter(i => ['dashboard', 'cluster', 'usage', 'gpu', 'info'].includes(i.id)).map(item => renderNavItem(item))}
          
          <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 700, padding: '0.5rem 1rem', marginTop: '0.8rem', letterSpacing: '0.05em' }}>RESOURCES</div>
          {NAV_ITEMS.filter(i => ['management', 'packages', 'services', 'firewall', 'docker', 'database', 'appstore', 'files'].includes(i.id)).map(item => renderNavItem(item))}
          
          <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 700, padding: '0.5rem 1rem', marginTop: '0.8rem', letterSpacing: '0.05em' }}>TOOLS</div>
          {NAV_ITEMS.filter(i => ['terminal', 'logs', 'audit', 'users', 'ssl', 'settings'].includes(i.id)).map(item => renderNavItem(item))}

          <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 700, padding: '0.5rem 1rem', marginTop: '0.8rem', letterSpacing: '0.05em' }}>KORGAN IAM</div>
          {NAV_ITEMS.filter(i => ['iam-overview', 'korgan-users'].includes(i.id)).map(item => renderNavItem(item))}

          {korganAuthenticated && (
            <>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 700, padding: '0.5rem 1rem', marginTop: '0.8rem', letterSpacing: '0.05em' }}>ACCOUNT</div>
              {NAV_ITEMS.filter(i => i.id === 'account-security').map(item => renderNavItem(item))}
            </>
          )}

          <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 700, padding: '0.5rem 1rem', marginTop: '0.8rem', letterSpacing: '0.05em' }}>EXTENSIONS</div>
          {NAV_ITEMS.filter(i => ['plugins'].includes(i.id)).map(item => renderNavItem(item))}
          {plugins.filter(p => p.state === 'running').map(p => (
            <button
              type="button"
              key={`plugin-${p.manifest.id}`}
              className={`nav-link ${effectiveTab === `plugin-${p.manifest.id}` ? 'active' : ''}`}
              onClick={() => { setActiveTab(`plugin-${p.manifest.id}`); setMobileMenuOpen(false); }}
              style={{
                padding: '0.6rem 1rem',
                width: '100%',
                textAlign: 'left',
                background: effectiveTab === `plugin-${p.manifest.id}` ? undefined : 'transparent'
              }}
              title={`Running plugin: ${p.manifest.name}`}
            >
              <FaPlug style={{ fontSize: '1.1rem', minWidth: '20px', color: 'var(--accent-color)' }} />
              <span style={{ fontSize: '0.9rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {p.manifest.ui.title || p.manifest.name}
              </span>
              <span style={{ marginLeft: 'auto', width: '8px', height: '8px', borderRadius: '50%', background: 'var(--success)' }} />
            </button>
          ))}
        </nav>

        <div style={{ padding: '1rem', borderTop: '1px solid var(--glass-border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            <span style={{ color: 'var(--text-primary)', fontSize: '0.85rem', fontWeight: 600 }}>v0.98.0</span>
            <span style={{ color: 'var(--text-secondary)', fontSize: '0.75rem' }}>Stable Build</span>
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
        <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem', flexWrap: 'wrap', gap: '0.75rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>
            <button type="button" className="mobile-menu-btn" onClick={() => setMobileMenuOpen(true)} aria-label="Open navigation" aria-expanded={mobileMenuOpen}>
              <FaBars />
            </button>
            <h2 style={{ fontSize: '1.75rem', fontWeight: 700, margin: 0 }}>{getHeaderTitle()}</h2>
            <HeaderNodeSwitcher onOpenClusterTab={() => setActiveTab('cluster')} />
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            {/* RBAC Session Badge */}
            {authUser && (
              <div className="glass-panel" style={{
                padding: '0.45rem 0.85rem',
                fontSize: '0.85rem',
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
                borderRadius: '10px'
              }}>
                <span style={{ color: 'var(--text-secondary)' }}>Session:</span>
                <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{authUser.username}</span>
                <span style={{
                  padding: '1px 6px',
                  borderRadius: '4px',
                  fontSize: '0.7rem',
                  fontWeight: 700,
                  textTransform: 'uppercase',
                  background: role === 'admin' ? 'rgba(239, 68, 68, 0.2)' : role === 'operator' ? 'rgba(56, 189, 248, 0.2)' : 'rgba(168, 85, 247, 0.2)',
                  color: role === 'admin' ? '#f87171' : role === 'operator' ? '#38bdf8' : '#c084fc',
                  border: `1px solid ${role === 'admin' ? '#f87171' : role === 'operator' ? '#38bdf8' : '#c084fc'}40`
                }}>
                  {role}
                </span>
              </div>
            )}

            {/* Host System User */}
            <div className={`glass-panel ${systemInfo && !systemInfo.is_root ? 'glow-warning' : ''}`} style={{ 
              padding: '0.45rem 0.85rem', 
              fontSize: '0.85rem', 
              display: 'flex', 
              alignItems: 'center',
              transition: 'all 0.3s ease',
              borderRadius: '10px'
            }}>
              {systemInfo ? (
                <span style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
                  {!systemInfo.is_root && (
                    <span title="No Root Access" style={{ color: 'var(--warning)', display: 'flex', alignItems: 'center' }}>
                      <FaExclamationTriangle />
                    </span>
                  )}
                  <span style={{ color: 'var(--text-secondary)' }}>Host:</span>
                  <span style={{ 
                    fontWeight: 600, 
                    color: systemInfo.is_root ? 'var(--text-primary)' : '#000',
                    background: systemInfo.is_root ? 'transparent' : 'var(--warning)',
                    padding: systemInfo.is_root ? '0' : '0.2rem 0.5rem',
                    borderRadius: systemInfo.is_root ? '4px' : '4px',
                    marginLeft: systemInfo.is_root ? '0' : '0.2rem'
                  }}>{systemInfo.username}</span>
                </span>
              ) : 'Loading...'}
            </div>

            {/* Quick System Power Actions */}
            {(isAdmin() || canManage) && (
              <div style={{ display: 'flex', gap: '0.4rem' }}>
                <button
                  type="button"
                  onClick={async () => {
                    const ok = await confirm({
                      title: 'Restart System',
                      message: 'Are you sure you want to restart the server now? A loading overlay is shown while it restarts, and the panel reconnects automatically once the system is back.',
                      type: 'warning',
                      confirmText: 'Restart'
                    });
                    if (ok) {
                      try {
                        await fetch('/api/system/power', {
                          method: 'POST',
                          headers: { 'Content-Type': 'application/json' },
                          body: JSON.stringify({ action: 'reboot' })
                        });
                      } catch {
                        /* expected socket close on reboot */
                      }
                      triggerReboot();
                    }
                  }}
                  className="glass-panel"
                  title="Restart System"
                  style={{
                    padding: '0.45rem 0.75rem',
                    fontSize: '0.8rem',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.4rem',
                    cursor: 'pointer',
                    borderRadius: '10px',
                    color: 'var(--warning)',
                    background: 'rgba(251, 191, 36, 0.1)',
                    border: '1px solid rgba(251, 191, 36, 0.3)'
                  }}
                >
                  <FaSync />
                  <span style={{ fontWeight: 600 }}>Reboot</span>
                </button>

                <button
                  type="button"
                  onClick={async () => {
                    const ok = await confirm({
                      title: 'Shut Down System',
                      message: 'Are you sure you want to shut the server down completely? It cannot be powered back on without physical access.',
                      type: 'danger',
                      confirmText: 'Shut Down System'
                    });
                    if (ok) {
                      try {
                        await fetch('/api/system/power', {
                          method: 'POST',
                          headers: { 'Content-Type': 'application/json' },
                          body: JSON.stringify({ action: 'shutdown' })
                        });
                      } catch {
                        /* expected socket close on shutdown */
                      }
                      triggerShutdown();
                    }
                  }}
                  className="glass-panel"
                  title="Shut Down System"
                  style={{
                    padding: '0.45rem 0.75rem',
                    fontSize: '0.8rem',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '0.4rem',
                    cursor: 'pointer',
                    borderRadius: '10px',
                    color: 'var(--danger)',
                    background: 'rgba(239, 68, 68, 0.1)',
                    border: '1px solid rgba(239, 68, 68, 0.3)'
                  }}
                >
                  <FaPowerOff />
                  <span style={{ fontWeight: 600 }}>Shutdown</span>
                </button>
              </div>
            )}
          </div>
        </header>

        <div style={{ flex: 1, minHeight: 0 }}>
          <Suspense fallback={
            <div className="glass-panel" style={{ padding: '3rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
              <div className="spinner" style={{
                width: '28px',
                height: '28px',
                borderWidth: '3px',
                borderTopColor: 'var(--accent-color, #3b82f6)',
                margin: '0 auto 1rem auto',
                display: 'block'
              }} />
              <span>Loading module...</span>
            </div>
          }>
            {renderContent()}
          </Suspense>
        </div>

      </main>
    </div>
  );
}

function App() {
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
                          <ServerStatusOverlay />
                          <StepUpModal />
                          <MainContent />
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
