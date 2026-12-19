import React, { useState, useEffect, useRef, useCallback } from 'react';
import { 
  FaPowerOff, FaSync, FaClock, FaTrash, FaMemory, 
  FaBolt, FaSearch, FaEraser, FaTerminal, FaDownload, 
  FaHistory, FaBroom, FaExchangeAlt, FaHdd, FaCalendarAlt,
  FaNetworkWired, FaPlus, FaSave
} from 'react-icons/fa';
import { useToast } from '../context/ToastContext';
import { useSystem } from '../context/SystemContext';
import { useModal } from '../context/ModalContext';
import { useServerStatus } from '../context/ServerStatusContext';
import { useAuth } from '../context/AuthContext';

interface LogEntry {
  id: string;
  timestamp: string;
  action: string;
  status: 'success' | 'error' | 'info';
  output: string;
}

interface PowerStatus {
  scheduled: boolean;
  mode?: string;
  scheduled_time_usec?: number;
}

interface CronJobItem {
  id: string;
  schedule: string;
  command: string;
  user: string;
  active: boolean;
}

interface HostItem {
  ip: string;
  hostnames: string[];
  raw: string;
}

interface DiskItem {
  name: string;
  mount_point: string;
  fs_type: string;
  total_bytes: number;
  available_bytes: number;
  used_bytes: number;
  usage_percent: number;
  is_removable: boolean;
}

const SystemManagement: React.FC = () => {
  const { confirm } = useModal();
  const { addToast } = useToast();
  const { systemInfo } = useSystem();
  const { triggerReboot, triggerShutdown } = useServerStatus();
  const { isAdmin } = useAuth();
  const hasSudo = systemInfo?.is_root || systemInfo?.has_sudo;
  const canManage = hasSudo && isAdmin();
  const privilegeHint = !isAdmin()
    ? "Admin role required for system power/maintenance actions"
    : !hasSudo
      ? "Root or Sudo privileges required for this action"
      : "";

  // Main navigation tab within System Management
  const [activeSubTab, setActiveSubTab] = useState<'power' | 'cron' | 'hosts' | 'disks'>('power');

  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [isLoading, setIsLoading] = useState(false);
  const [scheduleHours, setScheduleHours] = useState<number>(0);
  const [scheduleMinutes, setScheduleMinutes] = useState<number>(30);
  const [scheduleMode, setScheduleMode] = useState<'shutdown' | 'reboot'>('shutdown');
  const [powerStatus, setPowerStatus] = useState<PowerStatus | null>(null);
  const [isPowerActionLoading, setIsPowerActionLoading] = useState(false);
  const [dnsStats, setDnsStats] = useState<string>('');
  const [showRawDnsStats, setShowRawDnsStats] = useState<boolean>(false);
  const logEndRef = useRef<HTMLDivElement>(null);

  // Cron state
  const [cronJobs, setCronJobs] = useState<CronJobItem[]>([]);
  const [loadingCron, setLoadingCron] = useState(false);
  const [showAddCronModal, setShowAddCronModal] = useState(false);
  const [newCronSchedule, setNewCronSchedule] = useState('0 0 * * *');
  const [newCronCommand, setNewCronCommand] = useState('');

  // Hosts state
  const [hostsEntries, setHostsEntries] = useState<HostItem[]>([]);
  const [rawHosts, setRawHosts] = useState('');
  const [loadingHosts, setLoadingHosts] = useState(false);
  const [isEditingRawHosts, setIsEditingRawHosts] = useState(false);
  const [newHostIp, setNewHostIp] = useState('');
  const [newHostNames, setNewHostNames] = useState('');

  // Disks state
  const [disks, setDisks] = useState<DiskItem[]>([]);
  const [loadingDisks, setLoadingDisks] = useState(false);

  // Load logs from localStorage on mount
  useEffect(() => {
    const savedLogs = localStorage.getItem('wadm_system_logs');
    if (savedLogs) {
      try {
        setLogs(JSON.parse(savedLogs));
      } catch (e) {
        console.error("Failed to parse saved logs", e);
      }
    }
    fetchDnsStats();
  }, []);

  // Save logs to localStorage whenever they change
  useEffect(() => {
    localStorage.setItem('wadm_system_logs', JSON.stringify(logs));
    scrollToBottom();
  }, [logs]);

  const scrollToBottom = () => {
    logEndRef.current?.scrollIntoView({ behavior: "smooth" });
  };

  const addLog = (action: string, output: string, status: 'success' | 'error' | 'info' = 'info') => {
    const newLog: LogEntry = {
      id: Date.now().toString(),
      timestamp: new Date().toLocaleString(),
      action,
      status,
      output: typeof output === 'string' ? output : JSON.stringify(output)
    };
    setLogs(prev => [...prev, newLog]);
  };

  const clearLogs = async () => {
    const ok = await confirm({
      title: 'Clear History',
      message: 'Are you sure you want to clear the log history?',
      type: 'danger'
    });
    if (ok) {
      setLogs([]);
      localStorage.removeItem('wadm_system_logs');
    }
  };

  const downloadLogs = () => {
    const logContent = logs.map(l => `[${l.timestamp}] ${l.action.toUpperCase()} (${l.status.toUpperCase()}):\n${l.output}\n${'-'.repeat(40)}`).join('\n');
    const blob = new Blob([logContent], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `wadm_system_logs_${new Date().toISOString().slice(0, 10)}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const fetchDnsStats = async () => {
    try {
      const res = await fetch('/api/system/dns');
      if (res.ok) {
        const data = await res.json();
        setDnsStats(data.stats);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const fetchPowerStatus = async () => {
    try {
      const res = await fetch('/api/system/power/status');
      if (res.ok) {
        const data = await res.json();
        setPowerStatus(data);
      }
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    fetchPowerStatus();
    const interval = setInterval(fetchPowerStatus, 5000);
    return () => clearInterval(interval);
  }, []);

  // Fetch Cron Jobs
  const fetchCronJobs = useCallback(async () => {
    setLoadingCron(true);
    try {
      const res = await fetch('/api/system/cron');
      if (res.ok) {
        const data = await res.json();
        setCronJobs(Array.isArray(data) ? data : []);
      }
    } catch (e) {
      console.error(e);
      addToast('Failed to load cron jobs', 'error');
    } finally {
      setLoadingCron(false);
    }
  }, [addToast]);

  // Fetch Hosts
  const fetchHosts = useCallback(async () => {
    setLoadingHosts(true);
    try {
      const res = await fetch('/api/system/hosts');
      if (res.ok) {
        const data = await res.json();
        setRawHosts(data.raw || '');
        setHostsEntries(data.entries || []);
      }
    } catch (e) {
      console.error(e);
      addToast('Failed to load /etc/hosts', 'error');
    } finally {
      setLoadingHosts(false);
    }
  }, [addToast]);

  // Fetch Disks
  const fetchDisks = useCallback(async () => {
    setLoadingDisks(true);
    try {
      const res = await fetch('/api/system/disks');
      if (res.ok) {
        const data = await res.json();
        setDisks(Array.isArray(data) ? data : []);
      }
    } catch (e) {
      console.error(e);
      addToast('Failed to load disk partitions', 'error');
    } finally {
      setLoadingDisks(false);
    }
  }, [addToast]);

  useEffect(() => {
    if (activeSubTab === 'cron') fetchCronJobs();
    if (activeSubTab === 'hosts') fetchHosts();
    if (activeSubTab === 'disks') fetchDisks();
  }, [activeSubTab, fetchCronJobs, fetchHosts, fetchDisks]);

  const handleAddCron = async () => {
    if (!newCronCommand.trim()) {
      addToast('Command cannot be empty', 'warning');
      return;
    }
    try {
      const res = await fetch('/api/system/cron', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          schedule: newCronSchedule.trim(),
          command: newCronCommand.trim()
        })
      });
      if (res.ok) {
        addToast('Cron job added successfully', 'success');
        setShowAddCronModal(false);
        setNewCronCommand('');
        fetchCronJobs();
      } else {
        const err = await res.json().catch(() => ({}));
        addToast(err.error || 'Failed to add cron job', 'error');
      }
    } catch {
      addToast('Error adding cron job', 'error');
    }
  };

  const handleDeleteCron = async (jobId: string) => {
    const ok = await confirm({
      title: 'Delete Cron Job',
      message: `Are you sure you want to delete this scheduled task (${jobId})?`,
      type: 'danger'
    });
    if (!ok) return;

    try {
      const res = await fetch('/api/system/cron', {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: jobId })
      });
      if (res.ok) {
        addToast('Cron job removed', 'success');
        fetchCronJobs();
      }
    } catch {
      addToast('Failed to delete cron job', 'error');
    }
  };

  const handleSaveRawHosts = async () => {
    try {
      const res = await fetch('/api/system/hosts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: rawHosts })
      });
      if (res.ok) {
        addToast('/etc/hosts updated successfully', 'success');
        setIsEditingRawHosts(false);
        fetchHosts();
      } else {
        addToast('Failed to update /etc/hosts', 'error');
      }
    } catch {
      addToast('Error saving /etc/hosts', 'error');
    }
  };

  const handleAddHostEntry = async () => {
    if (!newHostIp.trim() || !newHostNames.trim()) {
      addToast('IP and Hostname are required', 'warning');
      return;
    }
    const newLine = `${newHostIp.trim()}\t${newHostNames.trim()}`;
    const updated = rawHosts.trim() ? `${rawHosts.trim()}\n${newLine}\n` : `${newLine}\n`;
    try {
      const res = await fetch('/api/system/hosts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: updated })
      });
      if (res.ok) {
        addToast('Host entry added', 'success');
        setNewHostIp('');
        setNewHostNames('');
        fetchHosts();
      }
    } catch {
      addToast('Failed to add host mapping', 'error');
    }
  };

  const handleDeleteHostEntry = async (entry: HostItem) => {
    const ok = await confirm({
      title: 'Delete Host Entry',
      message: `Remove host mapping "${entry.raw}" from /etc/hosts?`,
      type: 'danger',
      confirmText: 'Delete'
    });
    if (!ok) return;

    const updatedLines = rawHosts
      .split('\n')
      .filter((line) => line.trim() !== entry.raw.trim());
    const updatedContent = updatedLines.join('\n');

    try {
      const res = await fetch('/api/system/hosts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: updatedContent })
      });
      if (res.ok) {
        addToast('Host entry removed', 'success');
        fetchHosts();
      } else {
        addToast('Failed to update /etc/hosts', 'error');
      }
    } catch {
      addToast('Failed to delete host mapping', 'error');
    }
  };

  const handlePowerAction = async (action: string) => {
    if (action === 'reboot') {
      const ok = await confirm({
        title: 'Confirm System Reboot',
        message: 'Are you sure you want to reboot the server? All current connections will be terminated while the system restarts.',
        type: 'danger',
        confirmText: 'Reboot Now'
      });
      if (!ok) return;

      setIsPowerActionLoading(true);
      addLog('Power Action: reboot', 'Dispatching system reboot...', 'info');
      try {
        await fetch('/api/system/power', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'reboot' })
        });
        addToast('Reboot initiated. Reconnecting...', 'success');
        triggerReboot();
      } catch {
        triggerReboot();
      } finally {
        setIsPowerActionLoading(false);
      }
      return;
    }

    if (action === 'shutdown') {
      const ok = await confirm({
        title: 'Confirm System Shutdown',
        message: 'Are you sure you want to power down the server now? You will need physical access to turn it back on.',
        type: 'danger',
        confirmText: 'Shutdown Now'
      });
      if (!ok) return;

      setIsPowerActionLoading(true);
      addLog('Power Action: shutdown', 'Dispatching system poweroff...', 'info');
      try {
        await fetch('/api/system/power', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'shutdown' })
        });
        addToast('Server is shutting down', 'warning');
        triggerShutdown();
      } catch {
        triggerShutdown();
      } finally {
        setIsPowerActionLoading(false);
      }
      return;
    }

    if (action === 'schedule') {
      const totalMins = scheduleHours * 60 + scheduleMinutes;
      if (totalMins <= 0) {
        addToast('Please enter a duration greater than 0 minutes', 'warning');
        return;
      }

      const modeText = scheduleMode === 'reboot' ? 'Reboot' : 'Shutdown';
      const durationText = `${scheduleHours > 0 ? `${scheduleHours}h ` : ''}${scheduleMinutes}m`;
      const ok = await confirm({
        title: `Schedule System ${modeText}`,
        message: `Are you sure you want to schedule a system ${modeText.toLowerCase()} in ${durationText}?`,
        type: 'warning',
        confirmText: `Schedule ${modeText}`
      });
      if (!ok) return;

      setIsPowerActionLoading(true);
      const actionName = scheduleMode === 'reboot' ? 'schedule_reboot' : 'schedule_shutdown';
      try {
        const res = await fetch('/api/system/power', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: actionName, hours: scheduleHours, minutes: scheduleMinutes })
        });
        const data = await res.json();
        if (res.ok) {
          addToast(typeof data === 'string' ? data : `${modeText} scheduled successfully`, 'success');
          addLog(`Power Action: ${actionName}`, typeof data === 'string' ? data : `${modeText} scheduled in ${durationText}`, 'success');
          fetchPowerStatus();
        } else {
          addToast(data, 'error');
        }
      } catch (e: unknown) {
        addToast('Failed to schedule power action', 'error');
        addLog('Power Action: schedule', String(e), 'error');
      } finally {
        setIsPowerActionLoading(false);
      }
      return;
    }

    if (action === 'cancel') {
      const ok = await confirm({
        title: 'Cancel Scheduled Action',
        message: 'Are you sure you want to cancel the pending shutdown/reboot schedule?',
        type: 'info',
        confirmText: 'Cancel Schedule'
      });
      if (!ok) return;

      setIsPowerActionLoading(true);
      try {
        const res = await fetch('/api/system/power', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'cancel' })
        });
        const data = await res.json();
        if (res.ok) {
          addToast(typeof data === 'string' ? data : 'Scheduled sequence cancelled', 'info');
          addLog('Power Action: cancel', typeof data === 'string' ? data : 'Cancelled', 'info');
          fetchPowerStatus();
        } else {
          addToast(data, 'error');
        }
      } catch (e: unknown) {
        addToast('Failed to cancel power action', 'error');
        addLog('Power Action: cancel', String(e), 'error');
      } finally {
        setIsPowerActionLoading(false);
      }
      return;
    }
  };

  const handleMaintenance = async (action: string) => {
    setIsLoading(true);
    addLog(`Maintenance: ${action}`, `Starting ${action} protocol...`, 'info');
    
    try {
      const res = await fetch('/api/system/maintenance', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action })
      });
      const data = await res.json();
      if (res.ok && data.success !== false) {
        const msg = data.message || (typeof data === 'string' ? data : "Maintenance protocol completed successfully.");
        const details = data.details || msg;
        addToast(msg, 'success');
        addLog(`Maintenance: ${action}`, details, 'success');
      } else {
        const errMsg = data.message || (typeof data === 'string' ? data : "Maintenance protocol failed.");
        const errDetails = data.details || errMsg;
        addToast(errMsg, 'error');
        addLog(`Maintenance: ${action}`, errDetails, 'error');
      }
    } catch (e: unknown) {
      addToast('Operation failed', 'error');
      addLog(`Maintenance: ${action}`, String(e), 'error');
    } finally {
      setIsLoading(false);
    }
  };

  const handleFlushDns = async () => {
    addLog(`DNS: flush`, `Flushing DNS caches...`, 'info');
    try {
      const res = await fetch('/api/system/dns/flush', { method: 'POST' });
      const data = await res.json();
      const msg = typeof data === 'string' ? data : (data?.error || data?.message || JSON.stringify(data));
      if (res.ok) {
        addToast(msg, 'success');
        addLog(`DNS: flush`, msg, 'success');
        fetchDnsStats();
      } else {
        addToast(msg, 'error');
        addLog(`DNS: flush`, msg, 'error');
      }
    } catch (e: unknown) {
      addToast('DNS flush failed', 'error');
      addLog(`DNS: flush`, String(e), 'error');
    }
  };

  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  return (
    <div className="fade-in" style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem', minHeight: 'calc(100vh - 150px)' }}>
      {/* Top cPanel Navigation Bar */}
      <div style={{
        display: 'flex',
        gap: '0.5rem',
        padding: '0.4rem',
        background: 'var(--surface-2)',
        border: '1px solid var(--glass-border)',
        borderRadius: '10px',
        flexWrap: 'wrap'
      }}>
        {[
          { id: 'power', label: 'Power & System Maintenance', icon: FaPowerOff },
          { id: 'cron', label: 'Cron / Scheduled Tasks', icon: FaCalendarAlt },
          { id: 'hosts', label: 'DNS & /etc/hosts', icon: FaNetworkWired },
          { id: 'disks', label: 'Disks & Storage Partitions', icon: FaHdd },
        ].map(t => (
          <button
            key={t.id}
            onClick={() => setActiveSubTab(t.id as 'power' | 'cron' | 'hosts' | 'disks')}
            className="btn"
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '0.5rem',
              padding: '0.5rem 1rem',
              fontSize: '0.85rem',
              fontWeight: 600,
              borderRadius: '8px',
              border: 'none',
              background: activeSubTab === t.id ? 'var(--accent-solid)' : 'transparent',
              color: activeSubTab === t.id ? '#f8fafc' : 'var(--text-secondary)',
              cursor: 'pointer',
              transition: 'background 0.2s ease, color 0.2s ease'
            }}
          >
            <t.icon />
            <span>{t.label}</span>
          </button>
        ))}
      </div>

      {/* Main Content Area based on SubTab */}
      <div
        className={activeSubTab === 'power' ? 'system-power-grid' : undefined}
        style={activeSubTab === 'power' ? undefined : { display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: '1.5rem', flex: 1 }}
      >
        {/* SUBTAB 1: POWER & MAINTENANCE */}
        {activeSubTab === 'power' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem', minWidth: 0 }} className="no-scrollbar">
            {/* Power Management */}
            <section>
              <div className="glass-panel" style={{ padding: '1.75rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', marginBottom: '1.5rem' }}>
                  <div style={{ 
                    width: '44px', height: '44px', borderRadius: '12px', 
                    background: 'rgba(248, 113, 113, 0.1)', color: 'var(--danger)',
                    display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '1.3rem'
                  }}>
                    <FaPowerOff />
                  </div>
                  <div>
                    <h3 style={{ fontSize: '1.25rem', margin: 0 }}>Power Management</h3>
                    <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '0.2rem 0 0 0' }}>Manage and schedule the system power state</p>
                  </div>
                </div>

                {/* Scheduled Power Action Active Banner */}
                {powerStatus?.scheduled && (
                  <div style={{
                    background: 'rgba(245, 158, 11, 0.15)',
                    border: '1px solid rgba(245, 158, 11, 0.4)',
                    borderRadius: '12px',
                    padding: '1rem 1.5rem',
                    marginBottom: '1.5rem',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    color: '#fef3c7'
                  }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                      <FaClock style={{ color: 'var(--warning)', fontSize: '1.3rem' }} />
                      <div>
                        <strong style={{ fontSize: '1rem' }}>
                          Active Scheduled {powerStatus.mode?.toUpperCase() === 'REBOOT' ? 'Reboot' : 'Shutdown'}
                        </strong>
                        <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                          A system power sequence has been scheduled by the operating system.
                        </div>
                      </div>
                    </div>
                    <button
                      onClick={() => handlePowerAction('cancel')}
                      disabled={isPowerActionLoading || !canManage}
                      className="btn-sm"
                      style={{
                        background: 'rgba(239, 68, 68, 0.2)',
                        color: '#fca5a5',
                        border: '1px solid rgba(239, 68, 68, 0.4)',
                        padding: '0.4rem 0.8rem',
                        borderRadius: '6px',
                        fontWeight: 600,
                        cursor: 'pointer'
                      }}
                    >
                      Cancel Schedule
                    </button>
                  </div>
                )}

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '1.5rem' }}>
                  {/* Instant Controls */}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                    <h4 style={{ margin: 0, fontSize: '0.9rem', color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                      Instant Actions
                    </h4>
                    <button
                      type="button"
                      className="btn-primary" 
                      style={{ 
                        display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.85rem',
                        background: 'rgba(217, 181, 116, 0.12)',
                        borderColor: 'rgba(217, 181, 116, 0.35)', color: 'var(--warning)',
                        padding: '1rem',
                        cursor: (isPowerActionLoading || !canManage) ? 'not-allowed' : 'pointer'
                      }}
                      onClick={() => handlePowerAction('reboot')}
                      disabled={isPowerActionLoading || !canManage}
                      title={privilegeHint}
                    >
                      <FaSync className={isPowerActionLoading ? 'animate-spin' : ''} style={{ fontSize: '1.05rem' }} /> 
                      <span style={{ fontWeight: 600, letterSpacing: '0.03em' }}>Reboot System</span>
                    </button>
                    <button
                      type="button"
                      className="btn-primary" 
                      style={{ 
                        display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.85rem',
                        background: 'rgba(217, 130, 130, 0.12)',
                        borderColor: 'rgba(217, 130, 130, 0.35)', color: 'var(--danger)',
                        padding: '1rem',
                        cursor: (isPowerActionLoading || !canManage) ? 'not-allowed' : 'pointer'
                      }}
                      onClick={() => handlePowerAction('shutdown')}
                      disabled={isPowerActionLoading || !canManage}
                      title={privilegeHint}
                    >
                      <FaPowerOff style={{ fontSize: '1.05rem' }} /> 
                      <span style={{ fontWeight: 600, letterSpacing: '0.03em' }}>Shutdown Now</span>
                    </button>
                  </div>

                  {/* Scheduled Power Timer */}
                  <div className="glass-panel" style={{ padding: '1.25rem', background: 'rgba(0,0,0,0.25)', display: 'flex', flexDirection: 'column', gap: '0.9rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <h4 style={{ margin: 0, fontSize: '0.9rem', display: 'flex', alignItems: 'center', gap: '0.5rem', color: 'var(--text-primary)' }}>
                        <FaClock style={{ color: 'var(--accent-color)' }} /> Scheduler
                      </h4>
                      <div style={{ display: 'flex', background: 'rgba(255,255,255,0.05)', borderRadius: '6px', padding: '2px' }}>
                        <button
                          type="button"
                          onClick={() => setScheduleMode('shutdown')}
                          style={{
                            padding: '0.2rem 0.5rem',
                            fontSize: '0.75rem',
                            fontWeight: 600,
                            border: 'none',
                            borderRadius: '4px',
                            cursor: 'pointer',
                            background: scheduleMode === 'shutdown' ? 'var(--danger)' : 'transparent',
                            color: scheduleMode === 'shutdown' ? '#fff' : 'var(--text-secondary)'
                          }}
                        >
                          Shutdown
                        </button>
                        <button
                          type="button"
                          onClick={() => setScheduleMode('reboot')}
                          style={{
                            padding: '0.2rem 0.5rem',
                            fontSize: '0.75rem',
                            fontWeight: 600,
                            border: 'none',
                            borderRadius: '4px',
                            cursor: 'pointer',
                            background: scheduleMode === 'reboot' ? 'var(--warning)' : 'transparent',
                            color: scheduleMode === 'reboot' ? '#000' : 'var(--text-secondary)'
                          }}
                        >
                          Reboot
                        </button>
                      </div>
                    </div>

                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
                      <div>
                        <label style={{ display: 'block', fontSize: '0.7rem', color: 'var(--text-secondary)', marginBottom: '0.2rem' }}>
                          HOURS
                        </label>
                        <input 
                          type="number" 
                          min="0"
                          max="72"
                          value={scheduleHours} 
                          onChange={(e) => setScheduleHours(Math.max(0, parseInt(e.target.value) || 0))}
                          className="input-field"
                          style={{ textAlign: 'center', fontSize: '1.1rem', fontWeight: 'bold', width: '100%' }}
                        />
                      </div>
                      <div>
                        <label style={{ display: 'block', fontSize: '0.7rem', color: 'var(--text-secondary)', marginBottom: '0.2rem' }}>
                          MINUTES
                        </label>
                        <input 
                          type="number" 
                          min="0"
                          max="59"
                          value={scheduleMinutes} 
                          onChange={(e) => setScheduleMinutes(Math.max(0, parseInt(e.target.value) || 0))}
                          className="input-field"
                          style={{ textAlign: 'center', fontSize: '1.1rem', fontWeight: 'bold', width: '100%' }}
                        />
                      </div>
                    </div>

                    <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap' }}>
                      {[
                        { label: '+15m', h: 0, m: 15 },
                        { label: '+30m', h: 0, m: 30 },
                        { label: '+1h', h: 1, m: 0 },
                        { label: '+2h', h: 2, m: 0 },
                      ].map(p => (
                        <button
                          key={p.label}
                          type="button"
                          onClick={() => { setScheduleHours(p.h); setScheduleMinutes(p.m); }}
                          style={{
                            padding: '0.2rem 0.45rem',
                            fontSize: '0.75rem',
                            background: 'rgba(255,255,255,0.05)',
                            border: '1px solid var(--glass-border)',
                            color: 'var(--text-secondary)',
                            borderRadius: '4px',
                            cursor: 'pointer'
                          }}
                        >
                          {p.label}
                        </button>
                      ))}
                    </div>

                    <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.25rem' }}>
                      <button 
                        className="btn-primary" 
                        style={{ flex: 2, padding: '0.65rem 1rem', fontSize: '0.85rem' }}
                        onClick={() => handlePowerAction('schedule')}
                        disabled={isPowerActionLoading || !canManage}
                        title={privilegeHint}
                      >
                        Schedule {scheduleMode === 'reboot' ? 'Reboot' : 'Shutdown'}
                      </button>
                      {powerStatus?.scheduled && (
                        <button 
                          className="btn-text" 
                          style={{ flex: 1, color: 'var(--danger)', padding: '0.65rem', fontSize: '0.85rem' }}
                          onClick={() => handlePowerAction('cancel')}
                          disabled={isPowerActionLoading || !canManage}
                          title={privilegeHint}
                        >
                          Abort
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </section>

            {/* Maintenance Protocols */}
            <section>
              <div className="glass-panel" style={{ padding: '1.75rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', marginBottom: '1.5rem' }}>
                  <div style={{ 
                    width: '44px', height: '44px', borderRadius: '12px', 
                    background: 'rgba(56, 189, 248, 0.1)', color: 'var(--accent-color)',
                    display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '1.3rem'
                  }}>
                    <FaBolt />
                  </div>
                  <div>
                    <h3 style={{ fontSize: '1.25rem', margin: 0 }}>Maintenance Protocols</h3>
                    <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '0.2rem 0 0 0' }}>Clear system caches and improve performance</p>
                  </div>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: '1rem' }}>
                  {[
                    { id: 'memory_flush', label: 'FLUSH RAM', desc: 'Free PageCache & Inodes', icon: FaMemory, color: 'var(--success)' },
                    { id: 'cache_clean', label: 'CLEAN CACHE', desc: 'Package & Journal Caches', icon: FaTrash, color: 'var(--accent-color)' },
                    { id: 'swap_flush', label: 'FLUSH SWAP', desc: 'Evacuate Swap to RAM', icon: FaExchangeAlt, color: 'var(--pastel-lavender)' },
                    { id: 'trim', label: 'SSD TRIM', desc: 'Optimize SSD Blocks', icon: FaBolt, color: 'var(--warning)' },
                    { id: 'full_clean', label: 'DEEP CLEAN', desc: 'Execute All Protocols', icon: FaBroom, color: 'var(--accent-color)' },
                  ].map(tool => (
                    <button 
                      key={tool.id}
                      className="glass-panel"
                      style={{ 
                        padding: '1.25rem 0.75rem', 
                        display: 'flex', 
                        flexDirection: 'column', 
                        alignItems: 'center', 
                        gap: '0.5rem',
                        cursor: 'pointer',
                        transition: 'all 0.3s',
                        textAlign: 'center',
                        background: 'rgba(255,255,255,0.02)'
                      }}
                      onClick={() => handleMaintenance(tool.id)}
                      disabled={isLoading || !canManage}
                      title={privilegeHint}
                    >
                      <tool.icon style={{ fontSize: '1.8rem', color: tool.color }} />
                      <div>
                        <div style={{ fontWeight: 800, fontSize: '0.8rem', letterSpacing: '0.05em' }}>{tool.label}</div>
                        <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', marginTop: '0.2rem' }}>{tool.desc}</div>
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            </section>

            {/* Network Resolver */}
            <section>
              <div className="glass-panel" style={{ padding: '1.75rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '1.25rem', gap: '1rem', flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                    <div style={{ 
                      width: '44px', height: '44px', borderRadius: '12px', 
                      background: 'rgba(52, 211, 153, 0.1)', color: 'var(--success)',
                      display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '1.3rem'
                    }}>
                      <FaSearch />
                    </div>
                    <div>
                      <h3 style={{ fontSize: '1.25rem', margin: 0 }}>Network Resolver</h3>
                      <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '0.2rem 0 0 0' }}>DNS statistics and cache management</p>
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                    {dnsStats && (
                      <button className="btn-sm" onClick={() => setShowRawDnsStats(v => !v)}>
                        {showRawDnsStats ? 'Visual View' : 'Raw Output'}
                      </button>
                    )}
                    <button className="btn-sm" onClick={fetchDnsStats}><FaSync /> Refresh</button>
                    <button className="btn-sm danger" onClick={handleFlushDns} disabled={!canManage} title={privilegeHint}><FaEraser /> Flush Cache</button>
                  </div>
                </div>

                {!dnsStats ? (
                  <div style={{ padding: '1.5rem', textAlign: 'center', color: 'var(--text-secondary)', fontSize: '0.9rem' }}>
                    Awaiting resolver data...
                  </div>
                ) : showRawDnsStats ? (
                  <div className="glass-panel" style={{ 
                    background: 'rgba(0,0,0,0.3)', 
                    padding: '1.25rem', 
                    borderRadius: '10px',
                    border: '1px solid rgba(255,255,255,0.05)'
                  }}>
                    <pre style={{ 
                      margin: 0, fontSize: '0.75rem', color: 'var(--accent-color)', 
                      fontFamily: 'JetBrains Mono, monospace', overflowX: 'auto' 
                    }}>
                      {dnsStats}
                    </pre>
                  </div>
                ) : (() => {
                  const sections: { title: string; items: { label: string; value: string }[] }[] = [];
                  let current = { title: 'Resolver', items: [] as { label: string; value: string }[] };
                  for (const rawLine of dnsStats.split('\n')) {
                    const line = rawLine.trim();
                    if (!line) continue;
                    const colonIdx = line.indexOf(':');
                    if (colonIdx === -1) {
                      if (current.items.length > 0) sections.push(current);
                      current = { title: line, items: [] };
                    } else {
                      const label = line.slice(0, colonIdx).trim();
                      const value = line.slice(colonIdx + 1).trim();
                      if (value === '') {
                        if (current.items.length > 0) sections.push(current);
                        current = { title: label, items: [] };
                      } else {
                        current.items.push({ label, value });
                      }
                    }
                  }
                  if (current.items.length > 0) sections.push(current);

                  if (sections.length === 0) {
                    return (
                      <div style={{ padding: '1rem', color: 'var(--text-secondary)', fontSize: '0.9rem' }}>
                        {dnsStats}
                      </div>
                    );
                  }

                  const allItems = sections.flatMap(s => s.items);
                  const numVal = (re: RegExp) => {
                    const found = allItems.find(i => re.test(i.label));
                    if (!found) return null;
                    const n = parseInt(found.value.replace(/[^\d]/g, ''), 10);
                    return Number.isNaN(n) ? null : n;
                  };
                  const hits = numVal(/^Cache Hits$/i);
                  const misses = numVal(/^Cache Misses$/i);
                  const hitRate = hits !== null && misses !== null && (hits + misses) > 0
                    ? Math.round((hits / (hits + misses)) * 100)
                    : null;

                  return (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                      {hitRate !== null && (
                        <div style={{
                          padding: '1rem 1.25rem',
                          borderRadius: '10px',
                          background: 'rgba(255,255,255,0.03)',
                          border: '1px solid var(--glass-border)',
                        }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
                            <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', fontWeight: 600 }}>Cache Hit Ratio</span>
                            <span style={{ fontSize: '1rem', fontWeight: 700, color: hitRate >= 50 ? 'var(--success)' : 'var(--warning)' }}>{hitRate}%</span>
                          </div>
                          <div style={{ width: '100%', height: '8px', borderRadius: '999px', background: 'rgba(255,255,255,0.08)', overflow: 'hidden' }}>
                            <div style={{
                              width: `${hitRate}%`,
                              height: '100%',
                              background: hitRate >= 50 ? 'var(--success)' : 'var(--warning)',
                              borderRadius: '999px',
                              transition: 'width 0.3s ease',
                            }} />
                          </div>
                        </div>
                      )}
                      {sections.map((sec, sIdx) => (
                        <div key={sIdx} style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
                          <div style={{ fontSize: '0.78rem', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.06em', color: 'var(--text-secondary)' }}>
                            {sec.title}
                          </div>
                          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '0.75rem' }}>
                            {sec.items.map((item, iIdx) => (
                              <div key={iIdx} style={{
                                padding: '0.85rem 1rem',
                                borderRadius: '10px',
                                background: 'rgba(0,0,0,0.22)',
                                border: '1px solid rgba(255,255,255,0.06)',
                                display: 'flex',
                                flexDirection: 'column',
                                gap: '0.25rem',
                              }}>
                                <span style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>{item.label}</span>
                                <span style={{ fontSize: '1.15rem', fontWeight: 700, color: 'var(--text-primary)', fontVariantNumeric: 'tabular-nums' }}>{item.value}</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  );
                })()}
              </div>
            </section>
          </div>
        )}

        {/* Persistent Action Logs (Only shown on power subtab) */}
        {activeSubTab === 'power' && (
          <div className="glass-panel" style={{ 
            display: 'flex', 
            flexDirection: 'column', 
            overflow: 'hidden',
            minWidth: 0,
            maxHeight: '720px',
            background: 'rgba(15, 23, 42, 0.4)',
            borderLeft: '1px solid var(--glass-border)'
          }}>
            <div style={{ 
              padding: '1.25rem', 
              borderBottom: '1px solid var(--glass-border)', 
              display: 'flex', 
              justifyContent: 'space-between', 
              alignItems: 'center',
              background: 'rgba(0,0,0,0.2)'
            }}>
              <h3 style={{ fontSize: '0.95rem', display: 'flex', alignItems: 'center', gap: '0.5rem', margin: 0 }}>
                <FaHistory /> Action History
              </h3>
              <div style={{ display: 'flex', gap: '0.5rem' }}>
                <button className="btn-sm" onClick={downloadLogs} title="Download Logs"><FaDownload /></button>
                <button className="btn-sm danger" onClick={clearLogs} title="Clear Logs"><FaTrash /></button>
              </div>
            </div>

            <div style={{ flex: 1, overflowY: 'auto', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }} className="no-scrollbar">
              {logs.length === 0 ? (
                <div style={{ height: '100%', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', color: 'var(--text-secondary)', opacity: 0.5 }}>
                  <FaTerminal style={{ fontSize: '2.5rem', marginBottom: '0.75rem' }} />
                  <p style={{ margin: 0, fontSize: '0.85rem' }}>No activity recorded</p>
                </div>
              ) : (
                logs.map(log => (
                  <div key={log.id} style={{ 
                    padding: '0.75rem', 
                    borderRadius: '8px', 
                    background: 'rgba(255,255,255,0.03)',
                    borderLeft: `3px solid ${log.status === 'success' ? 'var(--success)' : log.status === 'error' ? 'var(--danger)' : 'var(--accent-color)'}`
                  }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.7rem', color: 'var(--text-secondary)', marginBottom: '0.35rem' }}>
                      <span style={{ fontWeight: 'bold', color: 'var(--text-primary)' }}>{log.action}</span>
                      <span>{log.timestamp}</span>
                    </div>
                    <div style={{ 
                      fontSize: '0.75rem', 
                      fontFamily: 'monospace', 
                      color: log.status === 'error' ? 'var(--danger)' : 'var(--text-primary)',
                      wordBreak: 'break-all',
                      opacity: 0.9
                    }}>
                      {log.output}
                    </div>
                  </div>
                ))
              )}
              <div ref={logEndRef} />
            </div>
          </div>
        )}

        {/* SUBTAB 2: CRON JOBS (cPanel style) */}
        {activeSubTab === 'cron' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem', overflowY: 'auto' }} className="no-scrollbar">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
              <div>
                <h3 style={{ fontSize: '1.35rem', fontWeight: 700, margin: 0, color: 'var(--text-primary)' }}>
                  Scheduled Tasks (Cron Manager)
                </h3>
                <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '0.25rem 0 0 0' }}>
                  Configure system and user crontab entries and manage periodic commands.
                </p>
              </div>
              <div style={{ display: 'flex', gap: '0.5rem' }}>
                <button onClick={fetchCronJobs} className="btn" style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.45rem 0.85rem' }}>
                  <FaSync className={loadingCron ? 'animate-spin' : ''} />
                  <span>Refresh</span>
                </button>
                <button 
                  onClick={() => setShowAddCronModal(true)} 
                  disabled={!isAdmin()}
                  className="btn primary" 
                  style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.45rem 0.85rem', opacity: !isAdmin() ? 0.5 : 1 }}
                >
                  <FaPlus />
                  <span>+ Add New Task</span>
                </button>
              </div>
            </div>

            {/* Add Cron Modal */}
            {showAddCronModal && (
              <div className="glass-panel" style={{ padding: '1.5rem', background: 'rgba(30, 41, 59, 0.7)', border: '1px solid var(--accent-color)' }}>
                <h4 style={{ margin: '0 0 1rem 0', fontSize: '1.1rem', color: 'var(--text-primary)' }}>Create New Cron Task</h4>
                
                {/* Presets */}
                <div style={{ marginBottom: '1rem' }}>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '0.4rem' }}>
                    QUICK PRESETS
                  </label>
                  <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                    {[
                      { label: 'Every Hour', expr: '0 * * * *' },
                      { label: 'Every Midnight (00:00)', expr: '0 0 * * *' },
                      { label: 'Every Sunday Midnight', expr: '0 0 * * 0' },
                      { label: 'Every 15 Minutes', expr: '*/15 * * * *' },
                      { label: 'At System Startup (@reboot)', expr: '@reboot' },
                    ].map(p => (
                      <button
                        key={p.label}
                        type="button"
                        onClick={() => setNewCronSchedule(p.expr)}
                        style={{
                          padding: '0.3rem 0.6rem',
                          fontSize: '0.75rem',
                          background: newCronSchedule === p.expr ? 'var(--accent-color)' : 'rgba(255,255,255,0.06)',
                          color: newCronSchedule === p.expr ? '#fff' : 'var(--text-secondary)',
                          border: '1px solid var(--glass-border)',
                          borderRadius: '6px',
                          cursor: 'pointer'
                        }}
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '200px 1fr', gap: '1rem', marginBottom: '1rem' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '0.3rem' }}>
                      CRON EXPRESSION (SCHEDULE)
                    </label>
                    <input 
                      type="text" 
                      value={newCronSchedule} 
                      onChange={e => setNewCronSchedule(e.target.value)} 
                      placeholder="0 0 * * *"
                      className="input-field"
                      style={{ width: '100%', fontFamily: 'monospace' }}
                    />
                  </div>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '0.3rem' }}>
                      COMMAND OR SCRIPT TO RUN
                    </label>
                    <input 
                      type="text" 
                      value={newCronCommand} 
                      onChange={e => setNewCronCommand(e.target.value)} 
                      placeholder="/usr/local/bin/backup.sh >> /var/log/backup.log 2>&1"
                      className="input-field"
                      style={{ width: '100%', fontFamily: 'monospace' }}
                    />
                  </div>
                </div>

                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                  <button onClick={() => setShowAddCronModal(false)} className="btn" style={{ padding: '0.45rem 1rem' }}>Cancel</button>
                  <button onClick={handleAddCron} className="btn primary" style={{ padding: '0.45rem 1.25rem' }}>Save Task</button>
                </div>
              </div>
            )}

            {/* Cron Jobs Table */}
            <div className="glass-panel" style={{ overflow: 'hidden' }}>
              <div style={{ overflowX: 'auto' }}>
                <table style={{ width: '100%', borderCollapse: 'separate', borderSpacing: 0, textAlign: 'left' }}>
                  <thead>
                    <tr style={{ background: 'rgba(255,255,255,0.02)' }}>
                      <th style={{ padding: '1rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Schedule</th>
                      <th style={{ padding: '1rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Command</th>
                      <th style={{ padding: '1rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>User</th>
                      <th style={{ padding: '1rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Status</th>
                      <th style={{ padding: '1rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)', textAlign: 'right' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {cronJobs.map(job => (
                      <tr key={job.id} className="table-row-hover">
                        <td style={{ padding: '0.85rem 1rem', fontFamily: 'monospace', color: 'var(--accent-color)', fontWeight: 600 }}>
                          {job.schedule}
                        </td>
                        <td style={{ padding: '0.85rem 1rem', fontFamily: 'monospace', fontSize: '0.85rem', color: 'var(--text-primary)' }}>
                          {job.command}
                        </td>
                        <td style={{ padding: '0.85rem 1rem', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                          <span style={{ padding: '2px 6px', borderRadius: '4px', background: 'rgba(255,255,255,0.05)' }}>
                            {job.user}
                          </span>
                        </td>
                        <td style={{ padding: '0.85rem 1rem' }}>
                          <span style={{ 
                            padding: '2px 8px', borderRadius: '4px', fontSize: '0.75rem', fontWeight: 600,
                            background: job.active ? 'rgba(52, 211, 153, 0.15)' : 'rgba(148, 163, 184, 0.15)',
                            color: job.active ? 'var(--success)' : 'var(--text-secondary)'
                          }}>
                            {job.active ? 'Active' : 'Disabled'}
                          </span>
                        </td>
                        <td style={{ padding: '0.85rem 1rem', textAlign: 'right' }}>
                          <button 
                            onClick={() => handleDeleteCron(job.id)} 
                            disabled={!isAdmin()}
                            className="btn-text danger"
                            title="Delete Task"
                            style={{ opacity: !isAdmin() ? 0.4 : 1 }}
                          >
                            <FaTrash />
                          </button>
                        </td>
                      </tr>
                    ))}
                    {cronJobs.length === 0 && !loadingCron && (
                      <tr>
                        <td colSpan={5} style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                          No scheduled tasks found.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* SUBTAB 3: DNS & /etc/hosts */}
        {activeSubTab === 'hosts' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem', overflowY: 'auto' }} className="no-scrollbar">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
              <div>
                <h3 style={{ fontSize: '1.35rem', fontWeight: 700, margin: 0, color: 'var(--text-primary)' }}>
                  DNS & /etc/hosts File Manager
                </h3>
                <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '0.25rem 0 0 0' }}>
                  Manage static DNS and local IP-to-hostname mappings.
                </p>
              </div>
              <div style={{ display: 'flex', gap: '0.5rem' }}>
                <button onClick={fetchHosts} className="btn" style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.45rem 0.85rem' }}>
                  <FaSync className={loadingHosts ? 'animate-spin' : ''} />
                  <span>Refresh</span>
                </button>
                <button 
                  onClick={() => setIsEditingRawHosts(!isEditingRawHosts)} 
                  className="btn" 
                  style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.45rem 0.85rem' }}
                >
                  <FaTerminal />
                  <span>{isEditingRawHosts ? 'Table View' : 'Edit Directly (Raw)'}</span>
                </button>
              </div>
            </div>

            {/* Inline Quick Add Form */}
            {!isEditingRawHosts && (
              <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', gap: '1rem', alignItems: 'flex-end', flexWrap: 'wrap' }}>
                <div style={{ flex: 1, minWidth: '160px' }}>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '0.3rem' }}>
                    IP ADDRESS
                  </label>
                  <input 
                    type="text" 
                    value={newHostIp} 
                    onChange={e => setNewHostIp(e.target.value)} 
                    placeholder="127.0.0.1 or 192.168.1.100" 
                    className="input-field" 
                    style={{ width: '100%', fontFamily: 'monospace' }}
                  />
                </div>
                <div style={{ flex: 2, minWidth: '220px' }}>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '0.3rem' }}>
                    HOSTNAMES (SPACE-SEPARATED)
                  </label>
                  <input 
                    type="text" 
                    value={newHostNames} 
                    onChange={e => setNewHostNames(e.target.value)} 
                    placeholder="app.local dev.example.com" 
                    className="input-field" 
                    style={{ width: '100%', fontFamily: 'monospace' }}
                  />
                </div>
                <button 
                  onClick={handleAddHostEntry}
                  disabled={!isAdmin()}
                  className="btn primary" 
                  style={{ padding: '0.55rem 1rem', display: 'flex', alignItems: 'center', gap: '0.4rem', opacity: !isAdmin() ? 0.5 : 1 }}
                >
                  <FaPlus />
                  <span>Add</span>
                </button>
              </div>
            )}

            {/* Raw Editor or Table */}
            {isEditingRawHosts ? (
              <div className="glass-panel" style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>You are editing /etc/hosts directly:</span>
                  <button 
                    onClick={handleSaveRawHosts} 
                    disabled={!isAdmin()}
                    className="btn primary" 
                    style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.45rem 1rem', opacity: !isAdmin() ? 0.5 : 1 }}
                  >
                    <FaSave />
                    <span>Save</span>
                  </button>
                </div>
                <textarea
                  value={rawHosts}
                  onChange={e => setRawHosts(e.target.value)}
                  rows={14}
                  style={{
                    width: '100%',
                    background: 'rgba(15, 23, 42, 0.7)',
                    border: '1px solid var(--glass-border)',
                    borderRadius: '8px',
                    padding: '1rem',
                    color: 'var(--accent-color)',
                    fontFamily: 'JetBrains Mono, monospace',
                    fontSize: '0.85rem',
                    outline: 'none',
                    resize: 'vertical'
                  }}
                />
              </div>
            ) : (
              <div className="glass-panel" style={{ overflow: 'hidden' }}>
                <div style={{ overflowX: 'auto' }}>
                  <table style={{ width: '100%', borderCollapse: 'separate', borderSpacing: 0, textAlign: 'left' }}>
                    <thead>
                      <tr style={{ background: 'rgba(255,255,255,0.02)' }}>
                        <th style={{ padding: '1rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>IP Address</th>
                        <th style={{ padding: '1rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Hostnames</th>
                        <th style={{ padding: '1rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)' }}>Raw Line</th>
                        <th style={{ padding: '1rem', color: 'var(--text-secondary)', fontWeight: 600, borderBottom: '1px solid var(--glass-border)', textAlign: 'right' }}>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {hostsEntries.map((h, i) => (
                        <tr key={i} className="table-row-hover">
                          <td style={{ padding: '0.85rem 1rem', fontFamily: 'monospace', color: 'var(--accent-color)', fontWeight: 600 }}>
                            {h.ip}
                          </td>
                          <td style={{ padding: '0.85rem 1rem' }}>
                            <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                              {h.hostnames.map(hn => (
                                <span key={hn} style={{ padding: '2px 8px', borderRadius: '4px', background: 'rgba(56, 189, 248, 0.1)', color: '#bae6fd', fontSize: '0.8rem', fontFamily: 'monospace' }}>
                                  {hn}
                                </span>
                              ))}
                            </div>
                          </td>
                          <td style={{ padding: '0.85rem 1rem', fontFamily: 'monospace', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                            {h.raw}
                          </td>
                          <td style={{ padding: '0.85rem 1rem', textAlign: 'right' }}>
                            <button
                              type="button"
                              className="btn-sm danger"
                              onClick={() => handleDeleteHostEntry(h)}
                              disabled={!isAdmin()}
                              title={!isAdmin() ? 'Admin role required' : 'Delete host entry'}
                              style={{ opacity: !isAdmin() ? 0.5 : 1 }}
                            >
                              <FaTrash />
                            </button>
                          </td>
                        </tr>
                      ))}
                      {hostsEntries.length === 0 && !loadingHosts && (
                        <tr>
                          <td colSpan={4} style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                            No host entries found.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}

        {/* SUBTAB 4: DISKS & PARTITIONS (cPanel style) */}
        {activeSubTab === 'disks' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem', overflowY: 'auto' }} className="no-scrollbar">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
              <div>
                <h3 style={{ fontSize: '1.35rem', fontWeight: 700, margin: 0, color: 'var(--text-primary)' }}>
                  Disks & Storage Partitions
                </h3>
                <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: '0.25rem 0 0 0' }}>
                  Monitor server disk partitions, filesystems and quotas in real time.
                </p>
              </div>
              <button onClick={fetchDisks} className="btn" style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', padding: '0.45rem 0.85rem' }}>
                <FaSync className={loadingDisks ? 'animate-spin' : ''} />
                <span>Refresh</span>
              </button>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '1.25rem' }}>
              {disks.map((d, idx) => {
                const isHigh = d.usage_percent > 85;
                const isMed = d.usage_percent > 65;
                const progressColor = isHigh ? 'var(--danger)' : isMed ? 'var(--warning)' : 'var(--success)';

                return (
                  <div key={idx} className="glass-panel" style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                        <div style={{
                          width: '40px', height: '40px', borderRadius: '10px',
                          background: 'rgba(56, 189, 248, 0.1)', color: 'var(--accent-color)',
                          display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '1.2rem'
                        }}>
                          <FaHdd />
                        </div>
                        <div>
                          <div style={{ fontWeight: 700, fontSize: '1rem', color: 'var(--text-primary)' }}>{d.name || 'Partition'}</div>
                          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>Mount: <span style={{ color: '#fff', fontFamily: 'monospace' }}>{d.mount_point}</span></div>
                        </div>
                      </div>
                      <span style={{
                        padding: '2px 8px', borderRadius: '4px', fontSize: '0.7rem', fontWeight: 700,
                        background: 'rgba(255,255,255,0.05)', color: 'var(--text-secondary)', textTransform: 'uppercase'
                      }}>
                        {d.fs_type}
                      </span>
                    </div>

                    {/* Usage Progress Bar */}
                    <div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.8rem', marginBottom: '0.35rem' }}>
                        <span style={{ color: 'var(--text-secondary)' }}>Usage</span>
                        <span style={{ fontWeight: 700, color: progressColor }}>{d.usage_percent.toFixed(1)}%</span>
                      </div>
                      <div style={{ width: '100%', height: '8px', background: 'rgba(255,255,255,0.08)', borderRadius: '4px', overflow: 'hidden' }}>
                        <div style={{
                          width: `${Math.min(100, Math.max(0, d.usage_percent))}%`,
                          height: '100%',
                          background: progressColor,
                          transition: 'width 0.5s ease'
                        }} />
                      </div>
                    </div>

                    {/* Stats metrics */}
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '0.5rem', textAlign: 'center', borderTop: '1px solid var(--glass-border)', paddingTop: '0.75rem' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)' }}>Used</div>
                        <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text-primary)' }}>{formatBytes(d.used_bytes)}</div>
                      </div>
                      <div>
                        <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)' }}>Free</div>
                        <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--success)' }}>{formatBytes(d.available_bytes)}</div>
                      </div>
                      <div>
                        <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)' }}>Total Capacity</div>
                        <div style={{ fontSize: '0.85rem', fontWeight: 600, color: 'var(--text-primary)' }}>{formatBytes(d.total_bytes)}</div>
                      </div>
                    </div>
                  </div>
                );
              })}
              {disks.length === 0 && !loadingDisks && (
                <div className="glass-panel" style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>
                  Scanning disk information or it is unavailable...
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default SystemManagement;
