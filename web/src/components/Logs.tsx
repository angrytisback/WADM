import { useState, useEffect, useRef } from 'react';
import { FaTrash, FaSync, FaDownload, FaSearch } from 'react-icons/fa';
import { useToast } from '../context/ToastContext';
import { useAuth } from '../context/AuthContext';

interface LogEntry {
    timestamp: string;
    level: string;
    message: string;
}

export default function Logs() {
    const [logs, setLogs] = useState<LogEntry[]>([]);
    const [loading, setLoading] = useState(true);
    const [autoRefresh, setAutoRefresh] = useState(true);
    const [levelFilter, setLevelFilter] = useState<'ALL' | 'ERROR' | 'WARN' | 'INFO' | 'DEBUG'>('ALL');
    const [searchQuery, setSearchQuery] = useState('');
    const { addToast } = useToast();
    const { isAdmin } = useAuth();
    const scrollRef = useRef<HTMLDivElement>(null);

    const fetchLogs = async () => {
        try {
            const res = await fetch('/api/logs');
            if (res.ok) {
                const data = await res.json();
                setLogs(data);
            }
        } catch (err) {
            console.error("Failed to fetch logs:", err);
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        fetchLogs();
    }, []);

    useEffect(() => {
        if (autoRefresh) {
            const interval = setInterval(fetchLogs, 2000);
            return () => clearInterval(interval);
        }
    }, [autoRefresh]);

    const filteredLogs = logs.filter((log) => {
        if (levelFilter !== 'ALL' && log.level.toUpperCase() !== levelFilter) {
            return false;
        }
        if (searchQuery.trim()) {
            const q = searchQuery.trim().toLowerCase();
            return (
                log.message.toLowerCase().includes(q) ||
                log.level.toLowerCase().includes(q) ||
                log.timestamp.toLowerCase().includes(q)
            );
        }
        return true;
    });

    useEffect(() => {
        if (scrollRef.current && autoRefresh && !searchQuery.trim() && levelFilter === 'ALL') {
            scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
        }
    }, [logs, autoRefresh, searchQuery, levelFilter]);

    const clearLogs = async () => {
        try {
            const res = await fetch('/api/logs/clear', { method: 'POST' });
            if (res.ok) {
                setLogs([]);
                addToast("Logs cleared", "success");
            }
        } catch {
            addToast("Failed to clear logs", "error");
        }
    };

    const downloadLogs = () => {
        const text = filteredLogs.map(l => `[${l.timestamp}] ${l.level}: ${l.message}`).join('\n');
        const blob = new Blob([text], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `wadm_logs_${new Date().toISOString().split('T')[0]}.log`;
        a.click();
    };

    const getLevelColor = (level: string) => {
        switch (level.toUpperCase()) {
            case 'ERROR': return 'var(--danger)';
            case 'WARN': return 'var(--warning)';
            case 'INFO': return '#60a5fa';
            case 'DEBUG': return '#94a3b8';
            default: return 'var(--text-secondary)';
        }
    };

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem', height: 'calc(100vh - 180px)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.75rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
                    <div className="glass-panel" style={{ padding: '0.4rem 1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <input 
                            type="checkbox" 
                            id="auto-refresh" 
                            checked={autoRefresh} 
                            onChange={(e) => setAutoRefresh(e.target.checked)}
                            style={{ cursor: 'pointer' }}
                        />
                        <label htmlFor="auto-refresh" style={{ fontSize: '0.9rem', cursor: 'pointer' }}>Auto-refresh</label>
                    </div>
                    <select
                        aria-label="Filter by log level"
                        value={levelFilter}
                        onChange={(e) => setLevelFilter(e.target.value as 'ALL' | 'ERROR' | 'WARN' | 'INFO' | 'DEBUG')}
                        className="input-field"
                        style={{ width: 'auto', padding: '0.4rem 0.75rem', fontSize: '0.85rem' }}
                    >
                        <option value="ALL" style={{ background: '#0f172a' }}>All Levels</option>
                        <option value="ERROR" style={{ background: '#0f172a' }}>ERROR</option>
                        <option value="WARN" style={{ background: '#0f172a' }}>WARN</option>
                        <option value="INFO" style={{ background: '#0f172a' }}>INFO</option>
                        <option value="DEBUG" style={{ background: '#0f172a' }}>DEBUG</option>
                    </select>
                    <div style={{ position: 'relative', minWidth: '220px' }}>
                        <FaSearch style={{ position: 'absolute', left: '0.7rem', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-secondary)', fontSize: '0.8rem' }} />
                        <input
                            type="search"
                            aria-label="Search logs"
                            placeholder="Search logs..."
                            value={searchQuery}
                            onChange={(e) => setSearchQuery(e.target.value)}
                            className="input-field"
                            style={{ padding: '0.4rem 0.75rem 0.4rem 2rem', fontSize: '0.85rem' }}
                        />
                    </div>
                    <span style={{ color: 'var(--text-secondary)', fontSize: '0.9rem' }}>
                        {filteredLogs.length} / {logs.length} entries
                    </span>
                </div>
                <div style={{ display: 'flex', gap: '0.75rem' }}>
                    <button className="btn-sm" onClick={fetchLogs} title="Refresh Now">
                        <FaSync className={loading ? 'spin' : ''} />
                    </button>
                    <button className="btn-sm" onClick={downloadLogs} title="Download Logs">
                        <FaDownload />
                    </button>
                    <button className="btn-sm danger" onClick={clearLogs} disabled={!isAdmin()} title={!isAdmin() ? "Admin role required to clear logs" : "Clear Logs"} style={{ opacity: !isAdmin() ? 0.4 : 1 }}>
                        <FaTrash />
                    </button>
                </div>
            </div>

            <div 
                ref={scrollRef}
                className="glass-panel" 
                style={{ 
                    flex: 1, 
                    padding: '1.5rem', 
                    fontFamily: '"Fira Code", monospace', 
                    fontSize: '0.85rem', 
                    overflowY: 'auto',
                    background: 'rgba(0,0,0,0.3)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '0.25rem'
                }}
            >
                {filteredLogs.length === 0 ? (
                    <div style={{ textAlign: 'center', color: 'var(--text-secondary)', marginTop: '2rem' }}>
                        {logs.length === 0 ? 'No logs available.' : 'No log entries match the current filter.'}
                    </div>
                ) : (
                    filteredLogs.map((log, i) => (
                        <div key={i} style={{ display: 'flex', gap: '1rem', borderBottom: '1px solid rgba(255,255,255,0.03)', paddingBottom: '2px' }}>
                            <span style={{ color: 'var(--text-secondary)', minWidth: '150px' }}>{log.timestamp}</span>
                            <span style={{ 
                                color: getLevelColor(log.level), 
                                fontWeight: 700, 
                                minWidth: '60px',
                                textAlign: 'right'
                            }}>[{log.level}]</span>
                            <span style={{ color: 'var(--text-primary)', wordBreak: 'break-all' }}>{log.message}</span>
                        </div>
                    ))
                )}
            </div>

            <style>{`
                .spin { animation: spin 1s linear infinite; }
                @keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
            `}</style>
        </div>
    );
}
