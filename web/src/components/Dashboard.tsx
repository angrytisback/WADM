import { useState, useEffect, type ReactNode } from 'react';
import {
    DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type DragEndEvent,
} from '@dnd-kit/core';
import { SortableContext, rectSortingStrategy, sortableKeyboardCoordinates } from '@dnd-kit/sortable';
import { FaEye, FaEyeSlash } from 'react-icons/fa';
import { SortableItem } from './SortableItem';
import SitesOverviewWidget from './SitesOverviewWidget';
import { useLayout } from '../context/LayoutContext';
import { CircularProgress } from './CircularProgress';
import { SplitCircularProgress } from './SplitCircularProgress';
import type { SystemStats, GpuStats } from '../types';
import { useToast } from '../context/ToastContext';
import { useSystem } from '../context/SystemContext';
import { useJobs } from '../context/JobContext';

interface DashboardProps {
    stats: SystemStats | null;
    onNavigate: (tab: string) => void;
}

const formatUptime = (seconds: number) => {
    const days = Math.floor(seconds / (3600 * 24));
    const hours = Math.floor((seconds % (3600 * 24)) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    return `${days}d ${hours}h ${minutes}m`;
};

const WIDGET_LABELS: Record<string, string> = {
    'system-load': 'System Load',
    'docker-containers': 'Docker Containers',
    'package-updates': 'Package Updates',
    'active-services': 'Active Services',
    'system-health': 'System Health',
    'sites-overview': 'Sites',
};

const Icons = {
    Chart: () => <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><line x1="18" y1="20" x2="18" y2="10"></line><line x1="12" y1="20" x2="12" y2="4"></line><line x1="6" y1="20" x2="6" y2="14"></line></svg>,
    Activity: () => <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline></svg>,
    Box: () => <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path><polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline><line x1="12" y1="22.08" x2="12" y2="12"></line></svg>,
    Package: () => <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><line x1="16.5" y1="9.4" x2="7.5" y2="4.21"></line><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path><polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline><line x1="12" y1="22.08" x2="12" y2="12"></line></svg>,
    Server: () => <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect x="2" y="2" width="20" height="8" rx="2" ry="2"></rect><rect x="2" y="14" width="20" height="8" rx="2" ry="2"></rect><line x1="6" y1="6" x2="6.01" y2="6"></line><line x1="6" y1="18" x2="6.01" y2="18"></line></svg>,
    Alert: () => <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>,
    Check: () => <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>
};

export default function Dashboard({ stats, onNavigate }: DashboardProps) {
    const { addToast } = useToast();
    const { systemInfo } = useSystem();
    const { trackJob } = useJobs();
    const { editMode, widgets, moveWidget, toggleHideWidget } = useLayout();
    const sensors = useSensors(
        useSensor(PointerSensor, { activationConstraint: { distance: 5 } }),
        useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
    );
    const canManage = systemInfo?.is_root || systemInfo?.has_sudo;
    const privilegeHint = !canManage ? "Root or Sudo privileges required" : "";
    const [updatingAll, setUpdatingAll] = useState(false);
    const [flushingMem, setFlushingMem] = useState(false);

    const handleQuickFlush = async () => {
        setFlushingMem(true);
        try {
            const res = await fetch('/api/system/maintenance', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ action: 'memory_flush' })
            });
            const data = await res.json();
            if (res.ok && data.success !== false) {
                addToast(data.message || 'RAM Flushed successfully', 'success');
            } else {
                addToast(data.message || 'Flush failed', 'error');
            }
        } catch {
            addToast('Network error during memory flush', 'error');
        } finally {
            setFlushingMem(false);
        }
    };

    if (!stats) return <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-secondary)' }}>Loading System Stats...</div>;

    const memPercent = (stats.ram_used / stats.ram_total) * 100;
    const swapPercent = stats.swap_total > 0 ? (stats.swap_used / stats.swap_total) * 100 : 0;

    const rxRate = stats.network_rx / 2;
    const txRate = stats.network_tx / 2;
    const maxSpeed = stats.network_max_speed || 125000000;
    const rxPercent = (rxRate / maxSpeed) * 100;
    const txPercent = (txRate / maxSpeed) * 100;

    const formatRate = (bytes: number) => {
        if (bytes === 0) return '0 B/s';
        const k = 1024;
        const sizes = ['B/s', 'KB/s', 'MB/s', 'GB/s'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    };

    const networkContent = (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '2px', alignItems: 'center' }}>
            <span style={{ color: 'var(--pastel-lavender)', fontSize: '0.8rem' }}>↓ {formatRate(rxRate)}</span>
            <span style={{ color: 'var(--accent-color)', fontSize: '0.8rem' }}>↑ {formatRate(txRate)}</span>
        </div>
    );

    const gpuContent = (gpu: GpuStats) => {
        const vramPercent = gpu.vram_total > 0 ? (gpu.vram_used / gpu.vram_total) * 100 : 0;
        return (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '2px', alignItems: 'center' }}>
                <span style={{ color: 'var(--pastel-lavender)', fontSize: '0.76rem', fontWeight: 700 }}>GPU {Math.round(gpu.load)}%</span>
                <span style={{ color: 'var(--accent-color)', fontSize: '0.76rem', fontWeight: 700 }}>VRAM {Math.round(vramPercent)}%</span>
            </div>
        );
    };


    const cards: Record<string, ReactNode> = {
        'system-load': (
                <div
                    className="glass-panel"
                    style={{ padding: '2rem', display: 'flex', flexDirection: 'column', gap: '1.5rem', overflow: 'hidden' }}
                >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                            <div style={{ padding: '0.5rem', background: 'rgba(122, 162, 196, 0.12)', borderRadius: '8px', color: 'var(--accent-color)' }}>
                                <Icons.Activity />
                            </div>
                            <h3 style={{ fontSize: '1.25rem', margin: 0, fontWeight: 600 }}>System Load</h3>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                            <button
                                onClick={handleQuickFlush}
                                disabled={flushingMem || !canManage}
                                style={{
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: '0.4rem',
                                    background: 'rgba(124, 196, 160, 0.14)',
                                    color: 'var(--success)',
                                    border: '1px solid rgba(124, 196, 160, 0.3)',
                                    borderRadius: '6px',
                                    padding: '0.35rem 0.75rem',
                                    fontSize: '0.8rem',
                                    cursor: (flushingMem || !canManage) ? 'not-allowed' : 'pointer',
                                    fontWeight: 600,
                                    opacity: !canManage ? 0.6 : 1
                                }}
                                title={!canManage ? privilegeHint : "Quickly drop PageCache, dentries, and inodes to reclaim RAM"}
                            >
                                {flushingMem ? 'Flushing...' : 'Flush RAM'}
                            </button>
                            <span onClick={() => onNavigate('usage')} style={{ fontSize: '0.9rem', color: 'var(--accent-color)', fontWeight: 500, cursor: 'pointer' }}>View Details →</span>
                        </div>
                    </div>

                    <div style={{ 
                        display: 'flex', 
                        gap: '2.5rem', 
                        overflowX: 'auto', 
                        padding: '0.5rem 1rem 1.5rem 1rem',
                        justifyContent: stats.gpus.length > 2 ? 'flex-start' : 'center',
                        alignItems: 'center'
                    }} className="custom-scroll">
                        <div style={{ flexShrink: 0 }}><CircularProgress value={stats.cpu_usage} color="var(--accent-color)" size={130} strokeWidth={10} label="CPU" /></div>
                        <div style={{ flexShrink: 0 }}><CircularProgress value={memPercent} color="var(--success)" size={130} strokeWidth={10} label="RAM" /></div>
                        
                        {stats.gpus.map((gpu, idx) => (
                            <div key={idx} style={{ flexShrink: 0 }}>
                                <SplitCircularProgress 
                                    leftValue={gpu.load}
                                    rightValue={gpu.vram_total > 0 ? (gpu.vram_used / gpu.vram_total) * 100 : 0}
                                    size={130}
                                    strokeWidth={10}
                                    label={gpu.vendor}
                                    sublabel={gpu.name.split(' - ')[1]?.split(' ')[0] || gpu.name}

                                    customValueText={gpu.error ? (
                                        <div style={{ color: 'var(--warning)', fontSize: '0.7rem', textAlign: 'center' }}>DRV ERR</div>
                                    ) : gpuContent(gpu)}
                                />
                            </div>
                        ))}

                        {stats.swap_total > 0 && stats.gpus.length === 0 && (
                            <div style={{ flexShrink: 0 }}><CircularProgress value={swapPercent} color="var(--warning)" size={130} strokeWidth={10} label="Swap" /></div>
                        )}
                        
                        <div style={{ flexShrink: 0 }}>
                            <SplitCircularProgress
                                leftValue={rxPercent}
                                rightValue={txPercent}
                                size={130}
                                strokeWidth={10}
                                label="Network"
                                sublabel={stats.network_interface}
                                customValueText={networkContent}
                            />
                        </div>
                    </div>

                    {stats.gpus.some(g => g.error) && (
                        <div style={{ 
                            fontSize: '0.85rem', color: 'var(--warning)', textAlign: 'center', 
                            padding: '0.5rem', background: 'rgba(251, 191, 36, 0.05)', borderRadius: '8px',
                            border: '1px solid rgba(251, 191, 36, 0.1)'
                        }}>
                            <strong>Notice:</strong> One or more GPUs reported driver issues. Ensure appropriate SMI tools are installed.
                        </div>
                    )}
                </div>
        ),
        'docker-containers': (
                <div
                    className="glass-panel"
                    onClick={() => canManage ? onNavigate('docker') : addToast(privilegeHint, "warning")}
                    style={{ padding: '2rem', cursor: 'pointer', display: 'flex', flexDirection: 'column', gap: '1rem', alignItems: 'center', justifyContent: 'center', opacity: !canManage ? 0.7 : 1 }}
                    title={privilegeHint}
                >
                    <div style={{ padding: '1rem', background: 'rgba(122, 162, 196, 0.12)', borderRadius: '50%', color: 'var(--accent-color)', marginBottom: '0.5rem' }}>
                        <Icons.Box />
                    </div>
                    <div style={{ fontSize: '3.5rem', fontWeight: 700, color: 'var(--text-primary)', lineHeight: 1 }}>
                        {stats.active_containers || 0}
                    </div>
                    <div style={{ textAlign: 'center' }}>
                        <div style={{ fontSize: '1.1rem', fontWeight: 600, color: 'var(--text-primary)' }}>Docker Containers</div>
                        <div style={{ fontSize: '0.9rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>Running Active</div>
                    </div>
                </div>
        ),
        'package-updates': (
                <div
                    className="glass-panel"
                    style={{ padding: '2rem', display: 'flex', flexDirection: 'column', gap: '1rem', alignItems: 'center', justifyContent: 'center', position: 'relative' }}
                >
                    <div
                        onClick={() => canManage ? onNavigate('packages') : addToast(privilegeHint, "warning")}
                        style={{ cursor: 'pointer', display: 'flex', flexDirection: 'column', alignItems: 'center', width: '100%', opacity: !canManage ? 0.7 : 1 }}
                        title={privilegeHint}
                    >
                        <div style={{ padding: '1rem', background: 'rgba(217, 181, 116, 0.12)', borderRadius: '50%', color: 'var(--warning)', marginBottom: '0.5rem' }}>
                            <Icons.Package />
                        </div>
                        <div style={{ fontSize: '3.5rem', fontWeight: 700, color: 'var(--text-primary)', lineHeight: 1 }}>
                            {stats.upgradable_packages || 0}
                        </div>
                        <div style={{ textAlign: 'center' }}>
                            <div style={{ fontSize: '1.1rem', fontWeight: 600, color: 'var(--text-primary)' }}>Package Updates</div>
                            <div style={{ fontSize: '0.9rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>Available to Install</div>
                        </div>
                    </div>
                    {stats.upgradable_packages > 0 && (
                        <button
                            className="btn-primary"
                            style={{ marginTop: '0.5rem', width: '80%', display: 'flex', justifyContent: 'center', alignItems: 'center', gap: '0.5rem' }}
                            disabled={updatingAll || !canManage}
                            title={privilegeHint}
                            onClick={async (e) => {
                                e.stopPropagation();
                                if (!canManage) return;
                                setUpdatingAll(true);
                                try {
                                    const res = await fetch('/api/packages/update-all', { method: 'POST' });
                                    if (res.ok) {
                                        const data = await res.json();
                                        if (data && data.job_id) {
                                            trackJob(data.job_id, 'System Packages Upgrade');
                                        }
                                        addToast('System update started.', 'success');
                                    } else {
                                        addToast('Failed to start update.', 'error');
                                    }
                                } catch {
                                    addToast('Network error', 'error');
                                } finally {
                                    setUpdatingAll(false);
                                }
                            }}
                        >
                            {updatingAll ? 'Updating...' : 'Update All'}
                        </button>
                    )}
                </div>
        ),
        'active-services': (
                <div
                    className="glass-panel"
                    onClick={() => canManage ? onNavigate('services') : addToast(privilegeHint, "warning")}
                    style={{ padding: '2rem', cursor: 'pointer', display: 'flex', flexDirection: 'column', gap: '1rem', alignItems: 'center', justifyContent: 'center', opacity: !canManage ? 0.7 : 1 }}
                    title={privilegeHint}
                >
                    <div style={{ padding: '1rem', background: 'rgba(124, 196, 160, 0.12)', borderRadius: '50%', color: 'var(--success)', marginBottom: '0.5rem' }}>
                        <Icons.Server />
                    </div>
                    <div style={{ fontSize: '3.5rem', fontWeight: 700, color: 'var(--text-primary)', lineHeight: 1 }}>
                        {stats.active_services || 0}
                    </div>
                    <div style={{ textAlign: 'center' }}>
                        <div style={{ fontSize: '1.1rem', fontWeight: 600, color: 'var(--text-primary)' }}>Active Services</div>
                        <div style={{ fontSize: '0.9rem', color: 'var(--success)', marginTop: '0.25rem', fontWeight: 500 }}>System Operational</div>
                    </div>
                </div>
        ),
        'sites-overview': <SitesOverviewWidget onNavigate={onNavigate} />,
        'system-health': (
                <div
                    className="glass-panel"
                    onClick={() => canManage ? onNavigate('services') : addToast(privilegeHint, "warning")}
                    style={{ padding: '2rem', cursor: 'pointer', display: 'flex', flexDirection: 'column', gap: '1rem', alignItems: 'center', justifyContent: 'center', opacity: !canManage ? 0.7 : 1 }}
                    title={privilegeHint}
                >
                    <div style={{ padding: '1rem', background: stats.failed_services > 0 ? 'rgba(217, 130, 130, 0.12)' : 'rgba(124, 196, 160, 0.12)', borderRadius: '50%', color: stats.failed_services > 0 ? 'var(--danger)' : 'var(--success)', marginBottom: '0.5rem' }}>
                        {stats.failed_services > 0 ? <Icons.Alert /> : <Icons.Check />}
                    </div>
                    <div style={{ fontSize: '3.5rem', fontWeight: 700, color: stats.failed_services > 0 ? 'var(--danger)' : 'var(--success)', lineHeight: 1 }}>
                        {stats.failed_services || 0}
                    </div>
                    <div style={{ textAlign: 'center' }}>
                        <div style={{ fontSize: '1.1rem', fontWeight: 600, color: 'var(--text-primary)' }}>Critical Errors</div>
                        <div style={{ fontSize: '0.9rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
                            {stats.failed_services > 0 ? 'Attention Needed' : 'No Issues Found'}
                        </div>
                    </div>
                </div>
        ),
    };

    const shownWidgets = widgets.filter((w) => editMode || !w.hidden);

    const handleDragEnd = (event: DragEndEvent) => {
        const { active, over } = event;
        if (!over || active.id === over.id) return;
        const toIndex = widgets.findIndex((w) => w.id === over.id);
        if (toIndex >= 0) moveWidget(String(active.id), toIndex);
    };

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '2rem', height: '100%' }}>
            <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={handleDragEnd}>
                <SortableContext items={shownWidgets.map((w) => w.id)} strategy={rectSortingStrategy}>
                    <div className="dashboard-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '1.5rem' }}>
                        {shownWidgets.map((w) => (
                            <SortableItem
                                key={w.id}
                                id={w.id}
                                label={WIDGET_LABELS[w.id] ?? w.id}
                                editing={editMode}
                                handle="corner"
                                style={{
                                    display: 'grid',
                                    gridColumn: w.id === 'system-load' ? '1 / -1' : undefined,
                                    opacity: editMode && w.hidden ? 0.45 : undefined,
                                }}
                                actions={
                                    <button
                                        type="button"
                                        aria-label={`${w.hidden ? 'Show' : 'Hide'} ${WIDGET_LABELS[w.id] ?? w.id}`}
                                        aria-pressed={w.hidden}
                                        title={w.hidden ? 'Show widget' : 'Hide widget'}
                                        onClick={() => toggleHideWidget(w.id)}
                                        style={{ background: 'transparent', border: 'none', color: 'var(--text-secondary)', cursor: 'pointer', padding: '0.25rem' }}
                                    >
                                        {w.hidden ? <FaEyeSlash aria-hidden="true" /> : <FaEye aria-hidden="true" />}
                                    </button>
                                }
                            >
                                {cards[w.id]}
                            </SortableItem>
                        ))}
                    </div>
                </SortableContext>
            </DndContext>

            <div style={{ marginTop: 'auto', paddingTop: '2rem' }}>
                <DashboardFooter />
            </div>
        </div>
    );
}

interface SystemFooterInfo {
    host_name?: string;
    os_name?: string;
    os_version?: string;
    uptime?: number;
    cpu_temp?: number;
    gpu_temp?: number;
}

function DashboardFooter() {
    const [info, setInfo] = useState<SystemFooterInfo | null>(null);

    useEffect(() => {
        fetch('/api/system')
            .then(res => res.json())
            .then(setInfo)
            .catch(() => { });
    }, []);

    if (!info) return null;

    return (
        <div className="glass-panel" style={{ padding: '1.5rem', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '1.5rem' }}>
            <div>
                <div style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginBottom: '0.2rem' }}>HOSTNAME</div>
                <div style={{ fontWeight: 600, fontSize: '1.1rem' }}>{info.host_name}</div>
            </div>
            <div>
                <div style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginBottom: '0.2rem' }}>OS</div>
                <div style={{ fontWeight: 500 }}>{info.os_name} {info.os_version}</div>
            </div>
            <div>
                <div style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginBottom: '0.2rem' }}>UPTIME</div>
                <div style={{ fontWeight: 500 }}>{formatUptime(info.uptime || 0)}</div>
            </div>
            <div>
                <div style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginBottom: '0.2rem' }}>TEMPERATURES</div>
                <div style={{ display: 'flex', gap: '1rem', fontWeight: 600 }}>
                    {info.cpu_temp && (
                        <div style={{ color: 'var(--success)' }}>CPU: {info.cpu_temp.toFixed(1)}°C</div>
                    )}
                    {info.gpu_temp && (
                        <div style={{ color: 'var(--pastel-lavender)' }}>GPU: {info.gpu_temp.toFixed(0)}°C</div>
                    )}
                    {!info.cpu_temp && !info.gpu_temp && <div style={{ color: 'var(--text-secondary)' }}>N/A</div>}
                </div>
            </div>
        </div>
    );
}
