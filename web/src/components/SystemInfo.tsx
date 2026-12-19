import { useState, useEffect } from 'react';
import { FaMicrochip, FaMemory, FaServer, FaHdd, FaNetworkWired, FaDesktop } from 'react-icons/fa';
import { useAuth } from '../context/AuthContext';
import type { SystemInfo as SystemInfoData } from '../types';

function formatUptime(seconds: number): string {
    const days = Math.floor(seconds / (3600 * 24));
    const hours = Math.floor((seconds % (3600 * 24)) / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    return `${days}d ${hours}h ${minutes}m`;
}

function formatBytes(bytes: number): string {
    if (!bytes || bytes <= 0) return '0 B';
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), sizes.length - 1);
    const val = bytes / Math.pow(1024, i);
    return `${val >= 100 || i === 0 ? Math.round(val) : val.toFixed(1)} ${sizes[i]}`;
}

function formatFreqMhz(mhz?: number | null): string {
    if (!mhz || mhz <= 0) return 'N/A';
    if (mhz >= 1000) {
        return `${(mhz / 1000).toFixed(2)} GHz (${mhz} MHz)`;
    }
    return `${mhz} MHz`;
}

function formatCacheSize(kb: number): string {
    if (kb >= 1024) {
        const mb = kb / 1024;
        return `${Number.isInteger(mb) ? mb : mb.toFixed(1)} MB`;
    }
    return `${kb} KB`;
}

function formatLinkSpeed(mbps?: number | null): string {
    if (!mbps || mbps <= 0) return 'N/A';
    if (mbps >= 1000) {
        const gbps = mbps / 1000;
        const gbpsStr = Number.isInteger(gbps) ? gbps.toString() : gbps.toFixed(1);
        return `${gbpsStr} Gbps (${mbps} Mbps)`;
    }
    return `${mbps} Mbps`;
}

function SpecRow({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
    return (
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', gap: '1rem', fontSize: '0.9rem' }}>
            <span style={{ color: 'var(--text-secondary)' }}>{label}</span>
            <span style={{ fontWeight: 500, textAlign: 'right', fontFamily: mono ? 'monospace' : 'inherit', wordBreak: 'break-word' }}>
                {value}
            </span>
        </div>
    );
}

function SystemInfo() {
    const { canOperate } = useAuth();
    const [info, setInfo] = useState<SystemInfoData | null>(null);
    const [error, setError] = useState('');
    const [testingSpeed, setTestingSpeed] = useState(false);
    const [speedResult, setSpeedResult] = useState<{ download_mbps: number; upload_mbps: number; ping_ms: number } | null>(null);
    const [speedError, setSpeedError] = useState('');

    useEffect(() => {
        fetch('/api/system')
            .then(res => {
                if (!res.ok) throw new Error('Failed to fetch system info');
                return res.json();
            })
            .then(setInfo)
            .catch(err => setError(err.message));
    }, []);

    const runSpeedtest = async () => {
        setTestingSpeed(true);
        setSpeedError('');
        try {
            const res = await fetch('/api/system/speedtest', { method: 'POST' });
            if (!res.ok) {
                const raw = await res.text();
                let msg = raw || 'Speedtest failed';
                try {
                    const parsed = JSON.parse(raw);
                    if (typeof parsed === 'string') msg = parsed;
                    else if (parsed && typeof parsed.error === 'string') msg = parsed.error;
                    else if (parsed && typeof parsed.message === 'string') msg = parsed.message;
                } catch {
                    // keep plain text
                }
                throw new Error(msg);
            }
            const data = await res.json();
            setSpeedResult(data);
        } catch (err: unknown) {
            setSpeedError(err instanceof Error ? err.message : 'Speedtest failed');
        } finally {
            setTestingSpeed(false);
        }
    };

    if (error) return <div className="error-message">Error: {error}</div>;
    if (!info) return <div className="loading">Loading System Info...</div>;

    const hw = info.hardware;
    const board = hw?.board;
    const cpu = hw?.cpu;
    const gpuSpecs = hw?.gpu_specs && hw.gpu_specs.length > 0
        ? hw.gpu_specs
        : info.gpus.map(g => ({
            name: g.name,
            vendor: g.vendor,
            pci_id: g.pci_id,
            vram_total: g.vram_total,
            driver_version: null,
            pcie_link_speed: null,
            pcie_link_width: null,
        }));
    const nics = hw?.network_interfaces ?? [];
    const storage = hw?.storage_devices ?? [];

    const boardVendorModel = [board?.board_vendor, board?.board_name].filter(Boolean).join(' ')
        || [board?.sys_vendor, board?.product_name].filter(Boolean).join(' ')
        || 'N/A';
    const biosDisplay = [board?.bios_version, board?.bios_date].filter(Boolean).join(' • ') || 'N/A';

    return (
        <div className="system-info-container fade-in">
            <div className="glass-panel" style={{ maxWidth: '1040px', margin: '0 auto', padding: '2rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', marginBottom: '2rem', flexWrap: 'wrap', gap: '1rem' }}>
                    <div style={{ fontSize: '3.25rem', color: 'var(--accent-color)' }}>
                        <FaServer />
                    </div>
                    <div style={{ flex: '1 1 240px', minWidth: 0 }}>
                        <h2 style={{ margin: 0, color: 'var(--accent-color)', wordBreak: 'break-word' }}>{info.host_name}</h2>
                        <div style={{ color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
                            {info.os_name} {info.os_version} • Hardware Inventory
                        </div>
                    </div>
                </div>

                {/* System & Motherboard */}
                <div style={{ marginBottom: '2rem' }}>
                    <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem', borderBottom: '1px solid var(--glass-border)', paddingBottom: '0.5rem' }}>
                        <FaServer /> System &amp; Motherboard
                    </h3>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '1rem' }}>
                        <div className="glass-panel" style={{ padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                            <span style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>Hostname</span>
                            <span style={{ fontSize: '1.05rem', fontWeight: 600 }}>{info.host_name}</span>
                        </div>
                        <div className="glass-panel" style={{ padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                            <span style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>Operating System</span>
                            <span style={{ fontSize: '1.05rem', fontWeight: 600 }}>{info.os_name} {info.os_version}</span>
                        </div>
                        <div className="glass-panel" style={{ padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                            <span style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>Kernel</span>
                            <span style={{ fontSize: '1.05rem', fontWeight: 600 }}>{info.kernel_version}</span>
                        </div>
                        <div className="glass-panel" style={{ padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                            <span style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>Architecture</span>
                            <span style={{ fontSize: '1.05rem', fontWeight: 600 }}>{info.cpu_arch}</span>
                        </div>
                        <div className="glass-panel" style={{ padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                            <span style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>Uptime</span>
                            <span style={{ fontSize: '1.05rem', fontWeight: 600 }}>{formatUptime(info.uptime)}</span>
                        </div>
                        <div className="glass-panel" style={{ padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                            <span style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>System / Motherboard</span>
                            <span style={{ fontSize: '1.05rem', fontWeight: 600 }}>{boardVendorModel}</span>
                        </div>
                        <div className="glass-panel" style={{ padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                            <span style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>BIOS / UEFI</span>
                            <span style={{ fontSize: '1.05rem', fontWeight: 600 }}>{biosDisplay}</span>
                        </div>
                    </div>
                </div>

                {/* Processor & Cache + Memory */}
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '1.5rem', marginBottom: '2rem' }}>
                    <div>
                        <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem', borderBottom: '1px solid var(--glass-border)', paddingBottom: '0.5rem' }}>
                            <FaMicrochip /> Processor &amp; Cache
                        </h3>
                        <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
                            <SpecRow label="Model" value={cpu?.brand || 'Unknown'} />
                            <SpecRow label="Vendor" value={cpu?.vendor_id || 'Unknown'} />
                            <SpecRow
                                label="Cores / Threads"
                                value={`${cpu?.physical_cores ?? info.cpu_count} Physical / ${cpu?.logical_threads ?? info.cpu_count} Logical`}
                            />
                            <SpecRow label="Base Frequency" value={formatFreqMhz(cpu?.base_mhz)} />
                            <SpecRow label="Max Boost / Clock" value={formatFreqMhz(cpu?.max_mhz)} />
                            {cpu?.caches && cpu.caches.length > 0 && (
                                <div style={{ marginTop: '0.35rem', paddingTop: '0.65rem', borderTop: '1px solid var(--glass-border)', display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
                                    <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', fontWeight: 600 }}>Cache Hierarchy</span>
                                    {cpu.caches.map((cache, idx) => (
                                        <SpecRow
                                            key={idx}
                                            label={`L${cache.level} ${cache.cache_type}`}
                                            value={
                                                cache.ways_of_associativity
                                                    ? `${formatCacheSize(cache.size_kb)} (${cache.ways_of_associativity}-way)`
                                                    : formatCacheSize(cache.size_kb)
                                            }
                                        />
                                    ))}
                                </div>
                            )}
                        </div>
                    </div>

                    <div>
                        <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem', borderBottom: '1px solid var(--glass-border)', paddingBottom: '0.5rem' }}>
                            <FaMemory /> Memory
                        </h3>
                        <div className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                            <div>
                                <div style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginBottom: '0.25rem' }}>Total RAM</div>
                                <div style={{ fontSize: '1.5rem', fontWeight: 700, color: 'var(--accent-color)' }}>
                                    {formatBytes(info.total_memory)}
                                </div>
                            </div>
                            <div style={{ paddingTop: '0.75rem', borderTop: '1px solid var(--glass-border)' }}>
                                <div style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginBottom: '0.25rem' }}>Total Swap</div>
                                <div style={{ fontSize: '1.25rem', fontWeight: 600 }}>
                                    {info.total_swap > 0 ? formatBytes(info.total_swap) : 'Disabled (0 B)'}
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                {/* Graphics Hardware (GPU) */}
                {gpuSpecs.length > 0 && (
                    <div style={{ marginBottom: '2rem' }}>
                        <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem', borderBottom: '1px solid var(--glass-border)', paddingBottom: '0.5rem' }}>
                            <FaDesktop /> Graphics Hardware (GPU)
                        </h3>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '1rem' }}>
                            {gpuSpecs.map((gpu, idx) => (
                                <div key={idx} className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', marginBottom: '0.25rem' }}>
                                        <strong style={{ fontSize: '1.05rem' }}>{gpu.name}</strong>
                                        <span className="badge success">{gpu.vendor}</span>
                                    </div>
                                    <SpecRow label="PCI ID" value={gpu.pci_id || 'N/A'} mono />
                                    <SpecRow label="Total VRAM" value={gpu.vram_total > 0 ? formatBytes(gpu.vram_total) : 'N/A'} />
                                    <SpecRow label="Driver Version" value={gpu.driver_version || 'N/A'} mono />
                                    <SpecRow
                                        label="PCIe Link"
                                        value={
                                            gpu.pcie_link_speed || gpu.pcie_link_width
                                                ? `${gpu.pcie_link_speed || 'N/A'}${gpu.pcie_link_width ? ` (x${gpu.pcie_link_width})` : ''}`
                                                : 'N/A'
                                        }
                                    />
                                </div>
                            ))}
                        </div>
                    </div>
                )}

                {/* Network Interfaces */}
                <div style={{ marginBottom: '2rem' }}>
                    <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem', borderBottom: '1px solid var(--glass-border)', paddingBottom: '0.5rem' }}>
                        <FaNetworkWired /> Network Interfaces
                    </h3>
                    {nics.length === 0 ? (
                        <div className="glass-panel" style={{ padding: '1rem', color: 'var(--text-secondary)' }}>
                            No network interfaces detected.
                        </div>
                    ) : (
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '1rem' }}>
                            {nics.map((nic) => (
                                <div key={nic.name} className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', marginBottom: '0.25rem' }}>
                                        <strong style={{ fontSize: '1.05rem', fontFamily: 'monospace' }}>{nic.name}</strong>
                                        <span className={`badge ${nic.operstate === 'up' ? 'success' : 'secondary'}`}>
                                            {nic.is_wireless ? 'Wireless' : 'Wired'} • {nic.operstate}
                                        </span>
                                    </div>
                                    <SpecRow label="Driver" value={nic.driver || 'N/A'} mono />
                                    <SpecRow label="Link Speed" value={formatLinkSpeed(nic.speed_mbps)} />
                                    <SpecRow label="Duplex" value={nic.duplex || 'N/A'} />
                                    <SpecRow label="MAC Address" value={nic.mac_address || 'N/A'} mono />
                                    <SpecRow label="MTU" value={nic.mtu ? String(nic.mtu) : 'N/A'} />
                                </div>
                            ))}
                        </div>
                    )}
                </div>

                {/* Storage Hardware (SSD / NVMe / HDD) */}
                <div style={{ marginBottom: '2rem' }}>
                    <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '1rem', borderBottom: '1px solid var(--glass-border)', paddingBottom: '0.5rem' }}>
                        <FaHdd /> Storage Hardware (SSD / NVMe / HDD)
                    </h3>
                    {storage.length === 0 ? (
                        <div className="glass-panel" style={{ padding: '1rem', color: 'var(--text-secondary)' }}>
                            No physical block devices detected.
                        </div>
                    ) : (
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '1rem' }}>
                            {storage.map((disk) => (
                                <div key={disk.name} className="glass-panel" style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem', marginBottom: '0.25rem' }}>
                                        <strong style={{ fontSize: '1.05rem', fontFamily: 'monospace' }}>{disk.name}</strong>
                                        <span className="badge success">{disk.device_type}</span>
                                    </div>
                                    <SpecRow label="Model" value={disk.model || disk.vendor || 'Unknown'} />
                                    <SpecRow label="Capacity" value={formatBytes(disk.size_bytes)} />
                                    <SpecRow label="Firmware" value={disk.firmware || 'N/A'} mono />
                                    <SpecRow label="Serial" value={disk.serial || 'N/A'} mono />
                                    <SpecRow
                                        label="Block Size (Log / Phys)"
                                        value={
                                            disk.logical_block_size || disk.physical_block_size
                                                ? `${disk.logical_block_size ?? '?'} B / ${disk.physical_block_size ?? '?'} B`
                                                : 'N/A'
                                        }
                                    />
                                    <SpecRow
                                        label="Read-Ahead Cache"
                                        value={disk.read_ahead_kb !== null && disk.read_ahead_kb !== undefined ? `${disk.read_ahead_kb} KB` : 'N/A'}
                                    />
                                    <SpecRow label="Write Cache" value={disk.write_cache || 'N/A'} />
                                    <SpecRow label="I/O Scheduler" value={disk.scheduler || 'N/A'} mono />
                                </div>
                            ))}
                        </div>
                    )}
                </div>

                {/* Network Speedtest */}
                <div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', borderBottom: '1px solid var(--glass-border)', paddingBottom: '0.5rem' }}>
                        <h3 style={{ margin: 0 }}>Network Speedtest</h3>
                        <button
                            onClick={runSpeedtest}
                            disabled={testingSpeed || !canOperate()}
                            title={!canOperate() ? 'Operator role required to run speedtest' : 'Run Speedtest'}
                            className="btn primary"
                            style={{ padding: '0.4rem 1rem', display: 'flex', alignItems: 'center', gap: '0.5rem', opacity: !canOperate() ? 0.5 : 1 }}
                        >
                            {testingSpeed ? 'Testing...' : 'Run Speedtest'}
                        </button>
                    </div>
                    {speedError && <div style={{ color: 'var(--danger)', marginBottom: '1rem' }}>{speedError}</div>}
                    {speedResult && (
                        <div className="glass-panel" style={{ padding: '1.5rem', display: 'flex', justifyContent: 'space-around', textAlign: 'center' }}>
                            <div>
                                <div style={{ color: 'var(--text-secondary)', fontSize: '0.9rem', marginBottom: '0.5rem' }}>Download</div>
                                <div style={{ fontSize: '2rem', fontWeight: 'bold', color: 'var(--success)' }}>{speedResult.download_mbps.toFixed(2)}</div>
                                <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Mbps</div>
                            </div>
                            <div>
                                <div style={{ color: 'var(--text-secondary)', fontSize: '0.9rem', marginBottom: '0.5rem' }}>Upload</div>
                                <div style={{ fontSize: '2rem', fontWeight: 'bold', color: '#818cf8' }}>{speedResult.upload_mbps.toFixed(2)}</div>
                                <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Mbps</div>
                            </div>
                            <div>
                                <div style={{ color: 'var(--text-secondary)', fontSize: '0.9rem', marginBottom: '0.5rem' }}>Ping</div>
                                <div style={{ fontSize: '2rem', fontWeight: 'bold', color: 'var(--text-primary)' }}>{speedResult.ping_ms.toFixed(1)}</div>
                                <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>ms</div>
                            </div>
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
}

export default SystemInfo;
