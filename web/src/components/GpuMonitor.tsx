import React, { useState } from 'react';
import { useStats } from '../context/StatsContext';
import {
  FaMicrochip, FaThermometerHalf, FaBolt,
  FaMemory, FaTachometerAlt, FaInfoCircle
} from 'react-icons/fa';
import {
  AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid
} from 'recharts';

export const GpuMonitor: React.FC = () => {
  const { stats, history } = useStats();
  const [selectedGpuIndex, setSelectedGpuIndex] = useState<number>(0);

  const gpus = stats?.gpus || [];
  const activeGpu = gpus[selectedGpuIndex] || gpus[0];

  const formatBytes = (bytes: number): string => {
    if (!bytes || bytes === 0) return '0 MB';
    const mb = bytes / (1024 * 1024);
    if (mb >= 1024) {
      return `${(mb / 1024).toFixed(2)} GB`;
    }
    return `${Math.round(mb)} MB`;
  };

  const getTempColor = (temp: number): string => {
    if (temp <= 0) return '#94a3b8';
    if (temp < 60) return 'var(--success)'; // cool green
    if (temp < 75) return 'var(--warning)'; // warm yellow
    return 'var(--danger)'; // hot red
  };

  const getLoadColor = (load: number): string => {
    if (load < 50) return 'var(--accent-color)';
    if (load < 85) return '#a78bfa';
    return '#f43f5e';
  };

  if (!gpus || gpus.length === 0) {
    return (
      <div className="glass-panel" style={{ padding: '3rem', textAlign: 'center', borderRadius: '12px' }}>
        <FaMicrochip style={{ fontSize: '3rem', color: 'var(--text-secondary)', marginBottom: '1rem', opacity: 0.5 }} />
        <h3 style={{ fontSize: '1.4rem', marginBottom: '0.5rem' }}>No GPU Detected</h3>
        <p style={{ color: 'var(--text-secondary)', maxWidth: '500px', margin: '0 auto', fontSize: '0.9rem' }}>
          No active NVIDIA, AMD or Intel GPU was detected, or the GPU driver tools (nvidia-smi, intel_gpu_top) are not installed.
        </p>
      </div>
    );
  }

  const vramPercent = activeGpu && activeGpu.vram_total > 0
    ? Math.round((activeGpu.vram_used / activeGpu.vram_total) * 100)
    : 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem', height: '100%' }}>
      {/* Top Header Card */}
      <div className="glass-panel" style={{ padding: '1.25rem', borderRadius: '12px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <div style={{
              width: '44px', height: '44px', borderRadius: '10px',
              background: 'rgba(129, 140, 248, 0.15)', color: '#818cf8',
              display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '1.4rem'
            }}>
              <FaMicrochip />
            </div>
            <div>
              <h3 style={{ fontSize: '1.25rem', fontWeight: 700, margin: 0 }}>GPU Telemetry and Monitoring</h3>
              <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', margin: '2px 0 0 0' }}>
                Real-time GPU core load, VRAM usage, temperature and power consumption charts
              </p>
            </div>
          </div>

          {/* Multi-GPU Selector Tabs if multiple GPUs */}
          {gpus.length > 1 && (
            <div style={{ display: 'flex', gap: '0.5rem', background: 'rgba(255,255,255,0.05)', padding: '4px', borderRadius: '8px' }}>
              {gpus.map((g, idx) => (
                <button
                  key={idx}
                  onClick={() => setSelectedGpuIndex(idx)}
                  style={{
                    padding: '0.4rem 0.85rem',
                    borderRadius: '6px',
                    border: 'none',
                    cursor: 'pointer',
                    fontSize: '0.8rem',
                    fontWeight: 600,
                    background: selectedGpuIndex === idx ? 'var(--accent-color)' : 'transparent',
                    color: selectedGpuIndex === idx ? '#fff' : 'var(--text-secondary)',
                    transition: 'all 0.2s'
                  }}
                >
                  GPU {idx}: {g.vendor}
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* GPU Overview Cards */}
      {activeGpu && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '1rem' }}>
          {/* Card 1: Core Load */}
          <div className="glass-panel" style={{ padding: '1.25rem', borderRadius: '12px', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', color: 'var(--text-secondary)', fontSize: '0.8rem', fontWeight: 600 }}>
              <span>GPU CORE LOAD</span>
              <FaTachometerAlt style={{ color: getLoadColor(activeGpu.load) }} />
            </div>
            <div style={{ fontSize: '2rem', fontWeight: 800, color: getLoadColor(activeGpu.load), letterSpacing: '-0.02em' }}>
              {Math.round(activeGpu.load)}%
            </div>
            <div style={{ width: '100%', height: '6px', background: 'rgba(255,255,255,0.08)', borderRadius: '3px', overflow: 'hidden' }}>
              <div style={{
                width: `${Math.min(activeGpu.load, 100)}%`, height: '100%',
                background: getLoadColor(activeGpu.load), transition: 'width 0.3s ease'
              }} />
            </div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              {activeGpu.name}
            </div>
          </div>

          {/* Card 2: VRAM Memory */}
          <div className="glass-panel" style={{ padding: '1.25rem', borderRadius: '12px', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', color: 'var(--text-secondary)', fontSize: '0.8rem', fontWeight: 600 }}>
              <span>VRAM MEMORY</span>
              <FaMemory style={{ color: 'var(--pastel-lavender)' }} />
            </div>
            <div style={{ fontSize: '1.8rem', fontWeight: 800, color: '#e2e8f0', letterSpacing: '-0.02em' }}>
              {vramPercent}%
            </div>
            <div style={{ width: '100%', height: '6px', background: 'rgba(255,255,255,0.08)', borderRadius: '3px', overflow: 'hidden' }}>
              <div style={{
                width: `${vramPercent}%`, height: '100%',
                background: 'var(--pastel-lavender)', transition: 'width 0.3s ease'
              }} />
            </div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              {formatBytes(activeGpu.vram_used)} / {formatBytes(activeGpu.vram_total)}
            </div>
          </div>

          {/* Card 3: Temperature */}
          <div className="glass-panel" style={{ padding: '1.25rem', borderRadius: '12px', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', color: 'var(--text-secondary)', fontSize: '0.8rem', fontWeight: 600 }}>
              <span>GPU TEMPERATURE</span>
              <FaThermometerHalf style={{ color: getTempColor(activeGpu.temp) }} />
            </div>
            <div style={{ fontSize: '2rem', fontWeight: 800, color: getTempColor(activeGpu.temp), letterSpacing: '-0.02em' }}>
              {activeGpu.temp > 0 ? `${activeGpu.temp.toFixed(0)}°C` : 'N/A'}
            </div>
            <div style={{ width: '100%', height: '6px', background: 'rgba(255,255,255,0.08)', borderRadius: '3px', overflow: 'hidden' }}>
              <div style={{
                width: `${Math.min((activeGpu.temp / 100) * 100, 100)}%`, height: '100%',
                background: getTempColor(activeGpu.temp), transition: 'width 0.3s ease'
              }} />
            </div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              {activeGpu.temp < 60 ? 'Normal / Cool' : activeGpu.temp < 80 ? 'Warm / Under Load' : 'High Temperature'}
            </div>
          </div>

          {/* Card 4: Power Consumption / Hardware Spec */}
          <div className="glass-panel" style={{ padding: '1.25rem', borderRadius: '12px', display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', color: 'var(--text-secondary)', fontSize: '0.8rem', fontWeight: 600 }}>
              <span>POWER AND HARDWARE</span>
              <FaBolt style={{ color: 'var(--warning)' }} />
            </div>
            <div style={{ fontSize: '1.8rem', fontWeight: 800, color: 'var(--warning)', letterSpacing: '-0.02em' }}>
              {activeGpu.power_watts ? `${activeGpu.power_watts.toFixed(1)} W` : activeGpu.vendor}
            </div>
            <div style={{ fontSize: '0.8rem', color: '#fff', fontWeight: 500 }}>
              PCI: {activeGpu.pci_id || 'Yerel'}
            </div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              Vendor: <span style={{ color: 'var(--accent-color)', fontWeight: 600 }}>{activeGpu.vendor}</span>
            </div>
          </div>
        </div>
      )}

      {/* Real-time 60-Second Telemetry Charts */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(400px, 1fr))', gap: '1rem' }}>
        {/* Core Load Chart */}
        <div className="glass-panel" style={{ padding: '1.25rem', borderRadius: '12px' }}>
          <h4 style={{ margin: '0 0 1rem 0', fontSize: '0.95rem', color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <FaTachometerAlt style={{ color: 'var(--accent-color)' }} />
            GPU Load Over Time (%, 60 seconds)
          </h4>
          <div style={{ width: '100%', height: '220px' }}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={history} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="gpuLoadGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#7aa2c4" stopOpacity={0.8} />
                    <stop offset="95%" stopColor="#7aa2c4" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                <XAxis dataKey="time" hide />
                <YAxis domain={[0, 100]} stroke="var(--text-secondary)" fontSize={11} />
                <Tooltip
                  contentStyle={{ background: '#0f172a', border: '1px solid var(--glass-border)', borderRadius: '8px', fontSize: '0.8rem' }}
                  formatter={(val: unknown) => {
                    const num = typeof val === 'number' ? val : Number(val) || 0;
                    return [`${num.toFixed(1)}%`, 'GPU Load'];
                  }}
                />
                <Area
                  type="monotone"
                  dataKey={(d) => d.gpus?.[selectedGpuIndex]?.load || 0}
                  stroke="#7aa2c4"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#gpuLoadGrad)"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Temperature Chart */}
        <div className="glass-panel" style={{ padding: '1.25rem', borderRadius: '12px' }}>
          <h4 style={{ margin: '0 0 1rem 0', fontSize: '0.95rem', color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <FaThermometerHalf style={{ color: 'var(--danger)' }} />
            GPU Temperature Over Time (°C, 60 seconds)
          </h4>
          <div style={{ width: '100%', height: '220px' }}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={history} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="gpuTempGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#d98282" stopOpacity={0.8} />
                    <stop offset="95%" stopColor="#d98282" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                <XAxis dataKey="time" hide />
                <YAxis domain={[20, 100]} stroke="var(--text-secondary)" fontSize={11} />
                <Tooltip
                  contentStyle={{ background: '#0f172a', border: '1px solid var(--glass-border)', borderRadius: '8px', fontSize: '0.8rem' }}
                  formatter={(val: unknown) => {
                    const num = typeof val === 'number' ? val : Number(val) || 0;
                    return [`${num.toFixed(1)}°C`, 'GPU Temp'];
                  }}
                />
                <Area
                  type="monotone"
                  dataKey={(d) => d.gpus?.[selectedGpuIndex]?.temp || 0}
                  stroke="#d98282"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#gpuTempGrad)"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* GPU Device Detail Card */}
      <div className="glass-panel" style={{ padding: '1.5rem', borderRadius: '12px' }}>
        <h4 style={{ margin: '0 0 1rem 0', fontSize: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <FaInfoCircle style={{ color: 'var(--accent-color)' }} />
          GPU Hardware Details and Driver Info
        </h4>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '1rem', fontSize: '0.85rem' }}>
          <div style={{ background: 'rgba(255,255,255,0.03)', padding: '0.75rem', borderRadius: '8px' }}>
            <div style={{ color: 'var(--text-secondary)', marginBottom: '0.25rem' }}>Device Name</div>
            <div style={{ fontWeight: 600, color: '#fff' }}>{activeGpu.name}</div>
          </div>
          <div style={{ background: 'rgba(255,255,255,0.03)', padding: '0.75rem', borderRadius: '8px' }}>
            <div style={{ color: 'var(--text-secondary)', marginBottom: '0.25rem' }}>Vendor Architecture</div>
            <div style={{ fontWeight: 600, color: 'var(--accent-color)' }}>{activeGpu.vendor}</div>
          </div>
          <div style={{ background: 'rgba(255,255,255,0.03)', padding: '0.75rem', borderRadius: '8px' }}>
            <div style={{ color: 'var(--text-secondary)', marginBottom: '0.25rem' }}>PCI Bus ID</div>
            <div style={{ fontWeight: 600, fontFamily: 'monospace', color: 'var(--warning)' }}>{activeGpu.pci_id || '0000:01:00.0'}</div>
          </div>
          <div style={{ background: 'rgba(255,255,255,0.03)', padding: '0.75rem', borderRadius: '8px' }}>
            <div style={{ color: 'var(--text-secondary)', marginBottom: '0.25rem' }}>Driver Status</div>
            <div style={{ fontWeight: 600, color: activeGpu.error ? 'var(--danger)' : 'var(--success)' }}>
              {activeGpu.error ? `Warning: ${activeGpu.error}` : 'Active and Connected'}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default GpuMonitor;
