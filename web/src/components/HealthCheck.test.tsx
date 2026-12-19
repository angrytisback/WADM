import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import HealthCheck from './HealthCheck';

function makeJsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const healthyStats = {
  cpu_usage: 24,
  ram_total: 1000,
  ram_used: 400,
  swap_total: 500,
  swap_used: 50,
  disk_total: 1000,
  disk_used: 350,
  network_rx: 0,
  network_tx: 0,
  active_services: 18,
  failed_services: 0,
  active_containers: 2,
  upgradable_packages: 0,
  network_interface: 'eth0',
  network_max_speed: 1000,
  gpus: [],
  cpu_temp: 45,
};

const healthyInfo = {
  os_name: 'Ubuntu',
  os_version: '24.04',
  kernel_version: '6.8.0',
  host_name: 'node-alpha',
  uptime: 90060,
  cpu_arch: 'x86_64',
  cpu_count: 8,
  total_memory: 1000,
  used_memory: 400,
  total_swap: 500,
  used_swap: 50,
  username: 'root',
  has_sudo: true,
  is_root: true,
  gpus: [],
  smart: [
    {
      name: '/dev/nvme0n1',
      model: 'Samsung 980',
      serial: 'S123',
      health: 'PASSED',
      temperature: 38,
      power_on_hours: 1200,
    },
  ],
};

const healthyDeps = {
  dependencies: [
    { name: 'Docker', command: 'docker', installed: true, optional: false },
    { name: 'smartctl', command: 'smartctl', installed: true, optional: true },
  ],
  critical_missing: false,
};

beforeEach(() => {
  vi.unstubAllGlobals();
});

describe('HealthCheck', () => {
  it('renders live passing metrics from all backend endpoints', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url === '/api/health') return makeJsonResponse({ status: 'ok' });
        if (url === '/health/ready') return makeJsonResponse({ status: 'ok', ready: true, checks: { db: 'ok' } });
        if (url === '/api/system/stats') return makeJsonResponse(healthyStats);
        if (url === '/api/system/info') return makeJsonResponse(healthyInfo);
        if (url === '/api/system/dependencies') return makeJsonResponse(healthyDeps);
        return makeJsonResponse({}, 404);
      }),
    );

    render(<HealthCheck onNavigate={vi.fn()} />);

    expect(await screen.findByText('5/5 Passing')).toBeInTheDocument();
    expect(screen.getByText('18 Active')).toBeInTheDocument();
    expect(screen.getByText('1 Disks OK')).toBeInTheDocument();
    expect(screen.getByText('2/2 Installed')).toBeInTheDocument();
    expect(screen.getByText('/dev/nvme0n1 (Samsung 980)')).toBeInTheDocument();
    expect(screen.getByText('db: ok')).toBeInTheDocument();
  });

  it('renders degraded/failing states and click-through navigation when issues exist', async () => {
    const onNavigate = vi.fn();
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url === '/api/health') return makeJsonResponse({ status: 'ok' });
        if (url === '/health/ready') return makeJsonResponse({ ready: false, error: 'Database unreachable' }, 503);
        if (url === '/api/system/stats') {
          return makeJsonResponse({ ...healthyStats, failed_services: 2 });
        }
        if (url === '/api/system/info') return makeJsonResponse(healthyInfo);
        if (url === '/api/system/dependencies') {
          return makeJsonResponse({
            dependencies: [
              {
                name: 'Docker',
                command: 'docker',
                installed: false,
                optional: false,
                install_hint: 'sudo apt install docker.io',
              },
            ],
            critical_missing: true,
          });
        }
        return makeJsonResponse({}, 404);
      }),
    );

    render(<HealthCheck onNavigate={onNavigate} />);

    expect(await screen.findByText('2/5 Passing · 3 Failed')).toBeInTheDocument();
    expect(screen.getByText('2 Failed')).toBeInTheDocument();
    expect(screen.getByText('Critical Missing')).toBeInTheDocument();
    expect(screen.getByText('Database unreachable')).toBeInTheDocument();
    expect(screen.getByText('sudo apt install docker.io')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: /Open Services/i }));
    expect(onNavigate).toHaveBeenCalledWith('services');

    await userEvent.click(screen.getByRole('button', { name: /Open Settings/i }));
    expect(onNavigate).toHaveBeenCalledWith('settings');
  });

  it('re-runs live checks when Run Check is clicked', async () => {
    let callCount = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url === '/api/health') {
          callCount += 1;
          return makeJsonResponse({ status: 'ok' });
        }
        if (url === '/health/ready') return makeJsonResponse({ status: 'ok', ready: true });
        if (url === '/api/system/stats') return makeJsonResponse(healthyStats);
        if (url === '/api/system/info') return makeJsonResponse(healthyInfo);
        if (url === '/api/system/dependencies') return makeJsonResponse(healthyDeps);
        return makeJsonResponse({}, 404);
      }),
    );

    render(<HealthCheck onNavigate={vi.fn()} />);
    await screen.findByText('5/5 Passing');
    expect(callCount).toBe(1);

    await userEvent.click(screen.getByRole('button', { name: /Run Check/i }));
    await waitFor(() => expect(callCount).toBe(2));
  });
});
