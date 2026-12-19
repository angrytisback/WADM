import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import Dashboard from './Dashboard';
import type { SystemStats } from '../types';
import type { ResolvedWidget } from '../utils/layout';

const layoutState: {
  editMode: boolean;
  widgets: ResolvedWidget[];
  moveWidget: ReturnType<typeof vi.fn>;
  toggleHideWidget: ReturnType<typeof vi.fn>;
} = { editMode: false, widgets: [], moveWidget: vi.fn(), toggleHideWidget: vi.fn() };

vi.mock('../context/LayoutContext', () => ({ useLayout: () => layoutState }));
vi.mock('../context/ToastContext', () => ({ useToast: () => ({ addToast: vi.fn() }) }));
vi.mock('../context/SystemContext', () => ({ useSystem: () => ({ systemInfo: { is_root: true, has_sudo: true } }) }));
vi.mock('../context/JobContext', () => ({ useJobs: () => ({ trackJob: vi.fn() }) }));

const stats = {
  cpu_usage: 10, ram_used: 1, ram_total: 4, swap_used: 0, swap_total: 0, gpus: [],
  network_rx: 0, network_tx: 0, network_max_speed: 1000, network_interface: 'eth0',
  active_containers: 3, upgradable_packages: 7, active_services: 12, failed_services: 0,
} as unknown as SystemStats;

const all = ['system-load', 'docker-containers', 'package-updates', 'active-services', 'sites-overview'];

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify([]), { status: 200 })));
  layoutState.editMode = false;
  layoutState.widgets = all.map((id) => ({ id, hidden: false }));
  layoutState.moveWidget = vi.fn();
  layoutState.toggleHideWidget = vi.fn();
});

describe('Dashboard widgets', () => {
  it('renders every widget in registry order outside Edit Mode, without handles', async () => {
    render(<Dashboard stats={stats} onNavigate={vi.fn()} />);
    for (const title of ['System Metrics', 'Docker Containers', 'Package Updates', 'Active Services']) {
      expect(screen.getByText(title)).toBeInTheDocument();
    }
    expect(await screen.findByText('Sites Running')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Reorder/ })).not.toBeInTheDocument();
  });

  it('honours the saved widget order', () => {
    layoutState.widgets = ['sites-overview', 'system-load', 'docker-containers', 'package-updates', 'active-services']
      .map((id) => ({ id, hidden: false }));
    const { container } = render(<Dashboard stats={stats} onNavigate={vi.fn()} />);
    const order = [...container.querySelectorAll('[data-sortable-id]')].map((n) => n.getAttribute('data-sortable-id'));
    expect(order[0]).toBe('sites-overview');
    expect(order[1]).toBe('system-load');
  });

  it('omits hidden widgets in normal mode', () => {
    layoutState.widgets = all.map((id) => ({ id, hidden: id === 'package-updates' || id === 'sites-overview' }));
    render(<Dashboard stats={stats} onNavigate={vi.fn()} />);
    expect(fetch).not.toHaveBeenCalledWith('/api/sites');
    expect(screen.queryByText('Package Updates')).not.toBeInTheDocument();
    expect(screen.getByText('Docker Containers')).toBeInTheDocument();
  });

  it('shows handles plus hide/show controls in Edit Mode, including hidden widgets', async () => {
    layoutState.editMode = true;
    layoutState.widgets = all.map((id) => ({ id, hidden: id === 'package-updates' }));
    render(<Dashboard stats={stats} onNavigate={vi.fn()} />);
    expect(screen.getByRole('button', { name: 'Reorder Docker Containers' })).toBeInTheDocument();
    expect(screen.getByText('Package Updates')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Show Package Updates' }));
    expect(layoutState.toggleHideWidget).toHaveBeenCalledWith('package-updates');
    await userEvent.click(screen.getByRole('button', { name: 'Hide Active Services' }));
    expect(layoutState.toggleHideWidget).toHaveBeenCalledWith('active-services');
  });

  it('displays CPU and GPU temperatures inside System Metrics without a footer bar', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url === '/api/system') {
        return new Response(JSON.stringify({ cpu_temp: 48.2, gpu_temp: 55, host_name: 'myhost', uptime: 120 }), { status: 200 });
      }
      return new Response(JSON.stringify([]), { status: 200 });
    }));
    render(<Dashboard stats={stats} onNavigate={vi.fn()} />);
    expect(await screen.findByText('CPU: 48.2°C')).toBeInTheDocument();
    expect(screen.getByText('GPU: 55°C')).toBeInTheDocument();
    expect(screen.queryByText('HOSTNAME')).not.toBeInTheDocument();
    expect(screen.queryByText('UPTIME')).not.toBeInTheDocument();
  });
});
