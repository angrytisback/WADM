export interface GpuStats {
    load: number;
    vram_used: number;
    vram_total: number;
    temp: number;
    name: string;
    vendor: string;
    pci_id: string;
    error?: string;
    power_watts?: number;
}

export interface SystemStats {
    cpu_usage: number;
    ram_total: number;
    ram_used: number;
    swap_total: number;
    swap_used: number;
    disk_total: number;
    disk_used: number;
    network_rx: number;
    network_tx: number;
    active_services: number;
    failed_services: number;
    active_containers: number;
    upgradable_packages: number;
    network_interface: string;
    network_max_speed: number;
    gpus: GpuStats[];
    cpu_temp: number;
}

export interface BoardInfo {
    sys_vendor?: string | null;
    product_name?: string | null;
    board_vendor?: string | null;
    board_name?: string | null;
    bios_version?: string | null;
    bios_date?: string | null;
}

export interface CpuCacheInfo {
    level: number;
    cache_type: string;
    size_kb: number;
    ways_of_associativity?: number | null;
    coherency_line_size?: number | null;
}

export interface CpuHardwareInfo {
    brand: string;
    vendor_id: string;
    physical_cores: number;
    logical_threads: number;
    base_mhz?: number | null;
    max_mhz?: number | null;
    caches: CpuCacheInfo[];
}

export interface GpuHardwareSpec {
    name: string;
    vendor: string;
    pci_id: string;
    vram_total: number;
    driver_version?: string | null;
    pcie_link_speed?: string | null;
    pcie_link_width?: number | null;
}

export interface NetworkInterfaceHardware {
    name: string;
    mac_address?: string | null;
    driver?: string | null;
    operstate: string;
    speed_mbps?: number | null;
    duplex?: string | null;
    mtu?: number | null;
    is_wireless: boolean;
}

export interface StorageDeviceHardware {
    name: string;
    model?: string | null;
    vendor?: string | null;
    serial?: string | null;
    firmware?: string | null;
    size_bytes: number;
    device_type: string;
    logical_block_size?: number | null;
    physical_block_size?: number | null;
    read_ahead_kb?: number | null;
    write_cache?: string | null;
    scheduler?: string | null;
}

export interface HardwareInventory {
    board: BoardInfo;
    cpu: CpuHardwareInfo;
    gpu_specs: GpuHardwareSpec[];
    network_interfaces: NetworkInterfaceHardware[];
    storage_devices: StorageDeviceHardware[];
}

export interface SystemInfo {
    os_name: string;
    os_version: string;
    kernel_version: string;
    host_name: string;
    uptime: number;
    cpu_arch: string;
    cpu_count: number;
    total_memory: number;
    used_memory: number;
    total_swap: number;
    used_swap: number;
    username: string;
    has_sudo: boolean;
    is_root: boolean;
    cpu_temp?: number;
    gpu_temp?: number;
    gpus: GpuStats[];
    smart?: {
        name: string;
        model: string;
        serial: string;
        health: string;
        temperature: number | null;
        power_on_hours: number | null;
    }[];
    hardware?: HardwareInventory;
}

export interface Dependency {
    name: string;
    command: string;
    installed: boolean;
    optional: boolean;
    install_hint?: string;
}

export interface DependencyReport {
    dependencies: Dependency[];
    critical_missing: boolean;
}

export type JobStatus = 'pending' | 'running' | 'completed' | 'failed';

export interface Job {
    id: string;
    job_type: string;
    status: JobStatus;
    progress: number;
    logs: string;
    error_message?: string | null;
    created_at: string;
    updated_at: string;
}

export interface JobSummary {
    id: string;
    job_type: string;
    status: JobStatus;
    progress: number;
    error_message?: string | null;
    created_at: string;
    updated_at: string;
}

export interface JobActionResponse {
    job_id: string;
    status: string;
    message: string;
    app_id?: string;
    password?: string;
}

export interface JobLogEvent {
    job_id: string;
    event_type: 'log' | 'status' | 'complete' | 'error';
    line: string;
    status: JobStatus;
    progress: number;
    timestamp: string;
}

export type PluginEntryType = 'declarative_schema' | 'iframe' | 'custom_view';

export interface PluginUiConfig {
    tab_id: string;
    title: string;
    icon: string;
    entry_type: PluginEntryType;
}

export interface PluginManifest {
    id: string;
    name: string;
    version: string;
    author: string;
    description: string;
    executable: string;
    ui: PluginUiConfig;
    capabilities: string[];
}

export type PluginState = 'installed' | 'running' | 'stopped' | 'crashed';

export interface PluginRuntimeInfo {
    manifest: PluginManifest;
    state: PluginState;
    pid?: number | null;
    socket_path?: string | null;
    started_at?: string | null;
    error?: string | null;
}

export interface PluginRpcResponse<T = unknown> {
    jsonrpc: string;
    id: number | string | null;
    result?: T;
    error?: {
        code: number;
        message: string;
        data?: unknown;
    };
}

export interface PluginDownloadAsset {
    url: string;
    sha256: string;
}

export interface PluginStoreCatalogItem {
    id: string;
    name: string;
    description: string;
    version: string;
    author: string;
    category: string;
    icon: string;
    homepage?: string | null;
    repository: string;
    capabilities: string[];
    downloads: Record<string, PluginDownloadAsset>;
}

export interface PluginStoreItemView {
    id: string;
    name: string;
    description: string;
    version: string;
    author: string;
    category: string;
    icon: string;
    homepage?: string | null;
    repository: string;
    capabilities: string[];
    downloads: Record<string, PluginDownloadAsset>;
    is_installed: boolean;
    installed_version?: string | null;
    has_update: boolean;
}

export type UserRole = 'viewer' | 'operator' | 'admin';

export interface User {
    id: number;
    username: string;
    role: UserRole;
    created_at: string;
}

export interface AuditLog {
    id: number;
    timestamp: string;
    username: string;
    role: string;
    action: string;
    resource?: string | null;
    ip_address: string;
    status: 'SUCCESS' | 'FAILED' | 'DENIED' | string;
    details?: string | null;
}

export interface AuditLogPage {
    logs: AuditLog[];
    total: number;
    page: number;
    limit: number;
    total_pages: number;
}

export type SslMode = 'self_signed' | 'custom_cert' | 'lets_encrypt';

export interface SslConfig {
    enabled: boolean;
    mode: SslMode;
    domain?: string | null;
    email?: string | null;
    cert_path?: string | null;
    key_path?: string | null;
    auto_renew: boolean;
    force_https: boolean;
    https_port: number;
    http_port: number;
    expires_at?: number | null;
    issuer?: string | null;
    updated_at: string;
    /** "http-01" or "dns-01": how the Let's Encrypt certificate was validated. */
    challenge?: string;
}

export interface SslStatusResponse {
    config: SslConfig;
    cert_exists: boolean;
    days_left?: number | null;
    is_expired: boolean;
}

export interface NodeSpecsData {
    cpu_cores: number;
    total_memory: number;
    os_name: string;
    os_version: string;
    kernel_version: string;
    architecture: string;
}

export interface ClusterNode {
    id: string;
    name: string;
    hostname: string;
    ip_address: string;
    status: 'online' | 'offline' | 'pending';
    version: string;
    specs: string;
    last_heartbeat: string | null;
    created_at: string;
}

export interface JoinTokenResponse {
    token: string;
    command: string;
    expires_at: string;
}

export interface DirectPortRequirement {
    port: number;
    protocol: string;
    reason: string;
}

export interface AppPortConfig {
    internal_web_port?: number | null;
    exposed_network_ports: DirectPortRequirement[];
}

export interface AppTemplate {
    id: string;
    name: string;
    description: string;
    icon: string;
    ports: AppPortConfig;
    default_access_mode: 'path' | 'subdomain';
}

export interface AppInstallRequest {
    id: string;
    access_mode: 'path' | 'subdomain';
    domain?: string;
    allow_exposed_ports: boolean;
    approved_ports: number[];
}

export interface AppCredentialsResponse {
    id: string;
    credentials?: string | null;
    installed: boolean;
    access_url?: string | null;
    access_mode?: string | null;
    internal_port?: number | null;
}

export interface ProxyRoute {
    id: string;
    app_id: string;
    domain?: string | null;
    path_prefix?: string | null;
    target_url: string;
    websocket_support: boolean;
    created_at: string;
}



export type SiteRuntimeKind = 'static' | 'php_nginx';
export type SiteStatusValue = 'creating' | 'running' | 'stopped' | 'updating' | 'error';

export interface Site {
    id: string;
    domain: string;
    aliases?: string[];
    runtime_kind: SiteRuntimeKind;
    nginx_version: string;
    php_version: string | null;
    local_port: number;
    memory_limit_mb: number;
    cpus: number;
    ssl_enabled: boolean;
    status: SiteStatusValue;
    last_error: string | null;
    created_at: string;
    updated_at: string;
    /** Host path of the document root; only sent to operators and admins. */
    docroot?: string;
}

export interface SiteRuntimeCatalog {
    nginx: string[];
    php: string[];
    default_nginx: string;
    default_php: string;
    docker_available: boolean;
}

export interface SiteCreateRequest {
    domain: string;
    aliases?: string[];
    runtime_kind: SiteRuntimeKind;
    nginx_version?: string;
    php_version?: string;
    memory_limit_mb?: number;
    cpus?: number;
}

export interface SiteRuntimeUpdate {
    nginx_version?: string;
    php_version?: string;
    memory_limit_mb?: number;
    cpus?: number;
    aliases?: string[];
}

export interface SitePhpSettings {
    memory_limit: string;
    upload_max_filesize: string;
    post_max_size: string;
    max_execution_time: number;
    display_errors: boolean;
}

export interface SiteConfig {
    php: SitePhpSettings;
    custom_nginx: string;
}

export type SiteLogKind = 'access' | 'error' | 'php-fpm';
