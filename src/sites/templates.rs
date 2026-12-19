//! Config generators for per-site containers. Every interpolated value is either a validated
//! hostname, an allowlisted version, a bounded number or a value built by this module, so the
//! generated files never carry caller-controlled text into a shell, YAML or Nginx directive.

use super::catalog::{nginx_image, php_fpm_image};
use super::{RuntimeKind, Site};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// In-container document root shared by the Nginx and PHP-FPM containers.
pub const CONTAINER_DOCROOT: &str = "/var/www/html";
/// FastCGI endpoint of the PHP container on the per-site compose network.
const PHP_FPM_ADDR: &str = "php:9000";
/// Docker's embedded DNS resolver; lets Nginx start (and `nginx -t` pass) without PHP up.
const DOCKER_RESOLVER: &str = "127.0.0.11";

/// Memory reserved for the Nginx container of a PHP site; PHP-FPM gets the remainder.
const NGINX_SIDECAR_MB: u32 = 64;
const MIN_SERVICE_MB: u32 = 64;
/// Rough per-worker budget used to size `pm.max_children`.
const MB_PER_PHP_WORKER: u32 = 48;
const MAX_PHP_CHILDREN: u32 = 32;

pub fn compose_project_name(site_id: &str) -> String {
    format!("wadm-site-{site_id}")
}

/// Bounded PHP directives that a site operator may change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhpSettings {
    pub memory_limit: String,
    pub upload_max_filesize: String,
    pub post_max_size: String,
    pub max_execution_time: u32,
    pub display_errors: bool,
}

impl Default for PhpSettings {
    fn default() -> Self {
        Self {
            memory_limit: "256M".into(),
            upload_max_filesize: "64M".into(),
            post_max_size: "64M".into(),
            max_execution_time: 60,
            display_errors: false,
        }
    }
}

/// `php.ini` drop-in (`zz-wadm.ini`) with safe production defaults plus the site's settings.
pub fn php_ini(settings: &PhpSettings) -> String {
    format!(
        "; Managed by WADM - changes made here are overwritten.\n\
         memory_limit = {}\n\
         upload_max_filesize = {}\n\
         post_max_size = {}\n\
         max_execution_time = {}\n\
         display_errors = {}\n\
         expose_php = Off\n\
         log_errors = On\n\
         error_log = /var/log/php/php-error.log\n\
         opcache.enable = 1\n\
         opcache.memory_consumption = 64\n\
         opcache.max_accelerated_files = 10000\n\
         opcache.validate_timestamps = 1\n\
         opcache.revalidate_freq = 2\n",
        settings.memory_limit,
        settings.upload_max_filesize,
        settings.post_max_size,
        settings.max_execution_time,
        if settings.display_errors { "On" } else { "Off" },
    )
}

pub fn php_max_children(php_memory_mb: u32) -> u32 {
    (php_memory_mb / MB_PER_PHP_WORKER).clamp(2, MAX_PHP_CHILDREN)
}

/// Memory split between the two services of a site (`nginx`, `php`); static sites use all of it
/// for Nginx.
pub fn memory_split(site: &Site) -> (u32, u32) {
    match site.runtime_kind {
        RuntimeKind::Static => (site.memory_limit_mb, 0),
        RuntimeKind::PhpNginx => {
            let php = site
                .memory_limit_mb
                .saturating_sub(NGINX_SIDECAR_MB)
                .max(MIN_SERVICE_MB);
            (
                NGINX_SIDECAR_MB
                    .min(site.memory_limit_mb)
                    .max(MIN_SERVICE_MB),
                php,
            )
        }
    }
}

/// PHP-FPM pool: `ondemand` so an idle site keeps no worker processes.
pub fn fpm_pool_conf(site: &Site) -> String {
    let (_, php_mb) = memory_split(site);
    format!(
        "; Managed by WADM - changes made here are overwritten.\n\
         [www]\n\
         user = www-data\n\
         group = www-data\n\
         listen = 9000\n\
         pm = ondemand\n\
         pm.max_children = {}\n\
         pm.process_idle_timeout = 10s\n\
         pm.max_requests = 500\n\
         catch_workers_output = yes\n\
         clear_env = yes\n",
        php_max_children(php_mb),
    )
}

/// Nginx `default.conf` for the site. `custom` is an already-validated extra snippet that is
/// placed inside the `server` block.
pub fn nginx_conf(site: &Site, custom: Option<&str>) -> String {
    let mut names = vec![site.domain.as_str()];
    names.extend(site.aliases.iter().map(String::as_str));
    let server_names = names.join(" ");
    let mut conf = format!(
        "# Managed by WADM - changes made here are overwritten.\n\
         server {{\n\
         \x20   listen 80;\n\
         \x20   server_name {server_names};\n\
         \x20   root {root};\n\
         \x20   index index.php index.html index.htm;\n\
         \x20   server_tokens off;\n\
         \x20   client_max_body_size 64m;\n\
         \n\
         \x20   add_header X-Content-Type-Options \"nosniff\" always;\n\
         \x20   add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
         \x20   add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n\
         \n\
         \x20   location ~ /\\.(?!well-known) {{\n\
         \x20       deny all;\n\
         \x20   }}\n\
         \n\
         \x20   location ~* \\.(?:css|js|jpg|jpeg|gif|png|svg|ico|webp|woff2?)$ {{\n\
         \x20       expires 7d;\n\
         \x20       access_log off;\n\
         \x20   }}\n\
         \n",
        server_names = server_names,
        root = CONTAINER_DOCROOT,
    );

    match site.runtime_kind {
        RuntimeKind::PhpNginx => conf.push_str(&format!(
            "\x20   location / {{\n\
             \x20       try_files $uri $uri/ /index.php?$query_string;\n\
             \x20   }}\n\
             \n\
             \x20   resolver {DOCKER_RESOLVER} valid=10s;\n\
             \x20   set $php_upstream {PHP_FPM_ADDR};\n\
             \n\
             \x20   location ~ \\.php$ {{\n\
             \x20       try_files $uri =404;\n\
             \x20       include fastcgi_params;\n\
             \x20       fastcgi_pass $php_upstream;\n\
             \x20       fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n\
             \x20       fastcgi_read_timeout 300s;\n\
             \x20   }}\n"
        )),
        RuntimeKind::Static => conf.push_str(
            "\x20   location / {\n\
             \x20       try_files $uri $uri/ /index.html =404;\n\
             \x20   }\n",
        ),
    }

    if let Some(extra) = custom.map(str::trim).filter(|c| !c.is_empty()) {
        conf.push_str("\n    # Custom rules\n");
        for line in extra.lines() {
            conf.push_str("    ");
            conf.push_str(line.trim_end());
            conf.push('\n');
        }
    }
    conf.push_str("}\n");
    conf
}

/// Standalone host `nginx.conf` for a site served directly by the host Nginx binary.
/// `custom` is an already-validated extra snippet placed inside the `server` block.
pub fn host_nginx_conf(site: &Site, site_dir: &Path, custom: Option<&str>) -> String {
    let mut names = vec![site.domain.as_str()];
    names.extend(site.aliases.iter().map(String::as_str));
    let server_names = names.join(" ");

    let pid_file = site_dir.join("run/nginx.pid");
    let error_log = site_dir.join("logs/error.log");
    let access_log = site_dir.join("logs/access.log");
    let body_temp = site_dir.join("run/body");
    let proxy_temp = site_dir.join("run/proxy");
    let fastcgi_temp = site_dir.join("run/fastcgi");
    let docroot = site_dir.join("public");
    let fpm_sock = site_dir.join("run/php-fpm.sock");

    let mut conf = format!(
        "# Managed by WADM - changes made here are overwritten.\n\
         pid {pid};\n\
         error_log {error_log};\n\
         \n\
         events {{\n\
         \x20   worker_connections 512;\n\
         }}\n\
         \n\
         http {{\n\
         \x20   include /etc/nginx/mime.types;\n\
         \x20   default_type application/octet-stream;\n\
         \x20   access_log {access_log};\n\
         \x20   client_body_temp_path {body_temp};\n\
         \x20   proxy_temp_path {proxy_temp};\n\
         \x20   fastcgi_temp_path {fastcgi_temp};\n\
         \n\
         \x20   server {{\n\
         \x20       listen 127.0.0.1:{port};\n\
         \x20       server_name {server_names};\n\
         \x20       root {docroot};\n\
         \x20       index index.php index.html index.htm;\n\
         \x20       server_tokens off;\n\
         \x20       client_max_body_size 64m;\n\
         \n\
         \x20       add_header X-Content-Type-Options \"nosniff\" always;\n\
         \x20       add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
         \x20       add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n\
         \n\
         \x20       location ~ /\\.(?!well-known) {{\n\
         \x20           deny all;\n\
         \x20       }}\n\
         \n\
         \x20       location ~* \\.(?:css|js|jpg|jpeg|gif|png|svg|ico|webp|woff2?)$ {{\n\
         \x20           expires 7d;\n\
         \x20           access_log off;\n\
         \x20       }}\n\
         \n",
        pid = pid_file.display(),
        error_log = error_log.display(),
        access_log = access_log.display(),
        body_temp = body_temp.display(),
        proxy_temp = proxy_temp.display(),
        fastcgi_temp = fastcgi_temp.display(),
        port = site.local_port,
        server_names = server_names,
        docroot = docroot.display(),
    );

    match site.runtime_kind {
        RuntimeKind::PhpNginx => conf.push_str(&format!(
            "\x20       location / {{\n\
             \x20           try_files $uri $uri/ /index.php?$query_string;\n\
             \x20       }}\n\
             \n\
             \x20       location ~ \\.php$ {{\n\
             \x20           try_files $uri =404;\n\
             \x20           include /etc/nginx/fastcgi_params;\n\
             \x20           fastcgi_pass unix:{sock};\n\
             \x20           fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n\
             \x20           fastcgi_read_timeout 300s;\n\
             \x20       }}\n",
            sock = fpm_sock.display(),
        )),
        RuntimeKind::Static => conf.push_str(
            "\x20       location / {\n\
             \x20           try_files $uri $uri/ /index.html =404;\n\
             \x20       }\n",
        ),
    }

    if let Some(extra) = custom.map(str::trim).filter(|c| !c.is_empty()) {
        conf.push_str("\n        # Custom rules\n");
        for line in extra.lines() {
            conf.push_str("        ");
            conf.push_str(line.trim_end());
            conf.push('\n');
        }
    }
    conf.push_str("    }\n}\n");
    conf
}

/// Standalone host `php-fpm` configuration for a per-site Unix-socket pool.
pub fn host_fpm_pool_conf(site: &Site, site_dir: &Path, settings: &PhpSettings) -> String {
    let (_, php_mb) = memory_split(site);
    let pid_file = site_dir.join("run/php-fpm.pid");
    let err_log = site_dir.join("logs/php-fpm.log");
    let sock_file = site_dir.join("run/php-fpm.sock");
    let display_errors = if settings.display_errors { "on" } else { "off" };

    format!(
        "; Managed by WADM - changes made here are overwritten.\n\
         [global]\n\
         pid = {pid}\n\
         error_log = {err_log}\n\
         daemonize = yes\n\
         \n\
         [www]\n\
         listen = {sock}\n\
         pm = ondemand\n\
         pm.max_children = {max_children}\n\
         pm.process_idle_timeout = 10s\n\
         pm.max_requests = 500\n\
         catch_workers_output = yes\n\
         clear_env = yes\n\
         php_admin_value[memory_limit] = {mem}\n\
         php_admin_value[upload_max_filesize] = {upload}\n\
         php_admin_value[post_max_size] = {post}\n\
         php_admin_value[max_execution_time] = {exec_time}\n\
         php_admin_flag[display_errors] = {display_errors}\n\
         php_admin_flag[expose_php] = off\n\
         php_admin_flag[log_errors] = on\n\
         php_admin_value[error_log] = {err_log}\n",
        pid = pid_file.display(),
        err_log = err_log.display(),
        sock = sock_file.display(),
        max_children = php_max_children(php_mb),
        mem = settings.memory_limit,
        upload = settings.upload_max_filesize,
        post = settings.post_max_size,
        exec_time = settings.max_execution_time,
        display_errors = display_errors,
    )
}

fn cap_block() -> &'static str {
    "    security_opt:\n      - no-new-privileges:true\n    cap_drop:\n      - ALL\n"
}

/// `docker-compose.yml` for the site: pinned curated images, loopback-only port, resource caps
/// and confined bind mounts (relative to the site directory).
pub fn docker_compose(site: &Site) -> String {
    let nginx_img = nginx_image(&site.nginx_version).unwrap_or_default();
    let (nginx_mb, php_mb) = memory_split(site);
    let nginx_cpus = match site.runtime_kind {
        RuntimeKind::Static => site.cpus,
        RuntimeKind::PhpNginx => site.cpus.min(0.25),
    };

    let mut yml = format!(
        "# Managed by WADM - changes made here are overwritten.\n\
         name: {project}\n\
         services:\n\
         \x20 nginx:\n\
         \x20   image: {nginx_img}\n\
         \x20   container_name: {project}-nginx\n\
         \x20   restart: unless-stopped\n\
         \x20   ports:\n\
         \x20     - \"127.0.0.1:{port}:80\"\n\
         \x20   volumes:\n\
         \x20     - ./public:{docroot}:ro\n\
         \x20     - ./conf/nginx.conf:/etc/nginx/conf.d/default.conf:ro\n\
         \x20     - ./logs:/var/log/nginx\n\
         \x20   mem_limit: {nginx_mb}m\n\
         \x20   cpus: {nginx_cpus:.2}\n\
         \x20   labels:\n\
         \x20     wadm.site.id: \"{id}\"\n\
         \x20     wadm.site.domain: \"{domain}\"\n\
         {caps}\
         \x20   cap_add:\n\
         \x20     - CHOWN\n\
         \x20     - SETUID\n\
         \x20     - SETGID\n\
         \x20     - DAC_OVERRIDE\n\
         \x20     - NET_BIND_SERVICE\n",
        project = compose_project_name(&site.id),
        port = site.local_port,
        docroot = CONTAINER_DOCROOT,
        id = site.id,
        domain = site.domain,
        caps = cap_block(),
    );

    if site.runtime_kind == RuntimeKind::PhpNginx {
        let php_img = site
            .php_version
            .as_deref()
            .and_then(php_fpm_image)
            .unwrap_or_default();
        yml.push_str(&format!(
            "\x20 php:\n\
             \x20   image: {php_img}\n\
             \x20   container_name: {project}-php\n\
             \x20   restart: unless-stopped\n\
             \x20   volumes:\n\
             \x20     - ./public:{docroot}\n\
             \x20     - ./conf/php.ini:/usr/local/etc/php/conf.d/zz-wadm.ini:ro\n\
             \x20     - ./conf/fpm-pool.conf:/usr/local/etc/php-fpm.d/zz-wadm.conf:ro\n\
             \x20     - ./logs:/var/log/php\n\
             \x20   mem_limit: {php_mb}m\n\
             \x20   cpus: {cpus:.2}\n\
             \x20   labels:\n\
             \x20     wadm.site.id: \"{id}\"\n\
             {caps}\
             \x20   cap_add:\n\
             \x20     - CHOWN\n\
             \x20     - SETUID\n\
             \x20     - SETGID\n\
             \x20     - DAC_OVERRIDE\n",
            project = compose_project_name(&site.id),
            docroot = CONTAINER_DOCROOT,
            cpus = site.cpus,
            id = site.id,
            caps = cap_block(),
        ));
    }
    yml
}

/// Placeholder page written into an empty document root.
pub fn placeholder_page(site: &Site) -> (&'static str, String) {
    let body = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{d}</title></head>\
         <body><h1>{d}</h1><p>This site is managed by WADM. Upload your files to its document root.</p></body></html>\n",
        d = site.domain
    );
    match site.runtime_kind {
        RuntimeKind::Static => ("index.html", body),
        RuntimeKind::PhpNginx => (
            "index.php",
            format!("<?php declare(strict_types=1); ?>\n{body}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sites::{new_site_id, SiteStatus};

    fn site(kind: RuntimeKind) -> Site {
        Site {
            id: new_site_id(),
            domain: "example.com".into(),
            aliases: Vec::new(),
            runtime_kind: kind,
            nginx_version: "1.26".into(),
            php_version: (kind == RuntimeKind::PhpNginx).then(|| "8.3".to_string()),
            local_port: 18042,
            memory_limit_mb: 256,
            cpus: 0.5,
            ssl_enabled: false,
            status: SiteStatus::Creating,
            last_error: None,
            created_at: "t".into(),
            updated_at: "t".into(),
        }
    }

    #[test]
    fn nginx_conf_for_php_routes_to_fpm_without_requiring_it_at_startup() {
        let conf = nginx_conf(&site(RuntimeKind::PhpNginx), None);
        assert!(conf.contains("server_name example.com;"));
        assert!(conf.contains("fastcgi_pass $php_upstream;"));
        assert!(conf.contains("set $php_upstream php:9000;"));
        assert!(conf.contains("resolver 127.0.0.11"));
        assert!(conf.contains("server_tokens off;"));
        assert!(conf.contains("deny all;"), "dotfiles must be denied");
        assert!(
            !conf.contains("fastcgi_pass php:9000"),
            "static upstream would break nginx -t"
        );
    }

    #[test]
    fn nginx_conf_for_static_has_no_fastcgi() {
        let conf = nginx_conf(&site(RuntimeKind::Static), None);
        assert!(!conf.contains("fastcgi"));
        assert!(conf.contains("try_files $uri $uri/ /index.html =404;"));
    }

    #[test]
    fn nginx_conf_embeds_custom_rules_inside_the_server_block() {
        let conf = nginx_conf(
            &site(RuntimeKind::Static),
            Some("  location /x { return 204; }  \n"),
        );
        assert!(conf.contains("    # Custom rules\n    location /x { return 204; }\n}\n"));
        assert!(conf.trim_end().ends_with('}'));
        let plain = nginx_conf(&site(RuntimeKind::Static), Some("   \n "));
        assert!(!plain.contains("Custom rules"));
    }

    #[test]
    fn fpm_pool_is_ondemand_with_bounded_children() {
        let pool = fpm_pool_conf(&site(RuntimeKind::PhpNginx));
        assert!(pool.contains("pm = ondemand"));
        assert!(pool.contains("pm.process_idle_timeout = 10s"));
        assert!(
            pool.contains("pm.max_children = 4"),
            "192 MB / 48 = 4: {pool}"
        );
        assert_eq!(php_max_children(0), 2);
        assert_eq!(php_max_children(100_000), MAX_PHP_CHILDREN);
    }

    #[test]
    fn php_ini_uses_settings_and_safe_defaults() {
        let ini = php_ini(&PhpSettings::default());
        assert!(ini.contains("memory_limit = 256M"));
        assert!(ini.contains("display_errors = Off"));
        assert!(ini.contains("expose_php = Off"));
        assert!(ini.contains("opcache.enable = 1"));
        let on = php_ini(&PhpSettings {
            display_errors: true,
            max_execution_time: 5,
            ..Default::default()
        });
        assert!(on.contains("display_errors = On") && on.contains("max_execution_time = 5"));
    }

    #[test]
    fn compose_pins_curated_images_and_binds_loopback_only() {
        let s = site(RuntimeKind::PhpNginx);
        let yml = docker_compose(&s);
        assert!(yml.contains("image: nginx:1.26-alpine"));
        assert!(yml.contains("image: php:8.3-fpm-alpine"));
        assert!(yml.contains("\"127.0.0.1:18042:80\""));
        assert!(!yml.contains("0.0.0.0"));
        assert!(!yml.contains("privileged"));
        assert!(yml.contains("no-new-privileges:true"));
        assert!(yml.contains("cap_drop:"));
        assert!(yml.contains("mem_limit: 64m") && yml.contains("mem_limit: 192m"));
        assert!(yml.contains(&format!("name: wadm-site-{}", s.id)));
        // Bind mounts stay inside the site directory.
        for line in yml.lines().filter(|l| l.trim_start().starts_with("- ./")) {
            assert!(!line.contains(".."), "{line}");
        }
    }

    #[test]
    fn static_compose_has_a_single_service_with_all_memory() {
        let yml = docker_compose(&site(RuntimeKind::Static));
        assert!(!yml.contains("php:"));
        assert!(yml.contains("mem_limit: 256m"));
        assert!(yml.contains("cpus: 0.50"));
    }

    #[test]
    fn memory_split_never_goes_below_service_minimums() {
        let mut s = site(RuntimeKind::PhpNginx);
        s.memory_limit_mb = 64;
        let (n, p) = memory_split(&s);
        assert!(n >= MIN_SERVICE_MB && p >= MIN_SERVICE_MB);
    }

    #[test]
    fn placeholder_matches_runtime() {
        assert_eq!(placeholder_page(&site(RuntimeKind::Static)).0, "index.html");
        let (name, body) = placeholder_page(&site(RuntimeKind::PhpNginx));
        assert_eq!(name, "index.php");
        assert!(body.contains("example.com"));
    }

    #[test]
    fn nginx_conf_renders_aliases_in_server_name() {
        let mut s = site(RuntimeKind::Static);
        s.aliases = vec!["www.example.com".into(), "shop.example.com".into()];
        let conf = nginx_conf(&s, None);
        assert!(conf.contains("server_name example.com www.example.com shop.example.com;"));
    }
}
