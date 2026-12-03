use actix_cors::Cors;
use actix_web::http::header::{
    HeaderName, ACCEPT, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER, SET_COOKIE,
};

fn parse_origins(origins: &str) -> Vec<String> {
    origins
        .split(',')
        .map(|origin| origin.trim().trim_end_matches('/'))
        .filter(|origin| !origin.is_empty() && *origin != "*")
        .map(|origin| origin.to_string())
        .collect()
}

fn parse_origin_slice(origins: &[String]) -> Vec<String> {
    origins
        .iter()
        .map(|origin| origin.trim().trim_end_matches('/'))
        .filter(|origin| !origin.is_empty() && *origin != "*")
        .map(|origin| origin.to_string())
        .collect()
}

pub fn build_cors(korgan_cors_origins: Option<&[String]>) -> Cors {
    build_cors_from_env(
        std::env::var("WADM_ALLOWED_ORIGINS").ok().as_deref(),
        std::env::var("KORGAN__SERVER__CORS_ALLOWED_ORIGINS")
            .ok()
            .as_deref(),
        korgan_cors_origins,
    )
}

pub fn build_cors_from_env(
    wadm_allowed_origins: Option<&str>,
    korgan_allowed_origins_env: Option<&str>,
    korgan_cors_origins: Option<&[String]>,
) -> Cors {
    let mut wadm_origins: Vec<String> = Vec::new();
    if let Some(wadm) = wadm_allowed_origins {
        wadm_origins = parse_origins(wadm);
    }

    let korgan_env_explicit =
        korgan_allowed_origins_env.is_some_and(|value| !value.trim().is_empty());

    let mut korgan_env_origins: Vec<String> = Vec::new();
    if let Some(korgan_env) = korgan_allowed_origins_env {
        korgan_env_origins = parse_origins(korgan_env);
    }

    let cors = if !wadm_origins.is_empty() || korgan_env_explicit {
        let mut union: Vec<String> = Vec::new();

        for origin in wadm_origins.iter() {
            if !union.contains(origin) {
                union.push(origin.clone());
            }
        }

        for origin in korgan_env_origins.iter() {
            if !union.contains(origin) {
                union.push(origin.clone());
            }
        }

        if let Some(slice) = korgan_cors_origins {
            for origin in parse_origin_slice(slice) {
                if !union.contains(&origin) {
                    union.push(origin);
                }
            }
        }

        if !union.is_empty() {
            let mut cors = Cors::default();
            for origin in union.iter() {
                cors = cors.allowed_origin(origin);
            }
            cors
        } else {
            build_localhost_fallback(Vec::new())
        }
    } else {
        let mut extra_origins: Vec<String> = Vec::new();
        if let Some(slice) = korgan_cors_origins {
            extra_origins = parse_origin_slice(slice);
        }
        build_localhost_fallback(extra_origins)
    };

    cors.allowed_methods(vec!["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
        .allowed_headers(vec![
            AUTHORIZATION,
            ACCEPT,
            CONTENT_TYPE,
            HeaderName::from_static("sec-websocket-protocol"),
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static("x-client-type"),
            HeaderName::from_static("x-csrf-token"),
            HeaderName::from_static("x-device-name"),
        ])
        .expose_headers(vec![
            SET_COOKIE,
            RETRY_AFTER,
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static("ratelimit-limit"),
            HeaderName::from_static("ratelimit-remaining"),
            HeaderName::from_static("ratelimit-reset"),
        ])
        .supports_credentials()
        .max_age(3600)
}

fn is_private_or_lan_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);

    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
            std::net::IpAddr::V6(v6) => {
                let seg0 = v6.segments()[0];
                v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
            }
        };
    }

    let lower = host.to_ascii_lowercase();
    lower.ends_with(".local") || lower.ends_with(".lan") || lower.ends_with(".home.arpa")
}

fn extract_host_from_header(host_header: &str) -> Option<&str> {
    let trimmed = host_header.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        return Some(&trimmed[..=end + 1]);
    }
    Some(trimmed.split(':').next().unwrap_or(trimmed))
}

fn is_allowed_fallback_origin(
    origin_str: &str,
    req_host_header: Option<&str>,
    extra_origins: &[String],
) -> bool {
    let Ok(uri) = origin_str.parse::<http::Uri>() else {
        return false;
    };

    let is_http_or_https = matches!(
        uri.scheme_str(),
        Some(s) if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https")
    );
    if !is_http_or_https {
        return false;
    }

    if uri.query().is_some()
        || uri.path() != "/"
        || origin_str.ends_with('/')
        || origin_str.contains('#')
    {
        return false;
    }

    let Some(authority) = uri.authority() else {
        return false;
    };
    if authority.as_str().contains('@') {
        return false;
    }

    let host = authority.host();
    if host.is_empty() {
        return false;
    }

    let is_loopback_host =
        host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]";
    let is_wadm_port = matches!(authority.port_u16(), Some(8168 | 5173));
    let is_same_host = req_host_header
        .and_then(extract_host_from_header)
        .is_some_and(|rh| rh.eq_ignore_ascii_case(host));
    let is_trusted_wadm_port = is_wadm_port && (is_private_or_lan_host(host) || is_same_host);

    is_loopback_host || is_trusted_wadm_port || extra_origins.iter().any(|o| o == origin_str)
}

fn build_localhost_fallback(extra_origins: Vec<String>) -> Cors {
    Cors::default().allowed_origin_fn(move |origin, req_head| {
        let req_host = req_head
            .headers()
            .get(actix_web::http::header::HOST)
            .and_then(|h| h.to_str().ok());
        origin.to_str().is_ok_and(|origin_str| {
            is_allowed_fallback_origin(origin_str, req_host, &extra_origins)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fallback_when_none() {
        let _cors = build_cors_from_env(None, None, None);
    }

    #[test]
    fn test_fallback_when_blank() {
        let _cors = build_cors_from_env(None, Some(" , "), None);
    }

    #[test]
    fn test_explicit_wadm_origins() {
        let _cors = build_cors_from_env(Some("https://example.com, https://foo.bar/"), None, None);
    }

    #[test]
    fn test_explicit_korgan_env_origins() {
        let _cors = build_cors_from_env(None, Some("https://korgan.example.com"), None);
    }

    #[test]
    fn test_explicit_korgan_env_ignores_star() {
        let _cors = build_cors_from_env(None, Some("*"), None);
    }

    #[test]
    fn test_fallback_origin_validation_allows_loopback_and_wadm_ports() {
        let extra = vec!["https://panel.internal".to_owned()];
        for allowed in [
            "http://localhost",
            "https://localhost",
            "http://localhost:3000",
            "http://localhost:8168",
            "http://127.0.0.1",
            "https://127.0.0.1:8168",
            "http://[::1]:8168",
            "http://192.168.1.50:8168",
            "https://mybox.local:8168",
            "http://10.0.0.12:5173",
            "http://172.16.0.5:8168",
            "http://[fd00::1]:8168",
            "https://panel.internal",
        ] {
            assert!(
                is_allowed_fallback_origin(allowed, Some("localhost:8168"), &extra),
                "expected allowed origin: {allowed}"
            );
        }

        // Same-host public origin on WADM port is allowed
        assert!(is_allowed_fallback_origin(
            "https://panel.example.com:8168",
            Some("panel.example.com:8168"),
            &extra
        ));
    }

    #[test]
    fn test_fallback_origin_validation_rejects_spoofs_and_malformed() {
        let extra = vec!["https://panel.internal".to_owned()];
        for rejected in [
            "http://localhost.evil.com",
            "https://localhost.attacker.org:8443",
            "https://evil.com:8168",
            "http://attacker.org:5173",
            "http://8.8.8.8:8168",
            "http://127.0.0.1.nip.io",
            "http://127.0.0.10",
            "http://evil.com:81680",
            "https://evil.example:51730",
            "http://user:8168@evil.com",
            "https://evil.com/:8168",
            "https://evil.com/?q=:5173",
            "ftp://localhost:8168",
            "http://localhost:8168/path",
            "http://localhost:8168/",
            "http://localhost:8168#frag",
            "null",
            "",
        ] {
            assert!(
                !is_allowed_fallback_origin(rejected, Some("localhost:8168"), &extra),
                "expected rejected origin: {rejected}"
            );
        }
    }
}
