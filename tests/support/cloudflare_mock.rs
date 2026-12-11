//! Local stand-in for the parts of the Cloudflare v4 API that WADM uses.
//! Never talks to the real Cloudflare. Shared by several integration tests.
#![allow(dead_code)]

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct MockConfig {
    /// `(zone id, zone name)`
    pub zones: Vec<(String, String)>,
    pub token: String,
    pub can_edit: bool,
    /// `(zone id, raw record JSON)`; ids are assigned when missing.
    pub records: Vec<(String, Value)>,
    pub page_size: usize,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            zones: vec![("zone1".into(), "example.com".into())],
            token: "test-token".into(),
            can_edit: true,
            records: Vec::new(),
            page_size: 100,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub body: Value,
    pub auth: Option<String>,
}

#[derive(Default)]
struct State {
    config: MockConfig,
    records: Vec<(String, Value)>,
    next_id: u32,
    failures: VecDeque<(u16, Option<String>)>,
    write_failures: Vec<(usize, u16)>,
    writes_seen: usize,
    requests: Vec<RecordedRequest>,
}

#[derive(Clone)]
pub struct CloudflareMock {
    state: Arc<Mutex<State>>,
    addr: SocketAddr,
}

impl CloudflareMock {
    pub async fn start(config: MockConfig) -> Self {
        let mut state = State {
            config: config.clone(),
            ..State::default()
        };
        for (zone, mut rec) in config.records {
            state.next_id += 1;
            if rec.get("id").is_none() {
                rec["id"] = json!(format!("rec{}", state.next_id));
            }
            state.records.push((zone, rec));
        }
        let state = Arc::new(Mutex::new(state));
        let shared = state.clone();
        let app = Router::new().fallback(move |req: Request<Body>| {
            let state = shared.clone();
            async move { handle(state, req).await }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { state, addr }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn records(&self, zone: &str) -> Vec<Value> {
        self.state
            .lock()
            .unwrap()
            .records
            .iter()
            .filter(|(z, _)| z == zone)
            .map(|(_, r)| r.clone())
            .collect()
    }

    /// The next `n` requests (any endpoint) fail with `status`.
    pub fn fail_next(&self, n: usize, status: u16) {
        let mut s = self.state.lock().unwrap();
        for _ in 0..n {
            s.failures.push_back((status, None));
        }
    }

    /// The next request fails with `status` and an error message of `message`.
    pub fn fail_next_with_message(&self, status: u16, message: &str) {
        self.state
            .lock()
            .unwrap()
            .failures
            .push_back((status, Some(message.to_string())));
    }

    /// The `n`-th write (POST/PUT/DELETE, counted from 1) fails with `status`.
    pub fn fail_write_number(&self, n: usize, status: u16) {
        self.state.lock().unwrap().write_failures.push((n, status));
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.state.lock().unwrap().requests.clone()
    }
}

fn envelope(result: Value) -> Value {
    json!({"success": true, "errors": [], "messages": [], "result": result})
}

fn error_response(status: u16, message: &str) -> Response {
    let body =
        json!({"success": false, "errors": [{"code": 1000, "message": message}], "result": null});
    (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response()
}

async fn handle(state: Arc<Mutex<State>>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, 1 << 20).await.unwrap_or_default();
    let body_json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let method = parts.method.to_string();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().unwrap_or("").to_string();
    let auth = parts
        .headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let mut s = state.lock().unwrap();
    s.requests.push(RecordedRequest {
        method: method.clone(),
        path: path.clone(),
        body: body_json.clone(),
        auth: auth.clone(),
    });

    if let Some((status, message)) = s.failures.pop_front() {
        let mut resp = error_response(status, message.as_deref().unwrap_or("injected failure"));
        if status == 429 {
            resp.headers_mut()
                .insert("retry-after", "0".parse().unwrap());
        }
        return resp;
    }

    if auth.as_deref() != Some(&format!("Bearer {}", s.config.token)) {
        return error_response(401, "Invalid API token");
    }
    if method != "GET" {
        s.writes_seen += 1;
        let n = s.writes_seen;
        if let Some(pos) = s.write_failures.iter().position(|(at, _)| *at == n) {
            let (_, status) = s.write_failures.remove(pos);
            return error_response(status, "injected write failure");
        }
    }

    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method.as_str(), segments.as_slice()) {
        ("GET", ["zones"]) => {
            let perms = if s.config.can_edit {
                json!(["#zone:read", "#dns_records:edit", "#dns_records:read"])
            } else {
                json!(["#zone:read", "#dns_records:read"])
            };
            let zones: Vec<Value> = s
                .config
                .zones
                .iter()
                .map(|(id, name)| json!({"id": id, "name": name, "status": "active", "permissions": perms}))
                .collect();
            axum::Json(envelope(json!(zones))).into_response()
        }
        ("GET", ["zones", zone, "dns_records"]) => {
            if !s.config.zones.iter().any(|(id, _)| id == zone) {
                return error_response(404, "zone not found");
            }
            let page: usize = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("page="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            let all: Vec<Value> = s
                .records
                .iter()
                .filter(|(z, _)| z == zone)
                .map(|(_, r)| r.clone())
                .collect();
            let size = s.config.page_size.max(1);
            let total_pages = all.len().div_ceil(size).max(1);
            let slice: Vec<Value> = all.into_iter().skip((page - 1) * size).take(size).collect();
            let mut body = envelope(json!(slice));
            body["result_info"] =
                json!({"page": page, "per_page": size, "total_pages": total_pages});
            axum::Json(body).into_response()
        }
        ("POST", ["zones", zone, "dns_records"]) => {
            if !s.config.can_edit {
                return error_response(403, "Authentication error");
            }
            if !s.config.zones.iter().any(|(id, _)| id == zone) {
                return error_response(404, "zone not found");
            }
            s.next_id += 1;
            let mut rec = body_json;
            rec["id"] = json!(format!("rec{}", s.next_id));
            if rec["type"] == "TXT" {
                let c = rec["content"].as_str().unwrap_or("").to_string();
                if !c.starts_with('"') {
                    rec["content"] = json!(format!("\"{c}\""));
                }
            }
            s.records.push((zone.to_string(), rec.clone()));
            axum::Json(envelope(rec)).into_response()
        }
        ("PUT", ["zones", zone, "dns_records", id]) => {
            if !s.config.can_edit {
                return error_response(403, "Authentication error");
            }
            let found = s
                .records
                .iter_mut()
                .find(|(z, r)| z == zone && r["id"] == *id);
            match found {
                Some((_, rec)) => {
                    let mut updated = body_json;
                    updated["id"] = json!(id);
                    // Like the real API, TXT content is stored quoted on update too.
                    if updated["type"] == "TXT" {
                        let c = updated["content"].as_str().unwrap_or("").to_string();
                        if !c.starts_with('"') {
                            updated["content"] = json!(format!("\"{c}\""));
                        }
                    }
                    *rec = updated.clone();
                    axum::Json(envelope(updated)).into_response()
                }
                None => error_response(404, "record not found"),
            }
        }
        ("DELETE", ["zones", zone, "dns_records", id]) => {
            if !s.config.can_edit {
                return error_response(403, "Authentication error");
            }
            let before = s.records.len();
            s.records.retain(|(z, r)| !(z == zone && r["id"] == *id));
            if s.records.len() == before {
                return error_response(404, "record not found");
            }
            axum::Json(envelope(json!({"id": id}))).into_response()
        }
        _ => error_response(404, "unknown endpoint"),
    }
}
