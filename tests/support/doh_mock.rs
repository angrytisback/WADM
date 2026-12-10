//! Local stand-in for a DNS-over-HTTPS JSON resolver (Cloudflare/Google style).
#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use axum::Router;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct State {
    answers: HashMap<(String, String), Vec<String>>,
    fail_status: Option<u16>,
    queries: Vec<(String, String, Option<String>)>,
}

#[derive(Clone)]
pub struct DohMock {
    state: Arc<Mutex<State>>,
    addr: SocketAddr,
}

fn type_number(t: &str) -> u32 {
    match t {
        "A" => 1,
        "CNAME" => 5,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        _ => 0,
    }
}

impl DohMock {
    pub async fn start() -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        let app = Router::new().fallback(move |req: Request<Body>| {
            let state = shared.clone();
            async move {
                let mut s = state.lock().unwrap();
                let query = req.uri().query().unwrap_or("").to_string();
                let param = |key: &str| {
                    query
                        .split('&')
                        .filter_map(|kv| kv.split_once('='))
                        .find(|(k, _)| *k == key)
                        .map(|(_, v)| v.replace("%2F", "/").replace("%20", " "))
                };
                let name = param("name").unwrap_or_default().to_ascii_lowercase();
                let rtype = param("type").unwrap_or_default();
                let accept = req
                    .headers()
                    .get("accept")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                s.queries.push((name.clone(), rtype.clone(), accept));
                if let Some(code) = s.fail_status {
                    return (StatusCode::from_u16(code).unwrap(), "boom").into_response();
                }
                match s.answers.get(&(name.clone(), rtype.clone())) {
                    Some(data) => {
                        let answer: Vec<Value> = data
                            .iter()
                            .map(|d| json!({"name": name, "type": type_number(&rtype), "TTL": 60, "data": d}))
                            .collect();
                        axum::Json(json!({"Status": 0, "Answer": answer})).into_response()
                    }
                    None => axum::Json(json!({"Status": 3})).into_response(),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { state, addr }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}/dns-query", self.addr)
    }

    /// `data` is exactly what a resolver prints in the answer (e.g. `"10 mail.example.com."`).
    pub fn answer(&self, name: &str, rtype: &str, data: &[&str]) {
        self.state.lock().unwrap().answers.insert(
            (name.to_ascii_lowercase(), rtype.to_string()),
            data.iter().map(|d| d.to_string()).collect(),
        );
    }

    pub fn remove(&self, name: &str, rtype: &str) {
        self.state
            .lock()
            .unwrap()
            .answers
            .remove(&(name.to_ascii_lowercase(), rtype.to_string()));
    }

    pub fn fail_all(&self, status: u16) {
        self.state.lock().unwrap().fail_status = Some(status);
    }

    pub fn queries(&self) -> Vec<(String, String, Option<String>)> {
        self.state.lock().unwrap().queries.clone()
    }
}
