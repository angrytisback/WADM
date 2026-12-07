use actix_web::{web, HttpResponse, Responder};
use chrono::Utc;
use std::sync::Arc;
use tokio::sync::broadcast;

pub use crate::jobs::*;

pub async fn list_jobs(
    user: crate::auth::AuthenticatedUser,
    manager: web::Data<Arc<JobManager>>,
) -> impl Responder {
    if user.require_operator().is_err() {
        return HttpResponse::Forbidden().json("Insufficient permissions");
    }
    match manager.list_jobs(50) {
        Ok(jobs) => HttpResponse::Ok().json(jobs),
        Err(e) => {
            log::error!("Failed to list jobs: {}", e);
            HttpResponse::InternalServerError().json("Failed to load jobs list")
        }
    }
}

pub async fn get_job(
    user: crate::auth::AuthenticatedUser,
    path: web::Path<String>,
    manager: web::Data<Arc<JobManager>>,
) -> impl Responder {
    if user.require_operator().is_err() {
        return HttpResponse::Forbidden().json("Insufficient permissions");
    }
    let job_id = path.into_inner();
    match manager.get_job(&job_id) {
        Ok(Some(job)) => HttpResponse::Ok().json(job),
        Ok(None) => HttpResponse::NotFound().json("Job not found"),
        Err(e) => {
            log::error!("Failed to query job {}: {}", job_id, e);
            HttpResponse::InternalServerError().json("Failed to query job")
        }
    }
}

pub async fn stream_job_logs(
    user: crate::auth::AuthenticatedUser,
    path: web::Path<String>,
    manager: web::Data<Arc<JobManager>>,
) -> impl Responder {
    if user.require_operator().is_err() {
        return HttpResponse::Forbidden().json("Insufficient permissions");
    }
    let job_id = path.into_inner();

    let job = match manager.get_job(&job_id) {
        Ok(Some(j)) => j,
        Ok(None) => return HttpResponse::NotFound().body("Job not found"),
        Err(e) => {
            log::error!("Error reading job for stream: {}", e);
            return HttpResponse::InternalServerError().body("Database error");
        }
    };

    let rx = manager.subscribe_logs(&job_id);
    let initial_status = job.status.clone();
    let initial_logs: Vec<String> = job.logs.lines().map(|s| s.to_string()).collect();

    let stream = futures_util::stream::unfold(
        (rx, initial_logs, initial_status, job_id, false),
        |(mut rx, mut pending_lines, status, jid, finished)| async move {
            if finished {
                return None;
            }

            // First, drain any historical lines from SQLite
            if !pending_lines.is_empty() {
                let line = pending_lines.remove(0);
                let evt = JobLogEvent {
                    job_id: jid.clone(),
                    event_type: "log".to_string(),
                    line,
                    status: status.clone(),
                    progress: if status == "completed" { 100 } else { 0 },
                    timestamp: Utc::now().to_rfc3339(),
                };
                let json = serde_json::to_string(&evt).unwrap_or_default();
                let sse_chunk = format!("data: {}\n\n", json);
                return Some((
                    Ok::<actix_web::web::Bytes, actix_web::Error>(actix_web::web::Bytes::from(
                        sse_chunk,
                    )),
                    (rx, pending_lines, status, jid, false),
                ));
            }

            // If the job was already completed or failed before connection, send termination event and finish
            if status == "completed" || status == "failed" {
                let evt = JobLogEvent {
                    job_id: jid.clone(),
                    event_type: "complete".to_string(),
                    line: format!("Job ended with status: {}", status),
                    status: status.clone(),
                    progress: if status == "completed" { 100 } else { -1 },
                    timestamp: Utc::now().to_rfc3339(),
                };
                let json = serde_json::to_string(&evt).unwrap_or_default();
                let sse_chunk = format!("data: {}\n\n", json);
                return Some((
                    Ok::<actix_web::web::Bytes, actix_web::Error>(actix_web::web::Bytes::from(
                        sse_chunk,
                    )),
                    (rx, pending_lines, status, jid, true),
                ));
            }

            // Live event streaming loop
            loop {
                match rx.recv().await {
                    Ok(event) => {
                        let is_end = event.event_type == "complete" || event.event_type == "error";
                        let json = serde_json::to_string(&event).unwrap_or_default();
                        let sse_chunk = format!("data: {}\n\n", json);
                        return Some((
                            Ok::<actix_web::web::Bytes, actix_web::Error>(
                                actix_web::web::Bytes::from(sse_chunk),
                            ),
                            (rx, pending_lines, event.status, jid, is_end),
                        ));
                    }
                    Err(broadcast::error::RecvError::Lagged(missed)) => {
                        log::debug!("Client lagged by {} job log events, catching up...", missed);
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        log::info!("Job log channel closed for {}", jid);
                        return None;
                    }
                }
            }
        },
    );

    HttpResponse::Ok()
        .insert_header((actix_web::http::header::CONTENT_TYPE, "text/event-stream"))
        .insert_header((
            actix_web::http::header::CACHE_CONTROL,
            "no-cache, no-transform",
        ))
        .insert_header((actix_web::http::header::CONNECTION, "keep-alive"))
        .insert_header(("X-Accel-Buffering", "no"))
        .streaming(stream)
}
