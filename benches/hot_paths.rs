use std::hint::black_box;
use std::time::Instant;

fn bench<F: FnMut()>(name: &str, iters: u32, rounds: u32, mut f: F) {
    // warmup
    for _ in 0..iters {
        f();
    }

    let mut samples: Vec<f64> = Vec::with_capacity(rounds as usize);
    for _ in 0..rounds {
        let start = Instant::now();
        for _ in 0..iters {
            f();
        }
        let elapsed = start.elapsed();
        let ns_per_op = elapsed.as_nanos() as f64 / iters as f64;
        samples.push(ns_per_op);
    }

    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let min = samples[0];
    let median = samples[samples.len() / 2];
    let mean: f64 = samples.iter().sum::<f64>() / samples.len() as f64;

    println!(
        "{:<28} min: {:>9.2} ns/op  median: {:>9.2} ns/op  mean: {:>9.2} ns/op",
        name, min, median, mean
    );
}

fn main() {
    let rounds = 5;

    // 1. log_filter_level_for
    {
        let filter = wadm::api::logs::LogFilter::parse("info,sqlx=warn,wadm::api=debug");
        bench("log_filter_level_for", 10_000, rounds, || {
            black_box(filter.level_for(black_box("wadm::api::monitor")));
            black_box(filter.level_for(black_box("sqlx::query")));
            black_box(filter.level_for(black_box("actix_web::middleware")));
        });
    }

    // 2. parse_route_table
    {
        const ROUTE_TABLE: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
eth0\t0003A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
wlan0\t0000A8C0\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
";
        bench("parse_route_table", 10_000, rounds, || {
            black_box(wadm::api::monitor::parse_route_table(black_box(
                ROUTE_TABLE,
            )));
        });
    }

    // 3. hash_token
    {
        bench("hash_token", 10_000, rounds, || {
            black_box(wadm::auth::models::hash_token(black_box(
                "sample-jwt-or-session-token-value-0123456789",
            )));
        });
    }

    // 4. log_store_eviction
    {
        bench("log_store_eviction", 500, rounds, || {
            let store = wadm::api::logs::LogStore::new(200);
            for i in 0..200 {
                store.add_entry("INFO".to_string(), format!("warmup line {}", i));
            }
            store.add_entry(
                black_box("INFO".to_string()),
                black_box("Sample log line".to_string()),
            );
            black_box(());
        });
    }

    // 5. cron_schedule_validation
    {
        bench("cron_schedule_validation", 10_000, rounds, || {
            black_box(wadm::api::system::is_valid_cron_schedule(black_box(
                "*/5 0-3 1,15 JAN MON",
            )));
        });
    }

    // 6. ufw_rule_validation
    {
        bench("ufw_rule_validation", 10_000, rounds, || {
            black_box(wadm::api::firewall::is_safe_ufw_rule(black_box(
                "allow 443/tcp",
            )));
        });
    }
}
