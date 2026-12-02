use chrono::Utc;
use looper_analyze::{analyze_exchange, build_sitemap};
use looper_core::{HeaderPair, HistoryFilter, HttpExchange, Result};
use looper_replay::diff_exchanges;
use looper_store::LooperStore;
use serde::Serialize;
use std::time::Instant;

#[derive(Debug, Serialize)]
pub struct BenchReport {
    pub count: usize,
    pub insert_ms: f64,
    pub fts_query_ms: f64,
    pub analyze_ms: f64,
    pub diff_ms: f64,
    pub fts_hits: usize,
    pub findings_count: usize,
    pub sitemap_hosts: usize,
}

pub fn run_bench(count: usize) -> Result<BenchReport> {
    let ts = Utc::now().timestamp_millis();
    let db_path = std::env::temp_dir().join(format!(
        "mashbox-looper-bench-{}-{}.sqlite",
        std::process::id(),
        ts
    ));
    let store = LooperStore::open(&db_path)?;

    let exchanges = build_sample_exchanges(count, ts);

    // 1. Insert exchanges into SQLite + FTS5
    let t0 = Instant::now();
    for ex in &exchanges {
        store.insert_exchange(ex)?;
    }
    let insert_ms = elapsed_ms(t0);

    // 2. Run FTS5 searches
    let queries = ["checkout", "admin", "invoice", "session_token", "error"];
    let t1 = Instant::now();
    let mut fts_hits = 0usize;
    for q in queries {
        let filter = HistoryFilter {
            search: Some(q.to_string()),
            limit: Some(50),
            ..Default::default()
        };
        let rows = store.query_history(&filter)?;
        fts_hits += rows.len();
    }
    let fts_query_ms = elapsed_ms(t1);

    // 3. Run passive analysis + sitemap
    let t2 = Instant::now();
    let mut findings_count = 0usize;
    for ex in &exchanges {
        findings_count += analyze_exchange(ex).len();
    }
    let sitemap = build_sitemap(&exchanges);
    let analyze_ms = elapsed_ms(t2);

    // 4. Run semantic JSON diff across pairs
    let t3 = Instant::now();
    let diff_pairs = (exchanges.len() / 2).min(200);
    let mut _sim_acc = 0.0f64;
    for i in 0..diff_pairs {
        let d = diff_exchanges(&exchanges[i * 2], &exchanges[i * 2 + 1]);
        _sim_acc += d.similarity;
    }
    let diff_ms = elapsed_ms(t3);

    // Clean up temporary database files
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-shm"));

    Ok(BenchReport {
        count,
        insert_ms,
        fts_query_ms,
        analyze_ms,
        diff_ms,
        fts_hits,
        findings_count,
        sitemap_hosts: sitemap.hosts.len(),
    })
}

fn elapsed_ms(start: Instant) -> f64 {
    (start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

fn build_sample_exchanges(count: usize, base_ts: i64) -> Vec<HttpExchange> {
    let hosts = [
        "api.shop.example",
        "auth.shop.example",
        "admin.shop.example",
    ];
    let methods = ["GET", "POST", "PUT", "DELETE"];
    let paths = [
        "/api/v1/users/{n}",
        "/api/v1/orders/{n}/checkout",
        "/api/v1/invoices/{n}",
        "/api/v1/admin/settings",
    ];

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let host = hosts[i % hosts.len()];
        let method = methods[i % methods.len()];
        let path = paths[i % paths.len()].replace("{n}", &(1000 + i).to_string());
        let status = match i % 10 {
            0 => 201,
            9 => 500,
            _ => 200,
        };
        let role = if i % 2 == 0 { "admin" } else { "user" };
        let req_body = if method == "POST" || method == "PUT" {
            format!(
                r#"{{"item_id":{i},"action":"checkout","role":"{role}","session_token":"tok_{i}"}}"#
            )
            .into_bytes()
        } else {
            Vec::new()
        };
        let res_body = if status == 500 {
            format!(r#"{{"error":"internal server error","trace_id":"tr-{i}","invoice":{i}}}"#)
                .into_bytes()
        } else {
            format!(
                r#"{{"id":{i},"role":"{role}","email":"user{i}@shop.example","items":[{{"sku":"sku-{i}","qty":1}},{{"sku":"sku-base","qty":2}}],"ok":true}}"#
            )
            .into_bytes()
        };

        let mut res_headers = vec![
            HeaderPair::new("content-type", "application/json"),
            HeaderPair::new("server", "nginx/1.25.0"),
        ];
        if i % 5 == 0 {
            res_headers.push(HeaderPair::new(
                "set-cookie",
                format!("sid=val_{i}; Path=/"),
            ));
        }

        out.push(HttpExchange {
            id: (i + 1) as i64,
            timestamp_ms: base_ts + i as i64,
            scheme: "https".to_string(),
            host: host.to_string(),
            port: 443,
            method: method.to_string(),
            path,
            query: Some(format!("page={}&limit=25", i % 5 + 1)),
            http_version: "HTTP/1.1".to_string(),
            req_headers: vec![
                HeaderPair::new("host", host),
                HeaderPair::new("user-agent", "mashbox-looper-bench/0.1"),
                HeaderPair::new("content-type", "application/json"),
            ],
            req_body,
            status: Some(status),
            res_headers,
            res_body,
            duration_ms: (5 + (i % 40)) as u64,
            content_type: Some("application/json".to_string()),
            tags: Vec::new(),
            note: None,
            source: "proxy".to_string(),
        });
    }
    out
}
