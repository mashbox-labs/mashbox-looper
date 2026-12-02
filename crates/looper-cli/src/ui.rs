use looper_core::{HistoryFilter, Result};
use looper_store::LooperStore;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

const ANSI_CLEAR: &str = "\x1b[2J\x1b[H";
const ANSI_RESET: &str = "\x1b[0m";
const ANSI_BOLD: &str = "\x1b[1m";
const ANSI_DIM: &str = "\x1b[2m";
const ANSI_GREEN: &str = "\x1b[32m";
const ANSI_CYAN: &str = "\x1b[36m";
const ANSI_YELLOW: &str = "\x1b[33m";
const ANSI_RED: &str = "\x1b[31m";

fn status_color(status: Option<u16>) -> &'static str {
    match status {
        Some(200..=299) => ANSI_GREEN,
        Some(300..=399) => ANSI_CYAN,
        Some(400..=499) => ANSI_YELLOW,
        Some(500..=599) => ANSI_RED,
        _ => ANSI_DIM,
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

pub async fn run_ui(project: &Path, limit: usize) -> Result<()> {
    let store = LooperStore::open(project)?;
    let mut last_snapshot: Option<(usize, i64)> = None;
    let mut interval = tokio::time::interval(Duration::from_millis(500));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\nExiting mashbox-looper live viewer.");
                break;
            }
            _ = interval.tick() => {
                let all = store.query_history(&HistoryFilter::default())?;
                let total = all.len();
                let latest_id = all.last().map(|r| r.id).unwrap_or(0);
                let snap = (total, latest_id);

                if last_snapshot != Some(snap) {
                    last_snapshot = Some(snap);
                    let start = total.saturating_sub(limit);
                    let visible = &all[start..];

                    let mut out = std::io::stdout().lock();
                    let _ = write!(out, "{ANSI_CLEAR}");
                    let _ = writeln!(
                        out,
                        "{ANSI_BOLD}mashbox-looper live viewer{ANSI_RESET}  {ANSI_DIM}db: {}  total: {}  showing: {}  (Ctrl-C to quit){ANSI_RESET}",
                        project.display(),
                        total,
                        visible.len()
                    );
                    let _ = writeln!(
                        out,
                        "{ANSI_BOLD}{:<6} {:<6} {:<7} {:<7} {:<28} PATH{ANSI_RESET}",
                        "ID", "STATUS", "METHOD", "MS", "HOST"
                    );
                    let _ = writeln!(out, "{ANSI_DIM}{}{ANSI_RESET}", "─".repeat(96));

                    for r in visible {
                        let st = r
                            .status
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        let color = status_color(r.status);
                        let host = truncate(&r.host, 28);
                        let path = truncate(&r.path, 48);
                        let _ = writeln!(
                            out,
                            "{:<6} {color}{:<6}{ANSI_RESET} {:<7} {:<7} {:<28} {}",
                            r.id, st, r.method, r.duration_ms, host, path
                        );
                    }
                    let _ = out.flush();
                }
            }
        }
    }

    Ok(())
}
