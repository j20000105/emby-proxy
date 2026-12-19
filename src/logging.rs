use anyhow::Result;
use chrono::{NaiveDate, Utc};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tracing_appender::non_blocking::WorkerGuard;

const PREFIX: &str = "emby-proxy.log";

pub fn prune(directory: &Path, days: u16) -> Result<()> {
    let earliest = Utc::now().date_naive() - chrono::Duration::days(i64::from(days) - 1);
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(suffix) = name
            .to_str()
            .and_then(|s| s.strip_prefix("emby-proxy.log."))
        else {
            continue;
        };
        if let Ok(date) = NaiveDate::parse_from_str(suffix, "%Y-%m-%d")
            && date < earliest
            && date.to_string() == suffix
        {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

pub fn init(directory: &str, days: u16) -> Result<WorkerGuard> {
    std::fs::create_dir_all(directory)?;
    prune(Path::new(directory), days)?;
    // Use only calendar-based retention. The appender's count limit evicts a
    // file even when reopening today's log, and matches unrelated prefix files.
    let appender = tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix(PREFIX)
        .build(directory)?;
    let (writer, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .lossy(false)
        .finish(appender);
    tracing_subscriber::fmt()
        .json()
        .with_writer(writer)
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .init();
    let directory = PathBuf::from(directory);
    tokio::spawn(async move {
        // Align hourly sweeps with UTC midnight rather than the startup minute.
        let next_hour = 3600 - Utc::now().timestamp().rem_euclid(3600) as u64;
        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(next_hour),
            Duration::from_secs(3600),
        );
        loop {
            interval.tick().await;
            let directory = directory.clone();
            if !matches!(
                tokio::task::spawn_blocking(move || prune(&directory, days)).await,
                Ok(Ok(()))
            ) {
                tracing::error!("log retention cleanup failed");
            }
        }
    });
    Ok(guard)
}

pub struct Access {
    pub id: String,
    pub scheme: &'static str,
    pub method: String,
    pub route: &'static str,
    pub started: Instant,
    pub status: u16,
    pub redirects: usize,
    pub bytes: u64,
    pub complete: bool,
    pub gate: &'static str,
}

impl Drop for Access {
    fn drop(&mut self) {
        tracing::info!(request_id=%self.id, scheme=self.scheme, method=%self.method, route=self.route,
            status=self.status, redirects=self.redirects, bytes_streamed=self.bytes,
            elapsed_ms=self.started.elapsed().as_millis() as u64,
            complete=self.complete, gate=self.gate, "request finished");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_removes_only_expired_dated_log_files() {
        let dir =
            std::env::temp_dir().join(format!("emby-proxy-log-prune-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let expired = dir.join("emby-proxy.log.2020-01-01");
        let yesterday = dir.join(format!(
            "emby-proxy.log.{}",
            (Utc::now().date_naive() - chrono::Duration::days(1)).format("%Y-%m-%d")
        ));
        let today = dir.join(format!(
            "emby-proxy.log.{}",
            Utc::now().date_naive().format("%Y-%m-%d")
        ));
        let unrelated = dir.join("notes.txt");
        let invalid_date = dir.join("emby-proxy.log.not-a-date");
        let noncanonical = dir.join("emby-proxy.log.2020-1-1");
        let subdir = dir.join("emby-proxy.log.2020-01-02");

        std::fs::write(&expired, b"expired").unwrap();
        std::fs::write(&yesterday, b"yesterday").unwrap();
        std::fs::write(&today, b"today").unwrap();
        std::fs::write(&unrelated, b"notes").unwrap();
        std::fs::write(&invalid_date, b"invalid").unwrap();
        std::fs::write(&noncanonical, b"not a rotated log").unwrap();
        std::fs::create_dir_all(&subdir).unwrap();

        prune(&dir, 30).unwrap();

        assert!(!expired.exists());
        assert!(yesterday.exists());
        assert!(today.exists());
        assert!(unrelated.exists());
        assert!(invalid_date.exists());
        assert!(noncanonical.exists());
        assert!(subdir.is_dir());

        prune(&dir, 1).unwrap();

        assert!(!yesterday.exists());
        assert!(today.exists());
        assert!(unrelated.exists());
        assert!(invalid_date.exists());
        assert!(noncanonical.exists());
        assert!(subdir.is_dir());

        std::fs::remove_dir_all(&dir).unwrap();
        assert!(prune(&dir, 30).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn init_prunes_immediately_runs_periodic_cleanup_and_logs_access_drop() {
        let dir =
            std::env::temp_dir().join(format!("emby-proxy-log-init-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let blocking_file = dir.join("not-a-directory");
        std::fs::write(&blocking_file, b"file").unwrap();
        assert!(init(blocking_file.to_str().unwrap(), 30).is_err());
        std::fs::remove_file(&blocking_file).unwrap();

        let startup_expired = dir.join("emby-proxy.log.2020-01-01");
        std::fs::write(&startup_expired, b"old").unwrap();

        // A restart should append to today's log, even with the shortest retention.
        let today = Utc::now().date_naive();
        let current = dir.join(format!("emby-proxy.log.{today}"));
        let backup = dir.join("emby-proxy.log.backup");
        std::fs::write(&current, b"before restart\n").unwrap();
        std::fs::write(&backup, b"operator backup").unwrap();

        let _guard = init(dir.to_str().unwrap(), 1).unwrap();
        assert!(!startup_expired.exists());
        if Utc::now().date_naive() == today {
            assert!(
                std::fs::read(&current)
                    .unwrap()
                    .starts_with(b"before restart\n")
            );
        }
        assert_eq!(std::fs::read(&backup).unwrap(), b"operator backup");

        let access = Access {
            id: "req-1".into(),
            scheme: "https",
            method: "GET".into(),
            route: "playback",
            started: Instant::now(),
            status: 200,
            redirects: 1,
            bytes: 4096,
            complete: true,
            gate: "allow",
        };
        drop(access);

        for _ in 0..100 {
            if Utc::now().date_naive() != today
                || std::fs::read_to_string(&current)
                    .map(|text| text.contains("req-1"))
                    .unwrap_or(false)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
            tokio::task::yield_now().await;
        }
        if Utc::now().date_naive() == today {
            let text = std::fs::read_to_string(&current).unwrap();
            assert!(text.starts_with("before restart\n"));
            assert!(text.contains("req-1"));
        }

        let periodic_expired = dir.join("emby-proxy.log.2019-06-15");
        std::fs::write(&periodic_expired, b"old").unwrap();
        tokio::time::advance(Duration::from_secs(3601)).await;
        for _ in 0..100 {
            if !periodic_expired.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
            tokio::task::yield_now().await;
        }
        assert!(!periodic_expired.exists());

        std::fs::remove_dir_all(&dir).unwrap();
        tokio::time::advance(Duration::from_secs(3601)).await;
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(5));
            tokio::task::yield_now().await;
        }
    }
}
