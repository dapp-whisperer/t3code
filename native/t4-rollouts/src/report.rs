//! Reports use job outcomes and scanner decisions, never archived log bodies.
use crate::store;
use anyhow::{Result, ensure};
use rusqlite::{Connection, params};
use std::{
    env,
    fmt::Write as _,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
};

pub fn summary(db: &Connection, days: i64) -> Result<String> {
    let period = days * 24;
    let refreshed = store::get(db, "refreshed")?;
    let mut text = format!("T4 · last {period} hours · synced {refreshed}\n");
    if !store::get(db, "error")?.is_empty()
        || !refreshed
            .parse::<jiff::Timestamp>()
            .is_ok_and(|t| jiff::Timestamp::now().as_second() - t.as_second() <= 900)
    {
        text.push_str("Collector refresh overdue or failed. Data may be stale.\n");
    }
    let mut q=db.prepare("SELECT
        count(*), count(*) FILTER (WHERE status IN ('failure','timed_out','cancelled','action_required')),
        count(*) FILTER (WHERE trigger='pull_request'),
        count(*) FILTER (WHERE EXISTS (SELECT 1 FROM jobs j JOIN evidence e ON e.job=j.id
          WHERE j.run=a.run AND j.attempt=a.attempt AND e.message NOT LIKE 'repair · %'))
        FROM attempts a WHERE datetime(started)>=datetime('now', ?1) AND datetime(started)<datetime('now', ?2)")?;
    for (label, start, end) in [("Current", days, 0), ("Previous", days * 2, days)] {
        let (count, failed, repairs, scanned) = q.query_row(
            params![format!("-{start} days"), format!("-{end} days")],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )?;
        writeln!(
            text,
            "{label} · {count} attempts, {failed} failed or canceled, {repairs} repair attempts, {scanned} with scanner evidence"
        )?;
        if label == "Current" && scanned == 0 {
            text.push_str("No scanner evidence in this period. Coverage unknown.\n");
        } else if label == "Current" && scanned < count {
            writeln!(
                text,
                "{} attempts missing scanner evidence.",
                count - scanned
            )?;
        }
    }
    let mut q=db.prepare("SELECT a.run,a.attempt,a.title,a.status,j.name,e.message
        FROM attempts a JOIN jobs j USING(run,attempt)
        LEFT JOIN evidence e ON e.job=j.id
        WHERE datetime(a.started)>=datetime('now',?1)
          AND (e.message LIKE '% · blocked · %' OR e.message LIKE '% · incomplete · %'
            OR e.message LIKE '% · error · %' OR e.message LIKE '% · review · %'
            OR (e.job IS NULL AND j.status IN ('failure','timed_out','cancelled','action_required')))
        ORDER BY a.started DESC,a.attempt DESC,j.id,e.message LIMIT 51")?;
    let mut rows = q.query([format!("-{days} days")])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        count += 1;
        if count > 50 {
            text.push_str("Additional decisions available in the Security view.\n");
            break;
        }
        let (run, attempt, title, status, job, msg) = (
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, Option<String>>(5)?,
        );
        writeln!(
            text,
            "{run}/{attempt} {title} [{status}] {job} · {}",
            msg.as_deref().unwrap_or("No decision recorded")
        )?;
    }
    Ok(text)
}

// Persist delivery only after T3 acknowledges it. The URL is a bearer credential,
// so curl receives it via stdin and must not follow redirects or print diagnostics.
fn send(url: &str, run: i64, attempt: i64) -> Result<()> {
    ensure!(
        url.starts_with("https://")
            && url
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\')),
        "Invalid alert URL"
    );
    let payload = serde_json::json!({"event":"t4-blocked","run":format!("{run}/{attempt}")});
    let mut child = Command::new("curl")
        .args([
            "-q",
            "--silent",
            "--max-time",
            "15",
            "--proto",
            "=https",
            "--config",
            "-",
            "--header",
            "Content-Type: application/json",
            "--data",
            &payload.to_string(),
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    writeln!(child.stdin.take().unwrap(), "url = \"{url}\"")?;
    let result = child.wait_with_output()?;
    ensure!(
        result.status.success() && result.stdout.first() == Some(&b'2'),
        "T3 did not accept alert"
    );
    Ok(())
}

pub fn notify(db: &Connection) -> Result<()> {
    let path = std::path::PathBuf::from(env::var("HOME")?).join(".config/t4-rollouts/alert-url");
    if !path.try_exists()? {
        return Ok(());
    }
    ensure!(
        fs::metadata(&path)?.permissions().mode() & 0o077 == 0,
        "Private hook file required"
    );
    let url = fs::read_to_string(path)?;
    deliver(db, |run, attempt| send(url.trim(), run, attempt))
}

fn deliver(db: &Connection, mut post: impl FnMut(i64, i64) -> Result<()>) -> Result<()> {
    let mut q=db.prepare("SELECT DISTINCT a.run,a.attempt FROM attempts a
        JOIN jobs j USING(run,attempt) LEFT JOIN evidence e ON e.job=j.id
        WHERE datetime(a.started)>=datetime('now','-1 day')
          AND (e.message LIKE '% · blocked · %' OR e.message LIKE '% · error · %' OR e.message LIKE '% · incomplete · %'
            OR (j.name IN ('patch','verify-repair') AND j.status IN ('failure','timed_out','action_required')))
          AND NOT EXISTS (SELECT 1 FROM state WHERE key='alert:'||a.run||'/'||a.attempt)
        ORDER BY a.started DESC LIMIT 5")?;
    for row in q.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
        let (run, attempt) = row?;
        post(run, attempt)?;
        store::set(db, &format!("alert:{run}/{attempt}"), &store::now())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_delivery_retries_without_replaying_or_copying_logs() -> Result<()> {
        let db = Connection::open_in_memory()?;
        store::init(&db)?;
        db.execute_batch("INSERT INTO attempts VALUES(55,1,'Repair #9','sha',datetime('now','-1 minute'),'failure','','pull_request');
            INSERT INTO jobs VALUES(1,55,1,'Source','failure','','','','ready');")?;
        assert!(summary(&db, 1)?.contains("Coverage unknown"));
        store::archive(
            &db,
            1,
            "sensitive raw data",
            "ready",
            &["osv · blocked · example".into()],
        )?;
        assert!(deliver(&db, |_, _| anyhow::bail!("offline")).is_err());
        let mut sent = vec![];
        for _ in 0..2 {
            deliver(&db, |r, a| {
                sent.push((r, a));
                Ok(())
            })?;
        }
        assert_eq!(sent, [(55, 1)]);
        let report = summary(&db, 7)?;
        assert!(
            report.contains("Repair #9")
                && report.contains("osv · blocked")
                && !report.contains("sensitive")
        );
        Ok(())
    }
}
