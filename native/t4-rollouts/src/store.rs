use crate::model::*;
use anyhow::{Result, ensure};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    time::Duration,
};

pub fn location() -> Result<PathBuf> {
    let root = match env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        Some(p) => p,
        None => PathBuf::from(env::var("HOME")?).join(".local/state"),
    };
    let dir = root.join("t4-rollouts");
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&dir)?;
    let meta = fs::symlink_metadata(&dir)?;
    ensure!(
        meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
        "Use a private directory (0700) for rollout history"
    );
    Ok(dir.join("history.sqlite3"))
}

pub fn reader() -> Result<Connection> {
    let db = Connection::open_with_flags(location()?, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(Duration::from_secs(2))?;
    Ok(db)
}

pub fn init(db: &Connection) -> Result<()> {
    db.busy_timeout(Duration::from_secs(3))?;
    db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA secure_delete=ON;")?;
    match db.query_row("PRAGMA user_version", [], |r| r.get::<_, i32>(0))? {
        0 => {
            let tx = db.unchecked_transaction()?;
            tx.execute_batch(include_str!("../migrations/001.sql"))?;
            tx.commit()?;
        }
        1 => {}
        _ => anyhow::bail!("Unsupported history database version"),
    }
    Ok(())
}

pub fn get(db: &Connection, key: &str) -> Result<String> {
    Ok(db
        .query_row("SELECT value FROM state WHERE key=?", [key], |r| r.get(0))
        .optional()?
        .unwrap_or_default())
}
pub fn set(db: &Connection, key: &str, val: &str) -> Result<()> {
    db.execute("INSERT OR REPLACE INTO state VALUES(?,?)", [key, val])?;
    Ok(())
}
pub fn now() -> String {
    jiff::Timestamp::now().to_string()
}

pub fn snapshot(db: &Connection) -> Result<Snapshot> {
    let tx = db.unchecked_transaction()?;
    let upstream=tx.query_row(
        "SELECT outcome||' '||substr(sha,1,8)||' '||substr(at,1,16)||'Z' FROM syncs ORDER BY at DESC LIMIT 1",[],|r|r.get(0)).optional()?.unwrap_or_else(||"Unknown".into());
    let mut result = Snapshot {
        refreshed: get(&tx, "refreshed")?,
        error: get(&tx, "error")?,
        upstream,
        ..Default::default()
    };
    {
        let mut releases = tx.prepare(
            "SELECT id,tag,sha,published FROM releases WHERE withdrawn=0 ORDER BY published DESC",
        )?;
        let mut assets =
            tx.prepare("SELECT name FROM assets WHERE release=? AND removed=0 ORDER BY name")?;
        for row in releases.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                Release {
                    tag: r.get(1)?,
                    sha: r.get(2)?,
                    published: r.get(3)?,
                    assets: vec![],
                },
            ))
        })? {
            let (id, mut rel) = row?;
            rel.assets = assets
                .query_map([id], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            result.releases.push(rel);
        }
        let mut runs=tx.prepare("SELECT run,attempt,title,sha,started,status FROM attempts ORDER BY status IN ('in_progress','queued','waiting','pending','requested') DESC, started DESC,attempt DESC")?;
        let mut jobs=tx.prepare("SELECT id,name,status,started,finished,notes,log_state FROM jobs WHERE run=? AND attempt=? ORDER BY id")?;
        let mut steps =
            tx.prepare("SELECT status||' · '||name FROM steps WHERE job=? ORDER BY number")?;
        let mut checks = tx.prepare("SELECT message FROM evidence WHERE job=?")?;
        for row in runs.query_map([], |r| {
            Ok(Run {
                id: r.get(0)?,
                attempt: r.get(1)?,
                title: r.get(2)?,
                sha: r.get(3)?,
                started: r.get(4)?,
                status: r.get(5)?,
                ..Default::default()
            })
        })? {
            let mut run = row?;
            for row in jobs.query_map([run.id, run.attempt], |r| {
                Ok(Job {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    status: r.get(2)?,
                    started: r.get(3)?,
                    finished: r.get(4)?,
                    notes: r.get::<_, String>(5)?.lines().map(String::from).collect(),
                    log_state: r.get(6)?,
                    steps: vec![],
                })
            })? {
                let mut job = row?;
                job.steps = steps
                    .query_map([job.id], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                for msg in checks.query_map([job.id], |r| r.get::<_, String>(0))? {
                    run.security
                        .push(format!("{} [{}] · {}", job.name, job.status, msg?));
                }
                run.jobs.push(job);
            }
            result.runs.push(run);
        }
    }
    tx.commit()?;
    Ok(result)
}

pub fn logs(db: &Connection, id: i64) -> Result<Vec<String>> {
    let mut q = db.prepare("SELECT data FROM logs WHERE job=? ORDER BY seq")?;
    let mut lines = vec![];
    let mut budget = 8 * 1024 * 1024;
    for chunk in q.query_map([id], |r| r.get::<_, Vec<u8>>(0))? {
        let bytes = chunk?;
        let mut s = String::new();
        ZlibDecoder::new(&bytes[..])
            .take(budget)
            .read_to_string(&mut s)?;
        budget -= s.len() as u64;
        lines.extend(s.lines().map(String::from));
    }
    Ok(lines)
}

pub fn archive(
    db: &Connection,
    id: i64,
    lines: &str,
    state: &str,
    evidence: &[String],
) -> Result<()> {
    let tx = db.unchecked_transaction()?;
    tx.execute("DELETE FROM logs WHERE job=?", [id])?;
    for msg in evidence {
        tx.execute(
            "INSERT OR IGNORE INTO evidence VALUES(?,?)",
            params![id, msg],
        )?;
    }
    let mut rest = lines;
    let mut seq = 0;
    while !rest.is_empty() {
        let len = rest.len().min(65536);
        let n = rest.as_bytes()[..len]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(len, |i| i + 1);
        let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
        z.write_all(&rest.as_bytes()[..n])?;
        tx.execute(
            "INSERT INTO logs VALUES(?,?,?)",
            params![id, seq, z.finish()?],
        )?;
        rest = &rest[n..];
        seq += 1;
    }
    tx.execute("UPDATE jobs SET log_state=? WHERE id=?", params![state, id])?;
    tx.commit()?;
    Ok(())
}

pub fn prune(db: &Connection, budget: i64) -> Result<()> {
    let tx = db.unchecked_transaction()?;
    tx.execute("UPDATE jobs SET log_state='pruned' WHERE id IN (
        SELECT job FROM (SELECT job,finished,sum(sum(length(data))) OVER (ORDER BY finished DESC, job DESC) AS total
        FROM logs JOIN jobs ON job=id GROUP BY job)
        WHERE datetime(finished)<datetime('now','-30 days') OR total>?)",[budget])?;
    tx.execute(
        "DELETE FROM logs WHERE job IN (SELECT id FROM jobs WHERE log_state='pruned')",
        [],
    )?;
    tx.commit()?;
    Ok(())
}
