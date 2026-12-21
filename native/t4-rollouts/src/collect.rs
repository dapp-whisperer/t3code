use crate::{
    github::Github,
    redact::{safe, sanitize},
    store,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}
fn id(v: &Value, key: &str) -> Result<i64> {
    v[key].as_i64().context("Missing numeric GitHub field")
}
fn status(v: &Value) -> &str {
    v["conclusion"].as_str().unwrap_or_else(|| s(v, "status"))
}
fn sha(v: &str) -> Result<&str> {
    ensure!(
        v.len() == 40 && v.bytes().all(|b| b.is_ascii_hexdigit()),
        "Missing commit SHA"
    );
    Ok(v)
}

pub fn record(db: &Connection, prior: &str, head: &str, outcome: &str) -> Result<()> {
    ensure!(
        matches!(
            outcome,
            "updated" | "unchanged" | "conflict" | "failed" | "observed"
        ),
        "Invalid sync outcome"
    );
    db.execute(
        "INSERT INTO syncs VALUES(?,?,?,?)",
        params![store::now(), sha(prior)?, sha(head)?, outcome],
    )?;
    Ok(())
}

fn releases(db: &Connection, api: &Github, backfill: bool) -> Result<()> {
    let mut items = vec![];
    for v in api.pages("releases", "")? {
        let tag = s(&v, "tag_name");
        if !tag.starts_with("v4.") || s(&v, "published_at").is_empty() {
            continue;
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.' || b == b'v')
        {
            continue;
        }
        let existing: Option<String> = db
            .query_row(
                "SELECT sha FROM releases WHERE id=? AND tag=?",
                params![id(&v, "id")?, tag],
                |r| r.get(0),
            )
            .optional()?;
        let hash = match existing {
            Some(hash) if !backfill && !hash.is_empty() => hash,
            _ => match api.json(&format!("commits/{tag}")) {
                Ok(commit) => sha(s(&commit, "sha"))?.to_string(),
                Err(e) if e.to_string() == "GitHub HTTP 404" => String::new(),
                Err(e) => return Err(e),
            },
        };
        items.push((v, hash));
    }
    save_releases(db, items)
}

fn save_releases(db: &Connection, items: Vec<(Value, String)>) -> Result<()> {
    let tx = db.unchecked_transaction()?;
    tx.execute("UPDATE releases SET withdrawn=1", [])?;
    tx.execute("UPDATE assets SET removed=1", [])?;
    for (v, hash) in items {
        let rid = id(&v, "id")?;
        tx.execute("INSERT INTO releases VALUES(?,?,?,?,0) ON CONFLICT(id) DO UPDATE SET tag=excluded.tag,sha=excluded.sha,published=excluded.published,withdrawn=0",
            params![rid,s(&v,"tag_name"),hash,s(&v,"published_at")])?;
        for a in v["assets"].as_array().context("Missing assets")? {
            tx.execute(
                "INSERT OR REPLACE INTO assets VALUES(?,?,?,?,?,0)",
                params![
                    id(a, "id")?,
                    rid,
                    safe(s(a, "name")),
                    id(a, "size")?,
                    s(a, "digest")
                ],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn save_attempt(db: &Connection, r: &Value, jobs: &[(Value, String)]) -> Result<()> {
    let run = id(r, "id")?;
    let attempt = id(r, "run_attempt")?;
    let tx = db.unchecked_transaction()?;
    let title = match s(r, "path").rsplit('/').next() {
        Some("t4-desktop.yml") if s(r, "event") == "pull_request" => {
            match r["pull_requests"][0]["number"].as_i64() {
                Some(n) => format!("Repair PR #{n}"),
                None => format!("Repair run {}", id(r, "run_number")?),
            }
        }
        Some("t4-desktop.yml") => format!("Desktop 4.0.{}", id(r, "run_number")?),
        _ => safe(s(r, "name")),
    };
    tx.execute("INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(run,attempt) DO UPDATE SET status=excluded.status,updated=excluded.updated,started=excluded.started",
        params![run,attempt,title,sha(s(r,"head_sha"))?,r["run_started_at"].as_str().unwrap_or(s(r,"created_at")),status(r),s(r,"updated_at"),s(r,"event")])?;
    for (j, notes) in jobs {
        let jid = id(j, "id")?;
        let name = s(j, "name");
        let short = if let Some(matrix) = name.strip_prefix("package (") {
            let platform = matrix.split(',').next().unwrap_or("");
            let task = name.rsplit(" / ").next().unwrap_or(name);
            if task == "Verify" {
                format!("Verify {platform}")
            } else {
                task.to_string()
            }
        } else {
            name.to_string()
        };
        tx.execute("INSERT INTO jobs(id,run,attempt,name,status,started,finished,notes) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,started=excluded.started,finished=excluded.finished,notes=excluded.notes",
            params![jid,run,attempt,safe(&short),status(j),s(j,"started_at"),s(j,"completed_at"),notes])?;
        for step in j["steps"].as_array().into_iter().flatten() {
            tx.execute(
                "INSERT OR REPLACE INTO steps VALUES(?,?,?,?,?,?)",
                params![
                    jid,
                    id(step, "number")?,
                    safe(s(step, "name")),
                    status(step),
                    s(step, "started_at"),
                    s(step, "completed_at")
                ],
            )?;
        }
        if status(j) == "skipped" {
            tx.execute("UPDATE jobs SET log_state='skipped' WHERE id=?", [jid])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn sync_run(db: &Connection, api: &Github, run: &Value) -> Result<()> {
    let rid = id(run, "id")?;
    let latest = id(run, "run_attempt")?;
    for n in 1..=latest {
        let path = format!("actions/runs/{rid}/attempts/{n}");
        let done=db.query_row("SELECT updated FROM attempts WHERE run=? AND attempt=? AND status NOT IN ('in_progress','queued','pending','waiting','requested')",params![rid,n],|r|r.get::<_,String>(0)).optional()?;
        if done.is_some_and(|u| n < latest || u == s(run, "updated_at")) {
            continue;
        }
        let old;
        let current = if n == latest {
            run
        } else {
            old = api.json(&path)?;
            &old
        };
        let mut jobs = vec![];
        for job in api.pages(&format!("{path}/jobs"), "jobs")? {
            let jid = id(&job, "id")?;
            let notes = if matches!(status(&job), "failure" | "cancelled" | "timed_out") {
                match api.pages(&format!("check-runs/{jid}/annotations"), "") {
                    Ok(notes) => notes
                        .iter()
                        .take(20)
                        .map(|v| safe(s(v, "message")))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    Err(_) => "Runner annotations unavailable".into(),
                }
            } else {
                String::new()
            };
            jobs.push((job, notes));
        }
        save_attempt(db, current, &jobs)?;
    }
    Ok(())
}

fn fetch_logs(db: &Connection, api: &Github, backfill: bool) -> Result<()> {
    let mut query = db.prepare(
        "SELECT id,datetime(finished)>datetime('now','-1 hour') FROM jobs
        WHERE finished!='' AND log_state IN ('pending','retry','access denied','delayed')
        ORDER BY finished DESC LIMIT ?",
    )?;
    let ids = query
        .query_map([if backfill { -1 } else { 30 }], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, bool>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(query);
    for (jid, recent) in ids {
        match api.fetch(&format!("actions/jobs/{jid}/logs")) {
            Ok(bytes) => {
                let (text, state, reports) = sanitize(&bytes);
                store::archive(db, jid, &text, state, &reports)?;
            }
            Err(e) => {
                let reason = match e.to_string().as_str() {
                    "GitHub HTTP 404" if recent => "delayed",
                    "GitHub HTTP 404" | "GitHub HTTP 410" => "unavailable",
                    "Size limit exceeded" => "too large",
                    "GitHub HTTP 403" | "GitHub HTTP 401" => "access denied",
                    _ => "retry",
                };
                store::archive(db, jid, "", reason, &[])?;
                if matches!(reason, "access denied" | "retry") {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

pub fn sync(db: &Connection, api: &Github, backfill: bool) -> Result<bool> {
    store::prune(db, 1 << 30)?;
    let head = api.json("git/ref/heads/fork")?;
    let current = sha(s(&head["object"], "sha"))?;
    let previous = store::get(db, "head")?;
    if previous != current {
        record(
            db,
            if previous.is_empty() {
                current
            } else {
                &previous
            },
            current,
            "observed",
        )?;
        store::set(db, "head", current)?;
    }

    let before = store::get(db, "cursor")?;
    let now = jiff::Timestamp::now();
    let cutoff = if !backfill && !before.is_empty() {
        before.parse::<i64>()? - 3600
    } else {
        now.as_second() - 30 * 86400
    };
    let date = jiff::Timestamp::from_second(cutoff)?.to_string();
    let mut seen = std::collections::HashSet::new();
    for r in api.pages(
        &format!("actions/runs?branch=fork&created=%3E%3D{date}"),
        "workflow_runs",
    )? {
        if matches!(
            s(&r, "path"),
            ".github/workflows/t4-desktop.yml" | ".github/workflows/t4-observe.yml"
        ) {
            seen.insert(id(&r, "id")?);
            sync_run(db, api, &r)?;
        }
    }
    // A pull_request run is indexed under its head branch, never "fork".
    for r in api.pages(
        &format!("actions/workflows/t4-desktop.yml/runs?event=pull_request&created=%3E%3D{date}"),
        "workflow_runs",
    )? {
        if s(&r, "head_branch").starts_with("dependabot/")
            && r["head_repository"]["full_name"] == "dapp-whisperer/t3code"
            && seen.insert(id(&r, "id")?)
        {
            sync_run(db, api, &r)?;
        }
    }
    let mut q=db.prepare("SELECT DISTINCT run FROM attempts WHERE status IN ('queued','in_progress','pending','waiting','requested')")?;
    for row in q.query_map([], |r| r.get::<_, i64>(0))? {
        let run = row?;
        if !seen.contains(&run) {
            sync_run(db, api, &api.json(&format!("actions/runs/{run}"))?)?;
        }
    }
    store::set(db, "cursor", &now.as_second().to_string())?;
    let release_result = releases(db, api, backfill);
    fetch_logs(db, api, backfill)?;
    release_result?;
    store::prune(db, 1 << 30)?;
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM attempts WHERE status IN ('queued','in_progress','pending','waiting','requested'))",[],|r|r.get(0))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    const SHA: &str = "4fd101689a5cb819094d69c1bdf1b365abdfb36f";
    #[test]
    fn reruns_and_manual_publication_survive_restart_and_pruning() -> Result<()> {
        let root = tempfile::tempdir()?;
        let file = root.path().join("test.sqlite");
        let db = Connection::open(&file)?;
        store::init(&db)?;
        for _ in 0..2 {
            for n in [1, 2] {
                let run = json!({"id":50828876753_i64,"run_attempt":n,"run_number":1,"head_sha":SHA,"status":"completed","conclusion":"failure","path":".github/workflows/t4-desktop.yml"});
                let job = json!({"id":n,"name":"package (mac, Mac) / Build macOS arm64","status":"completed","conclusion":"cancelled","steps":[{"number":1,"name":"Setup","status":"skipped"}]});
                save_attempt(&db, &run, &[(job, "Runner capacity".into())])?;
            }
            let rel = json!({"id":4,"tag_name":"v4.0.1","published_at":"2026-12-21T15:38:53Z","assets":[{"id":10,"name":"Linux.AppImage","size":1},{"id":11,"name":"Windows.exe","size":2}]});
            save_releases(&db, vec![(rel, SHA.into())])?;
            store::archive(
                &db,
                1,
                &"repeated line\n".repeat(10000),
                "ready",
                &["OSV · pass".into()],
            )?;
        }
        let backup = root.path().join("backup.sqlite");
        db.backup(
            rusqlite::MAIN_DB,
            &backup,
            None::<fn(rusqlite::backup::Progress)>,
        )?;
        drop(db);
        for path in [file, backup] {
            let db = Connection::open(path)?;
            store::init(&db)?;
            let snap = store::snapshot(&db)?;
            assert_eq!(snap.runs.len(), 2);
            assert_eq!(snap.runs[0].attempt, 2);
            assert_eq!(snap.runs[0].jobs[0].notes, ["Runner capacity"]);
            assert_eq!(snap.releases[0].assets, ["Linux.AppImage", "Windows.exe"]);
            assert_eq!(store::logs(&db, 1)?.len(), 10000);
            store::prune(&db, 0)?;
            assert!(store::logs(&db, 1)?.is_empty());
            assert!(store::snapshot(&db)?.runs[1].security[0].contains("OSV · pass"));
            save_releases(&db, vec![])?;
            assert!(store::snapshot(&db)?.releases.is_empty());
        }
        Ok(())
    }
}
