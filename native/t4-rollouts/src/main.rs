use anyhow::{Context, Result, bail, ensure};
use rusqlite::Connection;
use std::{
    env,
    fs::{self, File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    process::Command,
    thread,
    time::Duration,
};
use t4_rollouts::{collect, github::Github, store, ui};

fn credential(gh: bool) -> Result<Github> {
    let value = if gh {
        let output = Command::new("gh")
            .args(["auth", "token", "--hostname", "github.com"])
            .output()?;
        ensure!(output.status.success(), "GitHub CLI login unavailable");
        String::from_utf8(output.stdout)?
    } else {
        let path=env::var_os("T4_TOKEN_FILE").context("Set T4_TOKEN_FILE to a private read-only GitHub credential, or use sync --gh for an interactive import")?;
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            fs::metadata(&path)?.permissions().mode() & 0o077 == 0,
            "Token file must be private"
        );
        fs::read_to_string(path)?
    };
    let token = value.trim();
    ensure!(
        !token.is_empty() && token.bytes().all(|c| c.is_ascii_graphic()),
        "Invalid credential"
    );
    Ok(Github(token.into()))
}

fn observe(watch: bool, api: Github) -> Result<()> {
    let path = store::location()?;
    let lock = File::create(path.with_extension("lock"))?;
    lock.try_lock().context("Another collector is running")?;
    OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)?;
    let db = Connection::open(&path)?;
    store::init(&db)?;
    let mut delay = 15;
    let mut last_backfill = 0;
    loop {
        let now = jiff::Timestamp::now().as_second();
        let full = now - last_backfill >= 3600;
        match collect::sync(&db, &api, full) {
            Ok(active) => {
                if full {
                    last_backfill = now;
                }
                store::set(&db, "refreshed", &store::now())?;
                store::set(&db, "error", "")?;
                if watch && t4_rollouts::report::notify(&db).is_err() {
                    eprintln!("Private alert delivery failed. Retrying after next sync.");
                }
                delay = if active { 15 } else { 300 };
                if !watch {
                    let snap = store::snapshot(&db)?;
                    println!(
                        "{} attempts, {} public releases · {}",
                        snap.runs.len(),
                        snap.releases.len(),
                        path.display()
                    );
                    return Ok(());
                }
            }
            Err(e) => {
                let error = e.to_string();
                let public = if error.starts_with("GitHub HTTP ") {
                    &error
                } else {
                    "Sync failed · retry pending"
                };
                store::set(&db, "error", public)?;
                if !watch {
                    return Err(e);
                }
                eprintln!("{public}");
                delay = (delay * 2).min(900);
            }
        }
        thread::sleep(Duration::from_secs(delay + now as u64 % 4));
    }
}

fn main() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let parts = args.iter().map(String::as_str).collect::<Vec<_>>();
    match parts.as_slice() {
        [] => {
            if !store::location()?.exists() {
                bail!("No local history yet. Run t4-rollouts sync --gh to backfill from GitHub.")
            }
            let db = store::reader()?;
            let mut previous = None;
            ui::run(
                || {
                    let version =
                        db.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))?;
                    if previous == Some(version) {
                        return Ok(None);
                    }
                    let data = store::snapshot(&db)?;
                    previous = Some(version);
                    Ok(Some(data))
                },
                |id| store::logs(&db, id),
            )
        }
        ["report"] | ["report", "weekly"] => {
            let days = if parts.len() == 2 { 7 } else { 1 };
            print!("{}", t4_rollouts::report::summary(&store::reader()?, days)?);
            Ok(())
        }
        ["sync"] => observe(false, credential(false)?),
        ["sync", "--gh"] => observe(false, credential(true)?),
        ["watch"] => observe(true, credential(false)?),
        ["record-sync", prior, head, outcome] => {
            let db = Connection::open(store::location()?)?;
            store::init(&db)?;
            collect::record(&db, prior, head, outcome)
        }
        ["--help"] | ["-h"] => {
            println!(
                "t4-rollouts [sync [--gh] | watch | report [weekly] | record-sync OLD_SHA NEW_SHA updated|unchanged|conflict|failed]"
            );
            Ok(())
        }
        _ => bail!("Unknown arguments. Use --help."),
    }
}
