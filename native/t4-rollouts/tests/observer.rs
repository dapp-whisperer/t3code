//! Exercise the actual binary and HTTP boundary without credentials or network.
use rusqlite::Connection;
use std::{fs, os::unix::fs::PermissionsExt, process::Command};
use t4_rollouts::store;

#[test]
fn a_late_log_and_denied_annotations_do_not_erase_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let token = root.join("reader");
    fs::write(&token, "fixture-only").unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    let curl = root.join("curl");
    fs::write(&curl,r#"#!/bin/sh
for url; do :; done
read -r auth
[ "$auth" = "Authorization: Bearer fixture-only" ] || exit 2
case "$url" in
  */git/ref/heads/fork) printf '{"object":{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}200' ;;
  */releases\?*) printf '[]200' ;;
  */actions/workflows/t4-desktop.yml/runs\?event=pull_request*)
    printf '{"workflow_runs":[{"id":56,"event":"pull_request","head_branch":"dependabot/cargo/example","head_repository":{"full_name":"dapp-whisperer/t3code"},"pull_requests":[{"number":7}],"head_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","path":".github/workflows/t4-desktop.yml","run_attempt":1,"conclusion":"failure","created_at":"%s"}]}200' "$(date -u -d '1 minute ago' +%FT%TZ)" ;;
  */runs/56/attempts/1/jobs\?*) printf '{"jobs":[{"id":102,"name":"patch","conclusion":"failure"}]}200' ;;
  */actions/runs\?*) printf '{"workflow_runs":[{"path":".github/workflows/t4-observe.yml","name":"T4 scan","id":55,"head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","run_attempt":1,"status":"completed","conclusion":"failure","updated_at":"2026-12-21T00:00:00Z"}]}200' ;;
  */attempts/1/jobs\?*) printf '{"jobs":[{"id":101,"name":"Source checks","conclusion":"failure","completed_at":"%s"}]}200' "$(date -u +%FT%TZ)" ;;
  */annotations\?*) printf '403' ;;
  */101/logs)
    if [ ! -f "$XDG_STATE_HOME/ready" ]; then printf '404'; exit; fi
    printf '2026-12-21T00:00:00Z T4_EVIDENCE {"schema":1,"tool":"osv","status":"blocked","summary":"2 matches"}\nAuthorization: Bearer NEVER_STORE\n200' ;;
  *) exit 3 ;;
esac
"#).unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
    let sync = || {
        assert!(
            Command::new(env!("CARGO_BIN_EXE_t4-rollouts"))
                .env("PATH", format!("{}:/usr/bin:/bin", root.display()))
                .env("XDG_STATE_HOME", root)
                .env("T4_TOKEN_FILE", &token)
                .arg("sync")
                .status()
                .unwrap()
                .success()
        )
    };
    sync();
    let db = Connection::open(root.join("t4-rollouts/history.sqlite3")).unwrap();
    let initial = store::snapshot(&db).unwrap();
    let job = &initial.runs.iter().find(|r| r.id == 55).unwrap().jobs[0];
    assert_eq!(job.log_state, "delayed");
    assert_eq!(job.notes, ["Runner annotations unavailable"]);
    fs::write(root.join("ready"), "").unwrap();
    sync();
    let updated = store::snapshot(&db).unwrap();
    assert_eq!(updated.runs.len(), 2);
    assert_eq!(
        updated.runs.iter().find(|r| r.id == 56).unwrap().title,
        "Repair PR #7"
    );
    let report = Command::new(env!("CARGO_BIN_EXE_t4-rollouts"))
        .env("XDG_STATE_HOME", root)
        .arg("report")
        .output()
        .unwrap();
    assert!(report.status.success());
    let text = String::from_utf8(report.stdout).unwrap();
    assert!(text.contains("Repair PR #7") && text.contains("Coverage unknown"));
    let scan = updated.runs.iter().find(|r| r.id == 55).unwrap();
    assert_eq!(scan.jobs[0].log_state, "ready");
    assert_eq!(
        scan.security,
        ["Source checks [failure] · osv · blocked · 2 matches"]
    );
    let logs = store::logs(&db, 101).unwrap();
    assert!(!logs.join("").contains("NEVER_STORE"));
}
