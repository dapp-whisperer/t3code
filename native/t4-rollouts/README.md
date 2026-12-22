# T4 rollout observer

Run this Linux terminal application on the host that keeps the history. In Rex, connect to that host and run `t4-rollouts`. The viewer reads local SQLite without a GitHub token. It cannot trigger a release, merge a change or approve an exception.

## Build and import

From this directory, use stable Rust, a C compiler, curl and an existing GitHub CLI login for the initial import.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo install --locked --path . --root "$HOME/.local"
t4-rollouts sync --gh
t4-rollouts
```

The explicit `--gh` option uses your current github.com login in memory for one read-only import. The collector queries dapp-whisperer/t3code, branch fork. It loads 30 days of desktop and security workflows plus published T4 releases. A failed run and a separately published release can coexist. A branch observation proves the SHA was seen. Only the sync process knows whether an upstream check found no changes or hit a conflict. It can report an outcome with `t4-rollouts record-sync OLD_SHA NEW_SHA updated|unchanged|failed|conflict` using full commit IDs.

## Navigation

| Keys            | Action                                                |
| --------------- | ----------------------------------------------------- |
| 1–4, Tab, h/l   | Today, security, attempt history, selected job output |
| j/k or arrows   | Move the selection or scroll                          |
| Enter, b or Esc | Open details or go back                               |
| [ and ]         | Switch attempts                                       |
| r               | Toggle release history and view assets with Enter     |
| /, Enter        | Search the current view and finish typing             |
| f               | Toggle following output                               |
| q               | Exit                                                  |

Use 30 columns by 12 rows or larger on phones. Below 76 columns use Enter to see the selected job's details. The list returns when you press b. Resize or rotate without restarting. Progress uses GitHub's current step and job statuses. Queued, skipped and canceled jobs may have no output. Full logs appear after completion when GitHub makes them available. Scanner summaries come from workflow output and are informational. Only the actual job result governs a workflow.

## Background collection

Use a dedicated token restricted to this repository with Actions and Contents read access. Checks read access enables runner annotations. Keep the token in an owner-only file at `~/.config/t4-rollouts/reader` with mode 0600 and a private parent directory. Never place it in a command argument, repository or service definition. First run the collector in the foreground.

```sh
T4_TOKEN_FILE="$HOME/.config/t4-rollouts/reader" t4-rollouts sync
T4_TOKEN_FILE="$HOME/.config/t4-rollouts/reader" t4-rollouts watch
```

After stopping the foreground collector, install the optional user service on a persistent Linux host.

```sh
install -Dm644 t4-rollouts.service "$HOME/.config/systemd/user/t4-rollouts.service"
systemctl --user daemon-reload
systemctl --user enable --now t4-rollouts.service
systemctl --user status t4-rollouts.service
loginctl show-user "$USER" -p Linger
```

If the user manager stops at logout, collection resumes when that manager starts again. Disable with `systemctl --user disable --now t4-rollouts.service`. Only one collector can run at once. Active checks refresh about every 15 seconds, idle checks every five minutes. The collector backs off during errors, revisits the last 30 days hourly and keeps the last successful refresh visible. Jobs that vanish before collection may have no retrievable output.

## Data and limits

The history database lives under `$XDG_STATE_HOME/t4-rollouts`, defaulting to `~/.local/state/t4-rollouts/history.sqlite3`. Keep its directory private on a local filesystem. SQLite uses WAL. Use SQLite's online backup facility for live backups. Keep summaries indefinitely and prune compressed logs after 30 days or 1 GiB, oldest first. Each downloaded job is limited to 16 MiB with up to 8 MiB of sanitized text stored. Redaction is best effort. Treat the database and any backups as private, and mask sensitive data in CI before it reaches GitHub.

The separate observation workflow runs on fork pushes, every six hours and by manual dispatch after installation on the default branch. It checks source, the observer itself and the current public installers. The daily desktop workflow runs candidate checks before looking for changes. A manual desktop run with unsigned publication unchecked is a Linux and Windows dry run. A blocked source scan stops the build. Existing release alerts run separately to avoid blocking a corrective build. Candidate builds record the npm versions behind the Electron, server, client and worker bundles. Packaging checks the JavaScript paths and hashes against those records, checks embedded CLI sources and binds the Windows WSL runtime to the scanned Linux archive. OSV checks the resulting npm inventory and license notices. Syft and Grype also check extracted files and conservative source locks. Missing or mismatched records block candidates. Linux and Windows releases predating these records have partial coverage only. A review finding or missing evidence must never be interpreted as a clean bill of health.

## Reviewing repairs

Dependabot security updates propose changes. For a bot PR targeting `fork`, the read-only desktop workflow checks a single application lockfile against the proposed merge. It checks the author and repositories, exact parents, OSV advisory and fixed range, registry checksum and expected bytes. It rechecks current PR refs after both desktop builds and the rescan. Changes to manifests, package scripts, Electron, extra dependencies, overrides or workflows require manual review. A missing report, stale merge or unsupported dependency shape cannot earn a verified result.

The verifier has no merge capability. Keep merges manual until protected required checks, restricted workflow changes and a compatible upstream sync process have been demonstrated on the fork. Check that a candidate passed on the exact current merge commit before merging. The push to fork triggers fresh scans.

Open Security on a repair run to read the scanner decisions. Multiple lockfiles may report the same advisory. The OSV policy groups aliases by package, ecosystem and installed version. It suggests a patch for review when the fixed range allows one. Known exploitation blocks even a low-severity match. Unknown severity needs review and blocks by default. The reviewed OSV exceptions file `.github/t4-exceptions.json` starts empty. Each entry needs `ecosystem`, `package`, `version`, `advisory`, `owner`, `reason`, and `expires` (exclusive UTC date, YYYY-MM-DD). Expired or malformed entries hold the check. An exception cannot override known exploitation, missing scanners, secret findings or other independent checks. Changes to this policy require operator review.

Run `t4-rollouts report` or `t4-rollouts report weekly` for local summaries and comparison with the preceding period. Repair PRs are tracked separately from public releases. The observer only reads GitHub. An optional owner-only HTTPS webhook URL at `~/.config/t4-rollouts/alert-url` enables T3 notifications when the collector sees a new blocking scanner decision or a failed patch verification. It sends only the event type and run/attempt identifier. It retries failures and suppresses repeated deliveries for the same attempt. Delete the URL file to stop delivery. Daily and weekly reports are scheduled separately in T3. Never paste the webhook URL in chat or CI.
