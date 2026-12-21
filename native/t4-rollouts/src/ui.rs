//! Read-only terminal. The collector stays independent of the terminal lifetime.
use crate::model::{Job, Run, Snapshot};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use jiff::Timestamp;
use ratatui::{
    Frame,
    layout::Rect,
    style::{Color, Stylize},
    text::{Line, Span},
};
use std::time::{Duration, Instant};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

const ACCENT: Color = Color::LightCyan;
const MUTED: Color = Color::Gray;
const SELECTED: Color = Color::Rgb(34, 64, 86);

pub fn run(
    mut snapshot: impl FnMut() -> Result<Option<Snapshot>>,
    mut logs: impl FnMut(i64) -> Result<Vec<String>>,
) -> Result<()> {
    let mut terminal = ratatui::try_init().inspect_err(|_| ratatui::restore())?;
    let result = (|| -> Result<()> {
        let mut app = App::default();
        let mut next = Instant::now();
        loop {
            if Instant::now() >= next {
                match snapshot() {
                    Ok(Some(data)) => app.refresh(data),
                    Ok(None) => {}
                    Err(_) => app.data.error = "Cannot read history".into(),
                }
                next = Instant::now() + Duration::from_secs(5);
            }
            app.load_log(&mut logs);
            terminal.draw(|f| app.draw(f))?;
            if event::poll(next.saturating_duration_since(Instant::now()))?
                && let Event::Key(key) = event::read()?
                && key.kind != KeyEventKind::Release
                && app.handle(key)
            {
                break;
            }
        }
        Ok(())
    })();
    ratatui::restore();
    result
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum View {
    #[default]
    Today,
    Security,
    History,
    Logs,
}
const VIEWS: [View; 4] = [View::Today, View::Security, View::History, View::Logs];

#[derive(Default)]
struct App {
    data: Snapshot,
    view: View,
    run: usize,
    job: usize,
    release: usize,
    releases: bool,
    pinned: bool,
    detail: bool,
    editing: bool,
    query: String,
    scroll: usize,
    follow: bool,
    log_key: Option<(i64, String)>,
    logs: Vec<String>,
    log_rows: Rows,
}

fn active(status: &str) -> bool {
    matches!(
        status,
        "in_progress" | "queued" | "pending" | "waiting" | "requested"
    )
}

fn tone(status: &str) -> Color {
    match status {
        "success" | "published" => Color::LightGreen,
        "failure" | "timed_out" | "blocked" | "action_required" => Color::LightRed,
        "cancelled" | "stale" => Color::LightYellow,
        s if active(s) => ACCENT,
        _ => MUTED,
    }
}

fn current_job(run: &Run) -> usize {
    run.jobs
        .iter()
        .position(|job| job.status == "in_progress")
        .or_else(|| {
            run.jobs.iter().position(|job| {
                matches!(job.status.as_str(), "failure" | "cancelled" | "timed_out")
                    || active(&job.status)
            })
        })
        .unwrap_or_default()
}

fn stamp(value: &str) -> String {
    value.get(..16).unwrap_or(value).replace('T', " ")
}

fn elapsed(start: &str, end: &str) -> String {
    let Ok(start) = start.parse::<Timestamp>() else {
        return String::new();
    };
    let end = end
        .parse::<Timestamp>()
        .unwrap_or_else(|_| Timestamp::now());
    let secs = (end.as_second() - start.as_second()).max(0);
    format!("{}:{:02}", secs / 60, secs % 60)
}
impl App {
    fn selected(&self) -> Option<&Run> {
        self.data.runs.get(self.run)
    }
    fn stage(&self) -> Option<&Job> {
        self.selected()?.jobs.get(self.job)
    }

    fn refresh(&mut self, data: Snapshot) {
        let pinned = self.selected().filter(|_| self.pinned);
        let run = pinned
            .and_then(|r| {
                data.runs
                    .iter()
                    .position(|n| (n.id, n.attempt) == (r.id, r.attempt))
            })
            .or_else(|| data.runs.iter().position(|r| active(&r.status)))
            .unwrap_or_default();
        let job = data
            .runs
            .get(run)
            .map(|r| {
                self.stage()
                    .filter(|_| pinned.is_some())
                    .and_then(|j| r.jobs.iter().position(|n| n.id == j.id))
                    .unwrap_or_else(|| current_job(r))
            })
            .unwrap_or_default();
        self.release = self
            .data
            .releases
            .get(self.release)
            .and_then(|release| data.releases.iter().position(|r| r.tag == release.tag))
            .unwrap_or_default();
        self.run = run;
        self.job = job;
        self.data = data;
    }

    fn load_log(&mut self, read: &mut impl FnMut(i64) -> Result<Vec<String>>) {
        let key = self.stage().map(|j| (j.id, j.log_state.clone()));
        if self.log_key == key {
            return;
        }
        self.logs.clear();
        self.log_rows = Rows::default();
        self.log_key = None;
        if self.view == View::Logs
            && let Some((id, state)) = key
        {
            if matches!(state.as_str(), "ready" | "truncated") {
                match read(id) {
                    Ok(lines) => self.logs = lines,
                    Err(_) => {
                        self.logs.push("Could not read log. Retrying…".into());
                        return;
                    }
                }
            }
            self.log_key = Some((id, state));
        }
    }

    fn open(&mut self, view: View) {
        self.view = view;
        self.detail = false;
        self.releases = false;
        self.query.clear();
        self.scroll = 0;
        self.follow = view == View::Logs;
        self.pinned = view != View::Today;
        if view == View::Today {
            self.run = self
                .data
                .runs
                .iter()
                .position(|r| active(&r.status))
                .unwrap_or_default();
            self.job = self.selected().map(current_job).unwrap_or_default();
        }
    }

    fn change_run(&mut self, delta: isize) {
        self.run = self
            .run
            .saturating_add_signed(delta)
            .min(self.data.runs.len().saturating_sub(1));
        self.job = self.selected().map(current_job).unwrap_or_default();
        self.pinned = true;
        self.scroll = 0;
    }

    fn matching_runs(&self) -> Vec<usize> {
        let query = self.query.to_lowercase();
        self.data
            .runs
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                query.is_empty()
                    || format!("{} {} {} {} {}", r.id, r.title, r.status, r.sha, r.started)
                        .to_lowercase()
                        .contains(&query)
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn move_by(&mut self, delta: isize) {
        self.pinned = true;
        if self.detail || matches!(self.view, View::Logs | View::Security) {
            self.scroll = self.scroll.saturating_add_signed(delta);
            self.follow = false;
        } else if self.view == View::History {
            if self.releases {
                self.release = self
                    .release
                    .saturating_add_signed(delta)
                    .min(self.data.releases.len().saturating_sub(1));
            } else {
                let matches = self.matching_runs();
                let pos = matches
                    .iter()
                    .position(|&i| i == self.run)
                    .unwrap_or_default();
                let next = pos
                    .saturating_add_signed(delta)
                    .min(matches.len().saturating_sub(1));
                if let Some(&i) = matches.get(next) {
                    self.change_run(i as isize - self.run as isize);
                }
            }
        } else if let Some(run) = self.selected() {
            self.job = self
                .job
                .saturating_add_signed(delta)
                .min(run.jobs.len().saturating_sub(1));
        }
    }

    fn handle(&mut self, key: KeyEvent) -> bool {
        use KeyCode::*;
        if key.code == Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return true;
        }
        if self.editing {
            match key.code {
                Enter => self.editing = false,
                Esc => {
                    self.query.clear();
                    self.editing = false;
                }
                Backspace => {
                    self.query.pop();
                }
                Char(c) if !c.is_control() => self.query.push(c),
                _ => {}
            }
            self.scroll = 0;
            if self.view == View::History
                && !self.releases
                && let Some(&i) = self.matching_runs().first()
            {
                self.change_run(i as isize - self.run as isize);
            }
            return false;
        }
        match key.code {
            Char('q') => return true,
            Char(c @ '1'..='4') => self.open(VIEWS[c as usize - '1' as usize]),
            Right | Tab | Char('l') => self.open(VIEWS[(self.view as usize + 1) % 4]),
            Left | BackTab | Char('h') => self.open(VIEWS[(self.view as usize + 3) % 4]),
            Char('[') => self.change_run(-1),
            Char(']') => self.change_run(1),
            Up | Char('k') => self.move_by(-1),
            Down | Char('j') => self.move_by(1),
            PageUp => self.move_by(-8),
            PageDown => self.move_by(8),
            Char('r') => {
                let releases = !self.releases;
                self.open(View::History);
                self.releases = releases;
            }
            Char('f') if self.view == View::Logs => self.follow = !self.follow,
            Char('/') => {
                if self.view == View::Today || self.releases {
                    self.detail = true;
                }
                self.editing = true;
                self.follow = false;
                self.pinned = true;
            }
            Esc | Char('b') if !self.query.is_empty() => self.query.clear(),
            Esc | Char('b') if self.detail => {
                self.detail = false;
                self.scroll = 0;
            }
            Esc | Char('b') => self.open(View::Today),
            Enter if self.view == View::History && !self.releases => {
                if !self.matching_runs().contains(&self.run) {
                    return false;
                }
                self.view = View::Today;
                self.query.clear();
                self.scroll = 0;
                self.pinned = true;
            }
            Enter if self.view == View::Today && self.detail => self.open(View::Logs),
            Enter if matches!(self.view, View::Today | View::History) => {
                self.detail = true;
                self.pinned = true;
            }
            _ => {}
        }
        false
    }
}

fn row(f: &mut Frame, area: &mut Rect, line: impl Into<Line<'static>>) {
    if area.height > 0 {
        f.render_widget(line.into(), Rect { height: 1, ..*area });
        area.y += 1;
        area.height -= 1;
    }
}

fn pair(width: u16, label: &str, state: &str, color: Color) -> Line<'static> {
    let available = (width as usize).saturating_sub(state.width() + 1);
    let mut name = String::new();
    let mut width = 0;
    for c in label.chars() {
        width += c.width().unwrap_or_default();
        if width > available {
            break;
        }
        name.push(c);
    }
    let space = available.saturating_sub(name.width()) + usize::from(available > 0);
    Line::from(vec![
        Span::raw(name),
        Span::raw(" ".repeat(space)),
        state.to_owned().fg(color).bold(),
    ])
}

fn short(job: &Job) -> &str {
    job.name
        .rsplit_once(" / ")
        .map_or(job.name.as_str(), |(_, tail)| tail)
}

fn list(
    f: &mut Frame,
    mut area: Rect,
    selected: usize,
    total: usize,
    make: impl Fn(usize) -> Line<'static>,
) {
    let height = usize::from(area.height);
    let first = selected
        .saturating_sub(height / 2)
        .min(total.saturating_sub(height));
    for i in first..total.min(first + height) {
        let mut line = make(i);
        if i == selected {
            line = line.bg(SELECTED).bold();
        }
        row(f, &mut area, line);
    }
}

fn job_text(job: &Job) -> Vec<String> {
    let mut detail = vec![job.status.clone(), short(job).to_string()];
    if let Some(step) = job.steps.iter().find(|s| s.starts_with("in_progress")) {
        detail.push(step.clone());
    }
    detail.extend(job.notes.iter().cloned());
    detail.extend(
        job.steps
            .iter()
            .filter(|s| !s.starts_with("in_progress"))
            .cloned(),
    );
    if job.name != short(job) {
        detail.push(job.name.clone());
    }
    detail
}

// Cache only offsets into the selected log. Scrolling through a multi-megabyte
// archive should cost one viewport, even when long lines wrap on a phone.
#[derive(Default)]
struct Rows {
    width: u16,
    filter: String,
    ranges: Vec<(usize, std::ops::Range<usize>)>,
}
impl Rows {
    fn wrap(&mut self, lines: &[String], width: u16, query: &str) {
        if self.width == width && self.filter == query {
            return;
        }
        self.width = width;
        self.filter = query.into();
        self.ranges.clear();
        let filter = query.to_lowercase();
        for (index, line) in lines.iter().enumerate() {
            if !filter.is_empty() && !line.to_lowercase().contains(&filter) {
                continue;
            }
            let mut start = 0;
            let mut cols = 0;
            if line.len() > width as usize {
                for (i, ch) in line.char_indices() {
                    let len = ch.width().unwrap_or(0);
                    if cols + len > width as usize && i > start {
                        self.ranges.push((index, start..i));
                        start = i;
                        cols = 0;
                    }
                    cols += len;
                }
            }
            self.ranges.push((index, start..line.len()));
        }
    }

    fn draw(
        &self,
        f: &mut Frame,
        mut area: Rect,
        lines: &[String],
        offset: usize,
        follow: bool,
    ) -> usize {
        let h = area.height as usize;
        let end = self.ranges.len().saturating_sub(h);
        let top = if follow { end } else { offset.min(end) };
        if self.ranges.is_empty() {
            row(
                f,
                &mut area,
                if self.filter.is_empty() {
                    "No records yet"
                } else {
                    "No matches"
                },
            );
        }
        for (index, range) in self.ranges.iter().skip(top).take(h) {
            row(f, &mut area, lines[*index][range.clone()].to_owned());
        }
        top
    }
}

fn document(
    f: &mut Frame,
    area: Rect,
    lines: &[String],
    query: &str,
    offset: usize,
    follow: bool,
) -> usize {
    let mut rows = Rows::default();
    rows.wrap(lines, area.width, query);
    rows.draw(f, area, lines, offset, follow)
}

impl App {
    fn draw(&mut self, f: &mut Frame) {
        let mut area = f.area();
        if area.height < 3 || area.width < 12 {
            row(f, &mut area, "T4 · q quit");
            return;
        }
        let w = area.width;
        let wide = w >= 76;
        let tall = area.height >= 12;
        let synced = self.data.refreshed.parse::<Timestamp>().ok();
        let stale = synced.is_none_or(|t| Timestamp::now().as_second() - t.as_second() > 600);
        let status = if !self.data.error.is_empty() {
            "offline"
        } else if stale {
            "stale"
        } else {
            "synced"
        };
        let age = stamp(&self.data.refreshed);
        if tall || stale || !self.data.error.is_empty() {
            let left = if wide {
                " T4  /  ROLLOUTS    read only"
            } else {
                "T4"
            };
            let right = if w >= 36 {
                format!("{status} {age} UTC")
            } else {
                format!("{status} {}", age.get(11..).unwrap_or(""))
            };
            row(
                f,
                &mut area,
                pair(
                    w,
                    left,
                    &right,
                    if status == "synced" {
                        Color::LightGreen
                    } else {
                        Color::LightYellow
                    },
                ),
            );
        }
        let tabs = if w >= 42 {
            [" 1 Today ", " 2 Security ", " 3 History ", " 4 Logs "]
        } else if w >= 26 {
            ["1 Now ", "2 Scan ", "3 Runs ", "4 Log "]
        } else {
            [" 1 ", " 2 ", " 3 ", " 4 "]
        };
        row(
            f,
            &mut area,
            Line::from(
                tabs.into_iter()
                    .enumerate()
                    .map(|(i, name)| {
                        if i == self.view as usize {
                            name.black().bg(ACCENT).bold()
                        } else {
                            name.fg(MUTED)
                        }
                    })
                    .collect::<Vec<_>>(),
            ),
        );
        if area.height == 0 {
            return;
        }
        let footer = Rect::new(area.x, area.bottom() - 1, w, 1);
        area.height -= 1;
        let keys = if self.editing {
            format!("/{}▏", self.query)
        } else if !self.query.is_empty() {
            format!("b clear  /{}", self.query)
        } else {
            let keys = match self.view {
                View::Logs => {
                    if self.follow {
                        "f pause  / find"
                    } else {
                        "f follow  / find"
                    }
                }
                View::History if self.releases => "r runs  Enter assets",
                View::History => "r releases  Enter run",
                _ if self.detail => "b back  / find",
                View::Today => "Enter steps  r files",
                View::Security => "/ find  [] runs",
            };
            if wide {
                format!(" q quit   j/k move   Tab view   [ ] run   {keys}")
            } else {
                format!("q  jk  {keys}")
            }
        };
        f.render_widget(Line::from(keys).fg(ACCENT).bg(SELECTED), footer);
        if !self.data.error.is_empty() && area.height > 2 {
            row(f, &mut area, self.data.error.clone().light_yellow());
        }
        if self.releases {
            if let Some(release) = self.data.releases.get(self.release) {
                row(f, &mut area, "PUBLIC RELEASES".bold().fg(ACCENT));
                if self.detail {
                    let mut lines = vec![
                        format!("{}  {}", release.tag, stamp(&release.published)),
                        release.sha.clone(),
                    ];
                    lines.extend(release.assets.iter().cloned());
                    self.scroll = document(f, area, &lines, &self.query, self.scroll, false);
                } else {
                    list(f, area, self.release, self.data.releases.len(), |i| {
                        let r = &self.data.releases[i];
                        pair(w, &r.tag, &stamp(&r.published), Color::LightGreen)
                    });
                }
            } else {
                row(f, &mut area, "No public releases");
            }
            return;
        }
        let Some(run) = self.selected() else {
            row(f, &mut area, "No runs yet".bold());
            row(f, &mut area, "t4-rollouts sync");
            row(f, &mut area, "r  Public releases");
            return;
        };
        if self.view == View::History {
            row(f, &mut area, "WORKFLOW ATTEMPTS · UTC".fg(ACCENT));
            let matches = self.matching_runs();
            if matches.is_empty() {
                row(f, &mut area, "No matches");
                return;
            }
            let pos = matches
                .iter()
                .position(|&i| i == self.run)
                .unwrap_or_default();
            list(f, area, pos, matches.len(), |i| {
                let r = &self.data.runs[matches[i]];
                let mut name = stamp(&r.started);
                if !wide && name.len() == 16 {
                    name.drain(..5);
                }
                name.push_str(&format!(" #{} {}", r.attempt, r.title));
                pair(w, &name, &r.status, tone(&r.status))
            });
            return;
        }
        let prefix = if !wide {
            ""
        } else if active(&run.status) {
            "Active  "
        } else if self.pinned {
            "Run  "
        } else {
            "Latest  "
        };
        let label = format!("{prefix}{} #{}", run.title, run.attempt);
        row(
            f,
            &mut area,
            pair(w, &label, &run.status, tone(&run.status)),
        );
        if tall {
            let id = if wide {
                format!(
                    "{} UTC   run {}   {}",
                    stamp(&run.started),
                    run.id,
                    run.sha.get(..10).unwrap_or(&run.sha)
                )
            } else {
                format!(
                    "{}  {}",
                    stamp(&run.started),
                    run.sha.get(..7).unwrap_or(&run.sha)
                )
            };
            row(f, &mut area, id.fg(MUTED));
        }
        if self.view == View::Security {
            if run.security.is_empty() {
                row(f, &mut area, "No scanner evidence".light_yellow());
            } else {
                self.scroll = document(f, area, &run.security, &self.query, self.scroll, false);
            }
            return;
        }
        if self.view == View::Today && !self.detail && tall {
            if let Some(r) = self.data.releases.first() {
                row(
                    f,
                    &mut area,
                    if w < 38 {
                        format!("Published  {}", r.tag)
                    } else {
                        format!("Published  {}  {}", r.tag, stamp(&r.published))
                    }
                    .light_green(),
                );
            }
            if !self.data.upstream.is_empty() {
                let source = &self.data.upstream;
                let sync = if source.width() + 6 > w as usize
                    && let Some((label, time)) = source.rsplit_once(' ')
                    && let Some((_, clock)) = time.split_once('T')
                {
                    if label.width() + clock.width() + 6 <= w as usize {
                        format!("Sync {label} {clock}")
                    } else {
                        format!(
                            "Sync {} {clock}",
                            label.split_whitespace().next().unwrap_or("")
                        )
                    }
                } else {
                    format!("Sync  {source}")
                };
                row(f, &mut area, sync.fg(MUTED));
            }
        }
        let Some(job) = self.stage() else {
            row(f, &mut area, "No jobs reported");
            return;
        };
        if self.view == View::Logs {
            row(f, &mut area, pair(w, short(job), &job.log_state, ACCENT));
            if job.log_state == "pending" {
                self.scroll = document(f, area, &job.steps, &self.query, self.scroll, self.follow);
            } else {
                self.log_rows.wrap(&self.logs, w, &self.query);
                self.scroll = self
                    .log_rows
                    .draw(f, area, &self.logs, self.scroll, self.follow);
            }
        } else if self.detail {
            self.scroll = document(f, area, &job_text(job), &self.query, self.scroll, false);
        } else {
            if !wide
                && tall
                && let Some(step) = job.steps.iter().find(|s| s.starts_with("in_progress"))
            {
                row(
                    f,
                    &mut area,
                    step.replacen("in_progress · ", "> ", 1).fg(ACCENT),
                );
            }
            if area.height >= 4 {
                let done = run.jobs.iter().filter(|j| !active(&j.status)).count();
                let count = format!("{done}/{} jobs ended", run.jobs.len());
                let duration = if !job.finished.is_empty() || active(&job.status) {
                    elapsed(&job.started, &job.finished)
                } else {
                    String::new()
                };
                let selected = if duration.is_empty() {
                    duration
                } else {
                    format!("job {duration}")
                };
                row(f, &mut area, pair(w, &count, &selected, ACCENT).fg(MUTED));
            }
            let mut jobs = area;
            if wide {
                jobs.width = w / 2;
                let detail = Rect::new(jobs.right() + 2, area.y, w - jobs.width - 2, area.height);
                document(f, detail, &job_text(job), "", 0, false);
            }
            list(f, jobs, self.job, run.jobs.len(), |i| {
                let j = &run.jobs[i];
                let task = short(j);
                let name = if task.width() + 3 + j.status.width() > jobs.width as usize {
                    task.strip_prefix("Build ").unwrap_or(task)
                } else {
                    task
                };
                let label = format!("{} {}", if i == self.job { ">" } else { " " }, name);
                pair(jobs.width, &label, &j.status, tone(&j.status))
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Release;
    use ratatui::{Terminal, backend::TestBackend};

    fn sample() -> Snapshot {
        Snapshot {
            refreshed: Timestamp::now().to_string(),
            upstream: "observed 3818fb1e 2026-12-21T17:04Z".into(),
            releases: vec![Release {
                tag: "v4.0.1".into(),
                assets: vec!["T4-Code-x86_64.AppImage".into()],
                ..Default::default()
            }],
            runs: vec![Run {
                id: 101,
                attempt: 2,
                status: "failure".into(),
                title: "Desktop".into(),
                started: "2026-12-21T15:21:12Z".into(),
                sha: "4fd1016".into(),
                jobs: vec![Job {
                    id: 22,
                    name: "package / macOS arm64".into(),
                    status: "cancelled".into(),
                    log_state: "pending".into(),
                    notes: vec!["No runner".into()],
                    ..Default::default()
                }],
                security: vec!["Source scan passed".into()],
            }],
            ..Default::default()
        }
    }

    fn screen(app: &mut App, width: u16, height: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(width, height)).unwrap();
        t.draw(|f| app.draw(f)).unwrap();
        t.backend()
            .buffer()
            .content()
            .chunks(width.into())
            .map(|cells| cells.iter().map(|c| c.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn press(app: &mut App, key: KeyCode) {
        assert!(!app.handle(KeyEvent::from(key)));
    }

    #[test]
    fn phone_and_desktop_keep_publication_separate_from_workflow_and_allow_drill_down() {
        let mut app = App::default();
        app.refresh(sample());
        for (w, h) in [(120, 36), (80, 24), (40, 18), (38, 20), (30, 12)] {
            let view = screen(&mut app, w, h);
            for label in ["failure", "v4.0.1", "cancelled", "17:04Z"] {
                assert!(view.contains(label), "{view}");
            }
            press(&mut app, KeyCode::Enter);
            assert!(screen(&mut app, w, h).contains("No runner"));
            press(&mut app, KeyCode::Tab);
            assert!(screen(&mut app, w, h).contains("Source scan"));
            press(&mut app, KeyCode::Char('r'));
            press(&mut app, KeyCode::Enter);
            assert!(screen(&mut app, w, h).contains("AppImage"));
            press(&mut app, KeyCode::Char('1'));
        }
    }

    #[test]
    fn refresh_preserves_attempt_and_job_and_fetches_archive_only_when_available() {
        let mut app = App::default();
        app.refresh(sample());
        press(&mut app, KeyCode::Char('4'));
        app.load_log(&mut |_| panic!());
        let mut next = sample();
        next.runs[0].jobs[0].log_state = "truncated".into();
        next.runs[0].jobs.insert(0, Job::default());
        next.runs.insert(
            0,
            Run {
                id: 101,
                attempt: 3,
                status: "in_progress".into(),
                ..Default::default()
            },
        );
        app.refresh(next);
        app.load_log(&mut |id| {
            assert_eq!(id, 22);
            Ok(vec![
                "ignored".into(),
                "restart 检查 completed".repeat(30),
                "last".into(),
            ])
        });
        app.load_log(&mut |_| panic!());
        assert!(screen(&mut app, 38, 13).contains("last"));
        press(&mut app, KeyCode::Up);
        assert!(!app.follow);
        for c in "/restart".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        for (w, h) in [(2, 1), (20, 5), (36, 15), (120, 36), (32, 12)] {
            let text = screen(&mut app, w, h);
            if h > 5 {
                assert!(text.contains("restart") && !text.contains("ignored"));
            }
        }
    }
}
