//! Read model shared by the SQLite projection and terminal.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub refreshed: String,
    pub error: String,
    pub upstream: String,
    pub releases: Vec<Release>,
    pub runs: Vec<Run>,
}

#[derive(Clone, Debug, Default)]
pub struct Release {
    pub tag: String,
    pub sha: String,
    pub published: String,
    pub assets: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Run {
    pub id: i64,
    pub attempt: i64,
    pub title: String,
    pub sha: String,
    pub started: String,
    pub status: String,
    pub jobs: Vec<Job>,
    pub security: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Job {
    pub id: i64,
    pub name: String,
    pub status: String,
    pub started: String,
    pub finished: String,
    pub steps: Vec<String>,
    pub notes: Vec<String>,
    pub log_state: String,
}
