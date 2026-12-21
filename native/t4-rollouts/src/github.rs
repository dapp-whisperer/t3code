//! The network boundary is GET-only. curl reads the authorization header on stdin,
//! and strips it on redirects to GitHub's short-lived log download hosts.
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    io::Write,
    process::{Command, Stdio},
};

pub struct Github(pub String);
const ROOT: &str = "https://api.github.com/repos/dapp-whisperer/t3code";

impl Github {
    pub fn fetch(&self, path: &str) -> Result<Vec<u8>> {
        let mut child = Command::new("curl")
            .args([
                "-q",
                "--silent",
                "--location",
                "--proto",
                "=https",
                "--max-filesize",
                "16777216",
                "--max-time",
                "45",
                "--connect-timeout",
                "10",
                "--retry-all-errors",
                "--retry",
                "3",
                "--retry-max-time",
                "60",
                "--user-agent",
                "t4-rollouts",
                "--header",
                "@-",
                "--write-out",
                "%{http_code}",
            ])
            .arg(format!("{ROOT}/{path}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("Cannot start curl")?;
        if !self.0.is_empty() {
            writeln!(
                child.stdin.take().unwrap(),
                "Authorization: Bearer {}",
                self.0
            )?;
        }
        let out = child.wait_with_output()?;
        if out.status.code() == Some(63) {
            bail!("Size limit exceeded")
        }
        ensure!(
            out.status.success() && out.stdout.len() >= 3,
            "GitHub network error ({}) at {path}",
            out.status
        );
        let mut bytes = out.stdout;
        let code = bytes.split_off(bytes.len() - 3);
        ensure!(
            code == b"200",
            "GitHub HTTP {}",
            String::from_utf8_lossy(&code)
        );
        Ok(bytes)
    }
    pub fn json(&self, path: &str) -> Result<Value> {
        Ok(serde_json::from_slice(&self.fetch(path)?)?)
    }
    pub fn pages(&self, path: &str, key: &str) -> Result<Vec<Value>> {
        let mut rows = vec![];
        let join = if path.contains('?') { '&' } else { '?' };
        for page in 1.. {
            let mut json = self.json(&format!("{path}{join}per_page=100&page={page}"))?;
            let values = if key.is_empty() {
                &mut json
            } else {
                &mut json[key]
            };
            let entries = values.as_array_mut().context("Expected a GitHub list")?;
            let done = entries.len() < 100;
            rows.append(entries);
            if done {
                break;
            }
        }
        Ok(rows)
    }
}
