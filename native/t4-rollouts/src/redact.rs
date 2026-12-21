use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

static CONTROL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?)|[\p{Cc}\p{Cf}]")
        .unwrap()
});
static SENSITIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)authorization|password|passwd|secret|token|api[._ -]?key|credential|private key|bearer |cookie|[a-z][a-z0-9+.-]*://\S*[@?]|gh[pousr]_|github_pat_|AKIA[A-Z0-9]{16}|[a-z0-9_+/=-]{36,}|\w+\s*=\s*\S").unwrap()
});

pub fn safe(s: &str) -> String {
    let line = CONTROL.replace_all(s, "");
    if line.len() > 2048 || SENSITIVE.is_match(&line) {
        return "[redacted]".into();
    }
    line.into_owned()
}

pub fn sanitize(bytes: &[u8]) -> (String, &'static str, Vec<String>) {
    let mut text = String::new();
    let mut reports = vec![];
    let mut state = "ready";
    let mut pem = false;
    for raw in String::from_utf8_lossy(bytes).lines() {
        let line = CONTROL.replace_all(raw, "");
        if line.contains("-----BEGIN ") {
            pem = true
        }
        let clean = if pem {
            "[redacted]".into()
        } else {
            safe(&line)
        };
        if line.contains("-----END ") {
            pem = false
        }
        if !pem
            && let Some((stamp, json)) = line.split_once("T4_EVIDENCE ")
            && stamp.trim().parse::<jiff::Timestamp>().is_ok()
            && let Ok(v) = serde_json::from_str::<Value>(json)
            && v["schema"] == 1
            && reports.len() < 128
            && let (Some(tool), Some(status)) = (v["tool"].as_str(), v["status"].as_str())
            && matches!(
                status,
                "pass" | "review" | "blocked" | "error" | "incomplete"
            )
            && tool.len() <= 48
            && tool.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            reports.push(format!(
                "{} · {} · {}",
                safe(tool),
                safe(status),
                safe(v["summary"].as_str().unwrap_or(""))
            ));
        }
        if text.len() + clean.len() + 1 > 8 * 1024 * 1024 {
            state = "truncated";
            continue;
        }
        text.push_str(&clean);
        text.push('\n');
    }
    if text.is_empty() {
        state = "empty"
    }
    (text, state, reports)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filters_before_storage() {
        let (log,_,evidence)=sanitize(b"\x1b[32mhello\x1b[0m\nAuthorization: Bearer HIDDEN\npostgres://test:HIDDEN@host/db\nhttps://example.org?a=HIDDEN\n-----BEGIN PRIVATE KEY-----\nHIDDEN\n-----END PRIVATE KEY-----\n2026-12-21T01:02:03Z T4_EVIDENCE {\"schema\":1,\"tool\":\"osv\",\"status\":\"pass\"}\n");
        assert!(!log.contains("HIDDEN") && !log.contains('\x1b'));
        assert!(log.starts_with("hello"));
        assert_eq!(evidence.len(), 1);
    }
}
