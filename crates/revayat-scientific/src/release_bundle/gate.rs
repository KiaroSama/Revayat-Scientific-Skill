//! Refuse a stale checkout or a previous green run superseded by a rerun.
use super::{environment, source};
use crate::ci::{GitHub, GitHubApi};
use anyhow::{Context, Result, ensure};
use serde_json::Value;

fn require_run(reply: &Value, sha: &str, path: &str, event: &str) -> Result<(u64, u64)> {
    let run = reply["workflow_runs"]
        .as_array()
        .and_then(|runs| runs.first())
        .context("required release workflow has no matching run")?;
    ensure!(
        run["head_sha"] == sha
            && run["head_branch"] == "main"
            && run["path"] == path
            && run["event"] == event
            && run["status"] == "completed"
            && run["conclusion"] == "success",
        "{path} has no current successful {event} run for main at {sha}"
    );
    let id = run["id"]
        .as_u64()
        .filter(|value| *value > 0)
        .context("workflow run ID missing")?;
    let attempt = run["run_attempt"]
        .as_u64()
        .filter(|value| *value > 0)
        .context("workflow attempt missing")?;
    Ok((id, attempt))
}

pub(super) fn repository() -> Result<String> {
    let repo = environment("GITHUB_REPOSITORY")?;
    ensure!(
        repo == "KiaroSama/Revayat-Scientific-Skill"
            && environment("GITHUB_REF")? == "refs/heads/main"
            && environment("GITHUB_EVENT_NAME")? == "workflow_dispatch",
        "releases require manual dispatch on the official main branch"
    );
    Ok(repo)
}

pub(super) fn check_current(
    sha: &str,
    mut get: impl FnMut(&str) -> Result<Value>,
) -> Result<[(u64, u64); 2]> {
    let head = get("git/ref/heads/main")?;
    ensure!(
        head["object"]["sha"] == sha,
        "release revision is no longer main"
    );
    let mut evidence = [(0, 0); 2];
    for (index, (name, event)) in [("ci.yml", "workflow_dispatch"), ("gitleaks.yml", "push")]
        .into_iter()
        .enumerate()
    {
        let runs = get(&format!(
            "actions/workflows/{name}/runs?branch=main&event={event}&head_sha={sha}&per_page=1"
        ))?;
        evidence[index] = require_run(&runs, sha, &format!(".github/workflows/{name}"), event)?;
    }
    Ok(evidence)
}

pub(super) fn check() -> Result<()> {
    let repo = repository()?;
    let sha = source::normalized_sha(&environment("GITHUB_SHA")?)?;
    let mut api = GitHub::new(environment("GH_TOKEN")?)?;
    check_current(&sha, |path| api.get(&format!("repos/{repo}/{path}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_head_and_latest_completed_run_are_required() {
        let green = json!({"id":123,"run_attempt":1,"head_sha":"sha","head_branch":"main","path":"workflow","event":"push",
            "status":"completed","conclusion":"success"});
        let check = |v: Value| require_run(&v, "sha", "workflow", "push");
        assert!(check(json!({"workflow_runs":[green]})).is_ok());
        assert!(check(json!({"workflow_runs":[]})).is_err());
        for (key, bad) in [
            ("head_sha", "other"),
            ("head_branch", "other"),
            ("path", "other"),
            ("event", "pull_request"),
            ("status", "queued"),
            ("conclusion", "skipped"),
            ("conclusion", "failure"),
        ] {
            let mut newest = green.clone();
            newest[key] = json!(bad);
            assert!(check(json!({"workflow_runs":[newest,green]})).is_err());
        }
    }
}
