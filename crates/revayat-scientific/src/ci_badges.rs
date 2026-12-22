//! Generate the two public status images from the exact workflow run.
use super::ReportingIdentity;
use anyhow::{Result, ensure};
use serde_json::Value;
use std::{fs, path::Path};

fn measured<'a>(statuses: &'a [Value], id: &ReportingIdentity<'_>) -> Option<(&'a str, bool)> {
    let url = format!(
        "https://github.com/{}/actions/runs/{}/attempts/{}",
        id.repository, id.run_id, id.attempt
    );
    let row = statuses
        .iter()
        .find(|row| row["context"] == "coverage" && row["target_url"] == url)?;
    let value = row["description"].as_str()?;
    let number = value.strip_suffix('%')?;
    let (integer, fraction) = number.split_once('.')?;
    let percentage = number.parse::<f64>().ok()?;
    if !(1..=3).contains(&integer.len())
        || fraction.len() != 2
        || !integer
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
        || percentage > 100.0
    {
        return None;
    }
    match row["state"].as_str()? {
        // A passing raw fraction can round to 85.00%, but never below it.
        "success" => Some((value, percentage >= 85.0)),
        "failure" => Some((value, false)),
        _ => None,
    }
}

fn image(label: &str, value: &str, passed: bool, sha: &str) -> String {
    let color = if passed { "168344" } else { "bc3139" };
    let left = if label == "CI" { 30 } else { 68 };
    let right = if value == "unavailable" { 83 } else { 59 };
    let width = left + right;
    let a = left / 2;
    let b = left + right / 2;
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20" role="img" aria-label="{label}: {value}">
<title>{label}: {value}</title><desc>{sha}</desc>
<path fill="#555" d="M0 0h{left}v20H0z"/><path fill="#{color}" d="M{left} 0h{right}v20H{left}z"/>
<g fill="#fff" font-family="Verdana,Arial,sans-serif" font-size="11" text-anchor="middle">
<text x="{a}" y="14">{label}</text><text x="{b}" y="14">{value}</text></g></svg>
"##
    )
}

pub(super) fn write(
    out: &Path,
    id: &ReportingIdentity<'_>,
    state: &str,
    statuses: &[Value],
) -> Result<()> {
    let (coverage, met) = measured(statuses, id).unwrap_or(("unavailable", false));
    let passed = state == "success" && met;
    fs::create_dir(out)?;
    fs::write(
        out.join("ci.svg"),
        image(
            "CI",
            if passed { "passing" } else { "failing" },
            passed,
            id.sha,
        ),
    )?;
    fs::write(
        out.join("coverage.svg"),
        image("coverage", coverage, met, id.sha),
    )?;
    ensure!(
        state != "success" || met,
        "successful CI requires matching passing coverage"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn coverage_rejects_previous_attempt_of_same_run() -> Result<()> {
        let id = ReportingIdentity {
            repository: "a/b",
            sha: "1234",
            run_id: 17,
            attempt: 2,
        };
        let stale = json!({
            "target_url": "https://github.com/a/b/actions/runs/17",
            "context": "coverage", "description": "87.73%", "state": "success"
        });
        let root = tempfile::tempdir()?;
        let out = root.path().join("stale");
        assert!(write(&out, &id, "success", std::slice::from_ref(&stale)).is_err());
        assert!(fs::read_to_string(out.join("ci.svg"))?.contains("CI: failing"));
        assert!(fs::read_to_string(out.join("coverage.svg"))?.contains("coverage: unavailable"));
        let mut current = stale;
        current["target_url"] = json!("https://github.com/a/b/actions/runs/17/attempts/1");
        assert_eq!(measured(std::slice::from_ref(&current), &id), None);
        current["target_url"] = json!("https://github.com/a/b/actions/runs/17/attempts/2");
        current["description"] = json!("85.00%");
        assert_eq!(
            measured(std::slice::from_ref(&current), &id),
            Some(("85.00%", true))
        );
        current["state"] = json!("failure");
        assert_eq!(
            measured(std::slice::from_ref(&current), &id),
            Some(("85.00%", false))
        );
        current["description"] = json!("85%");
        assert_eq!(measured(&[current], &id), None);
        Ok(())
    }
    #[test]
    fn contradictory_coverage_success_never_turns_green() -> Result<()> {
        let id = ReportingIdentity {
            repository: "a/b",
            sha: "1234",
            run_id: 17,
            attempt: 1,
        };
        for value in ["0.00%", "84.99%"] {
            let row = json!({"target_url":"https://github.com/a/b/actions/runs/17/attempts/1",
                "context":"coverage","description":value,"state":"success"});
            let root = tempfile::tempdir()?;
            let out = root.path().join("site");
            assert!(write(&out, &id, "success", &[row]).is_err());
            assert!(fs::read_to_string(out.join("ci.svg"))?.contains("CI: failing"));
            let svg = fs::read_to_string(out.join("coverage.svg"))?;
            assert!(svg.contains(value) && svg.contains("#bc3139"));
        }
        Ok(())
    }
    #[test]
    fn badges_bind_the_measured_status_to_this_run() -> Result<()> {
        let id = ReportingIdentity {
            repository: "a/b",
            sha: "1234",
            run_id: 17,
            attempt: 1,
        };
        let status = json!({"target_url":"https://github.com/a/b/actions/runs/17/attempts/1","context":"coverage","description":"87.73%","state":"success"});
        let root = tempfile::tempdir()?;
        let out = root.path().join("site");
        write(&out, &id, "success", std::slice::from_ref(&status))?;
        assert!(fs::read_to_string(out.join("ci.svg"))?.contains("CI: passing"));
        let svg = fs::read_to_string(out.join("coverage.svg"))?;
        assert!(svg.contains("coverage: 87.73%") && svg.contains("<desc>1234</desc>"));
        for (key, bad) in [
            ("target_url", "https://github.com/a/b/actions/runs/16"),
            ("description", "101.00%"),
            ("description", "<text/>%"),
            ("state", "pending"),
        ] {
            let mut changed = status.clone();
            changed[key] = json!(bad);
            assert_eq!(measured(&[changed], &id), None);
        }
        let failed = root.path().join("failed");
        write(&failed, &id, "failure", &[])?;
        assert!(fs::read_to_string(failed.join("ci.svg"))?.contains("CI: failing"));
        assert!(fs::read_to_string(failed.join("coverage.svg"))?.contains("coverage: unavailable"));
        assert!(write(&root.path().join("missing"), &id, "success", &[]).is_err());
        Ok(())
    }
}
