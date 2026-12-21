use super::*;
use sha2::{Digest, Sha256};

#[test]
fn quality_cache_tracks_installed_versions() -> anyhow::Result<()> {
    let workflow: serde_json::Value = serde_saphyr::from_str(&fs::read_to_string(
        root().join(".github/workflows/ci.yml"),
    )?)?;
    let steps = workflow["jobs"]["quality"]["steps"].as_array().unwrap();
    let cache = steps
        .iter()
        .find(|step| {
            step["with"]["path"]
                .as_str()
                .is_some_and(|paths| paths.contains("bin/cargo-audit"))
        })
        .unwrap();
    let cached = cache["with"]["path"].as_str().unwrap();
    assert_eq!(
        cached.lines().collect::<Vec<_>>(),
        ["~/.cargo/bin/cargo-audit", "~/.cargo/bin/zizmor"]
    );
    let key = cache["with"]["key"].as_str().unwrap();
    let owner = "crates/revayat-scientific/src/ci_tools/automation.rs";
    let hash_expr = format!("${{{{ hashFiles('{owner}') }}}}");
    assert!(key.contains("${{ runner.os }}") && key.ends_with(&hash_expr));
    let bytes = fs::read_to_string(root().join(owner))?;
    let key_for = |source: &str| key.replace(&hash_expr, &format!("{:x}", Sha256::digest(source)));
    let independent_read = fs::read_to_string(root().join(owner))?;
    assert_eq!(key_for(&bytes), key_for(&independent_read));
    for binary in ["cargo-audit", "zizmor"] {
        let needle = format!("(\"{binary}\", \"");
        let start = bytes.find(&needle).expect("scanner version pin") + needle.len();
        let end = start + bytes[start..].find('"').unwrap();
        let mut changed = bytes.clone();
        changed.replace_range(start..end, "999.0.0");
        assert_ne!(
            key_for(&bytes),
            key_for(&changed),
            "{binary} did not affect the cache key"
        );
    }
    assert!(steps.iter().any(|step| {
        step["run"]
            .as_str()
            .is_some_and(|run| run.ends_with("check-workflows prepare-actionlint"))
    }));
    assert!(bytes.contains("verified_download(&bytes, DOWNLOAD_LIMIT, ACTIONLINT_SHA256)?"));
    assert!(!cached.contains("actionlint"));
    Ok(())
}
