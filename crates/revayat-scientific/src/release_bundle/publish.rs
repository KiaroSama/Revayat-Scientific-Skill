//! Network publication begins only after local archive and owner signature verification.
use super::*;
use crate::identity::Fingerprint;
use reqwest::{
    Method, StatusCode,
    blocking::{Client, Response},
    header::{HeaderMap, HeaderValue},
};
use serde_json::{Value, json};
use std::{io::Read, time::Duration};

fn decode(response: Response) -> Result<Value> {
    let successful = response.status().is_success();
    ensure!(successful, "GitHub release request failed");
    let mut bytes = Vec::new();
    response.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 8 * 1024 * 1024,
        "GitHub release response exceeds byte limit"
    );
    serde_json::from_slice(&bytes).context("GitHub release response is invalid JSON")
}
trait ReleaseApi {
    fn get(&mut self, path: &str) -> Result<Option<Value>>;
    fn json(&mut self, method: Method, path: &str, body: &Value) -> Result<Value>;
    fn delete(&mut self, path: &str) -> Result<()>;
    fn upload(&mut self, id: u64, name: &str, bytes: Vec<u8>) -> Result<Value>;
}

struct GitHubRelease {
    client: Client,
    repository: String,
}
impl GitHubRelease {
    fn url(&self, path: &str) -> String {
        format!("https://api.github.com/repos/{}/{path}", self.repository)
    }
}
impl ReleaseApi for GitHubRelease {
    fn get(&mut self, path: &str) -> Result<Option<Value>> {
        let response = self
            .client
            .get(self.url(path))
            .send()
            .context("GitHub release lookup failed")?;
        if response.status() == StatusCode::NOT_FOUND {
            Ok(None)
        } else {
            decode(response).map(Some)
        }
    }
    fn json(&mut self, method: Method, path: &str, body: &Value) -> Result<Value> {
        decode(
            self.client
                .request(method, self.url(path))
                .header("Content-Type", "application/json")
                .body(serde_json::to_vec(body)?)
                .send()
                .context("GitHub release request could not complete")?,
        )
    }
    fn delete(&mut self, path: &str) -> Result<()> {
        let deleted = self
            .client
            .delete(self.url(path))
            .send()?
            .status()
            .is_success();
        ensure!(deleted, "GitHub release asset replacement failed");
        Ok(())
    }
    fn upload(&mut self, id: u64, name: &str, bytes: Vec<u8>) -> Result<Value> {
        decode(
            self.client
                .post(format!(
                    "https://uploads.github.com/repos/{}/releases/{id}/assets",
                    self.repository
                ))
                .query(&[("name", name)])
                .header("Content-Type", "application/octet-stream")
                .body(bytes)
                .send()?,
        )
    }
}
fn release_body() -> String {
    format!(
        r#"## Changes in 2.8

- PDF forms keep their artwork when fields are refilled. OCR text stays in place even when a page changes the drawing coordinates. Image exports preserve fractional pixel aspect ratios.
- Term matching handles combining marks and unspaced Han text. HTML checks follow inline text across formatting tags and recognize the HTML image alias. Quotation marks in ledger comments no longer hide the next record.
- Interrupted font updates keep the files needed for recovery. If the log file stops accepting writes, the command continues logging to standard error. On Linux, a child process that rejects input can now return its own error message and exit code.
- Use `run-check --help` to see timeout options, or `run-check -- PROGRAM --help` for the child program's help. Coverage below 85.00% can no longer display a green badge.

Each Windows or Linux archive (x64 and arm64) ships one executable. Extract into a fresh directory when upgrading. The six-stage translation workflow includes separate Persian editing and rendered-page checks with Vazirmatn. Use `--compute cpu` for CPU-only processing or `--compute gpu` for eligible image operations with CPU fallback.

Check the project GPG fingerprint `{FINGERPRINT}` before importing the key.
```text
gpg --import release-signing-public-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check SHA256SUMS
```

Each ZIP has a detached signature and GitHub build provenance. Windows executables carry timestamped Authenticode signatures from a self-signed project certificate (SHA-256 `FE09B5700867C2D300CF528A9B63BCABD387A1FC2EF1522579D9B1F40160A607`). Windows does not trust this certificate by default."#
    )
}
fn asset_names(tag: &str) -> Vec<String> {
    let mut names = archive_names(tag);
    names.extend(archive_names(tag).into_iter().map(|name| name + ".asc"));
    names.extend(["SHA256SUMS", "SHA256SUMS.asc", PUBLIC_KEY].map(str::to_owned));
    names
}

pub(super) fn publish(dir: &Path, tag: &str) -> Result<()> {
    let dir = dir.canonicalize()?;
    let public = crate::resource::bounded_read(&dir.join(PUBLIC_KEY), 1024 * 1024)?;
    signing::verify(&dir, tag, &public)?;
    let uploads = asset_names(tag)
        .into_iter()
        .map(|name| {
            let path = dir.join(&name);
            let fingerprint = crate::identity::file_identity(
                &path,
                Some(crate::distribution::MAX_PAYLOAD_BYTES),
            )?;
            Ok((name, fingerprint))
        })
        .collect::<Result<Vec<_>>>()?;
    let repo = gate::repository()?;
    let sha = source::normalized_sha(&environment("GITHUB_SHA")?)?;
    let token = std::env::var("GH_TOKEN")
        .map_err(|_| anyhow::anyhow!("GH_TOKEN is required for publication"))?;
    let valid_token = !token.is_empty() && !token.chars().any(char::is_whitespace);
    ensure!(valid_token, "invalid GitHub release token");
    let mut auth = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| anyhow::anyhow!("invalid GitHub release token"))?;
    auth.set_sensitive(true);
    let mut headers = HeaderMap::new();
    headers.insert("Authorization", auth);
    headers.insert(
        "X-GitHub-Api-Version",
        HeaderValue::from_static("2022-11-28"),
    );
    headers.insert(
        "Accept",
        HeaderValue::from_static("application/vnd.github+json"),
    );
    let client = Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("revayat-scientific-release")
        .default_headers(headers)
        .build()?;
    publish_verified(
        &mut GitHubRelease {
            client,
            repository: repo,
        },
        &dir,
        tag,
        &sha,
        uploads,
    )
}

fn publish_verified(
    api: &mut impl ReleaseApi,
    dir: &Path,
    tag: &str,
    sha: &str,
    uploads: Vec<(String, Fingerprint)>,
) -> Result<()> {
    let sha = source::normalized_sha(sha)?;
    for (name, fingerprint) in &uploads {
        check_local_asset(dir, name, fingerprint)?;
    }
    let check = |api: &mut _| -> Result<[(u64, u64); 2]> {
        gate::check_current(&sha, |path| {
            ReleaseApi::get(api, path)?.context("required release evidence is missing")
        })
    };
    let evidence = check(api)?;
    let tag_existed = require_remote_tag(api, tag, &sha)?;
    let release = match api.get(&format!("releases/tags/{tag}"))? {
        Some(published) => published,
        None => match listed_draft(api, tag)? {
            Some(draft) => draft,
            None => api.json(
            Method::POST,
            "releases",
            &json!({"tag_name":tag, "target_commitish":sha,
            "name":format!("Revayat Scientific {tag}"), "draft":true, "prerelease":false, "body":release_body()}),
            )?,
        },
    };
    let id = release["id"]
        .as_u64()
        .context("GitHub release ID missing")?;
    ensure!(
        id > 0 && release["tag_name"] == tag,
        "GitHub release identity differs from the requested tag"
    );
    let release_path = format!("releases/{id}");
    let draft = release["draft"]
        .as_bool()
        .context("GitHub release draft state is missing")?;
    if draft {
        let target = release["target_commitish"]
            .as_str()
            .context("GitHub release draft has no source revision")?;
        ensure!(
            source::normalized_sha(target)? == sha,
            "GitHub release draft differs from the built source revision"
        );
    }
    let old_assets = listed_assets(api, &release_path)?;
    if !draft {
        ensure!(
            tag_existed,
            "published release tag does not resolve to the built revision"
        );
        validate_manifest(&old_assets, &uploads)
            .context("published release has a different asset set")?;
        ensure!(
            require_remote_tag(api, tag, &sha)?,
            "published release tag disappeared"
        );
        ensure!(
            check(api)? == evidence,
            "prepublication workflow evidence changed"
        );
        return Ok(());
    }
    api.json(
        Method::PATCH,
        &release_path,
        &json!({"tag_name": tag, "draft": true, "target_commitish": sha}),
    )?;
    for (name, fingerprint) in &uploads {
        check_local_asset(dir, name, fingerprint)?;
        let bytes = crate::resource::bounded_read(
            &dir.join(name),
            crate::distribution::MAX_PAYLOAD_BYTES as usize,
        )?;
        use sha2::{Digest, Sha256};
        let unchanged = bytes.len() as u64 == fingerprint.size
            && format!("{:x}", Sha256::digest(&bytes)) == fingerprint.sha256;
        ensure!(unchanged, "verified release asset changed before upload");
        for asset in old_assets
            .iter()
            .filter(|asset| asset["name"] == name.as_str())
        {
            let asset_id = asset["id"]
                .as_u64()
                .filter(|value| *value > 0)
                .context("GitHub release asset ID missing")?;
            api.delete(&format!("releases/assets/{asset_id}"))?;
        }
        let uploaded = api
            .upload(id, name, bytes)
            .with_context(|| format!("draft retained after upload failed for {name}"))?;
        check_asset(&uploaded, name, fingerprint)?;
    }
    let assets = listed_assets(api, &release_path)?;
    validate_manifest(&assets, &uploads)?;
    let tag_present = require_remote_tag(api, tag, &sha)?;
    ensure!(
        !tag_existed || tag_present,
        "release tag disappeared during publication"
    );
    ensure!(
        check(api)? == evidence,
        "prepublication workflow evidence changed"
    );
    let published = api.json(
        Method::PATCH,
        &release_path,
        &json!({"tag_name": tag, "draft": false, "target_commitish": sha}),
    )?;
    ensure!(
        published["tag_name"] == tag && published["draft"] == false,
        "GitHub did not confirm publication under the requested tag {tag}"
    );
    Ok(())
}

fn check_local_asset(dir: &Path, name: &str, expected: &Fingerprint) -> Result<()> {
    let path = dir.join(name);
    ensure!(
        !crate::identity::is_link(&path)?
            && crate::identity::file_identity(&path, Some(crate::distribution::MAX_PAYLOAD_BYTES))?
                == *expected,
        "verified release asset changed: {name}"
    );
    Ok(())
}

fn listed_assets(api: &mut impl ReleaseApi, release_path: &str) -> Result<Vec<Value>> {
    let mut assets = Vec::new();
    for page in 1..=100 {
        let value = api
            .get(&format!("{release_path}/assets?per_page=100&page={page}"))?
            .context("GitHub release asset listing is missing")?;
        let rows = value
            .as_array()
            .context("GitHub release asset listing is invalid")?;
        assets.extend(rows.iter().cloned());
        if rows.len() < 100 {
            return Ok(assets);
        }
    }
    anyhow::bail!("GitHub release asset listing exceeds page limit")
}

fn listed_draft(api: &mut impl ReleaseApi, tag: &str) -> Result<Option<Value>> {
    let mut draft = None;
    for page in 1..=100 {
        let value = api
            .get(&format!("releases?per_page=100&page={page}"))?
            .context("GitHub release listing is missing")?;
        let rows = value
            .as_array()
            .context("GitHub release listing is invalid")?;
        ensure!(
            rows.len() <= 100,
            "GitHub release listing exceeds page size"
        );
        for row in rows {
            let listed_tag = row["tag_name"]
                .as_str()
                .context("GitHub listed release tag is missing")?;
            if listed_tag == tag {
                ensure!(draft.is_none(), "GitHub release tag occurs more than once");
                ensure!(row["draft"] == true, "GitHub release is no longer a draft");
                draft = Some(row.clone());
            }
        }
        if rows.len() < 100 {
            return Ok(draft);
        }
    }
    anyhow::bail!("GitHub release listing exceeds page limit")
}

fn check_asset(asset: &Value, name: &str, expected: &Fingerprint) -> Result<()> {
    ensure!(
        asset["name"] == name
            && asset["id"].as_u64().is_some_and(|id| id > 0)
            && asset["state"] == "uploaded"
            && asset["size"].as_u64() == Some(expected.size)
            && asset["digest"] == format!("sha256:{}", expected.sha256),
        "GitHub release asset receipt does not match {name}"
    );
    Ok(())
}

fn validate_manifest(assets: &[Value], uploads: &[(String, Fingerprint)]) -> Result<()> {
    for (name, expected) in uploads {
        let mut matching = assets.iter().filter(|asset| asset["name"] == name.as_str());
        let asset = matching
            .next()
            .with_context(|| format!("GitHub release asset missing: {name}"))?;
        ensure!(
            matching.next().is_none(),
            "GitHub release asset name is not unique: {name}"
        );
        check_asset(asset, name, expected)?;
    }
    Ok(())
}

/// Existing tags must peel to the built commit; a missing tag may be created at it.
fn require_remote_tag(api: &mut impl ReleaseApi, tag: &str, expected: &str) -> Result<bool> {
    let Some(reference) = api.get(&format!("git/ref/tags/{tag}"))? else {
        return Ok(false);
    };
    ensure!(
        reference["ref"] == format!("refs/tags/{tag}"),
        "GitHub tag reference differs from the requested release"
    );
    let mut object = reference["object"].clone();
    let mut visited = std::collections::BTreeSet::new();
    for depth in 0..=16 {
        let sha = source::normalized_sha(
            object["sha"]
                .as_str()
                .context("GitHub tag object SHA missing")?,
        )?;
        match object["type"].as_str() {
            Some("commit") => {
                ensure!(
                    sha == expected,
                    "release tag differs from the built source revision"
                );
                return Ok(true);
            }
            Some("tag") => {
                ensure!(
                    depth < 16 && visited.insert(sha.clone()),
                    "GitHub tag chain is cyclic or too deep"
                );
                let annotated = api
                    .get(&format!("git/tags/{sha}"))?
                    .context("GitHub annotated tag object is missing")?;
                ensure!(
                    source::normalized_sha(
                        annotated["sha"]
                            .as_str()
                            .context("GitHub annotated tag SHA missing")?
                    )? == sha,
                    "GitHub annotated tag identity differs"
                );
                object = annotated["object"].clone();
            }
            _ => anyhow::bail!("release tag does not resolve to a commit"),
        }
    }
    anyhow::bail!("GitHub tag chain is too deep")
}

#[cfg(test)]
#[path = "publish_tests.rs"]
mod tests;
