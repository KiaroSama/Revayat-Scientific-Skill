use super::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const TEST_SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const OLD_SHA: &str = "abcdef0123456789abcdef0123456789abcdef01";
const TAG: &str = "v2.1.0";
const RELEASE_LIST_FIRST: &str = "releases?per_page=100&page=1";

struct FakeApi {
    reads: BTreeMap<String, Value>,
    mutations: Vec<(String, Value)>,
    fail_get: Option<String>,
    tag_after_upload: Option<Option<Value>>,
    changed_after_upload: Option<(String, Value)>,
    bad_asset: Option<&'static str>,
    uploads_seen: usize,
    publish_response: Value,
}
impl FakeApi {
    fn new() -> Self {
        Self {
            reads: BTreeMap::from([
                (
                    RELEASE_LIST_FIRST.into(),
                    json!([{"id":123,"tag_name":TAG,"target_commitish":TEST_SHA,"draft":true}]),
                ),
                (
                    "releases/123/assets?per_page=100&page=1".into(),
                    json!([{ "id":456,"name":"fixture.zip" }]),
                ),
                (
                    "git/ref/heads/main".into(),
                    json!({"object":{"sha":TEST_SHA}}),
                ),
                (
                    run_path("ci.yml", "workflow_dispatch"),
                    workflow("ci.yml", "workflow_dispatch", "completed", "success"),
                ),
                (
                    run_path("gitleaks.yml", "push"),
                    workflow("gitleaks.yml", "push", "completed", "success"),
                ),
            ]),
            mutations: Vec::new(),
            fail_get: None,
            tag_after_upload: None,
            changed_after_upload: None,
            bad_asset: None,
            uploads_seen: 0,
            publish_response: json!({"id":123,"tag_name":TAG,"draft":false}),
        }
    }
}
impl ReleaseApi for FakeApi {
    fn get(&mut self, path: &str) -> Result<Option<Value>> {
        ensure!(
            self.fail_get.as_deref() != Some(path),
            "fixture transport failure"
        );
        Ok(self.reads.get(path).cloned())
    }
    fn json(&mut self, method: Method, path: &str, body: &Value) -> Result<Value> {
        self.mutations
            .push((format!("{method} {path}"), body.clone()));
        if method == Method::PATCH && body["draft"] == false {
            return Ok(self.publish_response.clone());
        }
        Ok(
            json!({"id":123,"tag_name":TAG,"draft":true,"target_commitish":body["target_commitish"]}),
        )
    }
    fn delete(&mut self, path: &str) -> Result<()> {
        self.mutations.push((format!("DELETE {path}"), Value::Null));
        let id: u64 = path.rsplit('/').next().unwrap().parse()?;
        for page in self
            .reads
            .iter_mut()
            .filter(|(key, _)| key.contains("/assets?"))
        {
            page.1
                .as_array_mut()
                .unwrap()
                .retain(|asset| asset["id"] != id);
        }
        Ok(())
    }
    fn upload(&mut self, id: u64, name: &str, bytes: Vec<u8>) -> Result<Value> {
        self.mutations
            .push((format!("UPLOAD {id}/{name}"), json!(bytes.len())));
        if let Some(replacement) = self.tag_after_upload.take() {
            let reference = format!("git/ref/tags/{TAG}");
            if let Some(value) = replacement {
                self.reads.insert(reference, value);
            } else {
                self.reads.remove(&reference);
            }
        }
        if let Some((path, replacement)) = self.changed_after_upload.take() {
            self.reads.insert(path, replacement);
        }
        self.uploads_seen += 1;
        let mut receipt = asset(800 + self.uploads_seen as u64, name, &bytes);
        match self.bad_asset {
            Some("size") => receipt["size"] = json!(1),
            Some("digest") => receipt["digest"] = json!("sha256:wrong"),
            Some("transport") => anyhow::bail!("failed fixture upload"),
            _ => {}
        }
        let last_page = (1..)
            .map(|page| format!("releases/{id}/assets?per_page=100&page={page}"))
            .find(|key| {
                self.reads
                    .get(key)
                    .and_then(Value::as_array)
                    .is_none_or(|rows| rows.len() < 100)
            })
            .unwrap();
        let rows = self
            .reads
            .entry(last_page)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .unwrap();
        if self.bad_asset == Some("metadata missing") {
            let mut incomplete = receipt.clone();
            incomplete["digest"] = Value::Null;
            rows.push(incomplete);
        } else if self.bad_asset != Some("signature missing") || !name.ends_with(".asc") {
            rows.push(receipt.clone());
        }
        if self.bad_asset == Some("duplicate") {
            let mut duplicate = receipt.clone();
            duplicate["id"] = json!(999);
            rows.push(duplicate);
        }
        Ok(receipt)
    }
}

fn asset(id: u64, name: &str, bytes: &[u8]) -> Value {
    json!({"id":id, "name":name, "size":bytes.len(), "state":"uploaded",
        "digest":format!("sha256:{:x}", Sha256::digest(bytes))})
}

fn run_path(name: &str, event: &str) -> String {
    format!(
        "actions/workflows/{name}/runs?branch=main&event={event}&head_sha={TEST_SHA}&per_page=1"
    )
}

fn workflow(name: &str, event: &str, status: &str, conclusion: &str) -> Value {
    json!({"workflow_runs":[{
        "id": 17, "run_attempt": 1, "head_sha":TEST_SHA, "head_branch":"main",
        "path":format!(".github/workflows/{name}"),"event":event,
        "status":status,"conclusion":conclusion
    }]})
}

fn fixture() -> (
    tempfile::TempDir,
    Vec<(String, crate::identity::Fingerprint)>,
) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("fixture.zip");
    fs::write(&path, b"verified fixture bytes").unwrap();
    let fingerprint = crate::identity::file_identity(&path, None).unwrap();
    (temp, vec![("fixture.zip".into(), fingerprint)])
}

#[test]
fn existing_tag_at_a_different_commit_never_mutates_the_release() {
    let (temp, uploads) = fixture();
    let mut api = FakeApi::new();
    api.reads.insert(
        format!("git/ref/tags/{TAG}"),
        json!({"ref":format!("refs/tags/{TAG}"),"object":{"type":"commit","sha":OLD_SHA}}),
    );
    let result = publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads);
    assert!(
        result.is_err(),
        "a release must use its tag's source revision"
    );
    assert!(
        api.mutations.is_empty(),
        "wrong source must fail before remote mutation"
    );
}

fn tag_reference(kind: &str, sha: &str) -> Value {
    json!({"ref":format!("refs/tags/{TAG}"),"object":{"type":kind,"sha":sha}})
}

#[test]
fn release_rechecks_main_before_promotion() {
    for changed in [
        Some((
            "git/ref/heads/main".into(),
            json!({"object":{"sha":OLD_SHA}}),
        )),
        Some((
            run_path("ci.yml", "workflow_dispatch"),
            workflow("ci.yml", "workflow_dispatch", "queued", ""),
        )),
        Some((
            run_path("gitleaks.yml", "push"),
            workflow("gitleaks.yml", "push", "completed", "failure"),
        )),
        None,
    ] {
        let (temp, uploads) = fixture();
        let mut api = FakeApi::new();
        let unchanged = changed.is_none();
        api.changed_after_upload = changed;
        let result = publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads);
        assert_eq!(result.is_ok(), unchanged, "{result:?}");
        assert_eq!(api.uploads_seen, 1);
        assert_eq!(
            api.mutations
                .iter()
                .filter(|(_, body)| body["draft"] == false)
                .count(),
            usize::from(unchanged)
        );
    }
}

#[test]
fn release_verifies_remote_asset_manifest() -> Result<()> {
    for change in [
        Some("size"),
        Some("digest"),
        Some("duplicate"),
        Some("signature missing"),
        Some("metadata missing"),
        None,
    ] {
        let (temp, mut uploads) = fixture();
        let signature = temp.path().join("fixture.zip.asc");
        fs::write(&signature, b"fixture detached signature")?;
        uploads.push((
            "fixture.zip.asc".into(),
            crate::identity::file_identity(&signature, None)?,
        ));
        let mut api = FakeApi::new();
        let page = "releases/123/assets?per_page=100&page=1";
        let unrelated: Vec<_> = (1..=100)
            .map(|id| json!({"id":id, "name":format!("unrelated-{id}")}))
            .collect();
        api.reads.insert(page.into(), json!(unrelated));
        api.reads
            .insert("releases/123/assets?per_page=100&page=2".into(), json!([]));
        api.bad_asset = change;
        let result = publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads);
        assert_eq!(result.is_ok(), change.is_none(), "{change:?}: {result:?}");
        assert_eq!(api.reads[page], json!(unrelated));
        assert!(
            api.mutations
                .iter()
                .all(|(request, _)| !request.starts_with("DELETE "))
        );
        assert_eq!(
            api.mutations.iter().any(|(_, body)| body["draft"] == false),
            change.is_none()
        );
    }
    Ok(())
}

#[test]
fn rerun_preflights_before_touching_existing_assets() -> Result<()> {
    for change in [Some("local"), Some("remote"), None] {
        let (temp, uploads) = fixture();
        let mut api = FakeApi::new();
        api.reads.insert(
            format!("releases/tags/{TAG}"),
            json!({"id":123,"tag_name":TAG,"draft":false}),
        );
        api.reads.insert(
            format!("git/ref/tags/{TAG}"),
            tag_reference("commit", TEST_SHA),
        );
        let path = temp.path().join("fixture.zip");
        let mut matching = asset(456, "fixture.zip", &fs::read(&path)?);
        if change == Some("local") {
            fs::write(&path, b"modified late file")?;
        } else if change == Some("remote") {
            matching["digest"] = Value::Null;
        }
        api.reads.insert(
            "releases/123/assets?per_page=100&page=1".into(),
            json!([matching]),
        );
        let result = publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads);
        assert_eq!(result.is_ok(), change.is_none(), "{change:?}: {result:?}");
        assert!(api.mutations.is_empty());
    }
    let (temp, uploads) = fixture();
    let mut api = FakeApi::new();
    let page = "releases/123/assets?per_page=100&page=1";
    api.reads
        .get_mut(page)
        .unwrap()
        .as_array_mut()
        .unwrap()
        .push(json!({"id":10, "name":"unrelated"}));
    api.bad_asset = Some("transport");
    let result = publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads);
    assert!(result.is_err());
    assert_eq!(api.reads[page], json!([{"id":10, "name":"unrelated"}]));
    assert!(api.mutations.iter().all(|(_, body)| body["draft"] != false));
    Ok(())
}

#[test]
fn lightweight_and_nested_annotated_tags_must_resolve_to_the_built_commit() {
    for depth in [0, 1, 3, 16] {
        let (temp, uploads) = fixture();
        let mut api = FakeApi::new();
        let ids: Vec<String> = (1..=depth).map(|id| format!("{id:040x}")).collect();
        api.reads.insert(
            format!("git/ref/tags/{TAG}"),
            tag_reference(
                if depth == 0 { "commit" } else { "tag" },
                ids.first().map_or(TEST_SHA, String::as_str),
            ),
        );
        for (index, sha) in ids.iter().enumerate() {
            let next = ids.get(index + 1);
            api.reads.insert(
                format!("git/tags/{sha}"),
                json!({"sha":sha,"object":{"type":if next.is_some(){"tag"}else{"commit"},"sha":next.map_or(TEST_SHA,String::as_str)}}),
            );
        }
        publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads).unwrap();
        let final_update = api.mutations.last().unwrap();
        assert_eq!(final_update.0, "PATCH releases/123");
        assert_eq!(
            final_update.1,
            json!({"tag_name":TAG,"draft":false,"target_commitish":TEST_SHA})
        );
    }
}

#[test]
fn a_missing_tag_is_created_at_the_explicit_built_commit_including_draft_reruns() {
    for existing_draft in [false, true] {
        let (temp, uploads) = fixture();
        let mut api = FakeApi::new();
        if !existing_draft {
            api.reads.insert(RELEASE_LIST_FIRST.into(), json!([]));
        }
        publish_verified(
            &mut api,
            temp.path(),
            TAG,
            &TEST_SHA.to_ascii_uppercase(),
            uploads,
        )
        .unwrap();
        let updates: Vec<_> = api
            .mutations
            .iter()
            .filter(|(request, _)| request.starts_with("POST ") || request.starts_with("PATCH "))
            .collect();
        assert_eq!(updates.len(), if existing_draft { 2 } else { 3 });
        assert!(
            updates
                .iter()
                .all(|(_, body)| body["target_commitish"] == TEST_SHA)
        );
        let patches = &updates[updates.len() - 2..];
        for ((request, body), draft) in patches.iter().zip([true, false]) {
            assert_eq!(request, "PATCH releases/123");
            assert_eq!(
                *body,
                json!({"tag_name":TAG,"draft":draft,"target_commitish":TEST_SHA})
            );
        }
    }
}

#[test]
fn release_tag_not_found_resumes_only_a_unique_pinned_draft() -> Result<()> {
    const SECOND_PAGE: &str = "releases?per_page=100&page=2";
    const ASSETS_PAGE: &str = "releases/123/assets?per_page=100&page=1";
    for scenario in ["found", "wrong-sha", "duplicate", "became-public"] {
        let (temp, uploads) = fixture();
        let mut api = FakeApi::new();
        let mut draft = api.reads[RELEASE_LIST_FIRST][0].clone();
        let mut first_page = (0..100)
            .map(|index| json!({"id":1000+index,"tag_name":format!("v0.{index}.0"),"draft":false}))
            .collect::<Vec<_>>();
        match scenario {
            "wrong-sha" => draft["target_commitish"] = json!(OLD_SHA),
            "duplicate" => first_page[0] = draft.clone(),
            "became-public" => draft["draft"] = json!(false),
            _ => {}
        }
        api.reads
            .insert(RELEASE_LIST_FIRST.into(), json!(first_page));
        api.reads.insert(SECOND_PAGE.into(), json!([draft]));
        api.reads
            .get_mut(ASSETS_PAGE)
            .unwrap()
            .as_array_mut()
            .unwrap()
            .push(json!({"id":789,"name":"unrelated"}));
        let result = publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads);
        if scenario == "found" {
            result?;
            assert!(
                api.mutations
                    .iter()
                    .all(|(action, _)| action != "POST releases")
            );
            assert!(
                api.mutations
                    .iter()
                    .any(|(action, _)| action == "UPLOAD 123/fixture.zip")
            );
            assert!(
                api.reads[ASSETS_PAGE]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|asset| asset["id"] == 789)
            );
        } else {
            assert!(result.is_err(), "must refuse {scenario}");
            assert!(api.mutations.is_empty());
        }
    }
    Ok(())
}

#[test]
fn final_update_must_confirm_the_requested_tag_and_published_state() {
    for response in [
        json!({"id":123,"tag_name":"untagged-123456","draft":false}),
        json!({"id":123,"tag_name":TAG,"draft":true}),
    ] {
        let (temp, uploads) = fixture();
        let mut api = FakeApi::new();
        api.publish_response = response.clone();
        let error = publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads)
            .expect_err("an invalid final release response must fail publication");
        assert!(
            error
                .to_string()
                .contains("GitHub did not confirm publication"),
            "response {response} produced an unexpected error: {error:#}"
        );
    }
}

#[test]
fn malformed_foreign_missing_and_cyclic_tag_objects_refuse_all_mutations() {
    let object_sha = "a".repeat(40);
    let variants = [
        tag_reference("blob", TEST_SHA),
        tag_reference("commit", "not-a-sha"),
        json!({"ref":"refs/tags/another-version","object":{"type":"commit","sha":TEST_SHA}}),
        tag_reference("tag", &object_sha),
    ];
    for reference in variants {
        let (temp, uploads) = fixture();
        let mut api = FakeApi::new();
        api.reads.insert(format!("git/ref/tags/{TAG}"), reference);
        assert!(publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads).is_err());
        assert!(api.mutations.is_empty());
    }
    for object in [
        json!({"sha":OLD_SHA,"object":{"type":"commit","sha":TEST_SHA}}),
        json!({"sha":object_sha,"object":{"type":"tag","sha":object_sha}}),
    ] {
        let (temp, uploads) = fixture();
        let mut api = FakeApi::new();
        api.reads.insert(
            format!("git/ref/tags/{TAG}"),
            tag_reference("tag", &object_sha),
        );
        api.reads.insert(format!("git/tags/{object_sha}"), object);
        assert!(publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads).is_err());
        assert!(api.mutations.is_empty());
    }
    let (temp, uploads) = fixture();
    let mut api = FakeApi::new();
    api.reads.insert(
        format!("git/ref/tags/{TAG}"),
        tag_reference("tag", &format!("{:040x}", 1)),
    );
    for index in 1..=17 {
        let sha = format!("{index:040x}");
        api.reads.insert(
            format!("git/tags/{sha}"),
            json!({"sha":sha,"object":{"type":"tag","sha":format!("{:040x}",index+1)}}),
        );
    }
    assert!(publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads).is_err());
    assert!(api.mutations.is_empty());
}

#[test]
fn tag_read_errors_and_mismatched_release_metadata_are_not_missing_tag_authority() {
    for failed_read in [true, false] {
        let (temp, uploads) = fixture();
        let mut api = FakeApi::new();
        if failed_read {
            api.fail_get = Some(format!("git/ref/tags/{TAG}"));
        } else {
            api.reads.insert(
                format!("releases/tags/{TAG}"),
                json!({"id":123,"tag_name":"other-version","draft":false}),
            );
        }
        assert!(publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads).is_err());
        assert!(api.mutations.is_empty());
    }
}

#[test]
fn a_tag_changed_or_deleted_during_upload_cannot_publish_the_draft() {
    for replacement in [Some(tag_reference("commit", OLD_SHA)), None] {
        let (temp, uploads) = fixture();
        let mut api = FakeApi::new();
        api.reads.insert(
            format!("git/ref/tags/{TAG}"),
            tag_reference("commit", TEST_SHA),
        );
        api.tag_after_upload = Some(replacement);
        assert!(publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads).is_err());
        assert!(
            api.mutations
                .iter()
                .any(|(request, _)| request.starts_with("UPLOAD "))
        );
        assert!(
            api.mutations
                .iter()
                .all(|(_, body)| body.get("draft") != Some(&json!(false)))
        );
    }
}

#[test]
fn fresh_draft_explains_verification_and_includes_all_signature_pairs() -> Result<()> {
    let (temp, uploads) = fixture();
    let mut api = FakeApi::new();
    api.reads.insert(RELEASE_LIST_FIRST.into(), json!([]));
    publish_verified(&mut api, temp.path(), TAG, TEST_SHA, uploads)?;
    let (action, body) = &api.mutations[0];
    assert_eq!(action, "POST releases");
    assert_eq!(body["draft"], true);
    let notes = body["body"].as_str().unwrap();
    assert!(notes.contains(FINGERPRINT) && notes.contains("self-signed"));
    let assets = asset_names("2.5");
    assert_eq!(assets.len(), 11);
    assert!(assets.iter().any(|s| s == PUBLIC_KEY));
    for name in archive_names("2.5")
        .into_iter()
        .chain(["SHA256SUMS".into()])
    {
        assert!(assets.contains(&name) && assets.contains(&format!("{name}.asc")));
    }
    Ok(())
}
#[test]
fn release_body_describes_current_changes_and_verification() {
    let body = release_body();
    for expected in [
        "Changes in 2.8",
        "PDF forms",
        "OCR text",
        "Term matching",
        "Interrupted font updates",
        "run-check --help",
        "Coverage below 85.00%",
        "one executable",
        FINGERPRINT,
        "gpg --verify SHA256SUMS.asc SHA256SUMS",
        "sha256sum --check SHA256SUMS",
        "self-signed project certificate",
    ] {
        assert!(body.contains(expected), "release notes omitted {expected}");
    }
}
