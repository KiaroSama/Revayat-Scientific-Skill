//! Same-run Windows receipts join actual bootstrap/kernel and libtest witnesses.
use super::*;
use events::{CheckOutcome, OperationEvent, OperationReport, VariantOutcome};
use sha2::{Digest, Sha256};
use std::io::Write;

const OWNER: &str = "crates/revayat-scientific/test/windows_native::actual_lpac_primary_and_descendant_attest_registry_and_token_controls";
const STANDALONE: &str = "crates/revayat-scientific/test/windows_standalone";
const CASES: [&str; 5] = [
    "native_opc_consumer_recognizes_case_variant_relationship_part",
    "junction_destination_admission_preserves_owned_controls",
    "junction_publication_refuses_and_preserves_stage_and_sentinels",
    "ordinary_publication_commits_exact_bytes",
    "public_build_junction_refusal_precedes_lint_and_renderer",
];
const RECEIPT: &str = "windows-security-receipt.json";
const COVERAGE: &[u8] = include_bytes!("../../../../tests/coverage-census.json");
const STAGES: &[u8] = include_bytes!("../../../../tests/native-stage-census.json");

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: u8,
    tested_sha: String,
    run_id: String,
    run_attempt: String,
    repository: String,
    workflow_ref: String,
    job: String,
    stage_ids: Vec<String>,
}

fn stage_ids() -> Vec<String> {
    let mut ids = (1..=53)
        .map(|i: usize| {
            let index = i.to_string();
            format!("bootstrap::managed/{index:0>2}")
        })
        .collect::<Vec<_>>();
    ids.extend(
        [
            "runtime-preparation::PythonStartupFixture.CheckValidation",
            "post-bootstrap::RegistryLoaderFixture.CheckValidation",
            "post-bootstrap::SxsTraceCapture.CheckValidation",
            "post-bootstrap::StartupActivationAccess.CheckTraceControlValidation",
        ]
        .map(str::to_owned),
    );
    ids
}

fn verify_output(stdout: &[u8], stderr: &[u8]) -> Result<Vec<String>> {
    let stderr = std::str::from_utf8(stderr).context("Windows bootstrap stderr is not UTF-8")?;
    let expected = (1..=53_i32)
        .flat_map(|i| {
            ["before", "after"].map(|state| {
                let state = state.to_owned();
                let index = i.to_string();
                format!("WINDOWS_BOOTSTRAP phase=managed state={state} index={index}")
            })
        })
        .chain((0..=3_i32).flat_map(|i| {
            ["before", "after"].map(|state| {
                let state = state.to_owned();
                let index = i.to_string();
                format!("WINDOWS_BOOTSTRAP_DIRECT state={state} index={index}")
            })
        }))
        .collect::<Vec<_>>();
    ensure!(
        stderr.ends_with('\n'),
        "Windows bootstrap marker stream is truncated"
    );
    let observed = stderr
        .lines()
        .filter(|line| {
            line.starts_with("WINDOWS_BOOTSTRAP phase=managed")
                || line.starts_with("WINDOWS_BOOTSTRAP_DIRECT")
        })
        .collect::<Vec<_>>();
    ensure!(
        observed == expected,
        "Windows bootstrap markers missing, duplicated or out of order"
    );
    let stdout = std::str::from_utf8(stdout).context("Windows kernel stdout is not UTF-8")?;
    ensure!(
        stdout.ends_with('\n'),
        "Windows kernel receipt stream is truncated"
    );
    require_record(
        stdout,
        "WINDOWS_KERNEL_CONTROL ",
        &[
            ("role", "primary"),
            ("status", "passed"),
            ("network", "True"),
            ("quota", "True"),
        ],
    )?;
    require_record(
        stdout,
        "WINDOWS_KERNEL_SESSION ",
        &[
            ("original_access_denied", "True"),
            ("restored_access_denied", "True"),
            ("host_surface_restored", "True"),
            ("volume_policy_restored", "True"),
            ("wall_tree_terminated", "True"),
            ("target_admitted", "False"),
        ],
    )?;
    Ok(stage_ids())
}

fn require_record(stdout: &str, marker: &str, required: &[(&str, &str)]) -> Result<()> {
    let mut lines = stdout.lines().filter_map(|line| line.strip_prefix(marker));
    let line = lines.next().context("Windows kernel receipt is missing")?;
    ensure!(lines.next().is_none(), "Windows kernel receipt repeated");
    let mut fields = BTreeMap::new();
    for field in line.split_ascii_whitespace() {
        let (name, value) = field
            .split_once('=')
            .context("Windows kernel receipt field is invalid")?;
        ensure!(
            !name.is_empty() && !value.is_empty() && fields.insert(name, value).is_none(),
            "Windows kernel receipt field repeated or empty"
        );
    }
    ensure!(
        required
            .iter()
            .all(|(name, value)| fields.get(*name) == Some(value)),
        "Windows kernel controls or restored session receipt incomplete"
    );
    Ok(())
}

/// Called only after successful outer ownership recovery and both requested native gates.
pub fn record_windows_security_receipt(stdout: &[u8], stderr: &[u8]) -> Result<()> {
    let stages = verify_output(stdout, stderr)?;
    let root = std::env::current_dir()?;
    let (tested_sha, run_id, run_attempt, job) = checked_identity(&root)?;
    ensure!(
        job == "windows-security",
        "Windows receipt requires windows-security job"
    );
    let receipt = Receipt {
        schema: 1,
        tested_sha,
        run_id,
        run_attempt,
        job,
        repository: hosted_label("GITHUB_REPOSITORY")?,
        workflow_ref: hosted_label("GITHUB_WORKFLOW_REF")?,
        stage_ids: stages,
    };
    let path = receipt_path(&root)?;
    fs::create_dir_all(path.parent().unwrap())?;
    write_json(&path, &receipt)
}

fn receipt_path(root: &Path) -> Result<PathBuf> {
    Ok(crate::distribution_paths::directory_path(&root.join("execution"))?.join(RECEIPT))
}

fn consume_receipt(root: &Path, report: &CollectedExecution) -> Result<Receipt> {
    let path = receipt_path(root)?;
    ensure!(
        !crate::identity::is_link(&path)?,
        "Windows receipt must be plain"
    );
    let expected = crate::identity::file_identity(&path, Some(65536))?;
    let bytes = crate::resource::bounded_read(&path, 65536)?;
    ensure!(
        format!("{:x}", Sha256::digest(&bytes)) == expected.sha256,
        "Windows receipt changed while reading"
    );
    let receipt = serde_json::from_slice(&bytes).context("invalid Windows security receipt")?;
    verify_receipt(&receipt, report)?;
    ensure!(
        receipt_path(root)? == path
            && !crate::identity::is_link(&path)?
            && crate::identity::file_identity(&path, Some(65536))? == expected,
        "Windows receipt ownership changed before consumption"
    );
    fs::remove_file(path)?;
    Ok(receipt)
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path.parent().context("Windows event report lacks parent")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(&serde_json::to_vec_pretty(value)?)?;
    temporary.as_file().sync_all()?;
    temporary.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(())
}

fn verify_receipt(receipt: &Receipt, report: &CollectedExecution) -> Result<()> {
    let matches = receipt.schema == 1
        && receipt.tested_sha == report.tested_sha
        && receipt.run_id == report.run_id
        && receipt.run_attempt == report.run_attempt
        && receipt.repository == report.repository
        && receipt.workflow_ref == report.workflow_ref
        && receipt.job == report.job
        && receipt.job == "windows-security"
        && receipt.stage_ids == stage_ids();
    ensure!(
        matches,
        "Windows receipt binding or verified stage inventory differs"
    );
    let clean = report.error.is_none()
        && report.discovery_exit.is_none()
        && !report.final_parity_verified
        && report.schema == 1
        && report.ignored_only
        && report.platform == "windows"
        && report.tier == "native"
        && report.profile == "debug"
        && report.binaries.iter().all(|binary| {
            binary.exit == Some(0) && binary.cleanup_complete && binary.error.is_none()
        });
    ensure!(clean, "Windows owner harness or cleanup incomplete");
    let passed = events::passed_cases(report);
    ensure!(
        passed.contains(OWNER)
            && CASES.iter().all(|case| {
                let case = case.to_string();
                passed.contains(&format!("{STANDALONE}::{case}"))
            }),
        "Windows owner or standalone witness did not pass"
    );
    Ok(())
}

pub(super) fn publish_windows_native_events(
    root: &Path,
    output: &Path,
    report: &CollectedExecution,
) -> Result<()> {
    let parent = output.parent().context("Windows report lacks parent")?;
    let receipt = consume_receipt(root, report)?;
    let passed = events::passed_cases(report);
    let mut reports = Vec::new();
    for (population, name, compiled, filename) in [
        (
            "coverage",
            "coverage-census.json",
            COVERAGE,
            "coverage-debug.json",
        ),
        (
            "native-stage",
            "native-stage-census.json",
            STAGES,
            "native-stage-debug.json",
        ),
    ] {
        let bytes = crate::resource::bounded_read(&root.join("tests").join(name), 1024 * 1024)?;
        ensure!(
            bytes == compiled,
            "Windows census differs from compiled source"
        );
        let value: serde_json::Value = serde_json::from_slice(&bytes)?;
        let contract: events::EventContract =
            serde_json::from_value(value["execution_contract"].clone())?;
        let scope = contract
            .scopes
            .iter()
            .find(|s| s.scope.job == "windows-security")
            .context("Windows census scope missing")?;
        let expected_ids = if population == "native-stage" {
            receipt.stage_ids.clone()
        } else {
            [
                "coverage::windows-controls",
                "coverage::docx-case-relationships",
                "coverage::static-output-links",
            ]
            .map(str::to_owned)
            .to_vec()
        };
        ensure!(
            scope.entry_ids == expected_ids && scope.owner_case_id == OWNER,
            "Windows census inventory differs"
        );
        let mut events = Vec::new();
        for (index, id) in expected_ids.iter().enumerate() {
            let entry = contract
                .entries
                .iter()
                .find(|entry| &entry.id == id)
                .context("Windows event metadata missing")?;
            ensure!(
                entry
                    .checks
                    .iter()
                    .flat_map(|check| &check.witness_ids)
                    .all(|id| passed.contains(id)),
                "Windows check witness did not execute"
            );
            events.push(OperationEvent {
                case_id: id.clone(),
                parent_id: entry.parent_id.clone(),
                sequence: index + 1,
                invokes_ids: entry.invokes_ids.clone(),
                obligation_ids: entry.obligation_ids.clone(),
                source: "execution".into(),
                outcome: CaseOutcome::Passed,
                exit: 0,
                cleanup_complete: true,
                assertions_complete: true,
                variants: entry
                    .variant_ids
                    .iter()
                    .map(|id| VariantOutcome {
                        id: id.clone(),
                        outcome: CaseOutcome::Passed,
                    })
                    .collect(),
                check_results: entry
                    .checks
                    .iter()
                    .map(|check| CheckOutcome {
                        check_id: check.id.clone(),
                        witness_ids: check.witness_ids.clone(),
                        outcome: CaseOutcome::Passed,
                    })
                    .collect(),
            });
        }
        reports.push((
            parent.join(filename),
            OperationReport {
                schema: 1,
                population: population.into(),
                tested_sha: report.tested_sha.clone(),
                run_id: report.run_id.clone(),
                run_attempt: report.run_attempt.clone(),
                repository: report.repository.clone(),
                workflow_ref: report.workflow_ref.clone(),
                scope: scope.scope.clone(),
                baseline_commit: value["baseline_commit"]
                    .as_str()
                    .context("Windows census baseline missing")?
                    .into(),
                census_sha256: format!("{:x}", Sha256::digest(&bytes)),
                events,
            },
        ));
    }
    let censuses = events::load_censuses(root)?
        .into_iter()
        .filter(|c| c.population == "coverage" || c.population == "native-stage")
        .map(|mut c| {
            if let Some(contract) = &mut c.contract {
                contract
                    .scopes
                    .retain(|scope| scope.scope.job == "windows-security");
                contract.entries.retain(|entry| {
                    contract
                        .scopes
                        .iter()
                        .any(|scope| scope.entry_ids.contains(&entry.id))
                });
                c.ids = contract
                    .entries
                    .iter()
                    .map(|entry| entry.id.clone())
                    .collect();
            }
            c
        })
        .collect::<Vec<_>>();
    let operations = reports
        .iter()
        .map(|(_, report)| report.clone())
        .collect::<Vec<_>>();
    events::validate_populations(
        &censuses,
        &operations,
        std::slice::from_ref(report),
        (
            &report.tested_sha,
            &report.run_id,
            &report.run_attempt,
            &report.repository,
            &report.workflow_ref,
        ),
    )?;
    for (path, report) in reports {
        write_json(&path, &report)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn markers() -> String {
        (1..=53_i32)
            .flat_map(|i| {
                ["before", "after"].map(|state| {
                    let state = state.to_owned();
                    let index = i.to_string();
                    format!("WINDOWS_BOOTSTRAP phase=managed state={state} index={index}\r\n")
                })
            })
            .chain((0..=3_i32).flat_map(|i| {
                ["before", "after"].map(|state| {
                    let state = state.to_owned();
                    let index = i.to_string();
                    format!("WINDOWS_BOOTSTRAP_DIRECT state={state} index={index}\n")
                })
            }))
            .collect()
    }
    #[test]
    fn windows_receipt_rejects_contradictory_values() {
        let primary =
            "WINDOWS_KERNEL_CONTROL role=primary run=test status=passed network=True quota=True";
        let session = "WINDOWS_KERNEL_SESSION original_access_denied=True restored_access_denied=True host_surface_restored=True volume_policy_restored=True wall_tree_terminated=True wall_actual_exit=00000001 target_admitted=False";
        let stderr = markers();
        for eol in ["\n", "\r\n"] {
            let output = format!("{primary}{eol}{session}{eol}");
            let native = stderr.replace("\r\n", "\n").replace('\n', eol);
            assert_eq!(
                verify_output(output.as_bytes(), native.as_bytes())
                    .unwrap()
                    .len(),
                57
            );
        }
        for invalid in [
            format!("{primary} network=False\n{session}\n"),
            format!("{primary} quota=True\n{session}\n"),
            format!("{primary}\n{session} host_surface_restored=False\n"),
            format!("{primary}\n{session} wall_actual_exit=00000001\n"),
            format!("{primary}\n{session}"),
            format!("{}\n{session}\n", primary.replace(" quota=True", "")),
        ] {
            assert!(verify_output(invalid.as_bytes(), stderr.as_bytes()).is_err());
        }
    }
    #[test]
    fn missing_receipt_preserves_primary_read_failure_without_cleanup_noise() {
        let root = tempfile::tempdir().unwrap();
        let report = CollectedExecution {
            schema: 1,
            tested_sha: "a".repeat(40),
            run_id: "1".into(),
            run_attempt: "1".into(),
            repository: "example/revayat".into(),
            workflow_ref: "example/revayat/.github/workflows/ci.yml@refs/heads/test".into(),
            job: "windows-security".into(),
            platform: "windows".into(),
            tier: "native".into(),
            profile: "debug".into(),
            ignored_only: true,
            binaries: vec![],
            error: None,
            discovery_exit: None,
            final_parity_verified: false,
        };
        let output = root.path().join("missing-execution/native-debug.json");
        let error = publish_windows_native_events(root.path(), &output, &report).unwrap_err();
        assert!(error.downcast_ref::<runtime::CleanupFailure>().is_none());
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(!output.exists());
    }
    fn complete_report() -> CollectedExecution {
        CollectedExecution {
            schema: 1,
            tested_sha: "a".repeat(40),
            run_id: "1".into(),
            run_attempt: "1".into(),
            repository: "example/revayat".into(),
            workflow_ref: "example/revayat/.github/workflows/ci.yml@refs/heads/test".into(),
            job: "windows-security".into(),
            platform: "windows".into(),
            tier: "native".into(),
            profile: "debug".into(),
            ignored_only: true,
            binaries: vec![
                BinaryExecution {
                    target: OWNER.split_once("::").unwrap().0.into(),
                    mapping_target: Some("windows_native".into()),
                    exit: Some(0),
                    cleanup_complete: true,
                    cases: [(
                        OWNER.split_once("::").unwrap().1.into(),
                        CaseOutcome::Passed,
                    )]
                    .into(),
                    error: None,
                },
                BinaryExecution {
                    target: STANDALONE.into(),
                    mapping_target: Some("windows_standalone".into()),
                    exit: Some(0),
                    cleanup_complete: true,
                    cases: CASES.map(|case| (case.into(), CaseOutcome::Passed)).into(),
                    error: None,
                },
            ],
            error: None,
            discovery_exit: None,
            final_parity_verified: false,
        }
    }

    fn matching_receipt(report: &CollectedExecution) -> Receipt {
        Receipt {
            schema: 1,
            tested_sha: report.tested_sha.clone(),
            run_id: report.run_id.clone(),
            run_attempt: report.run_attempt.clone(),
            repository: report.repository.clone(),
            workflow_ref: report.workflow_ref.clone(),
            job: report.job.clone(),
            stage_ids: stage_ids(),
        }
    }

    #[test]
    fn windows_receipt_ignores_custom_report_directory() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        fs::create_dir(root.join("tests"))?;
        for name in [
            "oracle",
            "engine",
            "runtime-preparation",
            "coverage",
            "native-stage",
        ] {
            let path = format!("tests/{name}-census.json");
            fs::copy(checkout.join(&path), root.join(path))?;
        }
        let custom = root.join("custom");
        fs::create_dir(&custom)?;
        fs::create_dir(root.join("execution"))?;
        let sentinel = custom.join(RECEIPT);
        fs::write(&sentinel, "another report's file")?;
        let default = root.join("execution").join(RECEIPT);
        let report = complete_report();
        let mut wrong_attempt = matching_receipt(&report);
        wrong_attempt.run_attempt = "2".into();
        write_json(&default, &wrong_attempt)?;
        assert!(
            publish_windows_native_events(root, &custom.join("native-debug.json"), &report)
                .is_err()
        );
        assert!(default.is_file());
        fs::remove_file(&default)?;
        write_json(&default, &matching_receipt(&report))?;
        publish_windows_native_events(root, &custom.join("native-debug.json"), &report)?;
        assert!(custom.join("native-stage-debug.json").is_file());
        assert!(!default.exists());
        assert!(
            publish_windows_native_events(root, &custom.join("native-debug.json"), &report)
                .is_err()
        );
        assert_eq!(fs::read(sentinel)?, b"another report's file");
        Ok(())
    }

    #[test]
    fn receipt_binding_and_all_standalone_cleanup_are_required() {
        let mut report = complete_report();
        let mut receipt = matching_receipt(&report);
        verify_receipt(&receipt, &report).unwrap();
        receipt.run_attempt = "2".into();
        assert!(verify_receipt(&receipt, &report).is_err());
        receipt.run_attempt = "1".into();
        report.binaries[1].cleanup_complete = false;
        assert!(verify_receipt(&receipt, &report).is_err());
        report.binaries[1].cleanup_complete = true;
        for case in CASES {
            report.binaries[1]
                .cases
                .insert(case.into(), CaseOutcome::Failed);
            assert!(verify_receipt(&receipt, &report).is_err());
            report.binaries[1]
                .cases
                .insert(case.into(), CaseOutcome::Passed);
        }
    }
    #[test]
    fn ordered_receipt_refuses_missing_duplicate_reordered_or_incomplete_controls() {
        let out = b"WINDOWS_KERNEL_CONTROL role=primary run=test status=passed network=True quota=True\nWINDOWS_KERNEL_SESSION original_access_denied=True restored_access_denied=True host_surface_restored=True volume_policy_restored=True wall_tree_terminated=True wall_actual_exit=1 target_admitted=False\n";
        let complete = markers();
        assert_eq!(verify_output(out, complete.as_bytes()).unwrap().len(), 57);
        for bad in [
            complete.replacen("state=after index=53", "state=before index=53", 1),
            complete.replacen("WINDOWS_BOOTSTRAP_DIRECT state=after index=3\n", "", 1),
            format!("{complete}WINDOWS_BOOTSTRAP_DIRECT state=after index=3\n"),
            complete.replacen("index=1\r\n", "index=2\r\n", 1),
        ] {
            assert!(verify_output(out, bad.as_bytes()).is_err());
        }
        for field in [
            "quota=True",
            "network=True",
            "target_admitted=False",
            "host_surface_restored=True",
        ] {
            let bad = std::str::from_utf8(out)
                .unwrap()
                .replace(field, "invalid=False");
            assert!(verify_output(bad.as_bytes(), complete.as_bytes()).is_err());
        }
    }
}
