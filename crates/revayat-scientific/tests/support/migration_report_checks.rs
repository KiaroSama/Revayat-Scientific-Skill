use super::*;
use anyhow::{Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{path::Path, process::Command};

const AGGREGATE_ROOT: &str = "REVAYAT_TEST_AGGREGATE_ROOT";
const CASE: &str = "crates/revayat-scientific/test/suite::one";

#[test]
fn aggregate_rejects_empty_behavior_ledger() -> Result<()> {
    if let Some(root) = std::env::var_os(AGGREGATE_ROOT) {
        return exercise_aggregate(Path::new(&root));
    }
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let scratch = workspace.join(".scratch");
    fs::create_dir_all(&scratch)?;
    let fixture = tempfile::tempdir_in(scratch)?;
    let head = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(fixture.path())
        .output()?;
    assert!(head.status.success());
    let example = report();
    let result = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "report_checks::aggregate_rejects_empty_behavior_ledger",
        ])
        .env(AGGREGATE_ROOT, fixture.path())
        .env("GITHUB_ACTIONS", "true")
        .env("GITHUB_SHA", std::str::from_utf8(&head.stdout)?.trim())
        .env("GITHUB_RUN_ID", &example.run_id)
        .env("GITHUB_RUN_ATTEMPT", &example.run_attempt)
        .env("GITHUB_REPOSITORY", &example.repository)
        .env("GITHUB_WORKFLOW_REF", &example.workflow_ref)
        .env("GITHUB_JOB", "behavior-aggregate")
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
    Ok(())
}

fn exercise_aggregate(root: &Path) -> Result<()> {
    use revayat_scientific::migration::execution::aggregate;

    let example = report();
    let sha = std::env::var("GITHUB_SHA")?;
    let tests = root.join("tests");
    fs::create_dir(&tests)?;
    let mut reports = Vec::new();
    for (tier, platform, profile, job) in [
        ("portable", "linux", "debug", "portable"),
        ("portable", "linux", "release", "portable"),
        ("portable", "windows", "debug", "portable"),
        ("portable", "windows", "release", "portable"),
        ("scientific", "linux", "debug", "scientific"),
        ("scientific", "windows", "debug", "portable"),
        ("native", "linux", "debug", "linux-security"),
        ("native", "windows", "debug", "windows-security"),
    ] {
        let mut value = if tier == "scientific" {
            scientific_report(platform)
        } else {
            report()
        };
        value.tested_sha.clone_from(&sha);
        value.platform = platform.into();
        value.profile = profile.into();
        value.tier = tier.into();
        value.job = job.into();
        value.ignored_only = tier != "portable";
        if tier == "native" && platform == "windows" {
            value.binaries.push(native_windows_cases());
        }
        let path = root.join(format!("{tier}-{platform}-{profile}.json"));
        fs::write(&path, serde_json::to_vec(&value)?)?;
        reports.push(path);
    }
    let mut operations = Vec::new();
    let scope = json!({"platform":"linux","tier":"portable","profile":"debug","job":"portable"});
    for (population, key) in [
        ("oracle", "cases"),
        ("engine", "cases"),
        ("runtime-preparation", "sites"),
        ("coverage", "scenarios"),
        ("native-stage", "stages"),
    ] {
        let id = format!("{population}::fixture");
        let obligation = format!("{population}-fixture");
        let checks = if population == "coverage" {
            json!([{"id":"checked","witness_ids":[CASE]}])
        } else {
            json!([])
        };
        let check_results = if population == "coverage" {
            json!([{"check_id":"checked","witness_ids":[CASE],"outcome":"passed"}])
        } else {
            json!([])
        };
        let mut contract = json!({
            "schema":1, "baseline_commit":sha,
            "runtime_preparation_validation_roots":[], "direct_post_bootstrap_checks":[],
            "execution_contract":{
                "entries":[{"id":id,"parent_id":CASE,"invokes_ids":[],"obligation_ids":[obligation],"variant_ids":[],"checks":checks}],
                "scopes":[{"scope":scope,"owner_case_id":CASE,"entry_ids":[id]}]
            }
        });
        contract[key] = json!([{"id":id}]);
        let bytes = serde_json::to_vec(&contract)?;
        fs::write(tests.join(format!("{population}-census.json")), &bytes)?;
        let event = json!({
            "schema":1, "population":population, "tested_sha":sha, "run_id":example.run_id,
            "run_attempt":example.run_attempt, "repository":example.repository,
            "workflow_ref":example.workflow_ref, "scope":scope, "baseline_commit":sha,
            "census_sha256": format!("{:x}", Sha256::digest(&bytes)),
            "events":[{"case_id":id,"parent_id":CASE,"sequence":1,"invokes_ids":[],"obligation_ids":[obligation],
                "source":"execution","outcome":"passed","exit":0,"cleanup_complete":true,
                "assertions_complete":true,"variants":[],"check_results":check_results}]
        });
        let path = root.join(format!("{population}.json"));
        fs::write(&path, serde_json::to_vec(&event)?)?;
        operations.push(path);
    }
    fs::write(
        tests.join("migration-baseline.json"),
        serde_json::to_vec(&json!({
            "schema":1, "baseline_commit":sha, "public_test_count":1, "tests":[{"id":"source"}]
        }))?,
    )?;
    fs::write(
        tests.join("rust-migration-map.json"),
        serde_json::to_vec(&json!({
            "schema":1, "mappings":[{"legacy_id":"source","rust_test":"suite::one","rationale":"fixture"}]
        }))?,
    )?;
    let valid = json!({
        "schema":1,"baseline_commit":sha,
        "identities":[{"id":"source","kind":"test","parent_ids":[],"invokes_ids":[],"obligation_ids":["proof"]}],
        "obligations":[{"id":"proof","baseline_ids":["source"],"rust_test":"suite::one",
            "assertions":["fixture passed"],"platforms":["linux"],"tier":"native"}]
    });
    let ledger = root.join("ledger.json");
    let aggregate_ledger = |value: &Value| -> Result<usize> {
        fs::write(&ledger, serde_json::to_vec(value)?)?;
        aggregate(
            root,
            std::slice::from_ref(&ledger),
            &reports,
            "public",
            &operations,
        )
    };
    assert_eq!(aggregate_ledger(&valid).context("positive fixture")?, 6);
    for field in ["identities", "obligations"] {
        let mut invalid = valid.clone();
        invalid[field] = json!([]);
        assert!(aggregate_ledger(&invalid).is_err(), "{field} missing");
    }
    let mut unmatched = valid;
    unmatched["obligations"][0]["rust_test"] = json!("suite::missing");
    assert!(aggregate_ledger(&unmatched).is_err());
    Ok(())
}
const LINUX_EXPECTED: &[(&str, &[&str])] = &[
    (
        "crop_native",
        &[
            "test_explicit_edge_crop_and_late_failures_preserve_batch",
            "test_selected_crop_admission_preserves_source",
            "test_crop_preserves_source_sampling_and_rotation",
        ],
    ),
    (
        "pdf_admission",
        &[
            "test_valid_contiguous_range_keeps_geometry_pixels_and_shared_resources",
            "test_shared_resource_identity_and_full_page_boxes_survive",
        ],
    ),
    (
        "pdf_buttons",
        &["test_unrelated_prose_and_unselected_render_stay_intact"],
    ),
    (
        "pdf_image_formats",
        &[
            "cmyk_samples_export_as_four_channel_tiff_without_rgb_conversion",
            "named_color_spaces_and_icc_profile_streams_retain_source_identity",
            "hard_stencil_and_four_bit_soft_masks_are_exported_as_independent_images",
            "jpeg2000_codestream_is_byte_preserved_and_decoded_preview_is_verified",
            "jbig2_segments_and_global_dictionary_are_retained_with_viewable_bitmap",
            "ccitt_group_four_bitstream_and_decode_parameters_are_retained",
            "unknown_filter_fails_closed_and_leaves_entire_existing_delivery_untouched",
            "indexed_cmyk_palette_gets_color_managed_rgb_copy_without_composing_soft_mask",
        ],
    ),
    (
        "pdf_operations",
        &[
            "test_ocr_preflight_and_overlay_preserve_visible_page",
            "test_real_tesseract_searchable_derivative",
            "persian_form_appearance_is_shaped_embedded_and_logical",
        ],
    ),
    (
        "pdf_outlines",
        &["test_rotations_crop_offsets_and_page_pixels_are_unchanged"],
    ),
    (
        "render_startup",
        &["silent_browser_timeout_preserves_output_and_reaps_owner"],
    ),
    (
        "resource_preflight",
        &[
            "native_browser_admits_image_data_and_preserves_source_but_refuses_unsupported_data_before_launch",
        ],
    ),
    (
        "runtime_build_integration",
        &[
            "test_css_only_preview_resource_is_preserved_and_cannot_replace_working_pdf",
            "test_noverify_does_not_reserve_unused_preview_paths",
            "test_successful_three_to_one_page_rebuild_refreshes_every_preview_role",
            "test_late_raster_failure_preserves_entire_previous_preview_batch",
            "test_real_chromium_resource_denial_preserves_previous_delivery",
            "test_multipart_geometry_images_math_and_verified_delivery",
            "test_container_host_sentinel_and_shortened_internal_deadline",
            "test_surviving_owner_reaps_container_after_controller_is_killed",
            "test_native_html_resource_denial_preserves_previous_output",
        ],
    ),
    (
        "native_html",
        &["test_two_page_render_matches_explicit_equivalent_markup"],
    ),
    (
        "include_token_contract",
        &["test_real_compiler_and_source_closure_agree_on_numeric_input"],
    ),
    (
        "tex_command_boundaries",
        &["test_real_tex_linebreak_then_input_agrees_with_closure"],
    ),
    (
        "tex_lexical_regions",
        &[
            "test_real_tex_ignores_post_document_tail",
            "test_real_tex_accepts_literal_graphics_and_keeps_parent_after_eof_comment",
        ],
    ),
    (
        "text_order_sources",
        &["test_real_two_page_pdf_matches_source_tokens"],
    ),
    (
        "docx_native",
        &[
            "docx_story_render::test_two_page_renamed_header_footer_matches_independent_expected_render",
            "native_docx_creation::native_created_sections_tables_and_images_render_at_requested_geometry",
        ],
    ),
    (
        "upstream_native",
        &[
            "build_uses_actual_isolated_controller",
            "monospace_font_contract_renders_actual_code",
            "monospace_selection_uses_embedded_code_font",
        ],
    ),
    (
        "pdf_ocr_painting",
        &[
            "test_valid_invisible_text_keeps_every_pixel_and_source_byte",
            "test_rotation_and_nonzero_crop_keep_geometry_and_pixels",
        ],
    ),
    (
        "standalone_security",
        &[
            "tex_output_real_xelatex_no_shell",
            "tex_output_two_permitted_output_files",
            "tex_output_ordinary_pdf",
        ],
    ),
    (
        "workflow_lint",
        &[
            "equipped_actionlint_rejects_missing_callee_input",
            "test_original_filename_and_failed_linter_exit_are_preserved",
        ],
    ),
];

pub(super) fn scientific_report(platform: &str) -> CollectedExecution {
    let mut value = report();
    value.tier = "scientific".into();
    value.platform = platform.into();
    value.job = if platform == "linux" {
        "scientific"
    } else {
        "portable"
    }
    .into();
    value.ignored_only = true;
    value.binaries.clear();
    for (target, cases) in LINUX_EXPECTED {
        let mut selected = cases.to_vec();
        match (platform, *target) {
            ("linux", "runtime_build_integration") => {
                selected
                    .push("test_production_launch_enforces_isolation_and_cleans_owned_container");
            }
            ("windows", "runtime_build_integration") => {
                selected = vec!["test_windows_build_preserves_destination_on_failure"];
            }
            ("windows", "crop_native") | ("linux", _) => {}
            _ => continue,
        }
        value.binaries.push(BinaryExecution {
            target: format!("crates/revayat-scientific/test/{target}"),
            mapping_target: Some((*target).into()),
            exit: Some(0),
            cleanup_complete: true,
            error: None,
            cases: selected
                .into_iter()
                .map(|case| (case.into(), CaseOutcome::Passed))
                .collect(),
        });
    }
    value
}

#[test]
fn scientific_report_requires_selected_cases() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let check = |report: &CollectedExecution| {
        validate_report(
            report,
            (
                &report.tested_sha,
                &report.run_id,
                &report.run_attempt,
                &report.job,
                &report.platform,
                &report.profile,
            ),
        )
    };
    for platform in ["linux", "windows"] {
        let valid = scientific_report(platform);
        check(&valid)?;
        write_execution_report(
            &fixture.path().join(format!("{platform}-valid.json")),
            &valid,
        )?;
    }
    for (platform, target, change) in [
        ("linux", "pdf_image_formats", "missing"),
        ("windows", "crop_native", "skipped"),
        ("linux", "crop_native", "failed"),
        ("linux", "pdf_image_formats", "wrong harness"),
    ] {
        let mut invalid = scientific_report(platform);
        let index = invalid
            .binaries
            .iter()
            .position(|b| b.mapping_target.as_deref() == Some(target))
            .unwrap();
        let key = invalid.binaries[index].cases.keys().next().unwrap().clone();
        match change {
            "skipped" => {
                invalid.binaries[index]
                    .cases
                    .insert(key, CaseOutcome::Skipped);
            }
            "failed" => {
                invalid.binaries[index]
                    .cases
                    .insert("unexpected_failure".into(), CaseOutcome::Failed);
            }
            _ => {
                invalid.binaries[index].cases.remove(&key);
                if change == "wrong harness" {
                    invalid.binaries[0].cases.insert(key, CaseOutcome::Passed);
                }
            }
        }
        assert!(check(&invalid).is_err(), "{change} passed read validation");
        let output = fixture.path().join(format!("{change}.json"));
        assert!(
            write_execution_report(&output, &invalid).is_err(),
            "{change} passed write validation"
        );
        assert!(output.is_file(), "retain diagnostic reports");
    }
    let mut portable = report();
    portable.binaries[0]
        .cases
        .insert("equipped_only".into(), CaseOutcome::Skipped);
    check(&portable)?;
    write_execution_report(&fixture.path().join("portable.json"), &portable)?;
    Ok(())
}

#[test]
fn unix_owner_launch_keeps_closed_category() {
    use revayat_scientific::migration::execution::discovery_failure_summary;
    let error = anyhow::anyhow!("private filesystem path")
        .context("cannot start Unix process owner")
        .context("Cargo artifact selection failed");
    assert_eq!(
        discovery_failure_summary(&error),
        "stage=artifact-selection runtime=companion-spawn"
    );
    let unrelated = anyhow::anyhow!("unrelated cannot start Unix process owner details");
    assert_eq!(discovery_failure_summary(&unrelated), "stage=unknown");
}
