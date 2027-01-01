//! Synthetic selected outcomes for contract tests only.
use super::{BinaryExecution, CaseOutcome};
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
        &[
            "test_two_page_render_matches_explicit_equivalent_markup",
            "test_print_table_long_identifiers_keep_all_cells_and_page_geometry",
        ],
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

pub(super) fn binaries(platform: &str) -> Vec<BinaryExecution> {
    let mut binaries = Vec::new();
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
        binaries.push(BinaryExecution {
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
    binaries
}
