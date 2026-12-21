use serde_json::Value;
use std::fs;

const FIGURE_TEST: &str = "images::preparation::tests::plain_preparation_matches_eager_reference";
const RECEIPT_DIR: &str =
    "${{ runner.temp }}/figure-benchmark-${{ github.run_id }}-${{ github.run_attempt }}";
const LINUX: &str = "runner.os == 'Linux'";

fn requires_receipt(steps: &[Value]) -> bool {
    let invocation = format!(
        "cargo test --locked --release -p revayat-scientific --lib {FIGURE_TEST} -- --exact --nocapture --test-threads=1"
    );
    let path = format!("{RECEIPT_DIR}/receipt.json");
    let benchmarks = steps
        .iter()
        .enumerate()
        .filter(|(_, step)| step["env"]["REVAYAT_BENCH_FIGURES"] == "1")
        .collect::<Vec<_>>();
    let [(index, benchmark)] = benchmarks.as_slice() else {
        return false;
    };
    let Some([check, upload]) = steps.get(index + 1..index + 3) else {
        return false;
    };
    benchmark["if"] == LINUX
        && benchmark["run"] == invocation
        && benchmark["env"]["REVAYAT_FIGURE_BENCH_RECEIPT"] == path
        && check["if"] == LINUX
        && check["working-directory"] == RECEIPT_DIR
        && check["run"] == "/usr/bin/test -s receipt.json"
        && upload["if"] == LINUX
        && upload["uses"] == "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
        && upload["with"]["path"] == path
        && upload["with"]["if-no-files-found"] == "error"
}

#[test]
fn figure_benchmark_requires_one_measurement() {
    let source = fs::read_to_string(super::root().join(".github/workflows/ci.yml")).unwrap();
    let workflow: Value = serde_saphyr::from_str(&source).unwrap();
    let steps = workflow["jobs"]["portable"]["steps"].as_array().unwrap();
    assert!(
        requires_receipt(steps),
        "hosted figure benchmark must require a receipt"
    );
    let benchmark = steps
        .iter()
        .position(|step| step["env"]["REVAYAT_BENCH_FIGURES"] == "1")
        .unwrap();

    let mut misspelled = steps.clone();
    misspelled[benchmark]["run"] = steps[benchmark]["run"]
        .as_str()
        .unwrap()
        .replace(FIGURE_TEST, "images::preparation::tests::misspelled")
        .into();
    assert!(!requires_receipt(&misspelled));

    let mut missing_check = steps.clone();
    missing_check[benchmark + 2]["with"]
        .as_object_mut()
        .unwrap()
        .remove("if-no-files-found");
    assert!(!requires_receipt(&missing_check));
}
