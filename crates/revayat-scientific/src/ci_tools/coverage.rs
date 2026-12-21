//! Function coverage from the instrumented Linux jobs at the same revision.
use crate::{
    ci::{GitHub, GitHubApi},
    migration::execution::{CollectedExecution, binaries, validate_report},
    runtime::{self, CommandSpec},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

fn command(
    root: &Path,
    executable: impl Into<OsString>,
    args: impl IntoIterator<Item = OsString>,
) -> Result<Vec<u8>> {
    let mut spec = CommandSpec::new(executable).args(args);
    spec.cwd = Some(root.to_owned());
    spec.env_remove.push("GH_TOKEN".into());
    spec.timeout = Duration::from_secs(180);
    spec.max_output = 16 * 1024 * 1024;
    let output = runtime::run(&spec)?;
    ensure!(
        output.success(),
        "coverage tool failed with exit {}",
        output.code
    );
    Ok(output.stdout)
}

struct FunctionCoverage<'a> {
    files: BTreeMap<&'a Path, (u64, u64)>,
    covered: u64,
    count: u64,
}

fn production_functions<'a>(value: &'a Value, root: &Path) -> Result<FunctionCoverage<'a>> {
    ensure!(
        value["type"] == "llvm.coverage.json.export",
        "unexpected LLVM coverage format"
    );
    let files = value["data"][0]["files"]
        .as_array()
        .context("LLVM coverage file summaries missing")?;
    let mut detail = BTreeMap::new();
    let (mut covered, mut count) = (0u64, 0u64);
    for file in files {
        let name = Path::new(
            file["filename"]
                .as_str()
                .context("coverage filename missing")?,
        );
        let local = if name.is_absolute() {
            let Ok(local) = name.strip_prefix(root) else {
                continue;
            };
            local
        } else {
            name
        };
        if !(local.starts_with("crates/revayat-scientific/src")
            || local.starts_with("tests/security/windows/registry-authority/src"))
        {
            continue;
        }
        let functions = &file["summary"]["functions"];
        let hit = functions["covered"]
            .as_u64()
            .context("covered functions missing")?;
        let total = functions["count"]
            .as_u64()
            .context("total functions missing")?;
        ensure!(
            hit <= total && total <= 1_000_000,
            "invalid function counts"
        );
        ensure!(
            detail.insert(local, (hit, total)).is_none(),
            "duplicate production coverage filename"
        );
        covered = covered
            .checked_add(hit)
            .context("coverage count overflow")?;
        count = count
            .checked_add(total)
            .context("coverage count overflow")?;
    }
    ensure!(count > 0, "no instrumented production functions found");
    Ok(FunctionCoverage {
        files: detail,
        covered,
        count,
    })
}

fn coverage_components(coverage: &FunctionCoverage<'_>) -> BTreeMap<&'static str, (u64, u64)> {
    let mut components = BTreeMap::from([
        ("application", (0, 0)),
        ("tools", (0, 0)),
        ("registry-authority", (0, 0)),
    ]);
    for (path, (covered, count)) in &coverage.files {
        let section = if path.starts_with("crates/revayat-scientific/src/bin") {
            "tools"
        } else if path.starts_with("tests/security/windows/registry-authority/src") {
            "registry-authority"
        } else {
            "application"
        };
        let totals = components.get_mut(section).unwrap();
        totals.0 += covered;
        totals.1 += count;
    }
    components
}

fn passes_threshold(covered: u64, count: u64) -> bool {
    u128::from(covered) * 100 > u128::from(count) * 85
}

fn tools(root: &Path) -> Result<PathBuf> {
    let library = command(root, "rustc", ["--print".into(), "target-libdir".into()])?;
    let library = Path::new(std::str::from_utf8(&library)?.trim());
    let llvm = library
        .parent()
        .context("Rust target-libdir has no parent")?
        .join("bin");
    Ok(llvm)
}

pub(super) fn collect() -> Result<i32> {
    ensure!(
        cfg!(target_os = "linux") && std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true"),
        "collect coverage on hosted Linux only"
    );
    let root = crate::distribution::repository_root()?;
    let profiles = root.join("target/revayat-coverage");
    let mut inputs = Vec::new();
    for entry in fs::read_dir(&profiles)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "profraw") {
            ensure!(
                entry.file_type()?.is_file(),
                "coverage profile must be a plain file"
            );
            inputs.push(path);
        }
    }
    ensure!(
        !inputs.is_empty() && inputs.len() <= 20_000,
        "invalid raw coverage profile population"
    );
    inputs.sort();
    fs::create_dir_all(root.join("execution"))?;
    let profile = root.join("execution/tests.profdata");
    let list = profiles.join("inputs.txt");
    let mut file = fs::File::create(&list)?;
    for path in inputs {
        let path = path.to_str().context("coverage path must be UTF-8")?;
        ensure!(!path.chars().any(char::is_control), "invalid coverage path");
        writeln!(file, "{path}")?;
    }
    file.sync_all()?;
    command(
        &root,
        tools(&root)?.join("llvm-profdata"),
        [
            "merge".into(),
            "-sparse".into(),
            "--input-files".into(),
            list.into_os_string(),
            "-o".into(),
            profile.into_os_string(),
        ],
    )?;
    Ok(0)
}

pub(super) fn run() -> Result<i32> {
    ensure!(
        cfg!(target_os = "linux") && std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true"),
        "code coverage requires hosted Linux test execution"
    );
    let root = crate::distribution::repository_root()?;
    let identity = std::env::var("GITHUB_SHA")?;
    let run = std::env::var("GITHUB_RUN_ID")?;
    let attempt = std::env::var("GITHUB_RUN_ATTEMPT")?;
    let repository = std::env::var("GITHUB_REPOSITORY")?;
    let llvm = tools(&root)?;
    let output_dir = root.join("execution");
    fs::create_dir_all(&output_dir)?;
    let profile = output_dir.join("merged.profdata");
    let mut merge: Vec<OsString> = vec![
        "merge".into(),
        "-sparse".into(),
        "-o".into(),
        profile.clone().into_os_string(),
    ];
    for (artifact, job, tier) in [
        ("ubuntu-latest", "portable", "portable"),
        ("scientific-linux", "scientific", "scientific"),
        ("native-linux", "linux-security", "native"),
    ] {
        let dir = root
            .join("execution-input")
            .join(format!("execution-{artifact}"));
        let report: CollectedExecution =
            serde_json::from_slice(&fs::read(dir.join(format!("{tier}-debug.json")))?)?;
        validate_report(&report, (&identity, &run, &attempt, job, "linux", "debug"))?;
        ensure!(
            report.repository == repository && report.tier == tier,
            "wrong coverage report scope"
        );
        merge.push(dir.join("tests.profdata").into_os_string());
    }
    merge.push(
        root.join("execution-input/execution-quality-linux/tests.profdata")
            .into_os_string(),
    );
    merge.push(output_dir.join("tests.profdata").into_os_string());
    command(&root, llvm.join("llvm-profdata"), merge)?;
    let artifacts = binaries(&root, "debug", Duration::from_secs(180))?;
    let programs = root.join("target/debug");
    let objects: BTreeSet<PathBuf> = artifacts
        .into_iter()
        .map(|artifact| artifact.executable)
        // Bin test harnesses have different entry points from the programs launched by tests.
        .chain(
            [
                "revayat-scientific",
                "revayat-process-owner",
                "revayat-test-tool",
                "revayat-test-runner",
                "license-notices",
                "revayat-gitleaks-git",
                "revayat-quota-worker",
                "revayat-tex-entry",
                "revayat-sandbox-probe",
                "revayat-security-worker",
            ]
            .map(|name| programs.join(name)),
        )
        .collect();
    let mut args: Vec<OsString> = vec![
        "export".into(),
        "-summary-only".into(),
        "-instr-profile".into(),
        profile.into_os_string(),
    ];
    for (index, object) in objects.into_iter().enumerate() {
        if index > 0 {
            args.push("-object".into());
        }
        args.push(object.into_os_string());
    }
    let output = command(&root, llvm.join("llvm-cov"), args)?;
    let export: Value = serde_json::from_slice(&output)?;
    let coverage = production_functions(&export, &root)?;
    let (covered, count) = (coverage.covered, coverage.count);
    let percent = format!("{:.2}%", 100.0 * covered as f64 / count as f64);
    let passed = passes_threshold(covered, count);
    let summary = format!("Linux function coverage: {covered}/{count} ({percent}), required >85%");
    println!("{summary}");
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        writeln!(fs::OpenOptions::new().append(true).open(path)?, "{summary}")?;
    }
    let components = coverage_components(&coverage)
        .into_iter()
        .map(|(component, (covered, count))| {
            (component, json!({"covered": covered, "count": count}))
        })
        .collect::<BTreeMap<_, _>>();
    let evidence = json!({
        "commit": identity, "run_id": run, "run_attempt": attempt,
        "scope": "Linux functions under application and registry-authority source roots, including project tools",
        "covered": covered, "count": count, "percent": percent, "passed": passed,
        "components": components,
    });
    for (path, (covered, count)) in coverage.files {
        if covered != count {
            println!("{}: {covered}/{count}", path.display());
        }
    }
    fs::write(
        root.join("execution/code-coverage.json"),
        serde_json::to_vec_pretty(&evidence)?,
    )?;
    if std::env::var("GITHUB_REF").as_deref() == Ok("refs/heads/main") {
        GitHub::new(std::env::var("GH_TOKEN")?)?.post(
            &format!("repos/{repository}/statuses/{identity}"),
            &json!({
                "context": "coverage",
                "description": percent,
                "state": if passed { "success" } else { "failure" },
                "target_url": format!("https://github.com/{repository}/actions/runs/{run}/attempts/{attempt}")
            }),
        )?;
    }
    Ok(i32::from(!passed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coverage_counts_production_sources_instead_of_tests_or_dependencies() -> Result<()> {
        let fixture = json!({
            "type": "llvm.coverage.json.export",
            "data": [{"files": [
                {"filename": "crates/revayat-scientific/src/lib.rs", "summary": {"functions": {"covered": 15, "count": 20}}},
                {"filename": "crates/revayat-scientific/src/bin/revayat-process-owner.rs", "summary": {"functions": {"covered": 1, "count": 1}}},
                {"filename": "crates/revayat-scientific/tests/example.rs", "summary": {"functions": {"covered": 100, "count": 100}}}
            ]}]
        });
        let counts = production_functions(&fixture, Path::new("."))?;
        assert_eq!((counts.covered, counts.count), (16, 21));
        assert!(production_functions(&json!({"data": []}), Path::new(".")).is_err());
        Ok(())
    }

    #[test]
    fn coverage_scope_and_detail_reconcile() -> Result<()> {
        let root = std::env::current_dir()?;
        let authority = root.join("tests/security/windows/registry-authority/src/lib.rs");
        let fixture = |filename: &Path, covered: u64, count: u64| json!({"filename":filename,"summary":{"functions":{"covered":covered,"count":count}}});
        let data = vec![
            fixture(Path::new("crates/revayat-scientific/src/lib.rs"), 84, 90),
            fixture(Path::new("crates/revayat-scientific/src/bin/tool.rs"), 1, 2),
            fixture(&authority, 0, 8),
            fixture(
                Path::new("crates/revayat-scientific/tests/integration.rs"),
                200,
                200,
            ),
            fixture(Path::new(".cargo/registry/dependency/src/lib.rs"), 300, 300),
        ];
        let value = json!({"type":"llvm.coverage.json.export","data":[{"files":data}]});
        let coverage = production_functions(&value, &root)?;
        assert_eq!((coverage.covered, coverage.count), (85, 100));
        assert_eq!(coverage.files.len(), 3);
        assert_eq!(
            coverage
                .files
                .values()
                .copied()
                .reduce(|a, b| (a.0 + b.0, a.1 + b.1)),
            Some((85, 100))
        );
        assert_eq!(
            coverage_components(&coverage),
            BTreeMap::from([
                ("application", (84, 90)),
                ("tools", (1, 2)),
                ("registry-authority", (0, 8)),
            ])
        );
        assert!(!passes_threshold(coverage.covered, coverage.count));
        assert!(passes_threshold(85_001, 100_000));
        assert_eq!(format!("{:.2}%", 100.0 * 85_001.0 / 100_000.0), "85.00%");
        let mut duplicate = value;
        duplicate["data"][0]["files"]
            .as_array_mut()
            .unwrap()
            .push(fixture(
                Path::new("tests/security/windows/registry-authority/src/lib.rs"),
                0,
                8,
            ));
        assert!(production_functions(&duplicate, &root).is_err());
        Ok(())
    }
}
