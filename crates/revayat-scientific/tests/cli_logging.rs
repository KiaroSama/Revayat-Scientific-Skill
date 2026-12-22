use anyhow::Result;
use std::{fs, process::Command};

#[test]
fn parent_cli_records_one_content_free_operation_for_a_failed_private_input() -> Result<()> {
    let job = tempfile::tempdir()?;
    let logs = job.path().join("operation-logs");
    let private = job.path().join("private-manuscript-راز.tex");
    let output = Command::new(env!("CARGO_BIN_EXE_revayat-scientific"))
        .arg("source-closure")
        .arg(&private)
        .current_dir(job.path())
        .env("REVAYAT_LOG_DIR", &logs)
        .env("REVAYAT_LOG_LEVEL", "DEBUG")
        .output()?;
    assert!(!output.status.success());
    let paths = fs::read_dir(logs)?.collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(paths.len(), 1, "only the parent owns an operation log");
    let text = fs::read_to_string(paths[0].path())?;
    assert!(text.contains("started runtime=rust"));
    assert!(text.contains("command=source-closure"));
    assert!(text.contains("[ERROR] [revayat-scientific] exit_code=2"));
    assert!(text.contains("finished duration_seconds="));
    assert!(!text.contains("manuscript"));
    assert!(!text.contains("راز"));
    assert!(!text.contains(&job.path().to_string_lossy().to_string()));
    Ok(())
}

#[test]
fn failed_log_directory_falls_back_without_blocking_the_command() -> Result<()> {
    let job = tempfile::tempdir()?;
    let blocked = job.path().join("a-file");
    fs::write(&blocked, b"existing content")?;
    let output = Command::new(env!("CARGO_BIN_EXE_revayat-scientific"))
        .args(["source-closure", "missing.tex"])
        .current_dir(job.path())
        .env("REVAYAT_LOG_DIR", &blocked)
        .env("REVAYAT_LOG_LEVEL", "INFO")
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("file logging unavailable"));
    assert_eq!(fs::read(&blocked)?, b"existing content");
    Ok(())
}

#[test]
fn source_closure_refuses_volume_root_cleanly() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("ok.tex");
    fs::write(&source, "normal text")?;
    for path in [dir.path().ancestors().last().unwrap(), dir.path(), &source] {
        let out = Command::new(env!("CARGO_BIN_EXE_revayat-scientific"))
            .arg("source-closure")
            .arg(path)
            .current_dir(dir.path())
            .env("REVAYAT_LOG_DIR", dir.path())
            .output()?;
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(!error.contains("panicked"), "{error}");
        assert_eq!(out.status.success(), path == source, "{error}");
    }
    Ok(())
}

#[test]
fn source_closure_many_fragments_stay_bounded() -> Result<()> {
    use revayat_scientific::tex::source_closure;
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("root.tex");
    fs::write(dir.path().join("child.tex"), "child \"quoted\"\n")?;
    let repeated = "line\n\\input{child}\n".repeat(40);
    fs::write(&root, &repeated)?;
    let closure = source_closure(&root, None)?;
    let mut expected = serde_json::to_vec_pretty(&serde_json::to_value(&closure)?)?;
    expected.push(b'\n');
    assert!(closure.segments.len() >= 40);
    assert_eq!(closure.bounded_json(expected.len())?, expected);
    assert!(closure.bounded_json(expected.len() - 1).is_err());
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_revayat-scientific"))
            .arg("source-closure")
            .arg(&root)
            .current_dir(dir.path())
            .env("REVAYAT_LOG_DIR", dir.path())
            .output()
    };
    let small = run()?;
    assert!(small.status.success(), "{:?}", small.stderr);
    assert_eq!(small.stdout, expected);
    // JSON escaping expands the repeated root snapshots past the worker limit.
    fs::write(&root, format!("{}\n{repeated}", "\"".repeat(500_000)))?;
    let large = run()?;
    assert!(!large.status.success());
    assert!(large.stdout.is_empty());
    assert!(String::from_utf8_lossy(&large.stderr).contains("source-closure JSON exceeds"));
    Ok(())
}

#[test]
fn manual_commands_show_help_without_executing_inputs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let exe = env!("CARGO_BIN_EXE_revayat-scientific");
    for command in [
        "doctor",
        "render-html",
        "tex-container",
        "validate",
        "ledger",
        "source-closure",
        "run-check",
    ] {
        for flag in ["-h", "--help"] {
            let output = Command::new(exe)
                .args([command, flag])
                .current_dir(dir.path())
                .env("REVAYAT_LOG_DIR", dir.path())
                .output()?;
            assert!(
                output.status.success(),
                "{command} {flag}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout)?;
            assert!(
                stdout.contains(&format!("Usage: revayat-scientific {command}")),
                "{stdout}"
            );
        }
    }
    let nested = Command::new(exe)
        .args(["run-check", "--", exe, "pdf", "--help"])
        .current_dir(dir.path())
        .env("REVAYAT_LOG_DIR", dir.path())
        .output()?;
    assert!(nested.status.success());
    assert!(String::from_utf8(nested.stdout)?.contains("document-pdf"));
    Ok(())
}
