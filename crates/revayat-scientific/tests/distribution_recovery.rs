use anyhow::{Result, bail};
use revayat_scientific::{
    distribution::{self as d, InstallBoundary as B},
    identity::path_object_id,
    publication::{Cancellation, RecoveryFailures, RetainedPrimary},
};
use std::{fs, path::Path};
#[path = "support/distribution_fixture.rs"]
mod support;
use support::*;

fn assert_payload_at(f: &Fixture, path: &Path) {
    for row in f.payload().files {
        assert_eq!(
            fs::read(path.join(row.relative)).unwrap(),
            fs::read(row.source).unwrap()
        );
    }
}

#[test]
fn late_cleanup_mismatch_preserves_earlier_targets() -> Result<()> {
    for replacement in [false, true] {
        let f = Fixture::new();
        let previous = [f.old(&f.first, "first"), f.old(&f.second, "second")];
        let targets = [f.first.clone(), f.second.clone()];
        let mut earlier_stage = None;
        let mut moved_stage = None;
        let result = f.observed(&targets, true, |at, path| {
            match at {
                B::BeforeActivate(0) => bail!("controlled activation failure"),
                B::BeforeStageCleanup(0) => earlier_stage = Some(path.to_owned()),
                B::BeforeStageCleanup(1) => {
                    let moved = path.with_extension("moved");
                    fs::rename(path, &moved)?;
                    moved_stage = Some(moved);
                    if replacement {
                        fs::create_dir(path)?;
                    } else {
                        fs::write(path, "ordinary file at the stage address")?;
                    }
                }
                _ => {}
            }
            Ok(())
        });
        assert!(result.is_err());
        assert_payload_at(&f, &earlier_stage.unwrap());
        assert_payload_at(&f, &moved_stage.unwrap());
        assert!(targets.iter().all(|target| f.lock(target).is_file()));
        assert_eq!(f.journals().len(), 1);
        for (target, old) in targets.iter().zip(&previous) {
            f.assert_old(target, old);
        }
    }

    let f = Fixture::new();
    let previous = [f.old(&f.first, "first"), f.old(&f.second, "second")];
    let targets = [f.first.clone(), f.second.clone()];
    let backups = f.install(&targets, true)?;
    assert_eq!(backups.len(), 2);
    for ((target, backup), previous) in targets.iter().zip(backups).zip(&previous) {
        assert_payload_at(&f, target);
        f.assert_old(&backup, previous);
        assert!(!f.lock(target).exists());
    }
    assert!(f.journals().is_empty());
    Ok(())
}

#[test]
fn activation_rechecks_stage_and_owners() -> Result<()> {
    for change in ["stage", "destination", "earlier target", "no change"] {
        let f = Fixture::new();
        let previous = [f.old(&f.first, "first"), f.old(&f.second, "second")];
        let targets = [f.first.clone(), f.second.clone()];
        let mut first_stage = None;
        let result = f.observed(&targets, true, |at, path| {
            match at {
                B::Staged(0) => first_stage = Some(path.to_owned()),
                B::BeforeStageActivate(0) if change == "stage" => {
                    fs::write(
                        first_stage.as_ref().unwrap().join("SKILL.md"),
                        "changed stage",
                    )?;
                }
                B::BeforeStageActivate(0) if change == "destination" => {
                    fs::create_dir(path)?;
                    fs::write(path.join("independent"), "separate work")?;
                }
                B::AfterActivate(1) if change == "earlier target" => {
                    fs::write(f.first.join("independent"), "separate work")?;
                }
                _ => {}
            }
            Ok(())
        });
        if change == "no change" {
            let backups = result?;
            assert_eq!(backups.len(), 2);
            for ((target, backup), old) in targets.iter().zip(backups).zip(&previous) {
                assert_payload_at(&f, target);
                f.assert_old(&backup, old);
            }
            continue;
        }
        assert!(result.is_err(), "{change} must fail activation");
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        let plan: serde_json::Value = serde_json::from_slice(&fs::read(&journals[0])?)?;
        let backup = Path::new(plan["targets"][0]["backup"].as_str().unwrap());
        if change == "stage" {
            f.assert_old(&f.first, &previous[0]);
            assert_eq!(
                fs::read(first_stage.unwrap().join("SKILL.md"))?,
                b"changed stage"
            );
        } else {
            f.assert_old(backup, &previous[0]);
            assert_eq!(fs::read(f.first.join("independent"))?, b"separate work");
        }
        f.assert_old(&f.second, &previous[1]);
    }
    Ok(())
}

#[test]
fn journal_serialization_failure_rolls_back() -> Result<()> {
    use std::{
        fs::FileTimes,
        time::{Duration, UNIX_EPOCH},
    };

    let f = Fixture::new();
    let previous = f.old(&f.first, "owner");
    let retained = f.first.join("retained");
    let modified = UNIX_EPOCH - Duration::from_secs(60);
    fs::OpenOptions::new()
        .write(true)
        .open(&retained)?
        .set_times(FileTimes::new().set_modified(modified))?;
    assert_eq!(fs::metadata(&retained)?.modified()?, modified);
    assert!(f.install(std::slice::from_ref(&f.first), true).is_err());
    f.assert_old(&f.first, &previous);
    assert_eq!(fs::read(&retained)?, b"owner");
    assert!(!f.lock(&f.first).exists());
    assert!(f.journals().is_empty());

    #[cfg(unix)]
    {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let f = Fixture::new();
        let previous = f.old(&f.first, "owner");
        let bad_name = f.first.join(OsStr::from_bytes(b"\xff"));
        fs::write(&bad_name, "unencodable name")?;
        assert!(f.install(std::slice::from_ref(&f.first), true).is_err());
        f.assert_old(&f.first, &previous);
        assert_eq!(fs::read(bad_name)?, b"unencodable name");
        assert!(!f.lock(&f.first).exists());
        assert!(f.journals().is_empty());
    }

    let f = Fixture::new();
    let mut journals = 0;
    f.observed(std::slice::from_ref(&f.first), false, |at, path| {
        if matches!(at, B::BeforeJournal | B::AfterJournal) {
            let value: serde_json::Value =
                serde_json::from_slice(&fs::read(path.join("recovery.json"))?)?;
            assert_eq!(value["version"], 1);
            assert_eq!(value["operation"], "recoverable-skill-install");
            assert_eq!(value["targets"].as_array().unwrap().len(), 1);
            journals += 1;
        }
        Ok(())
    })?;
    assert_eq!(journals, 2);
    Ok(())
}

#[test]
fn lock_setup_failure_preserves_other_owners() -> Result<()> {
    for failure in [
        B::BeforeLockWrite(0),
        B::BeforeLockSync(1),
        B::BeforeLockIdentity(1),
    ] {
        let f = Fixture::new();
        let targets = [f.first.clone(), f.second.clone()];
        let mut injected = false;
        let result = f.observed(&targets, false, |at, _| {
            if at == failure {
                injected = true;
                bail!("controlled initialization failure");
            }
            Ok(())
        });
        assert!(result.is_err() && injected);
        assert!(targets.iter().all(|target| !f.lock(target).exists()));
        f.install(&targets, false)?;
    }
    let f = Fixture::new();
    let result = f.observed(std::slice::from_ref(&f.first), false, |at, path| {
        if at == B::BeforeLockIdentity(0) {
            fs::rename(path, path.with_extension("previous"))?;
            fs::write(path, "foreign lock")?;
            bail!("controlled identity failure");
        }
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(fs::read(f.lock(&f.first))?, b"foreign lock");
    assert!(!f.first.exists());
    Ok(())
}
fn assert_recovery_ownership(
    f: &Fixture,
    journal: &Path,
    stage_exists: bool,
) -> std::path::PathBuf {
    let record: serde_json::Value = serde_json::from_slice(&fs::read(journal).unwrap()).unwrap();
    let targets = record["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 1);
    let entry = &targets[0];
    let stage = Path::new(entry["stage"].as_str().unwrap());
    assert_eq!(stage.is_dir(), stage_exists);
    if stage_exists {
        assert_eq!(
            entry["stage_identity"],
            serde_json::to_value(path_object_id(stage).unwrap()).unwrap()
        );
    }
    let lock = Path::new(entry["lock"].as_str().unwrap());
    assert_eq!(lock, f.lock(&f.first));
    assert!(lock.is_file());
    assert_eq!(
        entry["lock_identity"],
        serde_json::to_value(path_object_id(lock).unwrap()).unwrap()
    );
    assert_eq!(
        fs::read_to_string(lock).unwrap().trim(),
        journal.to_str().unwrap()
    );
    assert_eq!(
        fs::read_dir(lock.parent().unwrap())
            .unwrap()
            .filter(|entry| {
                let name = entry.as_ref().unwrap().file_name();
                let name = name.to_string_lossy();
                name.starts_with(".revayat-install-") && name.ends_with(".lock")
            })
            .count(),
        1
    );
    stage.to_owned()
}

#[test]
fn simple_frontmatter_spacing_and_line_endings_preserve_original_bytes() -> Result<()> {
    for declaration in [
        "---\nname \t: revayat-scientific\n---\n",
        "---\rname: 'revayat-scientific'\r---\r",
        "\u{feff}---\r\nname: \"revayat-scientific\"\r\n---\r\n",
    ] {
        let f = Fixture::new();
        fs::write(f.source.join("SKILL.md"), declaration)?;
        f.install(std::slice::from_ref(&f.first), false)?;
        assert_eq!(fs::read(f.first.join("SKILL.md"))?, declaration.as_bytes());
    }
    Ok(())
}
#[test]
fn test_genuine_quoted_and_bom_installation_identity_remains_supported() -> Result<()> {
    for value in [
        "revayat-scientific",
        "'revayat-scientific'",
        "\"revayat-scientific\"",
    ] {
        let f = Fixture::new();
        f.old(&f.first, "owner");
        let old = format!("\u{feff}---\nname: {value}\ndescription: |\n  Fixture\n---\n");
        fs::write(f.first.join("SKILL.md"), &old)?;
        let source = fs::read(f.source.join("SKILL.md"))?;
        let backups = f.install(std::slice::from_ref(&f.first), true)?;
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read(backups[0].join("retained"))?, b"owner");
        assert_eq!(fs::read(backups[0].join("SKILL.md"))?, old.as_bytes());
        assert_eq!(fs::read(f.first.join("SKILL.md"))?, source);
    }
    Ok(())
}
#[test]
fn test_ambiguous_frontmatter_never_replaces_existing_installation() {
    let f = Fixture::new();
    for value in [
        "name: revayat-scientific\nname: []",
        "name: 'revayat-scientific\"",
        "name: revayat-scientific\nname: |\n  other",
        "name: revayat-scientific\n? name\n: []",
        "name: revayat-scientific\n\"\\u006eame\": []",
        "name: revayat-scientific\n  name: []",
    ] {
        fs::create_dir_all(&f.first).unwrap();
        let data = format!("---\n{value}\n---\n");
        fs::write(f.first.join("SKILL.md"), &data).unwrap();
        fs::write(f.first.join("retained"), b"local owner content").unwrap();
        assert!(f.install(std::slice::from_ref(&f.first), true).is_err());
        assert_eq!(fs::read(f.first.join("SKILL.md")).unwrap(), data.as_bytes());
        assert_eq!(
            fs::read(f.first.join("retained")).unwrap(),
            b"local owner content"
        );
        assert!(
            !f.first
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("skill-backups")
                .exists()
        );
        assert!(f.journals().is_empty());
        assert!(!f.lock(&f.first).exists());
    }
}
#[test]
fn initial_stage_snapshot_refuses_foreign_members() -> Result<()> {
    let f = Fixture::new();
    let targets = [f.first.clone(), f.second.clone()];
    let previous = [f.old(&f.first, "first"), f.old(&f.second, "second")];
    let mut earlier_stage = None;
    let mut foreign_file = None;
    let mut reached_copy = false;
    let error = f
        .observed(&targets, true, |at, path| {
            match at {
                B::BeforeInitialStageSnapshot(0) => earlier_stage = Some(path.to_owned()),
                B::BeforeInitialStageSnapshot(1) => {
                    let foreign = path.join("intruder");
                    fs::write(&foreign, b"other owner's bytes")?;
                    foreign_file = Some(foreign);
                }
                B::BeforeCopy(_) => {
                    reached_copy = true;
                    bail!("abort before copying");
                }
                _ => {}
            }
            Ok(())
        })
        .unwrap_err();
    for (target, old) in targets.iter().zip(&previous) {
        f.assert_old(target, old);
    }
    let foreign = foreign_file.expect("initial stage interference must execute");
    assert_eq!(fs::read(&foreign)?, b"other owner's bytes");
    assert_eq!(fs::read_dir(earlier_stage.unwrap())?.count(), 0);
    assert!(targets.iter().all(|target| f.lock(target).is_file()));
    assert!(
        !reached_copy,
        "unowned stage contents must fail before copying"
    );
    assert!(error.to_string().contains("cleanup needs recovery"));
    assert!(
        error
            .downcast_ref::<RetainedPrimary>()
            .is_some_and(|primary| primary
                .0
                .to_string()
                .contains("unexpected or changed staged payload member"))
    );
    Ok(())
}

#[test]
fn partial_stage_cleanup_requires_owned_members_and_root() -> Result<()> {
    for scenario in ["unexpected", "changed", "replaced", "clean"] {
        let f = Fixture::new();
        let mut stage = None;
        let mut copied = None;
        let mut copied_count = 0;
        let detached = f.root.join("detached-stage");
        let error = f
            .observed(std::slice::from_ref(&f.first), false, |at, path| {
                if at == B::BeforeCopy(0) {
                    stage = Some(path.to_owned());
                    if scenario == "replaced" {
                        fs::rename(path, &detached)?;
                        fs::create_dir(path)?;
                    }
                }
                if at == B::AfterCopy(0) {
                    copied_count += 1;
                    copied = Some(path.to_owned());
                }
                if at == B::BeforeCopy(1) {
                    match scenario {
                        "unexpected" => fs::write(path.join("intruder"), b"foreign bytes")?,
                        "changed" => fs::write(copied.as_ref().unwrap(), b"foreign bytes")?,
                        "clean" => {}
                        _ => panic!("entered copy with a replaced stage root"),
                    }
                    bail!("forced partial failure");
                }
                Ok(())
            })
            .unwrap_err();
        assert!(!f.first.exists());
        let stage = stage.expect("first copy boundary must run");
        if scenario == "clean" {
            assert_eq!(copied_count, 1);
            assert!(error.to_string().contains("forced partial failure"));
            assert!(f.journals().is_empty());
            assert!(!f.lock(&f.first).exists());
            assert!(!stage.exists());
            continue;
        }
        assert_eq!(f.journals().len(), 1);
        assert!(f.lock(&f.first).exists());
        match scenario {
            "unexpected" => assert_eq!(fs::read(stage.join("intruder"))?, b"foreign bytes"),
            "changed" => assert_eq!(fs::read(copied.unwrap())?, b"foreign bytes"),
            _ => {
                assert_eq!(copied_count, 0);
                assert!(detached.is_dir());
                assert_eq!(fs::read_dir(&stage)?.count(), 0);
            }
        }
    }
    Ok(())
}

#[test]
fn test_partial_copy_cleanup_failure_retains_owned_stage_and_lock_evidence() {
    for cancellation in [
        None,
        Some(Cancellation::Signal),
        Some(Cancellation::Requested),
    ] {
        let f = Fixture::new();
        let mut partial = None;
        let mut cleanup_attempts = 0;
        let error = f
            .observed(std::slice::from_ref(&f.first), false, |at, path| {
                if at == B::AfterCopy(0) {
                    fs::write(path, b"partial candidate")?;
                    partial = Some(path.to_owned());
                    if let Some(reason) = cancellation {
                        return Err(
                            anyhow::Error::new(reason).context("private partial cancellation")
                        );
                    }
                    bail!("partial copy");
                }
                if at == B::BeforeStageCleanup(0) {
                    cleanup_attempts += 1;
                    bail!("stage cleanup failure; recovery required");
                }
                Ok(())
            })
            .unwrap_err();
        assert!(error.to_string().contains("cleanup needs recovery"));
        assert_eq!(error.downcast_ref::<Cancellation>().copied(), cancellation);
        assert_eq!(
            revayat_scientific::publication::cancelled(&error),
            cancellation.is_some()
        );
        let primary = &error.downcast_ref::<RetainedPrimary>().unwrap().0;
        assert_eq!(
            primary.downcast_ref::<Cancellation>().copied(),
            cancellation
        );
        if cancellation.is_none() {
            assert!(primary.to_string().contains("partial copy"));
        }
        assert!(
            error.downcast_ref::<RecoveryFailures>().unwrap().0[0]
                .to_string()
                .contains("stage cleanup failure")
        );
        assert!(!format!("{error:#}").contains("private partial cancellation"));
        assert!(!format!("{error:#}").contains("stage cleanup failure"));
        assert_eq!(cleanup_attempts, 1);
        assert!(!f.first.exists());
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        let stage = assert_recovery_ownership(&f, &journals[0], true);
        let partial = partial.expect("partial-copy boundary must execute");
        assert!(partial.starts_with(stage));
        assert_eq!(fs::read(partial).unwrap(), b"partial candidate");
    }
}
#[test]
fn test_failed_journal_refresh_cleanup_keeps_initial_stage_identity() {
    let f = Fixture::new();
    let mut initial = None;
    let mut cleanup_attempts = 0;
    let error = f
        .observed(std::slice::from_ref(&f.first), false, |at, path| {
            if at == B::BeforeJournal {
                let json: serde_json::Value =
                    serde_json::from_slice(&fs::read(path.join("recovery.json"))?)?;
                let stage = Path::new(json["targets"][0]["stage"].as_str().unwrap());
                let identity = serde_json::to_value(path_object_id(stage)?)?;
                assert_eq!(json["targets"][0]["stage_identity"], identity);
                initial = Some(identity);
                fs::create_dir(path.join("prepared.json"))?;
            }
            if at == B::BeforeStageCleanup(0) {
                cleanup_attempts += 1;
                bail!("retain owned evidence");
            }
            Ok(())
        })
        .unwrap_err();
    assert!(error.to_string().contains("cleanup needs recovery"));
    assert!(error.downcast_ref::<RetainedPrimary>().is_some());
    assert!(
        error.downcast_ref::<RecoveryFailures>().unwrap().0[0]
            .to_string()
            .contains("retain owned evidence")
    );
    assert_eq!(cleanup_attempts, 1);
    assert!(
        initial.is_some(),
        "initial journal must exist before refresh"
    );
    assert!(!f.first.exists());
    let journals = f.journals();
    assert_eq!(journals.len(), 1);
    let stage = assert_recovery_ownership(&f, &journals[0], true);
    assert_eq!(
        Some(serde_json::to_value(path_object_id(&stage).unwrap()).unwrap()),
        initial
    );
    assert!(journals[0].parent().unwrap().join("prepared.json").is_dir());
}
#[test]
fn test_install_second_cancellation_retains_journal_backups_stages_and_locks() {
    for cancellation in [Cancellation::Signal, Cancellation::Requested] {
        for completed in [false, true] {
            for activation in [B::BeforeStageActivate(0), B::AfterActivate(0)] {
                let f = Fixture::new();
                f.old(&f.first, "owner");
                let old = d::snapshot(&f.first).unwrap();
                let mut interrupted = false;
                let error = f
                    .observed(std::slice::from_ref(&f.first), true, |at, _| {
                        if at == activation {
                            bail!("controlled activation failure");
                        }
                        let restoration = if completed {
                            B::AfterRestore(0)
                        } else {
                            B::BeforeRestore(0)
                        };
                        if at == restoration {
                            interrupted = true;
                            return Err(anyhow::Error::new(cancellation)
                                .context("controlled restoration cancellation"));
                        }
                        Ok(())
                    })
                    .unwrap_err();
                assert!(interrupted);
                assert_eq!(error.downcast_ref::<Cancellation>(), Some(&cancellation));
                let primary = error.downcast_ref::<RetainedPrimary>().unwrap();
                assert!(
                    primary
                        .0
                        .to_string()
                        .contains("controlled activation failure")
                );
                let journals = f.journals();
                assert_eq!(journals.len(), 1);
                let stage = assert_recovery_ownership(
                    &f,
                    &journals[0],
                    activation == B::BeforeStageActivate(0) || completed,
                );
                if activation == B::BeforeStageActivate(0) || completed {
                    for row in f.payload().files {
                        assert_eq!(
                            fs::read(stage.join(row.relative)).unwrap(),
                            fs::read(row.source).unwrap()
                        );
                    }
                } else {
                    assert_payload_at(&f, &f.first);
                }
                let record: serde_json::Value =
                    serde_json::from_slice(&fs::read(&journals[0]).unwrap()).unwrap();
                let previous = if completed {
                    f.first.as_path()
                } else {
                    Path::new(record["targets"][0]["backup"].as_str().unwrap())
                };
                assert_eq!(d::snapshot(previous).unwrap(), old);
            }
        }
    }
}
#[test]
fn test_completed_install_restoration_error_reconciles_the_previous_edition() {
    let f = Fixture::new();
    f.old(&f.first, "owner");
    let old = d::snapshot(&f.first).unwrap();
    let mut restored = false;
    let error = f
        .observed(std::slice::from_ref(&f.first), true, |at, _| {
            if at == B::BeforeStageActivate(0) {
                bail!("controlled activation failure");
            }
            if at == B::AfterRestore(0) {
                restored = true;
                bail!("completed rename reports error");
            }
            Ok(())
        })
        .unwrap_err();
    assert!(restored);
    assert!(
        error
            .to_string()
            .contains("rollback completed with secondary diagnostics")
    );
    assert!(
        error
            .downcast_ref::<RetainedPrimary>()
            .unwrap()
            .0
            .to_string()
            .contains("controlled activation failure")
    );
    let secondary = &error.downcast_ref::<RecoveryFailures>().unwrap().0;
    assert_eq!(secondary.len(), 1);
    assert!(
        secondary[0]
            .to_string()
            .contains("completed rename reports error")
    );
    assert!(!format!("{error:#}").contains("controlled activation failure"));
    assert!(!format!("{error:#}").contains("completed rename reports error"));
    assert_eq!(d::snapshot(&f.first).unwrap(), old);
    assert!(f.journals().is_empty());
    assert!(!f.lock(&f.first).exists());
    assert!(!fs::read_dir(f.first.parent().unwrap()).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".revayat-")
    }));
}
#[test]
fn test_second_install_restore_cancellation_retains_the_complete_target_plan() {
    for (interruption, earlier_failure) in [
        (B::BeforeRestore(0), false),
        (B::BeforeBackupRestore(0), false),
        (B::BeforeBackupRestore(0), true),
    ] {
        let f = Fixture::new();
        f.old(&f.first, "first");
        f.old(&f.second, "second");
        let previous = [
            d::snapshot(&f.first).unwrap(),
            d::snapshot(&f.second).unwrap(),
        ];
        let mut interrupted = false;
        let error = f
            .observed(&[f.first.clone(), f.second.clone()], true, |at, _| {
                if at == B::BeforeStageActivate(1) {
                    bail!("controlled second activation failure");
                }
                if earlier_failure && at == B::AfterRestore(1) {
                    bail!("earlier ordinary restoration diagnostic");
                }
                if at == interruption {
                    interrupted = true;
                    return Err(Cancellation::Requested.into());
                }
                Ok(())
            })
            .unwrap_err();
        assert!(interrupted);
        assert_eq!(
            error.downcast_ref::<Cancellation>(),
            Some(&Cancellation::Requested)
        );
        let primary = error.downcast_ref::<RetainedPrimary>().unwrap();
        assert!(
            primary
                .0
                .to_string()
                .contains("controlled second activation failure")
        );
        let failures = &error.downcast_ref::<RecoveryFailures>().unwrap().0;
        assert_eq!(failures.len(), if earlier_failure { 2 } else { 1 });
        if earlier_failure {
            assert!(
                failures[0]
                    .to_string()
                    .contains("earlier ordinary restoration diagnostic")
            );
            assert!(!format!("{error:#}").contains("earlier ordinary restoration diagnostic"));
        }
        assert_eq!(
            failures.last().unwrap().downcast_ref::<Cancellation>(),
            Some(&Cancellation::Requested)
        );
        assert_eq!(d::snapshot(&f.second).unwrap(), previous[1]);
        let journals = f.journals();
        assert_eq!(journals.len(), 1);
        let j: serde_json::Value =
            serde_json::from_slice(&fs::read(&journals[0]).unwrap()).unwrap();
        let targets = j["targets"].as_array().unwrap();
        assert_eq!(targets.len(), 2);
        for (index, (entry, destination)) in targets.iter().zip([&f.first, &f.second]).enumerate() {
            assert_eq!(entry["destination"], destination.to_str().unwrap());
            let stage = Path::new(entry["stage"].as_str().unwrap());
            let lock = Path::new(entry["lock"].as_str().unwrap());
            let staged = index == 1 || interruption == B::BeforeBackupRestore(0);
            assert_eq!(stage.is_dir(), staged);
            assert!(lock.is_file());
            let candidate = if staged { stage } else { destination.as_path() };
            assert_payload_at(&f, candidate);
            assert_eq!(
                entry["stage_identity"],
                serde_json::to_value(path_object_id(candidate).unwrap()).unwrap()
            );
            assert_eq!(
                entry["lock_identity"],
                serde_json::to_value(path_object_id(lock).unwrap()).unwrap()
            );
            assert_eq!(
                fs::read_to_string(lock).unwrap().trim(),
                journals[0].to_str().unwrap()
            );
        }
        assert_eq!(
            d::snapshot(Path::new(targets[0]["backup"].as_str().unwrap())).unwrap(),
            previous[0]
        );
    }
}
