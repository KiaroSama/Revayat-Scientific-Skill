use anyhow::bail;
use revayat_scientific::{
    identity::path_object_id,
    publication::{
        Boundary, Cancellation, RecoveryFailures, RetainedPrimary, publish_files, publish_observed,
    },
};
use std::{
    fs,
    path::{Path, PathBuf},
};
fn plans(root: &Path) -> [(PathBuf, PathBuf); 2] {
    let entries = [
        (root.join("a"), root.join("first")),
        (root.join("b"), root.join("second")),
    ];
    for ((s, d), label) in entries.iter().zip(["A", "B"]) {
        fs::write(s, format!("candidate {label}")).unwrap();
        fs::write(d, format!("approved {label}")).unwrap();
    }
    entries
}
fn artifacts(root: &Path) -> Vec<PathBuf> {
    fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".revayat-publish-")
        })
        .collect()
}
fn retained(root: &Path, count: usize) -> Vec<serde_json::Value> {
    let values = artifacts(root);
    let records = values
        .iter()
        .filter(|p| p.join("recovery.json").is_file())
        .map(|directory| {
            let path = directory.join("recovery.json");
            let record: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(
                Path::new(record["backup"].as_str().unwrap()),
                directory.join("previous")
            );
            let lock = Path::new(record["lock"].as_str().unwrap());
            assert_eq!(
                record["lock_identity"],
                serde_json::to_value(path_object_id(lock).unwrap()).unwrap()
            );
            assert_eq!(
                fs::read_to_string(lock).unwrap().trim(),
                path.to_str().unwrap()
            );
            record
        })
        .collect::<Vec<_>>();
    assert_eq!(records.len(), count);
    assert_eq!(
        values
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "lock"))
            .count(),
        count
    );
    records
}

#[test]
fn prepared_backup_edit_retains_foreign_bytes_and_previous_destination() {
    for failure in ["none", "ordinary", "signal", "requested"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let entries = plans(&root);
        let mut changed = None;
        let error = publish_observed(&entries[..1], &[], None, |event, path| {
            if event == Boundary::BackupPrepared {
                let identity = path_object_id(path)?;
                fs::write(path, b"foreign prepared backup")?;
                assert_eq!(path_object_id(path)?, identity);
                changed = Some(path.to_owned());
                match failure {
                    "ordinary" => bail!("controlled preparation failure"),
                    "signal" => return Err(Cancellation::Signal.into()),
                    "requested" => return Err(Cancellation::Requested.into()),
                    _ => (),
                }
            }
            Ok(())
        })
        .unwrap_err();
        let backup = changed.expect("the preparation callback must execute");
        let cancellation = match failure {
            "signal" => Some(&Cancellation::Signal),
            "requested" => Some(&Cancellation::Requested),
            _ => None,
        };
        assert_eq!(error.downcast_ref::<Cancellation>(), cancellation);
        assert_eq!(fs::read(&entries[0].0).unwrap(), b"candidate A");
        assert_eq!(fs::read(&entries[0].1).unwrap(), b"approved A");
        let records = retained(&root, 1);
        assert_eq!(records[0]["backup"], backup.to_str().unwrap());
        assert_eq!(fs::read(backup).unwrap(), b"foreign prepared backup");
    }
}

#[test]
fn late_stage_mutation_preserves_the_previous_delivery() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let entries = plans(&root);
    let mut changed = false;
    let result = publish_observed(&entries[..1], &[], None, |at, _| {
        if at == Boundary::BeforeReplace {
            fs::write(&entries[0].0, b"unvalidated candidate")?;
            changed = true;
        }
        Ok(())
    });
    assert!(changed);
    assert!(
        result.is_err(),
        "a changed stage was published after its final check"
    );
    assert_eq!(fs::read(&entries[0].1).unwrap(), b"approved A");
    assert_eq!(fs::read(&entries[0].0).unwrap(), b"unvalidated candidate");
    assert!(artifacts(&root).is_empty());
}

#[cfg(unix)]
#[test]
fn same_referent_stage_link_before_replace_preserves_previous_delivery() {
    use revayat_scientific::identity::file_identity;
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let entries = plans(&root);
    let referent = root.join("moved-stage");
    let expected = file_identity(&entries[0].0, None).unwrap();
    let mut changed = false;
    let result = publish_observed(&entries[..1], &[], None, |at, _| {
        if at == Boundary::BeforeReplace {
            fs::rename(&entries[0].0, &referent)?;
            symlink(&referent, &entries[0].0)?;
            assert_eq!(file_identity(&entries[0].0, None)?, expected);
            changed = true;
        }
        Ok(())
    });
    assert!(changed);
    assert!(result.is_err(), "the substituted stage link was accepted");
    assert!(
        !fs::symlink_metadata(&entries[0].1)
            .unwrap()
            .file_type()
            .is_symlink(),
        "publication replaced the approved destination with a stage link"
    );
    assert_eq!(fs::read(&entries[0].1).unwrap(), b"approved A");
    assert_eq!(fs::read_link(&entries[0].0).unwrap(), referent);
    assert_eq!(fs::read(&referent).unwrap(), b"candidate A");
    assert!(artifacts(&root).is_empty());
}

#[cfg(unix)]
#[test]
fn same_referent_destination_link_before_replace_retains_recovery() {
    use revayat_scientific::identity::file_identity;
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let entries = plans(&root);
    let referent = root.join("moved-approved-delivery");
    let expected = file_identity(&entries[0].1, None).unwrap();
    let mut changed = false;
    let error = publish_observed(&entries[..1], &[], None, |at, path| {
        if at == Boundary::BeforeReplace {
            fs::rename(path, &referent)?;
            symlink(&referent, path)?;
            assert_eq!(file_identity(path, None)?, expected);
            changed = true;
        }
        Ok(())
    })
    .unwrap_err();
    assert!(changed);
    assert!(error.downcast_ref::<RetainedPrimary>().is_some());
    assert_eq!(error.downcast_ref::<RecoveryFailures>().unwrap().0.len(), 1);
    assert_eq!(fs::read(&entries[0].0).unwrap(), b"candidate A");
    assert_eq!(fs::read_link(&entries[0].1).unwrap(), referent);
    assert_eq!(fs::read(&referent).unwrap(), b"approved A");
    let records = retained(&root, 1);
    assert_eq!(records[0]["destination"], entries[0].1.to_str().unwrap());
    assert_eq!(
        fs::read(records[0]["backup"].as_str().unwrap()).unwrap(),
        b"approved A"
    );
}

#[test]
fn late_destination_mutation_retains_foreign_bytes_and_recovery_evidence() {
    for mutation in [
        Boundary::BeforeReplace,
        Boundary::AfterCommit,
        Boundary::BeforeCleanup,
        Boundary::BeforeFinalize,
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let entries = plans(&root);
        let mut changed = false;
        let result = publish_observed(&entries[..1], &[], None, |at, path| {
            if at == mutation {
                fs::write(path, b"foreign owner edit")?;
                changed = true;
            }
            Ok(())
        });
        assert!(changed);
        assert!(
            result.is_err(),
            "a foreign destination revision was accepted at {mutation:?}"
        );
        assert_eq!(fs::read(&entries[0].1).unwrap(), b"foreign owner edit");
        if mutation == Boundary::BeforeReplace {
            assert_eq!(fs::read(&entries[0].0).unwrap(), b"candidate A");
        } else {
            assert!(!entries[0].0.exists());
        }
        let records = retained(&root, 1);
        assert_eq!(
            fs::read(records[0]["backup"].as_str().unwrap()).unwrap(),
            b"approved A"
        );
    }
}

#[test]
fn last_disposal_callback_retains_foreign_destination_and_all_previous_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let entries = plans(&root);
    let mut visits = 0;
    let result = publish_observed(&entries, &[], None, |event, _| {
        if event == Boundary::BeforeBackupDisposal {
            visits += 1;
            if visits == entries.len() {
                fs::write(&entries[0].1, b"foreign owner edit")?;
            }
        }
        Ok(())
    });
    assert_eq!(visits, 2);
    assert!(
        result.is_err(),
        "the final callback changed an earlier destination"
    );
    assert_eq!(fs::read(&entries[0].1).unwrap(), b"foreign owner edit");
    assert_eq!(fs::read(&entries[1].1).unwrap(), b"candidate B");
    for record in retained(&root, 2) {
        let label = if record["destination"] == entries[0].1.to_str().unwrap() {
            "A"
        } else {
            "B"
        };
        assert_eq!(
            fs::read(record["backup"].as_str().unwrap()).unwrap(),
            format!("approved {label}").as_bytes()
        );
    }
}

#[test]
fn last_disposal_callback_retains_modified_backup_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let entries = plans(&root);
    let mut first: Option<(PathBuf, revayat_scientific::identity::ObjectId)> = None;
    let mut changed = false;
    let result = publish_observed(&entries, &[], None, |event, path| {
        if event == Boundary::BeforeBackupDisposal {
            if let Some((earlier, identity)) = &first {
                fs::write(earlier, b"foreign backup edit")?;
                assert_eq!(path_object_id(earlier)?, *identity);
                changed = true;
            } else {
                first = Some((path.to_owned(), path_object_id(path)?));
            }
        }
        Ok(())
    });
    assert!(changed);
    assert!(result.is_err(), "an in-place backup revision was discarded");
    assert_eq!(fs::read(&entries[0].1).unwrap(), b"candidate A");
    assert_eq!(fs::read(&entries[1].1).unwrap(), b"candidate B");
    let first = first.unwrap().0;
    for record in retained(&root, 2) {
        let backup = Path::new(record["backup"].as_str().unwrap());
        let expected = if backup == first {
            b"foreign backup edit".as_slice()
        } else {
            b"approved B".as_slice()
        };
        assert_eq!(fs::read(backup).unwrap(), expected);
    }
}

#[test]
fn failed_publication_retains_a_destination_changed_during_disposal() {
    for fail_after_first_commit in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let entries = plans(&root);
        let mut failed = false;
        let mut changed = false;
        let error = publish_observed(&entries, &[], None, |event, path| {
            let failure_index = usize::from(fail_after_first_commit);
            if event == Boundary::BeforeCommit && path == entries[failure_index].1 {
                failed = true;
                bail!("controlled publication failure before cleanup");
            }
            if event == Boundary::BeforeBackupDisposal && !changed {
                fs::write(&entries[1].1, b"foreign owner edit")?;
                changed = true;
            }
            Ok(())
        })
        .unwrap_err();
        assert!(failed && changed);
        assert_eq!(fs::read(&entries[0].1).unwrap(), b"approved A");
        assert_eq!(fs::read(&entries[1].1).unwrap(), b"foreign owner edit");
        let primary = &error
            .downcast_ref::<RetainedPrimary>()
            .expect("cleanup must retain the original failure")
            .0;
        assert!(
            primary
                .to_string()
                .contains("controlled publication failure")
        );
        let records = retained(&root, 2);
        let second = records
            .iter()
            .find(|record| record["destination"] == entries[1].1.to_str().unwrap())
            .unwrap();
        assert_eq!(
            fs::read(second["backup"].as_str().unwrap()).unwrap(),
            b"approved B"
        );
    }
}

#[test]
fn disposal_callback_cannot_hide_a_displaced_later_backup() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let entries = plans(&root);
    let displaced = root.join("displaced-backup");
    let mut changed = false;
    let result = publish_observed(&entries, &[], None, |event, _| {
        if event == Boundary::BeforeBackupDisposal && !changed {
            let records = retained(&root, 2);
            let later = records
                .iter()
                .find(|record| record["destination"] == entries[1].1.to_str().unwrap())
                .unwrap();
            fs::rename(later["backup"].as_str().unwrap(), &displaced)?;
            changed = true;
        }
        Ok(())
    });
    assert!(changed);
    assert!(
        result.is_err(),
        "an admitted backup disappeared without being restored"
    );
    assert_eq!(fs::read(&entries[0].1).unwrap(), b"candidate A");
    assert_eq!(fs::read(&entries[1].1).unwrap(), b"candidate B");
    assert_eq!(fs::read(&displaced).unwrap(), b"approved B");
    let records = retained(&root, 2);
    let first = records
        .iter()
        .find(|record| record["destination"] == entries[0].1.to_str().unwrap())
        .unwrap();
    assert_eq!(
        fs::read(first["backup"].as_str().unwrap()).unwrap(),
        b"approved A"
    );
}
#[test]
fn test_interrupted_rollback_retains_previous_bytes() {
    for cancellation in [Cancellation::Signal, Cancellation::Requested] {
        for completed in [false, true] {
            for (interrupted_index, earlier_failure) in [(0, false), (1, false), (0, true)] {
                let temp = tempfile::tempdir().unwrap();
                let root = temp.path().canonicalize().unwrap();
                let entries = plans(&root);
                let mut interrupted = false;
                let error = publish_observed(&entries, &[], None, |event, dest| {
                    let activation = if interrupted_index == 0 && !earlier_failure {
                        Boundary::BeforeCommit
                    } else {
                        Boundary::AfterCommit
                    };
                    if event == activation && dest == entries[1].1 {
                        bail!("controlled second activation failure");
                    }
                    if earlier_failure && event == Boundary::AfterRollback && dest == entries[1].1 {
                        bail!("earlier ordinary restore diagnostic");
                    }
                    let restoration = if completed {
                        Boundary::AfterRollback
                    } else {
                        Boundary::BeforeRollback
                    };
                    if dest == entries[interrupted_index].1 && event == restoration {
                        interrupted = true;
                        return Err(anyhow::Error::new(cancellation)
                            .context("controlled second cancellation"));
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
                        .contains("controlled second activation failure")
                );
                let failures = &error.downcast_ref::<RecoveryFailures>().unwrap().0;
                assert_eq!(failures.len(), if earlier_failure { 2 } else { 1 });
                if earlier_failure {
                    assert!(
                        failures[0]
                            .to_string()
                            .contains("earlier ordinary restore diagnostic")
                    );
                    assert!(!format!("{error:#}").contains("earlier ordinary restore diagnostic"));
                }
                assert_eq!(
                    failures.last().unwrap().downcast_ref::<Cancellation>(),
                    Some(&cancellation)
                );
                assert!(!format!("{error:#}").contains("controlled second activation failure"));
                assert!(format!("{error:#}").contains("recovery"));
                assert!(!format!("{error:#}").contains(root.to_str().unwrap()));
                let records = retained(&root, 2);
                let destination = &entries[interrupted_index].1;
                let record = records
                    .iter()
                    .find(|r| r["destination"] == destination.to_str().unwrap())
                    .unwrap();
                let previous = if completed {
                    destination.as_path()
                } else {
                    Path::new(record["backup"].as_str().unwrap())
                };
                let label = ["A", "B"][interrupted_index];
                assert_eq!(
                    fs::read(previous).unwrap(),
                    format!("approved {label}").as_bytes()
                );
                assert_eq!(
                    fs::read(destination).unwrap(),
                    format!(
                        "{} {label}",
                        if completed { "approved" } else { "candidate" }
                    )
                    .as_bytes()
                );
                if interrupted_index == 0 {
                    assert_eq!(fs::read(&entries[1].1).unwrap(), b"approved B");
                }
            }
        }
    }
}
#[test]
fn test_completed_file_restoration_error_preserves_previous_bytes_and_cleans() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let entries = plans(&root);
    let mut restored = false;
    let error = publish_observed(&entries, &[], None, |event, dest| {
        if event == Boundary::BeforeCommit && dest == entries[1].1 {
            bail!("controlled publication failure");
        }
        if event == Boundary::AfterRollback {
            restored = true;
            bail!("native restore completed before reporting error");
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
            .contains("controlled publication failure")
    );
    assert_eq!(error.downcast_ref::<RecoveryFailures>().unwrap().0.len(), 1);
    assert!(!format!("{error:#}").contains("controlled publication failure"));
    assert!(!error.to_string().contains("needs recovery"));
    assert_eq!(fs::read(&entries[0].1).unwrap(), b"approved A");
    assert_eq!(fs::read(&entries[1].1).unwrap(), b"approved B");
    assert!(artifacts(&root).is_empty());
}
#[test]
fn test_later_restore_failure_keeps_whole_batch_and_foreign_destination() {
    for failed_second_restore in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let entries = plans(&root);
        let error = publish_observed(&entries, &[], None, |event, dest| {
            if event == Boundary::AfterCommit && dest == entries[1].1 {
                fs::write(&entries[0].1, b"foreign revision")?;
                bail!("controlled failure");
            }
            if failed_second_restore && event == Boundary::BeforeRollback && dest == entries[1].1 {
                bail!("controlled second restore failure");
            }
            Ok(())
        })
        .unwrap_err();
        assert!(error.to_string().contains("needs recovery"));
        assert!(
            error
                .downcast_ref::<RetainedPrimary>()
                .unwrap()
                .0
                .to_string()
                .contains("controlled failure")
        );
        assert_eq!(
            error.downcast_ref::<RecoveryFailures>().unwrap().0.len(),
            if failed_second_restore { 2 } else { 1 }
        );
        assert_eq!(fs::read(&entries[0].1).unwrap(), b"foreign revision");
        assert_eq!(
            fs::read(&entries[1].1).unwrap(),
            if failed_second_restore {
                b"candidate B".as_slice()
            } else {
                b"approved B"
            }
        );
        let records = retained(&root, 2);
        if failed_second_restore {
            let mut backups = records
                .iter()
                .map(|r| fs::read(r["backup"].as_str().unwrap()).unwrap())
                .collect::<Vec<_>>();
            backups.sort();
            assert_eq!(backups, [b"approved A".to_vec(), b"approved B".to_vec()]);
        }
    }
}
#[test]
fn test_unchanged_publication_cleans_only_owned_paths() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let entries = plans(&root);
    let foreign = root.join(".revayat-publish-foreign");
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join("sentinel"), b"foreign data").unwrap();
    publish_files(&entries, &[], None).unwrap();
    assert_eq!(fs::read(&entries[0].1).unwrap(), b"candidate A");
    assert_eq!(fs::read(foreign.join("sentinel")).unwrap(), b"foreign data");
    assert!(entries.iter().all(|(stage, _)| !stage.exists()));
    assert_eq!(artifacts(&root), vec![foreign.clone()]);
    let entries = plans(&root);
    let displaced = root.join("displaced-recovery");
    let mut changed = None;
    let error = publish_observed(&entries, &[], None, |event, _| {
        if event == Boundary::BeforeCleanup && changed.is_none() {
            let owned = artifacts(&root)
                .into_iter()
                .find(|p| p.is_dir() && p != &foreign)
                .unwrap();
            fs::rename(&owned, &displaced)?;
            fs::rename(&foreign, &owned)?;
            changed = Some(owned);
        }
        Ok(())
    })
    .unwrap_err();
    assert!(error.to_string().contains("cleanup needs recovery"));
    assert_eq!(
        fs::read(changed.unwrap().join("sentinel")).unwrap(),
        b"foreign data"
    );
    assert!(displaced.join("recovery.json").is_file());
    assert!(displaced.join("previous").is_file());
}
#[test]
fn test_absent_destination_completed_rollback_unlink_is_reconciled() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let entries = plans(&root);
    fs::remove_file(&entries[0].1).unwrap();
    let mut restored = false;
    let error = publish_observed(&entries, &[], None, |event, dest| {
        if event == Boundary::BeforeCommit && dest == entries[1].1 {
            bail!("controlled publication failure");
        }
        if event == Boundary::AfterRollback {
            restored = true;
            bail!("unlink completed before reporting interruption");
        }
        Ok(())
    })
    .unwrap_err();
    assert!(restored);
    assert!(!entries[0].1.exists());
    assert_eq!(fs::read(&entries[1].1).unwrap(), b"approved B");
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
            .contains("controlled publication failure")
    );
    assert_eq!(error.downcast_ref::<RecoveryFailures>().unwrap().0.len(), 1);
    assert!(!format!("{error:#}").contains("controlled publication failure"));
    assert!(!error.to_string().contains("needs recovery"));
    assert!(artifacts(&root).is_empty());
}
#[test]
fn test_publication_cleanup_cancellation_retains_journal_and_owned_lock() {
    for cancellation in [Cancellation::Signal, Cancellation::Requested] {
        for (boundary, skip) in [
            (Boundary::BeforeCleanup, 0),
            (Boundary::BeforeBackupDisposal, 0),
            (Boundary::BeforeBackupDisposal, 1),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let entries = plans(&root);
            let mut cancelled = false;
            let mut visits = 0;
            let error = publish_observed(&entries, &[], None, |event, _| {
                if event == boundary {
                    visits += 1;
                }
                if event == boundary && visits == skip + 1 && !cancelled {
                    cancelled = true;
                    return Err(
                        anyhow::Error::new(cancellation).context("controlled cleanup interruption")
                    );
                }
                Ok(())
            })
            .unwrap_err();
            assert!(cancelled);
            assert_eq!(error.downcast_ref::<Cancellation>(), Some(&cancellation));
            let records = retained(&root, 2);
            for record in &records {
                let label = if record["destination"] == entries[0].1.to_str().unwrap() {
                    "A"
                } else {
                    "B"
                };
                let backup = Path::new(record["backup"].as_str().unwrap());
                // Every disposal callback must finish before any backup is removed.
                assert_eq!(
                    fs::read(backup).unwrap(),
                    format!("approved {label}").as_bytes()
                );
            }
            assert_eq!(fs::read(&entries[0].1).unwrap(), b"candidate A");
            assert_eq!(fs::read(&entries[1].1).unwrap(), b"candidate B");
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let entries = plans(&root);
        let mut interrupted = false;
        let mut cleanup_failed = false;
        let error = publish_observed(&entries, &[], None, |event, dest| {
            if event == Boundary::BeforeCommit && dest == entries[1].1 {
                interrupted = true;
                return Err(
                    anyhow::Error::new(cancellation).context("private primary cancellation")
                );
            }
            if event == Boundary::BeforeCleanup {
                cleanup_failed = true;
                bail!("private ordinary cleanup failure");
            }
            Ok(())
        })
        .unwrap_err();
        assert!(interrupted && cleanup_failed);
        assert!(revayat_scientific::publication::cancelled(&error));
        assert_eq!(error.downcast_ref::<Cancellation>(), Some(&cancellation));
        let primary = &error.downcast_ref::<RetainedPrimary>().unwrap().0;
        assert_eq!(primary.downcast_ref::<Cancellation>(), Some(&cancellation));
        assert!(primary.to_string().contains("private primary cancellation"));
        assert_eq!(error.downcast_ref::<RecoveryFailures>().unwrap().0.len(), 1);
        let display = format!("{error:#}");
        assert!(!display.contains("private primary cancellation"));
        assert!(!display.contains("private ordinary cleanup failure"));
        assert!(!display.contains(root.to_str().unwrap()));
        assert_eq!(fs::read(&entries[0].1).unwrap(), b"approved A");
        assert_eq!(fs::read(&entries[1].1).unwrap(), b"approved B");
        retained(&root, 2);
    }
}
