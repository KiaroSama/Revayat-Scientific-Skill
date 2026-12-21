//! Recover a complete installation plan without dropping cancellation evidence.
use super::*;
use crate::publication::{
    cancelled, retain_cancellation, retain_cancellation_after, retain_recovery,
};
use std::{
    io::{self, Read},
    path::Component,
};

#[derive(Default)]
pub(super) struct PartialStage {
    members: BTreeMap<PathBuf, Option<Fingerprint>>,
    directories: BTreeMap<PathBuf, ObjectId>,
}

impl PartialStage {
    fn matches(&self, stage: &TreeSnapshot) -> bool {
        self.members == stage.files
            && self.directories.iter().all(|(path, identity)| {
                stage.directories.get(path).map(|(observed, _)| observed) == Some(identity)
            })
    }
}

fn verify_stage_root(target: &Target) -> Result<()> {
    directory_path(&target.stage)?;
    ensure!(
        Some(path_object_id(&target.stage)?) == target.stage_identity,
        "installation stage ownership changed"
    );
    Ok(())
}

fn claim_stage_parent(target: &mut Target, parent: &Path) -> Result<()> {
    let mut relative = PathBuf::new();
    for component in parent.components() {
        let Component::Normal(name) = component else {
            bail!("invalid staged payload directory");
        };
        relative.push(name);
        let path = target.stage.join(&relative);
        if let Some(expected) = target.partial.directories.get(&relative) {
            ensure!(
                !is_link(&path)? && path.is_dir() && path_object_id(&path)? == *expected,
                "staged payload directory ownership changed"
            );
        } else {
            verify_stage_root(target)?;
            fs::create_dir(&path)?;
            target
                .partial
                .directories
                .insert(relative.clone(), path_object_id(&path)?);
            target.partial.members.insert(relative.clone(), None);
        }
    }
    Ok(())
}

pub(super) fn copy_install_file(row: &PayloadFile, target: &mut Target) -> Result<PathBuf> {
    verify_stage_root(target)?;
    ensure!(!is_link(&row.source)?, "linked install source refused");
    let mut source = File::open(&row.source)?;
    let metadata = source.metadata()?;
    ensure!(
        metadata.is_file()
            && object_id(&source)? == row.fingerprint.identity
            && metadata.len() == row.fingerprint.size
            && metadata.modified()? == row.fingerprint.modified,
        "source payload changed before install copy"
    );
    let parent = row
        .relative
        .parent()
        .context("staged member lacks a parent")?;
    ensure!(
        row.relative.file_name().is_some(),
        "invalid staged payload filename"
    );
    if let Err(error) = claim_stage_parent(target, parent) {
        target.retain_stage = true;
        return Err(error);
    }
    let dest = target.stage.join(&row.relative);
    #[cfg(unix)]
    let requested = Fingerprint {
        mode: if row.relative.starts_with("bin") {
            0o755
        } else {
            row.fingerprint.mode
        },
        ..row.fingerprint.clone()
    };
    #[cfg(not(unix))]
    let requested = row.fingerprint.clone();
    verify_stage_root(target)?;
    let mut output = requested.create_file(&dest).inspect_err(|_| {
        target.retain_stage = true;
    })?;
    let output_identity = object_id(&output)?;
    let copied = io::copy(
        &mut Read::by_ref(&mut source).take(row.fingerprint.size),
        &mut output,
    )?;
    ensure!(
        copied == row.fingerprint.size && source.read(&mut [0])? == 0,
        "source payload changed during install copy"
    );
    #[cfg(unix)]
    requested.restore_mode(&output)?;
    drop(output);
    let observed = file_identity(&dest, Some(MAX_PAYLOAD_BYTES))?;
    ensure!(
        observed.identity == output_identity && observed.same_bytes_and_mode(&requested),
        "staged payload differs from source"
    );
    target
        .partial
        .members
        .insert(row.relative.clone(), Some(observed));
    Ok(dest)
}

pub(super) fn prepared_stage(target: &Target) -> Result<TreeSnapshot> {
    verify_stage_root(target)?;
    let stage = snapshot(&target.stage)?.context("installation stage disappeared")?;
    ensure!(
        Some(stage.identity) == target.stage_identity && target.partial.matches(&stage),
        "staged payload differs from the checked copy (unexpected or changed staged payload member)"
    );
    Ok(stage)
}

pub(super) fn verify_prepared_stage(target: &Target) -> Result<()> {
    let actual = snapshot(&target.stage)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "installation stage disappeared"))?;
    ensure!(
        Some(&actual) == target.prepared.as_ref(),
        "installation stage changed before activation"
    );
    Ok(())
}

pub(super) struct Root {
    pub(super) path: PathBuf,
    pub(super) identity: ObjectId,
    pub(super) journal: Option<Fingerprint>,
    pub(super) prepared_journal: Option<Fingerprint>,
}

pub(super) fn verify_lock(target: &Target) -> Result<()> {
    if let Some(extra) = &target.folded_lock {
        ensure!(
            !is_link(&extra.path)? && path_object_id(&extra.path)? == extra.identity,
            "folded installation lock ownership changed"
        );
    }
    verify_legacy_lock(target)
}
fn verify_legacy_lock(target: &Target) -> Result<()> {
    ensure!(
        !is_link(&target.lock)? && path_object_id(&target.lock)? == target.lock_identity,
        "installation lock ownership changed"
    );
    Ok(())
}

pub(super) fn located(error: anyhow::Error, root: Option<&Root>, message: &str) -> anyhow::Error {
    let locator = root.and_then(|root| {
        root.verify_directory().ok()?;
        let journal = root.path.join("recovery.json");
        let expected = root.journal.as_ref()?;
        verify_journal(&journal, expected).ok()?;
        Some(PathBuf::from(root.path.file_name()?).join("recovery.json"))
    });
    if let Some(locator) = locator {
        error.context(format!(
            "{message}; recovery journal relative to the first destination's parent: {}",
            locator.display()
        ))
    } else {
        error.context(format!(
            "{message}; recovery journal was not established or cannot be verified"
        ))
    }
}
impl Root {
    fn verify_directory(&self) -> Result<()> {
        directory_path(&self.path)?;
        ensure!(
            path_object_id(&self.path)? == self.identity,
            "installation recovery directory ownership changed"
        );
        Ok(())
    }

    fn verify_entries(
        &self,
        journal: Option<&Fingerprint>,
        prepared: Option<&Fingerprint>,
    ) -> Result<()> {
        self.verify_directory()?;
        let mut count = 0;
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            let name = entry.file_name();
            let expected = match name.to_str() {
                Some("recovery.json") => journal,
                Some("prepared.json") => prepared,
                _ => None,
            }
            .context("unexpected installation recovery directory member")?;
            verify_journal(&entry.path(), expected)?;
            count += 1;
        }
        ensure!(
            count == usize::from(journal.is_some()) + usize::from(prepared.is_some()),
            "installation recovery journal disappeared"
        );
        self.verify_directory()
    }

    pub(super) fn verify(&self) -> Result<()> {
        self.verify_entries(self.journal.as_ref(), self.prepared_journal.as_ref())
    }

    fn remove_owned(&self) -> Result<()> {
        self.verify()?;
        if self.prepared_journal.is_some() {
            fs::remove_file(self.path.join("prepared.json"))?;
        }
        self.verify_entries(self.journal.as_ref(), None)?;
        if self.journal.is_some() {
            fs::remove_file(self.path.join("recovery.json"))?;
        }
        self.verify_entries(None, None)?;
        fs::remove_dir(&self.path)?;
        Ok(())
    }
}

fn verify_journal(path: &Path, expected: &Fingerprint) -> Result<()> {
    ensure!(
        !is_link(path)?
            && file_identity(path, Some(expected.size))? == *expected
            && !is_link(path)?,
        "installation recovery journal ownership changed"
    );
    Ok(())
}

pub(super) fn rollback(
    error: anyhow::Error,
    targets: &[Target],
    recovery: Option<&Root>,
    created: &[(PathBuf, ObjectId)],
    observe: &mut impl FnMut(InstallBoundary, &Path) -> Result<()>,
) -> Result<Vec<PathBuf>> {
    let mut unresolved = false;
    let mut secondary = Vec::new();
    for (index, target) in targets.iter().enumerate().rev() {
        let restored = (|| -> Result<()> {
            observe(InstallBoundary::BeforeRestore(index), &target.destination)?;
            directory_path(&target.destination)?;
            directory_path(&target.stage)?;
            directory_path(&target.backup)?;
            if target.prepared.is_some() && same(&target.destination, &target.prepared) {
                ensure!(same(&target.stage, &None), "stage occupied during rollback");
                fs::rename(&target.destination, &target.stage)?;
            }
            if target.old.is_some() && !same(&target.destination, &target.old) {
                observe(
                    InstallBoundary::BeforeBackupRestore(index),
                    &target.destination,
                )?;
                ensure!(
                    same(&target.destination, &None) && same(&target.backup, &target.old),
                    "cannot safely restore previous installation"
                );
                fs::rename(&target.backup, &target.destination)?;
            }
            observe(InstallBoundary::AfterRestore(index), &target.destination)?;
            ensure!(
                same(&target.destination, &target.old),
                "installation rollback incomplete"
            );
            Ok(())
        })();
        if let Err(cancellation) = restored.as_ref()
            && cancelled(cancellation)
        {
            return Err(located(
                retain_cancellation_after(Some(error), restored.unwrap_err(), secondary),
                recovery,
                "installation rollback cancelled; complete owned recovery plan retained",
            ));
        }
        if let Err(failure) = restored {
            // Exact-old reconciliation permits cleanup, not diagnostic loss.
            unresolved |= !same(&target.destination, &target.old);
            secondary.push(failure);
        }
    }
    for target in targets {
        if let Err(failure) = verify_lock(target) {
            unresolved = true;
            secondary.push(failure);
        }
    }
    if unresolved {
        return Err(located(
            retain_recovery(Some(error), secondary),
            recovery,
            "installation recovery required; complete owned plan retained",
        ));
    }
    let error = if secondary.is_empty() {
        error
    } else {
        retain_recovery(Some(error), secondary)
            .context("installation failed; rollback completed with secondary diagnostics")
    };
    let cleaned = (|| -> Result<()> {
        for (index, target) in targets.iter().enumerate() {
            observe(InstallBoundary::BeforeStageCleanup(index), &target.stage)?;
        }
        cleanup(targets, recovery, created, CleanupMode::RolledBack)
    })();
    if let Err(cancellation) = cleaned {
        return Err(if cancelled(&cancellation) {
            located(
                retain_cancellation(Some(error), cancellation),
                recovery,
                "installation cleanup cancelled; complete owned recovery plan retained",
            )
        } else {
            located(
                retain_recovery(Some(error), vec![cancellation]),
                recovery,
                "installation cleanup needs recovery; owned plan retained",
            )
        });
    }
    Err(error)
}
#[derive(Clone, Copy)]
pub(super) enum CleanupMode {
    Committed,
    RolledBack,
}

pub(super) fn cleanup(
    targets: &[Target],
    recovery: Option<&Root>,
    created: &[(PathBuf, ObjectId)],
    mode: CleanupMode,
) -> Result<()> {
    if let Some(root) = recovery {
        root.verify()?;
    }
    for target in targets {
        cleanup_ready(target, mode)?;
    }
    for target in targets {
        if let Some(root) = recovery {
            root.verify()?;
        }
        if cleanup_ready(target, mode)? {
            fs::remove_dir_all(&target.stage)
                .context("installation stage cleanup stopped; recovery required")?;
        }
        verify_lock(target)?;
        if let Some(extra) = &target.folded_lock {
            fs::remove_file(&extra.path)
                .context("folded lock removal failed, recovery required")?;
            verify_legacy_lock(target)?;
        }
        fs::remove_file(&target.lock)
            .context("installation stage cleaned but lock removal stopped; recovery required")?;
    }
    if let Some(root) = recovery {
        root.remove_owned()?;
    }
    for (path, id) in created.iter().rev() {
        if path_object_id(path).ok() == Some(*id) {
            let _ = fs::remove_dir(path);
        }
    }
    Ok(())
}

fn cleanup_ready(target: &Target, mode: CleanupMode) -> Result<bool> {
    verify_lock(target)?;
    let expected = match mode {
        CleanupMode::Committed => {
            ensure!(
                target.prepared.is_some(),
                "installation has no prepared tree"
            );
            (&target.prepared, &target.old)
        }
        CleanupMode::RolledBack => (&target.old, &None),
    };
    ensure!(
        snapshot(&target.destination)? == *expected.0 && snapshot(&target.backup)? == *expected.1,
        "installation destination or backup unreconciled; recovery required"
    );
    directory_path(&target.stage)?;
    let stage = match fs::symlink_metadata(&target.stage) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(false);
        }
        Err(error) => return Err(error).context("stage identity unavailable; recovery required"),
    };
    ensure!(
        matches!(mode, CleanupMode::RolledBack),
        "installation stage still exists after commit; recovery required"
    );
    ensure!(
        !target.retain_stage,
        "unexplained staged contents; recovery required"
    );
    let identity = target
        .stage_identity
        .context("stage ownership unavailable; recovery required")?;
    ensure!(
        stage.is_dir() && !is_link(&target.stage)? && path_object_id(&target.stage)? == identity,
        "stage ownership changed; recovery required"
    );
    let observed =
        snapshot(&target.stage)?.context("installation stage disappeared during cleanup")?;
    let matches = target
        .prepared
        .as_ref()
        .filter(|stage| !stage.files.is_empty())
        .map_or_else(
            || target.partial.matches(&observed),
            |prepared| *prepared == observed,
        );
    ensure!(
        observed.identity == identity && matches,
        "stage contents changed; recovery required"
    );
    Ok(true)
}
