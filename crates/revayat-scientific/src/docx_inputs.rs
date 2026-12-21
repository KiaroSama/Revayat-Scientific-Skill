//! Record the revisions of the bytes used by each operation and recheck delivery.
use super::*;

#[derive(Default)]
pub(super) struct Inputs {
    revisions: BTreeMap<PathBuf, (identity::Fingerprint, u64)>,
}

impl Inputs {
    pub(super) fn capture(&mut self, path: &Path, limit: u64) -> Result<identity::Fingerprint> {
        let fingerprint = identity::file_identity(path, Some(limit))?;
        if let Some((expected, _)) = self.revisions.get(path) {
            ensure!(
                expected == &fingerprint,
                "source changed during DOCX operation"
            );
        } else {
            self.revisions
                .insert(path.to_owned(), (fingerprint.clone(), limit));
        }
        Ok(fingerprint)
    }

    pub(super) fn read(&mut self, path: &Path, limit: u64) -> Result<Vec<u8>> {
        let fingerprint = self.capture(path, limit)?;
        let file = File::open(path)?;
        ensure!(
            identity::object_id(&file)? == fingerprint.identity,
            "source changed before DOCX read"
        );
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == fingerprint.size
                && format!("{:x}", Sha256::digest(&bytes)) == fingerprint.sha256,
            "source changed during DOCX read"
        );
        self.capture(path, limit)?;
        Ok(bytes)
    }

    pub(super) fn paths(&self) -> Vec<PathBuf> {
        self.revisions.keys().cloned().collect()
    }

    fn verify(&self) -> Result<()> {
        for (path, (expected, limit)) in &self.revisions {
            ensure!(
                identity::file_identity(path, Some(*limit))
                    .context("source changed during DOCX operation")?
                    == *expected,
                "source changed during DOCX operation"
            );
        }
        Ok(())
    }

    pub(super) fn publish(
        &self,
        entries: &[(PathBuf, PathBuf)],
        max_bytes: Option<u64>,
        mut observe: impl FnMut(publication::Boundary, &Path) -> Result<()>,
    ) -> Result<()> {
        self.verify()?;
        publication::publish_observed(entries, &self.paths(), max_bytes, |boundary, path| {
            observe(boundary, path)?;
            if matches!(
                boundary,
                publication::Boundary::BeforeCommit
                    | publication::Boundary::BeforeReplace
                    | publication::Boundary::AfterCommit
                    | publication::Boundary::BeforeFinalize
            ) {
                self.verify()?;
            }
            Ok(())
        })
    }
}

pub fn write_report(report: &Value, destination: &Path, source: &Path) -> Result<()> {
    write_report_observed(report, destination, source, |_, _| Ok(()))
}

pub fn write_report_observed(
    report: &Value,
    destination: &Path,
    source: &Path,
    observe: impl FnMut(publication::Boundary, &Path) -> Result<()>,
) -> Result<()> {
    let mut inputs = Inputs::default();
    let package = read_package_bytes(&inputs.read(source, 128 * 1024 * 1024)?)?;
    ensure!(
        &inventory::inventory(package)? == report,
        "report does not match the source revision"
    );
    write_bound_report(report, destination, inputs, observe)
}

pub(super) fn inspect_and_write_report(source: &Path, destination: &Path) -> Result<()> {
    let mut inputs = Inputs::default();
    let report = inventory::inventory(read_package_bytes(
        &inputs.read(source, 128 * 1024 * 1024)?,
    )?)?;
    write_bound_report(&report, destination, inputs, |_, _| Ok(()))
}

fn write_bound_report(
    report: &Value,
    destination: &Path,
    inputs: Inputs,
    observe: impl FnMut(publication::Boundary, &Path) -> Result<()>,
) -> Result<()> {
    let destination = publication::validate_destination(destination, &inputs.paths())?;
    let directory = tempfile::Builder::new()
        .prefix(".revayat-docx-")
        .tempdir_in(destination.parent().context("output has no parent")?)?;
    let staged = directory.path().join("report.json");
    let mut bytes = serde_json::to_vec_pretty(report)?;
    bytes.push(b'\n');
    fs::write(&staged, bytes)?;
    inputs.publish(&[(staged, destination)], None, observe)
}
