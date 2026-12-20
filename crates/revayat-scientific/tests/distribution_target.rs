//! Cross-packaging selects the single executable name for the requested target.
use revayat_scientific::distribution::{Payload, package_for_target};
use std::{fs, path::Path};

#[test]
fn cross_target_archives_contain_only_the_target_executable() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let source = root.join("source");
    fs::create_dir(&source).unwrap();
    fs::write(
        source.join("SKILL.md"),
        "---\nname: revayat-scientific\ndescription: Fixture\n---\n",
    )
    .unwrap();
    let source_bin = source.join("bin");
    fs::create_dir(&source_bin).unwrap();
    let current = if cfg!(windows) {
        "revayat-scientific.exe"
    } else {
        "revayat-scientific"
    };
    fs::write(source_bin.join(current), b"previous executable").unwrap();
    fs::write(
        source_bin.join("revayat-process-owner"),
        b"legacy Linux owner",
    )
    .unwrap();
    fs::write(
        source_bin.join("revayat-quota-worker.exe"),
        b"legacy Windows tool",
    )
    .unwrap();
    let from_source = Payload::collect(&source, None).unwrap();
    assert_eq!(from_source.files.len(), 2);
    assert!(
        from_source
            .files
            .iter()
            .any(|file| file.relative == Path::new("bin").join(current))
    );
    for (target, main, companion) in [
        (
            "x86_64-pc-windows-msvc",
            "revayat-scientific.exe",
            "revayat-quota-worker.exe",
        ),
        (
            "aarch64-unknown-linux-gnu",
            "revayat-scientific",
            "revayat-process-owner",
        ),
        (
            "x86_64-unknown-linux-gnu",
            "revayat-scientific",
            "revayat-process-owner",
        ),
    ] {
        let binaries = root.join(target);
        fs::create_dir(&binaries).unwrap();
        let binary = binaries.join(main);
        assert!(Payload::collect_for_target(&source, &binary, target).is_err());
        fs::write(&binary, b"target-main").unwrap();
        let single = Payload::collect_for_target(&source, &binary, target).unwrap();
        assert_eq!(single.files.len(), 2);
        fs::write(binaries.join(companion), b"target-companion").unwrap();
        let payload = Payload::collect_for_target(&source, &binary, target).unwrap();
        let actual = payload
            .files
            .iter()
            .filter(|file| file.relative.starts_with("bin"))
            .map(|file| file.relative.clone())
            .collect::<Vec<_>>();
        assert_eq!(actual, [Path::new("bin").join(main)]);
        let output = root.join(format!("{target}.zip"));
        package_for_target(&source, &root, &output, &binary, target).unwrap();
        let mut zip = zip::ZipArchive::new(fs::File::open(output).unwrap()).unwrap();
        {
            use std::io::Read as _;
            let mut entry = zip
                .by_name(&format!("revayat-scientific/bin/{main}"))
                .unwrap();
            assert_eq!(entry.unix_mode().unwrap() & 0o777, 0o755);
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, b"target-main");
        }
        assert!(
            zip.by_name(&format!("revayat-scientific/bin/{companion}"))
                .is_err()
        );
    }
}
