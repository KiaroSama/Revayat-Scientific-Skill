#[test]
fn package_recovery_retains_unmoved_stage() -> Result<()> {
    let f = Fixture::new();
    let target = f.repo.join("edition.skill");
    fs::write(&target, "previous edition")?;
    let mut staged = None;
    let failed = package_observed(&f.source, &f.repo, &target, None, |at, path| {
        match at {
            B::Staged => staged = Some((path.to_owned(), fs::read(path)?)),
            B::Publication(revayat_scientific::publication::Boundary::BeforeReplace) => {
                fs::write(path, "separate edit")?;
            }
            _ => {}
        }
        Ok(())
    });
    assert!(failed.is_err());
    assert_eq!(fs::read(&target)?, b"separate edit");
    let (stage, expected) = staged.unwrap();
    let recovery = fs::read_dir(&f.repo)?
        .map(|entry| entry.unwrap().path().join("recovery.json"))
        .find(|path| path.is_file())
        .expect("retained recovery record");
    let record: serde_json::Value = serde_json::from_slice(&fs::read(recovery)?)?;
    assert_eq!(Path::new(record["stage"].as_str().unwrap()), stage);
    assert_eq!(
        fs::read(record["backup"].as_str().unwrap()).expect("retained previous archive"),
        b"previous edition"
    );
    assert_eq!(fs::read(stage).expect("retained staged archive"), expected);

    for refused in [false, true] {
        let fixture = Fixture::new();
        let output = fixture.repo.join("edition.skill");
        let result = package_observed(&fixture.source, &fixture.repo, &output, None, |at, _| {
            if refused && at == B::BeforePublish {
                bail!("ordinary preflight refusal");
            }
            Ok(())
        });
        assert_eq!(result.is_err(), refused);
        assert_eq!(output.is_file(), !refused);
        assert!(fs::read_dir(&fixture.repo)?.all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".revayat-package-")
        }));
    }
    Ok(())
}
