// Public delivery cases stay in the integration-suite root through include!.
include!("distribution_package_commands.rs");
include!("distribution_package_acl.rs");

#[test]
fn host_guides_describe_one_executable() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let describes_one_program = |text: &str| {
        ["one executable", "bin/revayat-scientific", "bin/revayat-scientific.exe", "resources", "fresh folder"]
            .iter()
            .all(|expected| text.contains(expected))
            && ["companion", "both executables", "native executables"]
                .iter()
                .all(|stale| !text.contains(stale))
    };
    assert!(!describes_one_program(
        "Keep one executable bin/revayat-scientific or bin/revayat-scientific.exe in a fresh folder with its resources and companion."
    ));
    for (path, command) in [
        (".hermes-plugin/INSTALL.md", "hermes plugins install"),
        (".opencode/INSTALL.md", "install --agent opencode"),
        (".pi/extensions/INSTALL.md", "pi install --local"),
    ] {
        let text = fs::read_to_string(root.join(path))?;
        assert!(text.contains(command), "{path} lost its host command");
        assert!(describes_one_program(&text), "{path} must document the signed archive layout");
    }
    Ok(())
}

#[test]
fn translation_entry_points_preserve_user_choice() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    for path in [
        "commands/translate-paper.md",
        "skills/revayat-scientific/references/translation-policy.md",
    ] {
        let text = fs::read_to_string(root.join(path))?;
        for contract in [
            "user consents",
            "user chooses solo work",
            "host cannot delegate",
            "six sequential passes",
            "Stages 3 and 6 as self-review",
            "stage incomplete",
        ] {
            assert!(text.contains(contract), "{path} lacks {contract}");
        }
    }
    let skill = root.join("skills/revayat-scientific");
    let workflow = fs::read_to_string(skill.join("references/multi-agent-workflow.md"))?;
    let entry = fs::read_to_string(skill.join("SKILL.md"))?;
    assert_eq!(workflow.matches("**Role prompt**").count(), 6);
    for number in 1..=9 {
        assert!(entry.lines().any(|line| line.starts_with(&format!("## Step {number}"))));
    }

    let ids = ["persian", "persian-writing", "avoid-ai-writing", "ux-writing"];
    let router = fs::read_to_string(skill.join("references/voice/README.md"))?;
    let payload = d::Payload::collect(&skill, None)?;
    for id in ids {
        let native = root.join("skills").join(id);
        let prefix = Path::new("references/voice/native-writing").join(id);
        let fallback = skill.join(&prefix);
        let header = fs::read_to_string(native.join("SKILL.md"))?;
        let identity = format!("name: {id}");
        assert!(header.lines().any(|line| line == identity));
        assert!(router.contains(&format!("../../../{id}/SKILL.md")));
        assert!(router.contains(&format!("native-writing/{id}/GUIDE.md")));
        assert!(!fallback.join("SKILL.md").exists(), "fallback must not be discoverable");
        assert!(native.join("LICENSE").is_file());
        assert!(native.join("UPSTREAM-SKILL.md").is_file());

        // The installer and .skill archive consume the same bounded Payload.
        // Verify every native retained file is collected under its offline alias
        // with identical bytes, and no separately discoverable duplicate.
        let mut pending = vec![native.clone()];
        let mut expected = Vec::new();
        while let Some(directory) = pending.pop() {
            for item in fs::read_dir(directory)? {
                let item = item?;
                let path = item.path();
                if item.file_type()?.is_dir() {
                    pending.push(path);
                } else {
                    assert!(item.file_type()?.is_file());
                    let rel = path.strip_prefix(&native)?;
                    let rel = if rel == Path::new("SKILL.md") {
                        Path::new("GUIDE.md")
                    } else {
                        rel
                    };
                    let target = prefix.join(rel);
                    assert_eq!(fs::read(&path)?, fs::read(skill.join(&target))?);
                    assert!(payload.files.iter().any(|row| row.relative == target));
                    expected.push(target);
                }
            }
        }
        assert_eq!(
            payload.files.iter().filter(|row| row.relative.starts_with(&prefix)).count(),
            expected.len()
        );
        for role in workflow.split("\n```text\n").skip(1) {
            let prompt = role.split("\n```").next().unwrap();
            assert!(prompt.contains(id), "missing {id} in a stage prompt");
        }
    }
    for path in ["commands/translate-paper.md", "commands/revayat-scientific-qa.md",
        "commands/revayat-scientific-resume.md"] {
        assert!(fs::read_to_string(root.join(path))?.contains("voice/README.md"));
    }
    Ok(())
}

#[test]
fn guides_reference_current_owners() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let references = regex::Regex::new(r"\]\(([^)]+\.rs)\)")?;
    for (path, names, retired) in [
        (
            "docs/architecture.md",
            &["docx.rs", "docx_create.rs", "pdf_navigation.rs", "publication.rs"][..],
            &["`docx_package`", "`docx_features`", "`pdf_outlines`"][..],
        ),
        (
            "tests/fixtures/pdf-operations.md",
            &["pdf_operations.rs", "common/pdf.rs"][..],
            &["test_pdf_operations.py"][..],
        ),
        (
            "tests/fixtures/docx-fixtures.md",
            &["docx_native.rs", "docx_native/docx.rs"][..],
            &["test_docx.py"][..],
        ),
    ] {
        let guide = root.join(path);
        let text = fs::read_to_string(&guide)?;
        let links: Vec<_> = references.captures_iter(&text).map(|m| m.get(1).unwrap().as_str()).collect();
        for name in names {
            assert!(links.iter().any(|link| link.ends_with(name)), "{path} lacks {name}");
        }
        for link in links {
            assert!(guide.parent().unwrap().join(link).is_file(), "{path} contains broken link {link}");
        }
        assert!(retired.iter().all(|name| !text.contains(name)), "{path} names a retired owner");
    }
    Ok(())
}

#[test]
fn readmes_distinguish_steps_and_stages() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let skill = root.join("skills/revayat-scientific");
    let steps = fs::read_to_string(skill.join("SKILL.md"))?;
    let stages = fs::read_to_string(skill.join("references/multi-agent-workflow.md"))?;
    assert_eq!(steps.lines().filter(|line| line.starts_with("## Step ")).count(), 9);
    assert_eq!(stages.lines().filter(|line| line.starts_with("## Stage ")).count(), 6);
    for (path, expected) in [
        ("README.md", [
            "nine operating steps", "steps 1–4 prepare", "Step 5 covers workflow stages 1–2",
            "Steps 6–9 cover stages 3–6", "consent before delegating", "self-review",
            "Report unavailable checks accurately",
        ]),
        ("README.fa.md", [
            "نه گام اجرایی", "گام‌های ۱ تا ۴ برای آماده‌سازی", "گام ۵ مرحله‌های ۱ تا ۲",
            "گام‌های ۶ تا ۹ به مرحله‌های ۳ تا ۶", "رضایت کاربر", "بازخوانی خود مترجم",
            "بررسی انجام‌نشده را موفق اعلام نکنید",
        ]),
    ] {
        let guide = fs::read_to_string(root.join(path))?;
        for text in expected {
            assert!(guide.contains(text), "{path} lacks {text}");
        }
    }
    Ok(())
}

#[test]
fn development_examples_separate_hosted_gates() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let local_checks = |text: &str| {
        ["cargo fmt", "cargo clippy", "--test distribution_package -- host_guides_describe_one_executable"]
            .iter().all(|command| text.contains(command))
            && ["cargo build", "cargo bench", "revayat-test-runner", "llvm-cov", "cargo test --locked --workspace"]
                .iter().all(|command| !text.contains(command))
    };
    assert!(!local_checks("cargo fmt\ncargo clippy\ncargo test --locked --workspace"));
    for (file, local, hosted) in [
        ("docs/development.md", "## Local checks", "## Hosted checks"),
        ("README.md", "### Local maintainer checks", "### Hosted verification"),
        ("README.fa.md", "### بررسی‌های محلی نگه‌دارندگان", "### بررسی در محیط میزبانی‌شده"),
    ] {
        let text = fs::read_to_string(root.join(file))?;
        let (_, checks) = text.split_once(local).unwrap();
        let (local, hosted) = checks.split_once(hosted).unwrap();
        assert!(local_checks(local), "{file} mixes local and hosted commands");
        assert!(hosted.contains("SHA") && hosted.contains("cargo build --locked --release"));
        if file == "README.fa.md" {
            assert!(local.contains("<div dir=\"ltr\">") && hosted.contains("<div dir=\"ltr\">"));
        }
    }
    revayat_scientific::validation::validate_family_layout(root)
}

#[test]
fn engine_guidance_matches_isolated_routes() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap()
        .join("skills/revayat-scientific");
    for path in ["SKILL.md", "references/pdf-output.md"] {
        let guide = fs::read_to_string(root.join(path))?;
        for engine in ["`tex`", "`chromium`", "`weasyprint`"] {
            assert!(guide.contains(engine), "{path} omits {engine}");
        }
        assert!(guide.lines().any(|line| line.contains("isolated") && line.contains("`weasyprint`")), "{path} omits WeasyPrint isolation");
        assert!(guide.contains("prefers Chromium") && guide.contains("--engine weasyprint"));
        if path == "SKILL.md" {
            assert_eq!(guide.lines().filter(|line| line.starts_with("## Step ")).count(), 9);
            assert!(guide.lines().count() < 500);
        }
    }
    Ok(())
}

#[test]
fn extracted_install_uses_sibling_resources() -> Result<()> {
    let f = Fixture::new();
    let bundle = f.root.join("unpacked").join(NAME);
    let destination = f.root.join("project").join(NAME);
    let bundle_bin = bundle.join("bin");
    fs::create_dir_all(bundle.join("references"))?;
    fs::create_dir_all(&bundle_bin)?;
    let edition = format!("{HEADER}bundled edition");
    fs::write(bundle.join("SKILL.md"), &edition)?;
    fs::write(bundle.join("references/edition.md"), "bundled resources")?;
    let name = if cfg!(windows) { "revayat-scientific.exe" } else { "revayat-scientific" };
    let executable = bundle_bin.join(name);
    let development = Path::new(env!("CARGO_BIN_EXE_revayat-scientific"));
    fs::copy(development, &executable)?;
    for (program, override_repo, expected) in [
        (executable.as_path(), None, edition.into_bytes()),
        (executable.as_path(), Some(f.repo.as_path()), fs::read(f.source.join("SKILL.md"))?),
        (development, None, fs::read(f.source.join("SKILL.md"))?),
    ] {
        let output = delivery_command(program, &f.repo, &["install", "--force", "--dest", destination.to_str().unwrap()], override_repo)?;
        assert!(output.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(fs::read(destination.join("SKILL.md"))?, expected);
    }
    fs::remove_file(bundle.join("SKILL.md"))?;
    let refused_target = f.root.join("other-project").join(NAME);
    let refused = delivery_command(&executable, &f.repo, &["install", "--dest", refused_target.to_str().unwrap()], None)?;
    assert!(!refused.success());
    assert!(!refused_target.exists());
    Ok(())
}
#[cfg(windows)]
#[test]
fn development_quota_worker_remains_fixed_purpose() -> Result<()> {
    let f = Fixture::new();
    let worker = Path::new(env!("CARGO_BIN_EXE_revayat-quota-worker"));
    let refused = delivery_command(worker, &f.root, &["--arbitrary-program"], None)?;
    assert!(!refused.success());
    assert!(refused.stdout.is_empty());
    let expected: &[u8] = if cfg!(target_arch = "x86_64") { b"WINDOWS_QUOTA_FAILURE phase=native kind=control_or_cleanup\n" } else { b"Native quota controls require Windows x64.\n" };
    assert_eq!(refused.stderr, expected);
    Ok(())
}
#[test]
fn test_metadata_and_references() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    revayat_scientific::validation::validate_family_layout(root)?;
    let skill = root.join("skills/revayat-scientific");
    let text = fs::read_to_string(skill.join("SKILL.md"))?;
    assert!(text.contains("name: revayat-scientific\n"));
    assert!(text.lines().count() < 500);
    let links = regex::Regex::new(r"\]\(((?:references|assets|bin)/[^)]+)\)")?;
    for link in links.captures_iter(&text) {
        assert!(skill.join(link[1].split('#').next().unwrap()).is_file());
    }
    let workflow = fs::read_to_string(skill.join("references/multi-agent-workflow.md"))?;
    let stages: Vec<_> = workflow.lines().filter(|line| line.starts_with("## Stage ")).collect();
    assert_eq!(stages, [
        "## Stage 1: Initial translation",
        "## Stage 2: Layout and typesetting",
        "## Stage 3: Review",
        "## Stage 4: Apply translation",
        "## Stage 5: Re-check the file and fix issues",
        "## Stage 6: Final review and delivery",
    ]);
    assert_eq!(workflow.matches("\n```text\n").count(), stages.len());
    assert_eq!(workflow.matches("Exit gate:").count(), stages.len());
    assert_eq!(workflow.matches("**Role prompt**").count(), stages.len());
    assert!(workflow.contains("Vazirmatn") && workflow.contains("self-review"));
    assert!(workflow.contains("Revayat Novel") && !workflow.contains("revayat-novel batch"));
    let root_plugin: serde_json::Value = serde_json::from_slice(&fs::read(root.join("plugin.json"))?)?;
    for name in [
        "plugin.json",
        ".antigravity-plugin/plugin.json",
        ".codex-plugin/plugin.json",
        ".claude-plugin/plugin.json",
        ".cursor-plugin/plugin.json",
    ] {
        let value: serde_json::Value = serde_json::from_slice(&fs::read(root.join(name))?)?;
        assert_eq!(value["name"], "revayat-scientific", "{name}");
        assert_eq!(value["version"], env!("CARGO_PKG_VERSION"), "{name}");
        assert_eq!(value["description"], root_plugin["description"], "{name}");
        assert_eq!(value["license"], "GPL-3.0-or-later", "{name}");
        assert!(
            value["keywords"].as_array().unwrap().iter().any(|v| v == "rust"),
            "{name}"
        );
        if let Some(skills_path) = value.get("skills").and_then(serde_json::Value::as_str) {
            assert!(root.join(skills_path).is_dir(), "{name}");
        }
    }
    assert_eq!(root_plugin["$schema"], "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json");
    let root_allowed = [
        "$schema", "name", "version", "description", "author",
        "homepage", "repository", "license", "keywords", "extensions",
    ];
    for key in root_plugin.as_object().unwrap().keys() {
        assert!(root_allowed.contains(&key.as_str()), "plugin.json unexpected key: {key}");
    }
    let agy_plugin: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(".antigravity-plugin/plugin.json"))?)?;
    assert_eq!(agy_plugin["$schema"], "https://antigravity.google/schemas/v1/plugin.json");
    assert_eq!(agy_plugin["displayName"], "Revayat Scientific");
    let prompts = agy_plugin["suggestedPrompts"].as_array().unwrap();
    assert!((1..=3).contains(&prompts.len()));
    assert!(prompts.iter().all(|p| !p.as_str().unwrap_or("").trim().is_empty()));
    let agy_allowed = [
        "$schema", "name", "displayName", "display_name", "description", "version",
        "disabled", "logo", "suggestedPrompts", "suggested_prompts", "skills",
        "author", "homepage", "repository", "license", "keywords", "extensions",
    ];
    for key in agy_plugin.as_object().unwrap().keys() {
        assert!(agy_allowed.contains(&key.as_str()), ".antigravity-plugin/plugin.json unexpected key: {key}");
    }
    if let Some(logo) = agy_plugin.get("logo").and_then(serde_json::Value::as_str) {
        assert!(root.join(logo).is_file(), "missing Antigravity logo: {logo}");
    }
    let claude_mkt: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(".claude-plugin/marketplace.json"))?)?;
    assert_eq!(claude_mkt["name"], "revayat-scientific-skill");
    assert_eq!(claude_mkt["plugins"][0]["name"], "revayat-scientific");
    assert_eq!(claude_mkt["plugins"][0]["source"], "./");
    assert_eq!(claude_mkt["plugins"][0]["version"], env!("CARGO_PKG_VERSION"));
    let codex_mkt: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(".agents/plugins/marketplace.json"))?)?;
    assert_eq!(codex_mkt["name"], "revayat-scientific-skill");
    assert_eq!(codex_mkt["plugins"][0]["name"], "revayat-scientific");
    assert_eq!(codex_mkt["plugins"][0]["source"]["source"], "url");
    assert_eq!(
        codex_mkt["plugins"][0]["source"]["url"],
        "https://github.com/KiaroSama/Revayat-Scientific-Skill.git"
    );
    let cursor_mkt: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(".cursor-plugin/marketplace.json"))?)?;
    assert_eq!(cursor_mkt["name"], "revayat-scientific-skill");
    assert_eq!(cursor_mkt["plugins"][0]["name"], "revayat-scientific");
    assert_eq!(cursor_mkt["plugins"][0]["source"], "./");
    for name in [
        ".copilot-plugin/plugin.json",
        ".devin-plugin/plugin.json",
        ".kimi-plugin/plugin.json",
        ".muse-plugin/plugin.json",
        "gemini-extension.json",
        "package.json",
        ".agents/plugins/marketplace.json",
        ".claude-plugin/marketplace.json",
        ".cursor-plugin/marketplace.json",
        ".github/plugin/marketplace.json",
        ".muse-plugin/marketplace.json",
    ] {
        let data: serde_json::Value = serde_json::from_slice(&fs::read(root.join(name))?)?;
        let plugin = data.get("plugins").map_or(&data, |plugins| &plugins[0]);
        for field in ["name", "version", "description"] {
            assert_eq!(plugin[field], root_plugin[field], "{name}: {field}");
        }
    }
    let hermes: serde_json::Value =
        serde_saphyr::from_str(&fs::read_to_string(root.join(".hermes-plugin/plugin.yaml"))?)?;
    for field in ["name", "version", "description", "homepage", "repository"] {
        assert_eq!(hermes[field], root_plugin[field], "Hermes: {field}");
    }
    let muse: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(".muse-plugin/plugin.json"))?)?;
    let skills = muse["capabilities"]["skills"].as_array().unwrap();
    let ids = ["revayat-scientific", "persian", "persian-writing", "avoid-ai-writing", "ux-writing"];
    assert_eq!(skills.len(), ids.len());
    for id in ids {
        let path = format!("skills/{id}/SKILL.md");
        assert_eq!(skills.iter().filter(|entry| entry["id"] == id && entry["path"] == path).count(), 1);
        assert!(root.join(path).is_file());
    }
    for path in [
        ".antigravity-plugin/plugin.json", ".devin-plugin/plugin.json", ".claude-plugin/plugin.json",
        ".cursor-plugin/plugin.json", ".copilot-plugin/plugin.json", ".kimi-plugin/plugin.json",
    ] {
        let data: serde_json::Value = serde_json::from_slice(&fs::read(root.join(path))?)?;
        let explicit = data["skills"].as_array().unwrap();
        assert_eq!(explicit.len(), ids.len());
        for id in ids {
            let expected = format!("./skills/{id}");
            assert!(explicit.iter().any(|entry| entry.as_str() == Some(expected.as_str())));
        }
    }
    let package: serde_json::Value = serde_json::from_slice(&fs::read(root.join("package.json"))?)?;
    assert_eq!(package["pi"]["skills"][0], "./skills");
    for path in [".hermes-plugin/INSTALL.md", ".opencode/INSTALL.md", ".pi/extensions/INSTALL.md"] {
        assert!(root.join(path).is_file(), "{path}");
    }
    Ok(())
}
#[test]
fn test_install_launchers_replacement_and_logs() -> Result<()> {
    let f = Fixture::new();
    let project = f.root.join("project فارسی");
    fs::create_dir(&project)?;
    let hosts = [".claude", ".agents", ".cursor", ".kiro", ".cline", ".hermes", ".opencode"];
    for host in hosts {
        fs::create_dir(project.join(host))?;
    }
    let binary = Path::new(env!("CARGO_BIN_EXE_revayat-scientific"));
    let output = delivery_command(binary, &project,
        &["install", "--scope", "project", "--path", project.to_str().unwrap()], Some(&f.repo))?;
    assert!(output.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(String::from_utf8_lossy(&output.stdout).matches("Installed revayat-scientific:").count(), 7);
    let payload = d::Payload::collect(&f.source, Some(Path::new(env!("CARGO_BIN_EXE_revayat-scientific"))))?;
    for host in hosts {
        let destination = project.join(host).join("skills").join(NAME);
        assert!(destination.is_dir());
        for row in &payload.files {
            assert_eq!(fs::read(destination.join(&row.relative))?, fs::read(&row.source)?);
        }
    }
    let target = project.join(".agents/skills").join(NAME);
    #[cfg(windows)]
    assert_directory_inherits_access(&target)?;
    fs::write(target.join("local-note.txt"), b"preserve on replacement")?;
    let refused = delivery_command(binary, &project,
        &["install", "--agent", "codex", "--scope", "project", "--path", project.to_str().unwrap()], Some(&f.repo))?;
    assert!(!refused.success());
    assert_eq!(fs::read(target.join("local-note.txt"))?, b"preserve on replacement");
    let updated = delivery_command(binary, &project,
        &["install", "--agent", "codex", "--scope", "project", "--path", project.to_str().unwrap(), "--force"], Some(&f.repo))?;
    assert!(updated.success());
    let backups = fs::read_dir(project.join(".agents/skill-backups"))?
        .collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(backups.len(), 1);
    assert_eq!(fs::read(backups[0].path().join("local-note.txt"))?, b"preserve on replacement");
    let target = f.root.join("installed");
    let output = delivery_command(binary, &f.root,
        &["install", "--dest", target.to_str().unwrap()], Some(&f.repo))?;
    assert!(output.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let executable = target.join("bin").join(if cfg!(windows) { "revayat-scientific.exe" } else { "revayat-scientific" });
    let output = delivery_command(&executable, &f.root, &["--version"], None)?;
    assert!(output.success());
    assert_eq!(std::str::from_utf8(&output.stdout)?.trim(), concat!("revayat-scientific ", env!("CARGO_PKG_VERSION")));
    assert!(target.join("LICENSE").is_file());
    assert_single_executable(&executable, &f.root)?;
    let legacy = Path::new("bin").join(if cfg!(windows) {
        "revayat-quota-worker.exe"
    } else {
        "revayat-process-owner"
    });
    fs::write(target.join(&legacy), b"previous installed companion")?;
    fs::write(target.join("local-note.txt"), b"preserve on replacement")?;
    let refused = delivery_command(binary, &f.root,
        &["install", "--dest", target.to_str().unwrap()], Some(&f.repo))?;
    assert!(!refused.success());
    assert_eq!(fs::read(target.join("local-note.txt"))?, b"preserve on replacement");
    let updated = delivery_command(binary, &f.root,
        &["install", "--dest", target.to_str().unwrap(), "--force"], Some(&f.repo))?;
    assert!(updated.success());
    let backups = fs::read_dir(f.root.join("skill-backups"))?.collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(backups.len(), 1);
    assert_eq!(fs::read(backups[0].path().join("local-note.txt"))?, b"preserve on replacement");
    assert_eq!(
        fs::read(backups[0].path().join(&legacy))?,
        b"previous installed companion"
    );
    assert_single_executable(&executable, &f.root)?;
    assert!(!target.join(&legacy).exists());
    for _ in 0..2 {
        let help = delivery_command(&executable, &f.root, &["build", "--help"], None)?;
        assert!(help.success());
        assert!(String::from_utf8_lossy(&help.stdout).contains("--output-dir"));
    }
    // The native CLI records operations in the caller's working directory.
    let logs = f.root.join("logs");
    let entries = fs::read_dir(&logs)?.collect::<std::io::Result<Vec<_>>>()?;
    let mut help_logs = 0;
    for entry in entries {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        assert!(name.contains("_UTC") && name.ends_with(".log"));
        let text = fs::read_to_string(entry.path())?;
        assert!(!text.contains("preserve on replacement"));
        if text.contains("command=build") { help_logs += 1; }
    }
    assert_eq!(help_logs, 2);
    let missing = delivery_command(&executable, &f.root, &["lint", "absent.tex"], None)?;
    assert!(!missing.success());
    assert_document_commands(&executable, &f.root)?;
    Ok(())
}
fn payload_exclusion_fixture() -> Result<(Fixture, [&'static str; 14])> {
    let f = Fixture::new();
    let excluded = [
        "references/lower/secrets.md",
        "references/upper/Secrets.MD",
        "references/lower/logs/private.txt",
        "references/upper/LOGS/private.txt",
        "references/lower/fonts/private.ttf",
        "references/upper/FONTS/private.ttf",
        "references/lower/AGENTS.md",
        "references/upper/agents.MD",
        "assets/lower/worker.py",
        "assets/upper/worker.PY",
        "assets/lower/worker.ps1",
        "assets/upper/worker.PS1",
        "assets/lower/worker.log",
        "assets/upper/worker.LOG",
    ];
    for relative in excluded {
        let path = f.source.join(relative);
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, b"excluded local payload")?;
    }
    fs::write(f.source.join("references/KEPT.MD"), b"eligible reference")?;
    let collected = d::Payload::collect(&f.source, None)?;
    for relative in excluded {
        assert!(
            !collected
                .files
                .iter()
                .any(|row| row.relative == Path::new(relative)),
            "excluded local payload was collected: {relative}"
        );
    }
    for relative in [
        "SKILL.md",
        "LICENSE",
        "NOTICE.md",
        "references/KEPT.MD",
        "references/contract.md",
    ] {
        assert!(
            collected
                .files
                .iter()
                .any(|row| row.relative == Path::new(relative)),
            "eligible payload was omitted: {relative}"
        );
    }
    Ok((f, excluded))
}
#[test]
fn payload_collection_excludes_case_variants_before_publication() -> Result<()> {
    payload_exclusion_fixture()?;
    Ok(())
}
#[test]
fn test_archive_is_self_contained() -> Result<()> {
    let (f, excluded) = payload_exclusion_fixture()?;
    let binary = f.root.join("native-binary");
    let target = f.repo.join("bundle.skill");
    #[cfg(any(unix, windows))]
    {
        let error = d::package(&f.source, &f.repo, &target, Some(&binary)).unwrap_err();
        assert!(error.to_string().contains("distribution executable must be a real file"));
        assert!(!target.exists());
        fs::write(&target, b"approved previous archive")?;
        assert!(d::package(&f.source, &f.repo, &target, Some(&binary)).is_err());
        assert_eq!(fs::read(&target)?, b"approved previous archive");
        fs::remove_file(&target)?;
        let outside = f.root.join("unrelated-directory");
        fs::create_dir(&outside)?;
        fs::write(outside.join("kept"), b"unrelated bytes")?;
        link(&outside.join("kept"), &binary);
        assert!(d::package(&f.source, &f.repo, &target, Some(&binary)).is_err());
        assert_eq!(fs::read(outside.join("kept"))?, b"unrelated bytes");
        assert!(!target.exists());
        fs::remove_file(&binary)?;
        fs::create_dir(&binary)?;
        assert!(d::package(&f.source, &f.repo, &target, Some(&binary)).is_err());
        assert!(!target.exists());
        fs::remove_dir(&binary)?;
    }
    fs::write(&binary, b"synthetic executable payload")?;
    d::package(&f.source, &f.repo, &target, Some(&binary))?;
    let mut archive = zip::ZipArchive::new(fs::File::open(target)?)?;
    for relative in excluded {
        assert!(
            archive.by_name(&format!("{NAME}/{relative}")).is_err(),
            "excluded payload was published: {relative}"
        );
    }
    let mut kept = Vec::new();
    archive
        .by_name(&format!("{NAME}/references/KEPT.MD"))?
        .read_to_end(&mut kept)?;
    assert_eq!(kept, b"eligible reference");
    for name in ["SKILL.md", "LICENSE", "NOTICE.md", "references/contract.md"] {
        assert_eq!(archive.by_name(&format!("{NAME}/{name}"))?.unix_mode().unwrap() & 0o777, 0o644);
    }
    let name = format!("{NAME}/bin/{}", if cfg!(windows) { "revayat-scientific.exe" } else { "revayat-scientific" });
    let mut file = archive.by_name(&name)?;
    assert_eq!(file.unix_mode().unwrap() & 0o777, 0o755);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    assert_eq!(bytes, b"synthetic executable payload");
    drop(file);
    let prefix = format!("{NAME}/bin/");
    let names = archive.file_names().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(names.iter().filter(|path| path.starts_with(&prefix)).count(), 1);
    let actual = f.repo.join("actual.skill");
    let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent().unwrap().parent().unwrap().canonicalize()?;
    let source = repository.join("skills").join(NAME);
    d::package(&source, &repository, &actual, Some(Path::new(env!("CARGO_BIN_EXE_revayat-scientific"))))?;
    let extracted = f.root.join("extracted");
    fs::create_dir(&extracted)?;
    let mut actual = zip::ZipArchive::new(fs::File::open(actual)?)?;
    for relative in [
        "SKILL.md", "LICENSE", "NOTICE.md", "assets/Dockerfile.tex",
        "references/terminology.md", "references/docx.md", "references/pdf-processing.md",
        "references/evidence-and-terminology.md", "references/multi-agent-workflow.md",
    ] {
        let mut bytes = Vec::new();
        actual.by_name(&format!("{NAME}/{relative}"))?.read_to_end(&mut bytes)?;
        assert_eq!(bytes, fs::read(source.join(relative))?);
    }
    for index in 0..actual.len() {
        let mut member = actual.by_index(index)?;
        let name = member.name()?.into_owned();
        assert!(!name.contains("/logs/") && !name.contains("/tests/") && !name.contains("__pycache__"));
        let relative = Path::new(&name);
        assert!(!relative.is_absolute());
        assert!(relative.components().all(|part| matches!(part, std::path::Component::Normal(_))));
        let path = extracted.join(relative);
        fs::create_dir_all(path.parent().unwrap())?;
        let mut output = fs::File::create(&path)?;
        std::io::copy(&mut member, &mut output)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(member.unix_mode().unwrap() & 0o777))?;
        }
    }
    let executable = extracted.join(NAME).join("bin").join(if cfg!(windows) { "revayat-scientific.exe" } else { "revayat-scientific" });
    assert_single_executable(&executable, &f.root)?;
    let fixtures = repository.join("tests/fixtures");
    let document = fixtures.join("journal.tex");
    let terms = fixtures.join("terms-empty.tsv");
    let manifest = fixtures.join("manifest-empty.txt");
    let lint = delivery_command(&executable, &f.root, &[
        "lint", document.to_str().unwrap(), "--level", "journal",
        "--terms", terms.to_str().unwrap(), "--manifest", manifest.to_str().unwrap(), "--strict",
    ], None)?;
    assert!(lint.success(), "{}{}", String::from_utf8_lossy(&lint.stderr), String::from_utf8_lossy(&lint.stdout));
    let missing = delivery_command(&executable, &f.root, &["lint", "absent.tex"], None)?;
    assert!(!missing.success());
    assert_document_commands(&executable, &f.root)?;
    Ok(())
}
#[test]
fn archive_corruption_is_rejected_before_previous_delivery_changes() {
    let f = Fixture::new();
    let target = f.repo.join("approved.skill");
    fs::write(&target, "approved").unwrap();
    let mut damaged = false;
    assert!(package_observed(&f.source, &f.repo, &target, None, |at, path| {
        if at == B::Staged {
            let mut file = fs::OpenOptions::new().write(true).open(path)?;
            file.write_all(b"damaged archive")?;
            damaged = true;
        }
        Ok(())
    }).is_err());
    assert!(damaged, "the actual archive corruption boundary must execute");
    assert_eq!(fs::read(&target).unwrap(), b"approved");
    let mut changed = false;
    let inconsistent = package_observed(&f.source, &f.repo, &target, None, |at, path| {
        if at == B::Staged {
            use std::io::{Seek, SeekFrom};
            let mut archive = zip::ZipArchive::new(fs::File::open(path)?)?;
            let offset = archive.by_name(&format!("{NAME}/SKILL.md"))?.header_start();
            drop(archive);
            let mut file = fs::OpenOptions::new().write(true).open(path)?;
            file.seek(SeekFrom::Start(offset + 30 + NAME.len() as u64 + 1))?;
            file.write_all(b"X")?;
            changed = true;
        }
        Ok(())
    });
    assert!(changed, "the actual archive header mutation must execute");
    assert!(
        inconsistent.is_err(),
        "a mismatched local archive filename was published"
    );
    assert_eq!(fs::read(&target).unwrap(), b"approved");
}
