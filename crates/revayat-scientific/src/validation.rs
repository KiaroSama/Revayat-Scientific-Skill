//! Repository text, metadata, links and skill layout validation in Rust.
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
pub fn validate_family_layout(root: &Path) -> Result<()> {
    let badges = regex::Regex::new(r"\[!\[([^]]+)\]\(([^)]+)\)\]\(([^)]+)\)")?;
    let centered = regex::Regex::new(r#"(?s)<div align="center">\n\n(.*?)\n\n</div>"#)?;
    let mut shared_badges = None;
    for (name, sections) in [
        (
            "README.md",
            vec![
                "Install",
                "Use",
                "Without a shell",
                "How it works",
                "What it is honest about",
                "Documentation",
                "Development",
                "Author",
                "License",
                "Donate",
            ],
        ),
        (
            "README.fa.md",
            vec![
                "نصب",
                "استفاده",
                "بدون پوسته",
                "معماری",
                "آنچه صادقانه باید گفت",
                "مستندات",
                "توسعه",
                "نویسنده",
                "مجوز",
                "حمایت مالی",
            ],
        ),
    ] {
        let source = fs::read_to_string(root.join(name))?;
        let headings: Vec<_> = source
            .lines()
            .filter_map(|l| l.strip_prefix("## "))
            .collect();
        ensure!(
            headings.len() == sections.len() + 1 && headings[1..] == sections,
            "{name}: Revayat section order changed"
        );
        ensure!(
            source.matches("<div ").count() == source.matches("</div>").count(),
            "{name}: unbalanced direction/alignment containers"
        );
        let header = source.split("## ").next().unwrap();
        let found: Vec<_> = badges.captures_iter(header).collect();
        let urls: std::collections::HashSet<_> = found.iter().map(|b| b[2].to_owned()).collect();
        ensure!(
            (12..=16).contains(&found.len())
                && urls.len() == found.len()
                && centered
                    .captures(header)
                    .is_some_and(|c| badges.captures_iter(&c[1]).count() == found.len()),
            "{name}: requires 12-16 distinct centered badges"
        );
        let donation = if name == "README.md" {
            "#donate"
        } else {
            "README.md#donate"
        };
        ensure!(
            &found[0][2] == "https://kiarosama.github.io/Revayat-Scientific-Skill/ci.svg"
                && &found[1][2] == "https://kiarosama.github.io/Revayat-Scientific-Skill/coverage.svg"
                && found[..2].iter().all(|b| &b[3] == "https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/workflows/ci.yml")
                && &found[2][1] == "Gitleaks"
                && &found[2][2] == "https://img.shields.io/github/actions/workflow/status/KiaroSama/Revayat-Scientific-Skill/gitleaks.yml?branch=main&event=push&label=Gitleaks&style=flat-square"
                && &found[2][3] == "https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/workflows/gitleaks.yml"
                && found[2..].iter().all(|b| b[2].ends_with("style=flat-square")),
            "{name}: expected live CI, measured coverage and Gitleaks badges first"
        );
        ensure!(
            found.last().is_some_and(|b| &b[1] == "Support donations"
                && &b[2]
                    == "https://img.shields.io/badge/Support-donations-d04a9a?style=flat-square"
                && &b[3] == donation),
            "{name}: missing canonical donation badge"
        );
        let badge_links: Vec<_> = found
            .iter()
            .map(|badge| {
                let destination =
                    if matches!(&badge[1], "Persian documentation" | "Support donations") {
                        String::new()
                    } else {
                        badge[3].to_owned()
                    };
                (badge[2].to_owned(), destination)
            })
            .collect();
        if let Some(previous) = &shared_badges {
            ensure!(
                *previous == badge_links,
                "{name}: shared badges differ in order, image or destination"
            );
        } else {
            shared_badges = Some(badge_links);
        }
    }
    let persian = fs::read_to_string(root.join("README.fa.md"))?;
    ensure!(
        persian.starts_with("<div dir=\"rtl\">") && persian.contains("<div dir=\"ltr\">"),
        "Persian README requires RTL prose and LTR command blocks"
    );
    let skill = fs::read_to_string(root.join("skills/revayat-scientific/SKILL.md"))?;
    let steps: Vec<_> = skill
        .lines()
        .filter_map(|l| {
            l.strip_prefix("## Step ")
                .and_then(|s| s.split_whitespace().next())
        })
        .collect();
    ensure!(
        steps == ["1", "2", "3", "4", "5", "6", "7", "8", "9"],
        "skill requires nine ordered Revayat stages"
    );
    for command in [
        "translate-paper.md",
        "revayat-scientific-resume.md",
        "revayat-scientific-qa.md",
    ] {
        ensure!(
            root.join("commands").join(command).is_file(),
            "missing workflow command {command}"
        );
    }
    Ok(())
}
fn validate_source_length(filename: &str, source: &str) -> Result<()> {
    ensure!(
        Path::new(filename)
            .extension()
            .and_then(|value| value.to_str())
            != Some("rs")
            || source.lines().count() <= 799,
        "{filename}: exceeds 799 lines"
    );
    Ok(())
}

fn validate_implementation_kind(filename: &str, bytes: &[u8]) -> Result<()> {
    let extension = Path::new(filename)
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    if extension == "py" {
        ensure!(
            crate::ci_tools::classify_source(filename, bytes)? == "python-runtime-fixture",
            "{filename}: only the reviewed fixed CPython import fixture is allowed"
        );
        return Ok(());
    }
    ensure!(
        !["pyc", "sh", "ps1", "cs", "c", "cpp", "js", "ts"].contains(&extension),
        "{filename}: implementation must be native Rust"
    );
    Ok(())
}

pub fn validate_repository(root: &Path) -> Result<()> {
    let listing = crate::distribution_paths::git_result(
        root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
    )?;
    ensure!(
        listing.success() && !listing.stdout.is_empty(),
        "no repository files to validate"
    );
    let links = regex::Regex::new(r"\]\(([^)]+)\)")?;
    let canonical_root = root.canonicalize()?;
    let mut sections = BTreeMap::new();
    for filename in listing.stdout.split(|b| *b == 0).filter(|s| !s.is_empty()) {
        let filename = std::str::from_utf8(filename)?;
        let path = root.join(filename);
        if !path.exists() {
            continue;
        }
        let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let mut fixture = Vec::new();
        if extension == "py" {
            use std::io::Read;
            ensure!(
                fs::symlink_metadata(&path)?.is_file(),
                "{filename}: runtime fixture must be a regular file"
            );
            fs::File::open(&path)?
                .take(4097)
                .read_to_end(&mut fixture)?;
        }
        validate_implementation_kind(filename, &fixture)?;
        if ![
            "rs", "toml", "lock", "md", "json", "yaml", "yml", "tex", "html", "tsv", "txt",
        ]
        .contains(&extension)
        {
            continue;
        }
        let bytes = fs::read(&path)?;
        let source = std::str::from_utf8(&bytes)
            .with_context(|| format!("{filename}: invalid UTF-8"))?
            .trim_start_matches('\u{feff}');
        validate_source_length(filename, source)?;
        if extension == "json" {
            let _: serde_json::Value = serde_json::from_str(source)
                .with_context(|| format!("{filename}: invalid JSON"))?;
        }
        if extension == "md" {
            validate_markdown_links(
                filename,
                &path,
                source,
                &links,
                &canonical_root,
                &mut sections,
            )?;
        }
    }
    validate_family_layout(root)?;
    Ok(())
}
fn markdown_lines(source: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut fenced = None;
    source.lines().enumerate().filter(move |(_, line)| {
        let content = line.trim_start_matches(' ');
        if line.len() - content.len() <= 3
            && let Some(marker) = content.chars().next().filter(|c| *c == '`' || *c == '~')
        {
            let length = content.chars().take_while(|c| *c == marker).count();
            if length >= 3 {
                match fenced {
                    Some((opened, count))
                        if opened == marker
                            && length >= count
                            && content[length..].trim().is_empty() =>
                    {
                        fenced = None;
                    }
                    None => fenced = Some((marker, length)),
                    _ => {}
                }
                return false;
            }
        }
        fenced.is_none()
    })
}

fn index_sections(source: &str, anchors: &regex::Regex) -> BTreeSet<String> {
    let mut explicit = BTreeSet::new();
    let mut headings = BTreeSet::new();
    for (_, line) in markdown_lines(source) {
        explicit.extend(
            anchors
                .captures_iter(line)
                .map(|capture| capture[1].to_owned()),
        );
        let content = line.trim_start_matches(' ');
        let level = content.bytes().take_while(|byte| *byte == b'#').count();
        if line.len() - content.len() > 3 || !(1..=6).contains(&level) {
            continue;
        }
        let Some(title) = content[level..].strip_prefix(' ') else {
            continue;
        };
        // shortcut: simple ATX headings and named anchors, use a Markdown parser for rich headings
        let slug: String = title
            .trim()
            .trim_end_matches('#')
            .trim_end()
            .chars()
            .flat_map(char::to_lowercase)
            .filter_map(|c| match c {
                ' ' => Some('-'),
                '-' | '_' => Some(c),
                _ if c.is_alphanumeric() => Some(c),
                _ => None,
            })
            .collect();
        if !slug.is_empty() && !headings.insert(slug.clone()) {
            for suffix in 1.. {
                if headings.insert(format!("{slug}-{suffix}")) {
                    break;
                }
            }
        }
    }
    headings.extend(explicit);
    headings
}

fn validate_markdown_links(
    filename: &str,
    path: &Path,
    source: &str,
    links: &regex::Regex,
    canonical_root: &Path,
    sections: &mut BTreeMap<PathBuf, BTreeSet<String>>,
) -> Result<()> {
    let anchors = regex::Regex::new(r#"<a\s+(?:id|name)=["']([^"']+)["']"#)?;
    for (index, line) in markdown_lines(source) {
        for capture in links.captures_iter(line) {
            let address = &capture[1];
            let (target, fragment) = address.split_once('#').unwrap_or((address, ""));
            if target.contains("://") || ["mailto:", "$", "<"].iter().any(|p| target.starts_with(p))
            {
                continue;
            }
            let destination = if target.is_empty() {
                path.to_owned()
            } else {
                path.parent().unwrap().join(target)
            };
            ensure!(
                destination.exists(),
                "{filename}:{}: missing local link {target}",
                index + 1
            );
            if fragment.is_empty()
                || !fragment
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
                || destination.extension().and_then(|ext| ext.to_str()) != Some("md")
            {
                continue;
            }
            let destination = destination.canonicalize()?;
            if !destination.starts_with(canonical_root) {
                continue;
            }
            if !sections.contains_key(&destination) {
                let headings = fs::read_to_string(&destination)?;
                sections.insert(
                    destination.clone(),
                    index_sections(headings.trim_start_matches('\u{feff}'), &anchors),
                );
            }
            ensure!(
                sections[&destination].contains(fragment),
                "{filename}:{}: missing local section {address}",
                index + 1
            );
        }
    }
    Ok(())
}

pub fn cli(args: &[String]) -> Result<i32> {
    ensure!(args.is_empty(), "usage: validate");
    validate_repository(&crate::distribution::repository_root()?)?;
    println!("Repository UTF-8, metadata, file lengths, local links and Revayat layout are valid.");
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_links_reject_missing_section() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let guide = scratch.path().join("guide.md");
        let details = scratch.path().join("details.md");
        let source = "# Start\n[here](#start) [second](details.md#details-1) [local](details.md#راهنمای-فارسی) [anchor](details.md#more)\n```md\n[fenced](details.md#unused)\n```\n";
        fs::write(&guide, source)?;
        fs::write(
            &details,
            "# Details\n## Details\n# راهنمای فارسی\n<a name=\"more\"></a>\n",
        )?;
        let pattern = regex::Regex::new(r"\]\(([^)]+)\)")?;
        let root = scratch.path().canonicalize()?;
        validate_markdown_links(
            "guide.md",
            &guide,
            source,
            &pattern,
            &root,
            &mut BTreeMap::new(),
        )?;
        fs::write(&details, "# Renamed\n## Renamed\n")?;
        let error = validate_markdown_links(
            "guide.md",
            &guide,
            source,
            &pattern,
            &root,
            &mut BTreeMap::new(),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("guide.md:2: missing local section details.md#details-1")
        );
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        validate_repository(root)?;
        Ok(())
    }

    #[test]
    fn rust_pins_match_toolchain_and_badges() -> Result<()> {
        let workspace = include_str!("../../../Cargo.toml");
        let version = workspace
            .lines()
            .find_map(|line| {
                line.strip_prefix("rust-version = \"")
                    .and_then(|value| value.strip_suffix('"'))
            })
            .context("workspace rust-version missing")?;
        let toolchain = include_str!("../../../rust-toolchain.toml");
        let nested =
            include_str!("../../../tests/security/windows/registry-authority/rust-toolchain.toml");
        let english = include_str!("../../../README.md");
        let persian = include_str!("../../../README.fa.md");
        let toolchain_pin = |name: &str, source: &str| {
            let declared = source
                .lines()
                .filter(|line| line.starts_with("channel ="))
                .collect::<Vec<_>>();
            ensure!(
                declared == [format!("channel = \"{version}\"")],
                "{name}: mismatched Rust channel"
            );
            Ok::<_, anyhow::Error>(())
        };
        let badge_pin =
            |name: &str, source: &str| {
                let header = source.split("## ").next().unwrap();
                ensure!(
                    header.lines().any(|line| line
                        .contains(&format!("https://img.shields.io/badge/Rust-{version}-"))),
                    "{name}: mismatched Rust badge"
                );
                Ok::<_, anyhow::Error>(())
            };
        toolchain_pin("rust-toolchain.toml", toolchain)?;
        toolchain_pin("registry-authority/rust-toolchain.toml", nested)?;
        assert!(
            nested
                .lines()
                .any(|line| line == "targets = [\"x86_64-pc-windows-msvc\"]")
        );
        let mismatched = nested.replacen(version, "0.0.0", 1);
        assert!(
            toolchain_pin("registry-authority/rust-toolchain.toml", &mismatched)
                .unwrap_err()
                .to_string()
                .starts_with("registry-authority/")
        );
        for (name, source) in [("README.md", english), ("README.fa.md", persian)] {
            badge_pin(name, source)?;
            let mismatched = source.replace(&format!("Rust-{version}-"), "Rust-0.0.0-");
            assert!(
                badge_pin(name, &mismatched)
                    .unwrap_err()
                    .to_string()
                    .starts_with(name)
            );
        }
        Ok(())
    }

    #[test]
    fn badge_checks_reject_wrong_repo_or_workflow() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        fs::create_dir_all(root.join("skills/revayat-scientific"))?;
        fs::create_dir(root.join("commands"))?;
        for name in [
            "skills/revayat-scientific/SKILL.md",
            "commands/translate-paper.md",
            "commands/revayat-scientific-resume.md",
            "commands/revayat-scientific-qa.md",
            "README.md",
            "README.fa.md",
        ] {
            fs::copy(workspace.join(name), root.join(name))?;
        }
        validate_family_layout(root)?;
        for name in ["README.md", "README.fa.md"] {
            let source = fs::read_to_string(root.join(name))?;
            let scan = source
                .lines()
                .find(|line| line.starts_with("[![Gitleaks]"))
                .unwrap();
            for changed in [
                scan.replacen("KiaroSama/Revayat-Scientific-Skill", "other/project", 1),
                scan.replace("branch=main", "branch=other"),
                scan.replace("actions/workflows/gitleaks.yml", "actions/workflows/ci.yml"),
                scan.replace("style=flat-square", "style=plastic"),
            ] {
                fs::write(root.join(name), source.replacen(scan, &changed, 1))?;
                assert!(
                    validate_family_layout(root).is_err(),
                    "{name} accepted {changed}"
                );
            }
            let fourth = source
                .lines()
                .find(|line| line.starts_with("[![License]"))
                .unwrap();
            let swapped = source
                .replacen(scan, "SCAN_FIXTURE", 1)
                .replacen(fourth, scan, 1)
                .replacen("SCAN_FIXTURE", fourth, 1);
            fs::write(root.join(name), swapped)?;
            assert!(validate_family_layout(root).is_err());
            fs::write(root.join(name), source)?;
        }
        Ok(())
    }
    #[test]
    fn rust_source_limit_accepts_799_and_refuses_800_lines() {
        let path = "tests/security/windows/python-authority/import_dispatch.py";
        let fixture = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/security/windows/python-authority/import_dispatch.py"
        ));
        assert!(super::validate_implementation_kind(path, fixture).is_ok());
        assert!(super::validate_implementation_kind("other/import_dispatch.py", fixture).is_err());
        let mut altered = fixture.to_vec();
        altered.push(b'\n');
        assert!(super::validate_implementation_kind(path, &altered).is_err());
        for extension in ["py", "pyc", "sh", "ps1", "cs", "c", "cpp", "js", "ts"] {
            assert!(
                super::validate_implementation_kind(&format!("fixture.{extension}"), b"unreviewed")
                    .is_err()
            );
        }
        for newline in ["\n", "\r\n"] {
            assert!(
                super::validate_source_length(
                    "fixture.rs",
                    &format!("fn item() {{}}{newline}").repeat(799)
                )
                .is_ok()
            );
            assert!(
                super::validate_source_length(
                    "fixture.rs",
                    &format!("fn item() {{}}{newline}").repeat(800)
                )
                .is_err()
            );
        }
        assert!(super::validate_source_length("fixture.md", &"text\n".repeat(800)).is_ok());
    }
}
