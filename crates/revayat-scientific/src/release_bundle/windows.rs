//! Authenticode runs only on the hosted Windows release worker.
use super::{REQUIRED_TARGETS, brand, environment};
use crate::runtime::{self, CommandOutput, CommandSpec};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

const SIGNER: &str = "4A257BB38928779E9DE55A805DF49A610B3FD7F9";
const PUBLIC: &[u8] = include_bytes!("../../../../signing/revayat-scientific.cer");

fn invoke(tool: &Path, args: &[&str]) -> Result<CommandOutput> {
    let mut cmd = CommandSpec::new(tool).args(args.iter().copied());
    cmd.env_remove
        .extend(["REVAYAT_WINDOWS_PFX", "GH_TOKEN", "RELEASE_GPG_PRIVATE_KEY"].map(Into::into));
    cmd.timeout = Duration::from_secs(120);
    cmd.max_output = 128 * 1024;
    runtime::run(&cmd)
}

fn tool_path() -> Result<PathBuf> {
    let sdk = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut choices = Vec::new();
    for entry in fs::read_dir(sdk)? {
        let entry = entry?;
        let version = entry.file_name();
        let text = version.to_string_lossy();
        if text.starts_with("10.") && text.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
            let path = entry.path().join(r"x64\signtool.exe");
            if path.is_file() {
                choices.push(path);
            }
        }
    }
    choices
        .into_iter()
        .max()
        .context("Windows SDK SignTool missing")
}

fn checked(tool: &Path, args: &[&str], label: &str) -> Result<()> {
    let output = invoke(tool, args)?;
    ensure!(output.success(), "{label} failed (exit {})", output.code);
    Ok(())
}

fn sign_payload(tool: &Path, key: &Path, binary: &Path, scratch: &Path) -> Result<()> {
    brand::verify(binary, true)?;
    let file = binary.to_str().context("non-UTF8 binary path")?;
    let pfx = key.to_str().context("non-UTF8 temporary path")?;
    checked(
        tool,
        &[
            "sign",
            "/fd",
            "SHA256",
            "/f",
            pfx,
            "/sha1",
            SIGNER,
            "/tr",
            "http://timestamp.digicert.com",
            "/td",
            "SHA256",
            file,
        ],
        "Authenticode signature",
    )?;
    checked(
        tool,
        &["verify", "/pa", "/tw", file],
        "timestamped signature verification",
    )?;
    let altered = scratch.join("tampered.exe");
    let mut bytes = fs::read(binary)?;
    // Change one byte in the signed image, leaving the PE headers and certificate intact.
    let start = bytes
        .windows(8)
        .position(|part| part == b"\x89PNG\r\n\x1a\n")
        .context("no PNG resource for signature negative control")?;
    bytes[start] ^= 1;
    fs::write(&altered, bytes)?;
    let result = invoke(
        tool,
        &[
            "verify",
            "/pa",
            altered.to_str().context("non-UTF8 scratch path")?,
        ],
    )?;
    ensure!(
        result.code == 1,
        "tampered image did not fail signature verification"
    );
    Ok(())
}

pub(super) fn sign() -> Result<()> {
    let target = environment("RELEASE_TARGET")?;
    ensure!(
        environment("GITHUB_ACTIONS")? == "true"
            && environment("REVAYAT_RUNNER")? == "github-hosted"
            && environment("GITHUB_REPOSITORY")? == "KiaroSama/Revayat-Scientific-Skill"
            && environment("GITHUB_REF")? == "refs/heads/main"
            && environment("GITHUB_EVENT_NAME")? == "workflow_dispatch"
            && REQUIRED_TARGETS[..2].contains(&target.as_str()),
        "unexpected Windows signing context"
    );
    let tool = tool_path()?;
    let certutil = Path::new(r"C:\Windows\System32\certutil.exe");
    let directory = tempfile::tempdir_in(environment("RUNNER_TEMP")?)?;
    let key = directory.path().join("publisher.pfx");
    let public = directory.path().join("publisher.cer");
    fs::write(&public, PUBLIC)?;
    let private = STANDARD
        .decode(environment("REVAYAT_WINDOWS_PFX")?.trim())
        .map_err(|_| anyhow::anyhow!("invalid signing material"))?;
    fs::write(&key, private)?;
    let bin = Path::new("target").join(target).join("release");
    // Trust the pinned certificate only on this disposable worker during verification.
    checked(
        certutil,
        &[
            "-f",
            "-addstore",
            "Root",
            public.to_str().context("non-UTF8 certificate path")?,
        ],
        "temporary certificate trust",
    )?;
    let signed = ["revayat-scientific.exe", "revayat-quota-worker.exe"]
        .iter()
        .try_for_each(|name| sign_payload(&tool, &key, &bin.join(name), directory.path()));
    let removed = checked(
        certutil,
        &["-delstore", "Root", SIGNER],
        "remove temporary certificate trust",
    );
    directory.close()?;
    removed?;
    signed
}
