# Installation

The native Rust source is maintained on the default `main` branch. The former rewrite branches are historical references and are no longer installation targets. Use the exact reviewed revision and matching successful hosted CI artifacts for your operating system. The [recorded hosted baseline](development.md#recorded-hosted-baseline) documents one successful revision; historical or partial CI results do not certify a later revision. CI artifacts are intermediate build outputs. Published signed archives have their own [GitHub release records](https://github.com/KiaroSama/Revayat-Scientific-Skill/releases).

```console
git clone --branch main https://github.com/KiaroSama/Revayat-Scientific-Skill.git
cd Revayat-Scientific-Skill
```

Select the full commit SHA from the successful CI run you reviewed before building. The commands below select the [recorded baseline run](https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/runs/45045532942/attempts/3), which succeeded for `0e68d28af5dcc5954b241dd5c5f3f805e33a2565`. For a later revision, substitute its full SHA only after its own CI run and required reports for your operating system succeed.

```console
git switch --detach 0e68d28af5dcc5954b241dd5c5f3f805e33a2565
git rev-parse HEAD
```

Confirm that the printed SHA matches the successful run's head revision and that its reports contain the same revision. Then build and install from that checkout:

```console
cargo build --locked --release --workspace --bins
cargo run --locked --release --bin revayat-scientific -- install --agent codex
cargo run --locked --release --bin revayat-scientific -- install --scope project --path /path/to/project
cargo run --locked --release --bin revayat-scientific -- install --dest /path/to/final/revayat-scientific
```

Installed commands reside in `bin/revayat-scientific`, or `bin/revayat-scientific.exe` on Windows. Linux also requires executable `bin/revayat-process-owner` beside the main program. Windows packages require adjacent `bin/revayat-quota-worker.exe`, the fixed native quota and kernel-control worker. Keep each platform's files together from the same build and revision; do not copy only the main program or mix artifacts. Rust dependencies are compiled into these binaries; external document/rendering tools are separate.

Build with `--workspace --bins` before using a source checkout or plugin. `cargo run --bin revayat-scientific` selects the main binary, not a rebuild of every sibling. The Unix companion has a private runtime protocol, not a user document-processing command. Missing, linked or nonregular companion files cause refusal before install/package publication; runtime also refuses an absent companion rather than spawning an unowned fallback. These checks do not authenticate a signed release or enforce a same-version handshake.

| Host | User skill directory | Project skill directory |
| --- | --- | --- |
| Claude Code | `~/.claude/skills` | `.claude/skills` |
| Codex | `~/.agents/skills` | `.agents/skills` |
| Cursor | `~/.cursor/skills` | `.cursor/skills` |
| Kiro | `~/.kiro/skills` | `.kiro/skills` |
| Cline | `~/.cline/skills` | `.cline/skills` |
| Hermes | `~/.hermes/skills` | `.hermes/skills` |
| OpenCode | `~/.config/opencode/skills` | `.opencode/skills` |
| Antigravity | `~/.gemini/config/skills` | `.agents/skills` |

`--agent all` is the default and installs only into detected host configuration roots; explicit `--agent` may create its directory. A Codex `.codex` configuration also counts as detection. Shared destinations are deduplicated. Project scope requires `--path`. `--dest` names the final skill directory, not its parent. Installation does not edit host configuration or install system dependencies.

Existing destinations are refused without `--force`. Force replacement requires an empty directory or a simple, unambiguous `name: revayat-scientific` frontmatter identity. Duplicate keys, ambiguous continuations, foreign contents, linked trees and reserved recovery/backup locations are refused. Every target is staged and checked before activation. Old editions remain in `skill-backups` outside ordinary skill discovery. See [installation integrity](installation-integrity.md).

## Plugin hosts

```text
/plugin marketplace add KiaroSama/Revayat-Scientific-Skill
/plugin install revayat-scientific@revayat-scientific-skill
```

The Claude Code plugin exposes `/translate-paper`, `/revayat-scientific-resume` and `/revayat-scientific-qa`. Codex and Cursor manifests use the same Rust-oriented skill instructions. In Codex invoke `$revayat-scientific`.

### Additional discovery paths

If a Windows marketplace clone reports `Filename too long`, use a short
checkout path or set Git's long-path option just for the installing process.
In a fresh PowerShell session, set `$env:GIT_CONFIG_COUNT='1'`,
`$env:GIT_CONFIG_KEY_0='core.longpaths'` and `$env:GIT_CONFIG_VALUE_0='true'`
before running the marketplace command. Close that shell after installation.

| Client | Entry in this repository |
| --- | --- |
| Copilot | `.copilot-plugin/plugin.json` and `.github/plugin/marketplace.json` |
| Hermes | `.hermes-plugin/plugin.yaml` or the skill path above |
| Kiro / Agent Plugins | Root `plugin.json` and `skills/revayat-scientific/SKILL.md` |
| Devin, Kimi, Muse | `.devin-plugin/`, `.kimi-plugin/`, `.muse-plugin/` |
| Gemini CLI | `gemini-extension.json` |
| Pi | `package.json` and [local registration](../.pi/extensions/INSTALL.md) |
| OpenCode | [Project installation](../.opencode/INSTALL.md) |

A manifest supplies discovery metadata. Check your client's plugin list and run
`revayat-scientific --version` from the installed bundle to confirm the active
version. A host may require explicit trust or a restart.

### Verify release 2.5

Check the GitHub provenance and the pinned GPG key before extracting the ZIP.
For example, run these commands from a directory containing the matching release
assets. Compare the fingerprint with `AD46D65BE80708C2F6C93607C94F9CF383377BB8`
before importing.

```console
gpg --show-keys --fingerprint release-signing-public-key.asc
gpg --import release-signing-public-key.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check SHA256SUMS
gh attestation verify revayat-scientific-2.5-x86_64-pc-windows-msvc.zip --repo KiaroSama/Revayat-Scientific-Skill
```

The Windows executables use a self-signed, timestamped Authenticode certificate.
Windows does not grant it public trust. Compare the signer with the
[public certificate](../signing/revayat-scientific.cer) and SHA-256
`FE09B5700867C2D300CF528A9B63BCABD387A1FC2EF1522579D9B1F40160A607`.
Do not add a certificate to your system trust store just to silence a warning.

## Complete archive

```console
cargo run --locked --release --bin revayat-scientific -- package --output dist/revayat-scientific.skill
```

The ZIP root is `revayat-scientific/`. It includes the collected native main executable and its required platform sibling: `bin/revayat-process-owner` on Linux or `bin/revayat-quota-worker.exe` on Windows. It also contains skill instructions, eligible references/assets/agent metadata, `LICENSE` and `NOTICE.md`. ZIP entries use Unix creator metadata, `0755` for `bin/` and `0644` for data; use an extractor that preserves executable bits. Choose the archive for the target operating system and architecture. Collection refuses payloads above 64 MiB and bounds source-tree entries/files; the staged archive is reopened and checked against exact collected members, sizes and hashes before recoverable publication.

Packaging does not bundle external engines, installed fonts, job data, logs, credentials, hidden files or build caches. Font delivery is a separate licensed/provenance-checked operation. HTML rendering uses a sandboxed Chromium-family browser or the actual optional WeasyPrint engine inside the supported Linux Docker/Podman image. TeX uses that image with effective resource controls and a finite aggregate output tmpfs. External WeasyPrint/Python image packages do not require host Python or owned Python scripts. Poppler provides required PDF verification/extraction; OCR needs Tesseract language data and independent DOCX rendering needs LibreOffice. Installers do not provision these tools.

The WeasyPrint adapter admits a closed static resource view. It refuses `srcset`
and `imagesrcset`, XML stylesheet processing instructions, ambiguous SVG style
markup/entities, incompatible text encodings and CSS expressions that synthesize
external resource URLs. Ordinary local HTML, CSS, fonts, images, SVG references
and bounded data resources pass through the same checked resource policy. Resolve
unsupported resource syntax in the source before selecting this backend.

The [recorded hosted baseline](development.md#recorded-hosted-baseline) includes executed packaging, installation and recovery regressions as well as the required scientific and native security scopes. Verify the reports for the revision you install. Neither archive construction nor `doctor` discovery alone establishes successful document output, effective containment or signed-release trust.

Do not install or publish over source, implementation or Git administration. Failed publication preserves the previous approved archive; unresolved installation recovery names the complete local journal and retains evidence for deliberate recovery.
