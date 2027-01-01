<div align="center">

<a href="docs/brand/Logo.png"><img src="docs/brand/Logo.png" width="240" alt="Revayat Scientific"></a>

# Revayat Scientific — روایت علمی

**Translate scientific sources from any language into accurate Persian with editable sources, preserved document objects and a verified PDF.**

[![CI](https://kiarosama.github.io/Revayat-Scientific-Skill/ci.svg)](https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/workflows/ci.yml)
[![Linux function coverage](https://kiarosama.github.io/Revayat-Scientific-Skill/coverage.svg)](https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/workflows/ci.yml)
[![Gitleaks](https://img.shields.io/github/actions/workflow/status/KiaroSama/Revayat-Scientific-Skill/gitleaks.yml?branch=main&event=push&label=Gitleaks&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/workflows/gitleaks.yml)
[![License](https://img.shields.io/github/license/KiaroSama/Revayat-Scientific-Skill?label=license&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/blob/main/LICENSE)
[![Latest release](https://img.shields.io/github/v/release/KiaroSama/Revayat-Scientific-Skill?sort=date&label=Version&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-1.100.1-8250df?logo=rust&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/blob/main/rust-toolchain.toml)
[![Supported platforms](https://img.shields.io/badge/Windows%20%26%20Linux-x64%20%7C%20arm64-0369a1?label=platforms&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/workflows/release.yml)
[![Plugin formats](https://img.shields.io/badge/Plugins-multi--host-0284c7?style=flat-square)](docs/installation.md)
[![Vazirmatn](https://img.shields.io/badge/Font-Vazirmatn%20v33.003-087f63?style=flat-square)](skills/revayat-scientific/references/pdf-output.md)
[![Six-stage multi-agent workflow](https://img.shields.io/badge/Workflow-6--stage%20multi--agent-d97706?style=flat-square)](skills/revayat-scientific/references/multi-agent-workflow.md)
[![CPU and OpenCL](https://img.shields.io/badge/compute-CPU%20%7C%20OpenCL-14666a?label=compute&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/blob/main/docs/architecture.md)
[![Signed packages](https://img.shields.io/github/actions/workflow/status/KiaroSama/Revayat-Scientific-Skill/release.yml?branch=main&label=signing&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/workflows/release.yml)
[![Repo size](https://img.shields.io/github/repo-size/KiaroSama/Revayat-Scientific-Skill?label=size&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/tree/main)
[![Persian documentation](https://img.shields.io/badge/docs-EN%20%7C%20FA-0969da?label=docs&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/blob/main/README.fa.md)
[![Support donations](https://img.shields.io/badge/Support-donations-d04a9a?style=flat-square)](#donate)

[English](README.md) · [فارسی](README.fa.md) · [Skill spec](skills/revayat-scientific/SKILL.md) · [Multi-agent workflow](skills/revayat-scientific/references/multi-agent-workflow.md) · [Crop PDF figures](skills/revayat-scientific/references/layout-and-images.md#crop-figures-from-pdf-pages)

</div>

Revayat is an agent skill and a native Rust executable. The host agent performs translation and scientific review; the executable handles document integrity, terminology, figures, typesetting and delivery. It supports Codex, Claude Code, Cursor, Kiro, Cline, Hermes, OpenCode, Antigravity and hosts that can read `SKILL.md`.

## What it does that a generic translator does not

| Contract | Behavior |
| --- | --- |
| Scientific fidelity | Inventory claims, uncertainty, negation, quantities, equations, figures and references before drafting. |
| Consistent terminology | Use a job-local TSV ledger and source-located term briefs; select `journal` or `system-docs`. |
| Persian typography | Preserve logical Unicode order, RTL paragraphs and complete LTR isolates. |
| Native document operations | Inspect and edit bounded DOCX/OPC packages and PDF objects while checking untouched structures. |
| Figures and geometry | Preserve original artwork, page boxes, pixels, aspect ratio and crop density. |
| Verified delivery | Run source lint, font/page checks, text-order checks and real raster/render comparisons. |
| Recoverable publication | Stage all outputs or installations, retain exact previous editions and preserve recovery evidence on unresolved failure. |

## Install

The project plugin exposes five native skills: `revayat-scientific`, `persian`, `persian-writing`, `avoid-ai-writing`, and `ux-writing`. Every scientific translation and review reads all four writing guides via the [bundled voice router](skills/revayat-scientific/references/voice/README.md), with scientific fidelity taking precedence. Signed standalone archives and the existing native single-skill installer include an identical local reading fallback; they do not register four extra sibling skills.

Install the [pinned Rust toolchain](https://rustup.rs/) to build from source:

```console
git clone --branch main https://github.com/KiaroSama/Revayat-Scientific-Skill.git
cd Revayat-Scientific-Skill
cargo build --locked --release -p revayat-scientific --bin revayat-scientific
cargo run --locked --release --bin revayat-scientific -- install --agent codex
```

Use `--agent all` for detected hosts, `--scope project --path <directory>` for a project, or `--dest <final-skill-directory>` for another host. Existing installations require `--force` and an unambiguous Revayat identity. All targets are staged before activation; previous copies remain in `skill-backups`. See [installation](docs/installation.md).

Download the [signed ZIP for your platform](https://github.com/KiaroSama/Revayat-Scientific-Skill/releases/latest). Each package contains a single executable in `bin/`, named `revayat-scientific.exe` on Windows or `revayat-scientific` on Linux.

Keep the skill, references and templates in the extracted directory. Document engines such as Chromium are separate prerequisites. Read the [installation guide](docs/installation.md) for signature checks and upgrades.

See [host installation](docs/installation.md) for the manifest and skill paths, including Hermes, OpenCode, Gemini, Pi, Kimi, Muse and Devin.

- **Claude Code** (`.claude-plugin/`):

```text
/plugin marketplace add KiaroSama/Revayat-Scientific-Skill
/plugin install revayat-scientific@revayat-scientific-skill
```

- **OpenAI Codex** (`.codex-plugin/` and `.agents/plugins/marketplace.json`):

```console
codex plugin marketplace add KiaroSama/Revayat-Scientific-Skill
codex plugin add revayat-scientific@revayat-scientific-skill
```

- **VS Code / GitHub Copilot & Agent Plugins 1.0.0** (`plugin.json`): enable `chat.plugins.enabled`, run **Chat: Install Plugin From Source**, and enter `https://github.com/KiaroSama/Revayat-Scientific-Skill`.
- **Cursor** (`.cursor-plugin/`): add `KiaroSama/Revayat-Scientific-Skill` via Cursor Marketplace or **Settings > Rules > Add Rule > Remote Rule (Github)**.
- **Google Antigravity** (`.antigravity-plugin/plugin.json`): install directly from this repository in Antigravity's plugin manager or CLI.

The plugin exposes `/translate-paper`, `/revayat-scientific-resume` and `/revayat-scientific-qa`. Invoke `$revayat-scientific` in Codex. A source plugin checkout must first build the executable or use a matching CI artifact.

## Use

Choose a mode before the command. The default GPU mode uses OpenCL for eligible large images and reports a fallback if no suitable device is available. CPU mode avoids OpenCL and disables Chromium hardware acceleration. Your agent controls the translation model.

```console
revayat-scientific --compute cpu figures --check figure.png
revayat-scientific --compute gpu figures --check figure.png
```

From the repository, prefix commands with `cargo run --locked --release --bin revayat-scientific --`. In an installed skill, use `bin/revayat-scientific` (`bin/revayat-scientific.exe` on Windows).

```console
revayat-scientific doctor
revayat-scientific fonts --offline job/fonts
revayat-scientific term-brief job/source.txt --terms job/terms.tsv --language en
revayat-scientific lint job/doc.tex --level journal --terms job/terms.tsv --manifest job/manifest.txt --strict
revayat-scientific build job/doc.tex --out delivery/article.pdf --engine tex --level journal --verify
revayat-scientific text-order delivery/article.pdf --source job/doc.tex
revayat-scientific docx --help
revayat-scientific pdf --help
```

Western-digit Vazirmatn v33.003 (SIL OFL 1.1) is the default Persian font for HTML/PDF, XeLaTeX and Persian DOCX runs. The native Rust executable embeds the repository's [regular](crates/revayat-scientific/assets/fonts/Vazirmatn-Regular.ttf) and [bold](crates/revayat-scientific/assets/fonts/Vazirmatn-Bold.ttf) fonts and their [license](crates/revayat-scientific/assets/fonts/OFL.txt). Use `revayat-scientific fonts --offline <dir>` to extract them without a download. DOCX references the family by name, so install the extracted pair where you render the document.

`--engine weasyprint` selects the actual optional WeasyPrint engine in the isolated document image. Its Rust adapter stages a closed, checked resource view and uses the same finite output quota and owned cleanup as TeX. WeasyPrint and its Python dependencies are external image packages; ordinary installed tools require no host Python installation. The Windows security fixtures retain one fixed CPython import dispatcher to exercise the genuine external runtime; its authority operations are implemented in Rust. TeX input needs an existing sibling `.html`. Automatic discovery preserves the order TeX, Chromium, WeasyPrint and never aliases their engine identities.

Use `-h` or `--help` after a command to see its arguments. For example, `revayat-scientific run-check --help` shows the timeout options. To pass the flag to another program, use `revayat-scientific run-check -- PROGRAM --help`.

Keep job sources, ledgers, figures and translation logs outside the installed skill. Obtain consent before delegating translation to additional agents. Record source language, intended readership, selected terminology level and actual checks in the job log.

| Optional tool | Required use |
| --- | --- |
| Sandboxed Chrome/Chromium/Edge | HTML rendering through the native DevTools client |
| WeasyPrint in the isolated document image | Explicit WeasyPrint rendering and HTML fallback when Chromium is unavailable |
| Docker or Podman with effective limits | Isolated TeX builds; native host XeLaTeX does not replace this boundary |
| Poppler | PDF text/font/raster verification and supported extraction |
| Tesseract with selected language data | Optional OCR |
| LibreOffice Writer | Independent DOCX rendering in scientific CI |

## Without a shell

Give the host agent this repository or the generated `.skill` archive, then ask it to follow the nine operating steps in [SKILL.md](skills/revayat-scientific/SKILL.md). A host with file tools can translate and maintain ledgers. Executable checks require the native executable and the listed external tools. Report unavailable checks accurately.

## How it works

### Six-stage multi-agent workflow

Operating steps 1–4 prepare the source and assets. Step 5 covers workflow stages 1–2. Steps 6–9 cover stages 3–6. Obtain the user's consent before delegating work.

1. Translate from the source with a locked glossary and flag ambiguous passages.
2. Set the draft in Vazirmatn. Preserve figures, equations, tables and page geometry.
3. Have an independent reader check the claims against the source and read the Persian on its own.
4. Apply accepted edits to the working document and record the decisions.
5. Reopen the actual output. Check fonts, links, visual layout and text order. Repair and rebuild as needed.
6. Have a fresh reviewer sign off on the exact file being delivered.

See the [stage prompts and handoffs](skills/revayat-scientific/references/multi-agent-workflow.md) and [parallel assignments](skills/revayat-scientific/references/parallel-work.md). A single-agent run records self-review explicitly. The [architecture guide](docs/architecture.md) describes which checks the CLI can perform.

## What it is honest about

Mechanical checks do not certify scientific accuracy, every PDF viewer, arbitrary OOXML/PDF extensions or hostile kernel isolation. Unsupported/encrypted/signed structures may be refused before transformation. Source-preserving checks and cooperative locks detect specific races; a directory transaction is recoverable rather than globally atomic. A failed or unavailable containment prerequisite must fail its required CI tier.

## Documentation

- [Installation and native packaging](docs/installation.md)
- [Architecture](docs/architecture.md)
- [Installation integrity](docs/installation-integrity.md)
- [Security testing](docs/security-testing.md)
- [Nine-step skill guide](skills/revayat-scientific/SKILL.md)
- [PDF output](skills/revayat-scientific/references/pdf-output.md)
- [DOCX](skills/revayat-scientific/references/docx.md) and [PDF operations](skills/revayat-scientific/references/pdf-processing.md)

## Development

### Local maintainer checks

```console
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked -p revayat-scientific --test distribution_package -- host_guides_describe_one_executable --test-threads=1
```

### Hosted verification

Run complete suites, coverage, benchmarks and release builds in hosted CI.

Dispatch CI on the pushed revision with the full base SHA. Gitleaks runs automatically on every branch and tag push. Combined Linux function coverage must exceed 85%. See [development and verification](docs/development.md).

```console
cargo build --locked --workspace --all-targets
cargo build --locked --release --workspace --bins
cargo run --locked --bin revayat-test-runner -- --tier portable --profile debug --output execution/portable-debug.json --timeout 1800
cargo run --locked --bin revayat-test-runner -- --tier portable --profile release --output execution/portable-release.json --timeout 1800
cargo run --locked --bin revayat-scientific -- migration-check
cargo run --locked --bin revayat-scientific -- validate
cargo run --locked --release --bin revayat-scientific -- package
```

The runner commands require hosted GitHub Actions provenance and matching checked-out SHA; they are source-authored CI commands, not a local acceptance recipe. Equipped cases and the eight-scope aggregate contract are described in [security testing](docs/security-testing.md). Native collection runs actual Windows harnesses and qualified isolated Linux worker cases. The [recorded baseline run](docs/development.md#recorded-hosted-baseline) includes bootstrap and other nonflat census reports. The reports explicitly retain `final_parity_verified=false`: successful execution and structural reconciliation do not establish complete assertion-level equivalence.

The migration map retains 583 original public test IDs; separate inventories record 37 upstream checks and 41 standalone security cases. These counts and registered Rust counterparts do **not** establish assertion-level parity or execution. Windows bootstrap stages, overlapping check/helper declarations and separate registry-oracle cases require their own behavioral and native evidence; their restoration is not waived because the original implementation used another language.

The CI contract requires debug/release builds and portable tests on Linux and Windows, equipped scientific execution of required ignored cases, Linux/Windows security, CodeQL, dependency review, workflow checks and fail-closed aggregate reporting. Source audit enforces classification and the 799-line per-file limit and reports comparable source/test sizes; a lower total than the historical baseline is not required. Quality requires reviewed removal/preservation evidence and actual tests, not a smaller line count. Verify the full job/case reports and tested SHA of the actual revision: a recorded successful baseline does not certify a later change or prove complete behavioral parity. Dependabot tracks Cargo, Actions and the TeX container base; strict Cargo audit, rustfmt, Clippy, actionlint and zizmor remain required.

Keep a translation log beside each document throughout all nine stages. The CLI separately writes content-free UTC operation logs to `./logs` (`REVAYAT_LOG_DIR` overrides the location; `REVAYAT_LOG_LEVEL` accepts `DEBUG`, `INFO`, `WARNING`, `ERROR`). Records contain only the command category, exit category/code and duration, without arguments, tool output or private paths. If the log file stops accepting writes, the CLI sends these records to standard error. See the skill for required delivery records.

If publication stops with a recovery warning, keep the local `recovery.json`, the staged files it names and the destination together. Check the previous and proposed versions before retrying. A newer edit at the destination may belong to another user.

## Author

Author: Kiaro Sama ([GitHub](https://github.com/KiaroSama))

## License

[GNU General Public License v3.0 or later](LICENSE). Optional dependencies and
source documents keep their own licenses.

## Donate

If this project helps you, donations are appreciated.

| Currency | Network | Address |
| --- | --- | --- |
| Bitcoin (BTC) | Bitcoin | `bc1qmth5m03pu5hujw5xw5jmywam3jj3sqwqupesdt` |
| USDT, BNB, USDC, etc. | BEP20 | `0x0Bd0BA443a8B9cf15922bf7f0Bb0a4b495fD06Ef` |
| USDT, TRX, USDC, etc. | TRC20 | `TWBA3xFTqgZAeAYMxqo85xWnzvty3DcAhw` |
| Ethereum (ETH) | ERC20 | `0x0Bd0BA443a8B9cf15922bf7f0Bb0a4b495fD06Ef` |
| TON | TON | `UQCN8Umo_OfOWqImZetQsrNStPcmLkMAKajFyiCOhso23NDb` |
| Litecoin (LTC) | LTC | `ltc1qntqnnrunadurnw4cshv3qgspywrueyyeyngwuy` |
| Solana (SOL) | Solana | `7B2wkczUjmkDhETwQuknBL8sUsbuV7nErxc317TmQuwR` |
| Polygon (POL) | Polygon | `0x0Bd0BA443a8B9cf15922bf7f0Bb0a4b495fD06Ef` |
