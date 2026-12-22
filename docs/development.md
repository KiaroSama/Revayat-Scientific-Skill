# Rust development and migration verification

Native Rust development is maintained on `main`. The migration originally continued
`rewrite/rust-native` at commit `8801758f1bf857e750e15c64635281973986ad39`
on `rewrite/rust-complete`; those historical branch names are no longer source
installation targets.

## Local checks

The [Unicode isolate lint contract](bidi-lint.md) documents supported prose
boundaries, whitespace handling, waivers and the static check's rendering limits.

Owned application, CI and authority operations are Rust. The single residual
Python source, `tests/security/windows/python-authority/import_dispatch.py`,
preserves the original genuine CPython import/exception boundary and calls the
Rust extension. It is an external-runtime test fixture, excluded from installed
document tools. Source audit accepts only that exact path and reviewed SHA-256,
normalizing checkout CRLF; other Python files or changed dispatcher bytes fail.

Install the toolchain selected by `rust-toolchain.toml`, then run from the repository:

```console
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked -p revayat-scientific --test distribution_package -- host_guides_describe_one_executable --test-threads=1
```

The published CLI can run by itself. The hosted full workspace builds also
compile the test runner, Linux isolation fixtures, notice generator and Windows
authority binaries. These tools stay outside the signed archives. The release
workflow builds only the application for the requested target.
Development and test profiles use level-one
optimization for bounded parsing and repeated payload hashing, and strip symbols
so the combined native payload remains under its unchanged 64 MiB admission
limit. To debug with symbols, use a separate Cargo profile; that executable
may exceed the installable payload limit.

CI executes those built binaries directly. Repeated `cargo run` invocations
can select a different dependency feature union from `--all-targets` and trigger
unnecessary recompilation, including during cancellation cleanup. Release test
collection uses the release runner and adjacent release process owner, so a debug
build failure cannot make it borrow a missing debug companion.
Release harnesses use ordinary optimized linking without per-harness LTO. This
keeps compilation of the complete frozen inventory inside the collection deadline;
the release binaries and release tests still use the same release profile.

The pinned Rust 1.100 toolchain places test harnesses under
`target/<profile>/build/<package>/<hash>/out`. Discovery uses Cargo's actual
compiler-artifact JSON and verifies the requested profile and workspace manifest.
The legacy `deps`/`examples` layout remains recognized explicitly. Final executable
paths stay at `target/<profile>`; fixed companions resolve to that same profile,
without searching arbitrary ancestors. Separate custom intermediate build roots
are refused by this collector rather than admitted as unrelated target artifacts.
Path-adversarial fixtures resolve only their newly created, empty temporary root
before creating test inputs. This supports symbolic-link temporary-directory
aliases while retaining production rejection of linked inputs and linked ancestors.

The Gitleaks workflow added on main is retained with a Rust controller and native
Git adapter. It verifies the pinned scanner archive, captures scanner output
privately, checks the actual Git history child's completion receipt, and publishes
location-only findings. PR ranges and complete fetched history remain distinct;
missing receipts, scanner errors and inconsistent reports cannot become clean scans.

## Hosted checks

Run complete suites, coverage, benchmarks and release builds in hosted CI. The
workflows and the exact run attempt define the acceptance record.

```console
cargo build --locked --workspace --all-targets
cargo test --locked --workspace --all-targets --no-fail-fast -- --test-threads=1
cargo build --locked --release --workspace --bins
cargo run --locked --bin revayat-scientific -- migration-check
cargo run --locked --bin revayat-scientific -- validate
```

Dispatch CI on the exact pushed revision with `gh workflow run ci.yml --ref main -f base_ref=<previous-full-sha>`.
Confirm the run's head SHA before accepting it. Gitleaks runs independently on all branch and tag pushes, PRs, a weekly schedule and manual dispatch. Branch filtering previously omitted some pushes.
The portable matrix builds every debug target
and every release binary on Linux and Windows. It retains separate debug
and release execution reports and native executable/skill artifacts. Scientific,
Linux/Windows security, Rust CodeQL, dependency review and quality jobs remain
required. Report aggregation must refuse missing, failed or contradictory evidence.
The obsolete artifact-only dispatch mode is removed, so manual runs also execute
the Linux/Windows build matrix, execution reports and final statuses.

The supplied base SHA scopes identity and dependency checks. LLVM profiles from
Linux portable, scientific, native security, quality and reconciliation jobs
are merged before counting functions under `crates/revayat-scientific/src` and
`tests/security/windows/registry-authority/src`. The first root includes native
application and tool code. LLVM reads
both the test harnesses and all ten program binaries, including the helpers
launched as child processes. A function called by several jobs counts once.
The ten programs are `revayat-scientific`, `revayat-process-owner`,
`revayat-test-tool`, `revayat-test-runner`, `license-notices`,
`revayat-gitleaks-git`, `revayat-quota-worker`, `revayat-tex-entry`,
`revayat-sandbox-probe` and `revayat-security-worker`. The JSON receipt breaks
out application, tool and registry-authority function counts.
The aggregate job publishes the measured
function percentage as the `coverage` status and saves the exact numerator and
denominator in `linux-function-coverage`. Coverage must exceed 85%. This number
does not measure Windows-only functions. The separate behavior inventories
continue to require all platform reports.

The standard GPU fallback test simulates an unavailable OpenCL device and
checks CPU-equivalent pixels and thumbnails without loading a driver. Test
real device parity only on a separately approved host equipped with OpenCL.

```console
cargo test --locked -p revayat-scientific --features gpu-hardware-test --lib gpu_pixels_and_thumbnail_match_cpu -- --nocapture
```

Record the named device and the passing pixel and thumbnail comparisons.

The Linux signing regression uses the public `SHA256SUMS` and detached
signature from [v2.2.3](https://github.com/KiaroSama/Revayat-Scientific-Skill/releases/tag/v2.2.3).
It imports only the repository public key into a disposable keyring and
checks that changing one byte invalidates the signature.

The two instrumented Linux jobs build a second, plain pair of container
helpers under `target/debug/isolation/debug`. LLVM's profiling runtime adds
`__LLVM_PROFILE_RT_INIT_ONCE` before the application starts. The contained
worker must see exactly seven approved variables. The host collects coverage,
while the container runs the normal worker and process owner without LLVM.
Only the instrumented debug hosts select this fixed location at compile time.
The worker's environment, identity checks and all 36 case requirements remain intact.

For version 2.8.0 dispatch the signed release workflow with tag `2.8` after CI
and the push scan pass on main. The release helper checks the latest matching
runs and the current main SHA before signing. Each Windows package contains one executable with a
timestamped SHA-256 Authenticode signature. The protected signing environment
uses the project certificate pinned in `signing/revayat-scientific.cer` and
tests a one-byte mutation on the disposable worker. Keep signing credentials
out of the checkout, logs and build artifacts. GPG signatures and provenance
cover all four downloadable archives.

The historical public census retains 583 IDs; separate inventories retain 37
upstream cases, 41 standalone security leaves and 14 verifier cases. Changing a
trigger or fixing a fixture does not remove a baseline case. The migration maps
are a registration audit, and the execution aggregate is a separate acceptance
gate. A passing build alone does not establish behavioral parity.
Native collector regressions extend the existing collector contract test, keeping
the reference branch's test registration count while exercising the added checks.

When retrying this workflow, use **Re-run all jobs**. Execution reports are bound
to one run ID and attempt, so **Re-run failed jobs** can leave successful jobs'
artifacts from an earlier attempt alongside new reports. The aggregate correctly
rejects that mixed evidence. A complete rerun must produce fresh reports for every
required scope on the same revision and attempt; do not relax provenance checks
or reuse an ancestor's successful status to make a retry pass. GitHub documents
the distinction in [rerunning workflows and jobs](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs).

## Repository topics

[`.github/topics.json`](../.github/topics.json) records the reviewed discovery
topics, including `rust`, the document formats, Persian/RTL translation and the
supported agent ecosystems. Committing this file does not change GitHub's live
repository metadata. After a topic change, a maintainer must apply the reviewed
list through **About > Edit repository metadata > Topics** or the authenticated
[GitHub CLI topic options](https://cli.github.com/manual/gh_repo_edit), then check
the live list against the file. Reconcile relevant existing topics before a
replacement so a later synchronization does not silently remove them. GitHub's
[topic rules](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/classifying-your-repository-with-topics)
allow at most 20 topics, each no longer than 50 characters, using lowercase
letters, numbers and hyphens.

## Execution and parity boundaries

The native collector executes the Windows native and standalone harnesses with
exact, nonignored case selection. On Linux it runs the production containment
probe and isolated worker, then records every actual worker outcome only after
the fixed preflight and owned cleanup succeed. Missing, duplicate, reordered or
failed case results cannot be replaced by a successful summary. These are flat
case reports. Engine discovery and runtime preparation now execute their original
six cases and nineteen requirement sites in existing carrier registrations. Like
the registry oracle, each writes observations only after its assertions complete;
the supervisor binds them to the actual passing carrier, run, census digest and
completed outer cleanup. Debug and release reports remain separate on each OS.
The aggregate also requires the native-stage and coverage operation reports,
including the ordered Windows diagnostic bootstrap, their exact check relationships
and completed cleanup. Missing or contradictory evidence fails reconciliation;
registration counts cannot replace actual outcomes. Historical census annotations
describe the checkpoint at which those inventories were authored. They are not a
substitute for inspecting a particular run's artifacts.

## Recorded hosted baseline

[CI run 45045532942, attempt 3](https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/runs/45045532942/attempts/3)
completed successfully on 2026-11-22 for
`0e68d28af5dcc5954b241dd5c5f3f805e33a2565`. All eleven Actions jobs completed
successfully. The five execution artifacts contain eight harness reports and
fifteen operation reports, all bound to that SHA, run and attempt. The downloaded
ZIP digests matched the GitHub artifact metadata during review.

| Required harness scope | Passed cases | Ignored cases recorded as skipped |
| --- | ---: | ---: |
| Linux portable debug | 878 | 48 |
| Linux portable release | 878 | 48 |
| Windows portable debug | 973 | 48 |
| Windows portable release | 973 | 48 |
| Linux scientific debug | 48 | 0 |
| Windows scientific debug | 4 | 0 |
| Linux native debug | 37 | 0 |
| Windows native debug | 12 | 0 |

Portable ignored cases are not credited as passes. Scientific execution selects
the reviewed cases for each supported platform. The operation reports cover the
41 oracle cases, 6 engine cases and 19 runtime-preparation sites in each portable
OS/profile scope, 3 coverage scenarios per OS, and 57 ordered Windows native-stage
events. The aggregation job reconciled 2587 public, 147 upstream, 40 verifier and
140 security obligations; these are per-scope reconciliation counts, not unique
test counts.

Every report retains `final_parity_verified=false`. This means execution and
structural reconciliation are bounded evidence, not a proof that every historical
assertion is semantically equivalent. The run above certifies only its recorded
revision and configured scopes. A later commit needs its own successful CI run;
the four-target release build does not extend these execution results to arm64.

Upstream discovery and the documents actually reviewed are recorded in
[research sources](../skills/revayat-scientific/references/research-sources.md)
and its linked revision inventory. External document engines retain their own
implementations and licenses. This checkout contains no separate web application
or Cloudflare Worker source tree; HTML document templates remain document assets.

## Figure benchmark and publication evidence

The Linux portable job runs the admission comparison with `REVAYAT_BENCH_FIGURES=1`.
The benchmark uses a 4096 × 3072 RGB PNG. Seven pairs alternate the prior eager
statistics path and the default path that omits unnecessary work. It checks
the decoded pixels, source identity, inversion decision and encoded PNG.
CI requires a fresh, nonempty `receipt.json` and uploads it as the
`figure-benchmark-<attempt>` artifact. The version 1 receipt records the commit,
workflow run, attempt, job, byte parity, seven timing pairs in measurement order,
and the two medians in microseconds. Compare those medians to assess figure
admission. Rendering, model inference and whole-document processing are outside
the measurement.

The final CI reporter generates `ci.svg` and `coverage.svg` from the validated
job results and the coverage status linked to that run. A missing, stale or clearly subthreshold
measurement fails the check. A display of 85.00% can represent a raw fraction
on either side of the threshold. The status for that run carries the decision
made from the original counts. Only the generated badge directory is deployed
to GitHub Pages. The deployment job has no checkout or repository write access.
Check the embedded revision in both images against main after deployment.
