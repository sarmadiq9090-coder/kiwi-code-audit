# Quality report — 0.4.0rc3 candidate (unpublished)

Starting point: published rc2 main commit 0557cd95a107f4d0c79f4112340a9547c932e6c1.
All 71 tracked local baseline blobs matched the GitHub commit by SHA before editing.
Baseline tests: 238 passed locally (Linux/Python 3.12.16, including MCP stdio).
Candidate tests: 245 passed locally, including live MCP stdio and seven new
precision regressions.
Offline two-build wheel identity, RECORD and packaged schemas verified; clean
install ran 245 tests (244 passed, optional MCP test skipped). Wheel SHA-256:
`13147ba75d1502f4fd2ffbd0ea174a9e84e926e21e38cd1f75b345ca6f808637`.

Same preserved InstaFind main/release source corpora, 312 supported files each:
- Main 166,756 lines; release 166,710 lines; both scans complete.
- rc2: 2 high, 1,390 medium, 4 low. rc3: 0 high, 1,392 medium, 4 low.
- The two PEM-processing expressions become KCA005 medium candidates, not silent
  suppressions. Literal and ambiguous key markers keep the high KCA002 rule.
- 740 Rust candidates have vendor path hints, 9 have test path hints, and 641
  have other path hints. All remain medium; ownership and safety are unverified.
- High-severity gate now passes under the same threshold; this is not a release
  or security certification. No source changes were made to InstaFind.

Pending: hosted CI on the exact candidate, real advisory lookup and executable
analysis, wider labeled precision/recall benchmarks. Narrow shell idioms are
recognized lexically, not via a shell parser; nearby code may still require manual
review. No promises about real-world false-positive rate.

---

# Historical quality report — 0.4.0rc1 (published pre-release)

This record applies to rc1 only; rc2 requires its own test and release evidence.

- 229/229 local tests passed on Linux / Python 3.12.16, including live MCP stdio.
  This is 60 more tests than the verified v0.3.0 base and 20 more than dev0.
- Offline two-build wheel identity and RECORD integrity verified. The clean
  installation ran 229 tests: 228 passed, one optional MCP test skipped.
  Wheel SHA256: `68554b113f8202c59ec84e681dc7a19aba5c61fbc921cc7a994fe0217fa4ba38`.
- Draft 2020-12 insights schema checked against 11 representative documents.
  Python 3.10 grammar check passed for all 29 source/test Python files; this is
  not actual Python 3.10 runtime evidence.
- Self-scan complete: 26 supported files, 35 low-severity candidates, zero
  medium/high/critical. Static package graph: 19 Python files, 72 edges, no cycles.
  These findings do not certify security.
- Local OSV exact/SemVer matching and limited declared-license review tested with
  synthetic fixtures; no live or authenticated database coverage is claimed.
  Nested JUnit aggregate and malformed data cases tested. Seeded randomized
  graph/interval tests are not a full fuzz or mutation campaign.
- Hosted CI, including both macOS/Python configurations, external analyzer and
  browser probes, is required on the exact candidate. No release or tag yet.

---

# Quality report — 0.4.0.dev0 candidate (unpublished)

## Verified locally

- 209/209 tests passed on Linux, Python 3.12.16, including real MCP stdio
  discovery and calls to all ten tools. 40 tests added relative to the verified
  0.3.0 base. The SDK still emits its existing Pydantic settings warning.
- Two offline wheels were byte-identical. Archive safety, all seven packaged
  schemas and every RECORD entry were checked. A fresh clean installation
  ran 209 tests: 208 passed, one optional MCP test skipped intentionally.
- Draft 2020-12 insights schema validated with nine representative result
  documents, including stale page and bounded-response errors.
- Previously blob-verified 30-file GH Release Preflight corpus: full scan
  complete, 12 low-severity candidates and zero medium/high/critical candidates;
  the Python graph observed 17 files, 45 edges and no cycles. Ten finding facts
  occupied 2,563 bytes versus 5,673 bytes for the full serialized report in this
  sample. This is pagination, not lossless compression or a token benchmark.
- Self-scan of package: 25 supported files, 32 low-severity candidates and no
  medium/high/critical findings. The Python package graph observed 18 files,
  67 edges and no cycles after moving shared severity metadata to rules.py.
  The initial static cycle involved a deferred compatibility import; the refactor
  preserves the public scanner.SEVERITIES alias.
- GitLab and CycloneDX export fields checked against official documentation;
  GitLab hosted ingestion and CycloneDX full external schema verification
  have not been executed locally.

## Required before publishing

The candidate is not a GitHub release, tag, commit, or PyPI package. Hosted
CI must run all existing required jobs on the actual proposed commit. The
candidate did not change release gating or CI job definitions. Cross-platform
runtime behavior, external analyzer probes, browser and actual device testing
must not be inferred from Linux unit tests. Consult INSIGHTS.md and ROADMAP.md
for feature-specific limits and outstanding work.

---

# Quality report — v0.3.0 development branch

## Local verification

- 169/169 tests passed on Linux / Python 3.12, including real MCP stdio calls to six tools.
- 30 additional regression tests cover language detection, explicit selected-file scans, containment, partial-scope gate denial, compact advisor omission counts, declared check evidence, release gate constraints, dashboard escaping, opt-in analyzer snapshot boundaries, and RDJSON output.
- Verified all six JSON schemas and representative advisor/check/change documents with jsonschema.
- Repeated calibration on the previously verified 30 selected source/configuration files of GH Release Preflight: 3,562 lines, 12 low complexity candidates, no high/medium findings under the same policy.
- On that corpus, serialized compact review was 1,270 bytes versus 5,686 bytes for the full report (approximately 78% smaller); this is one byte-size observation, not a guaranteed token or runtime saving. A selected-file review read exactly two files and remained release-ineligible.

- The new wheel was built twice with identical bytes and RECORD verified; clean install passed 168 core tests (the optional MCP test is deliberately skipped in that isolated environment).

## Before merge or release

Hosted CI must execute the complete cross-platform matrix, real MCP, package and dashboard browser checks, seven external engine probes including the three new explicit runner probes, and the Reviewdog parser. See the exact branch run for results. The environment locally lacks the standalone analyzer and Chromium executables; no local execution of them is claimed. The new local release gate uses declared evidence, not authenticated artifacts; it never publishes. The static runner requires external OS-level isolation. No actual FastKiwi product repository was changed by this development.

## Historical verification — v0.2.1

## Verified locally

- **139/139 tests passed** on Linux / Python 3.12, including live MCP 1.29.0 stdio discovery and calls to all three tools. This adds 16 regression tests to 0.2.0.
- The offline package check builds byte-identical wheels using local setuptools 84.2.1 and wheel 0.48.0 at a fixed SOURCE_DATE_EPOCH, verifies every ZIP RECORD hash and size, installs the wheel into a clean virtual environment, and runs the suite (138 core tests passed, optional MCP test skipped).
- Seven original public golden output samples from Ruff, Gitleaks, OSV-Scanner and Semgrep were read through GitHub and imported: six expected successful reports and one expected incomplete report. Exact blob identifiers and results are in UPSTREAM_VERIFICATION.md. No upstream code was executed or bundled.
- Verified all three Draft 2020-12 schemas and four example documents with jsonschema. Schemas are packaged and exposed via the offline CLI.
- Repeated real-project calibration on the preserved, previously Git-blob-verified 30 selected supported files of GH Release Preflight v0.3.0 (merge commit 4cdb284bf19d822652926d97558ec1c869cc2040): 3,562 lines, 12 low-severity complexity candidates, zero high/medium findings under this policy.
- Self-scan of the package source: 14 supported files, 15 low-severity complexity candidates, no high/medium findings under the built-in policy. These observations do not prove security.
- Regression coverage includes local file URI containment, remote authority rejection, encoded traversal, out-of-scope absolute paths, conflict/cycle/index validation, schema packaging, and the existing path/budget, policy/baseline, batch, redaction, and output-safety tests.

## Prepared, not executed

- Hosted CI matrix: six OS/Python combinations (Ubuntu, Windows, macOS; Python 3.10 and 3.12), MCP, package, browser, and seven external analyzer fixture probes (Ruff, Bandit, Semgrep, ESLint, Gitleaks, Clippy and .NET). Workflow YAML parsed locally. No remote job result is claimed.
- The analyzer probes are separate CI utilities, not production execution features. They exercise generated fixtures only, and check actual process exit codes and normalized findings. They have not run in this execution environment; the analyzer binaries are missing and the selected environment has restricted network.
- Chromium launch was attempted locally but the Playwright browser executable was not installed. HTML generation and escaping tests pass; actual browser layout verification remains pending.
- GitHub repository creation and hosted CI have not been completed; a repository lookup returned 404. No GitHub or PyPI publication, signed provenance, or security certification is claimed.

## Known limitations

- SARIF support is a restricted subset; it does not cover every tool component, nested artifact, logical-only location or arbitrary source base. Local file URIs are lexical identifiers only and cannot be dereferenced. Out-of-scope or ambiguous inputs fail closed.
- The optional installed MCP SDK emits a Pydantic settings warning, although the live transport tests pass.
- External artifacts are not authenticated, and no live dependency advisory database is queried. Upstream golden fixtures are not proof of current scanner behavior.
- Baselines use exact source locations; line movements may count as resolved/new. The scanner cannot guarantee safety under active concurrent filesystem mutation on all platforms.
