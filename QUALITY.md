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
