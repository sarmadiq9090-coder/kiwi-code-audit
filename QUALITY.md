# Quality report — 0.6.2.dev0 integrated review candidate (unpublished)

- PR #6 head 0d09cb37a4d90958ca4ffb670ca5bd5ccefe79d1: both hosted CI runs
  51621953794 and 51621989606 completed successfully, 15/15 jobs each. These
  are historical rc3 results, not CI evidence for this integration.
- PR #3 head a346b951f07e3d1980f9624d8f655e06bc2dd7bf: all 99 local snapshot
  file hashes matched GitHub. Integrated the two snapshots locally, resolved
  conflicts explicitly, retained rc2/rc3 structure/paging/precision and the
  current main CI workflow, including its existing Linux/Windows matrix.
- Linux / Python 3.12.16 local integrated suite: 391/391 passed, including
  live MCP stdio (13 tools). Reproducible wheel builds, RECORD, schemas and
  clean install passed (390 passed, 1 optional MCP skip). SHA-256:
  `0abcfac3ee5396470bd42571205c207564a96d094a28d42866f3edae42f0018d`.
- OSV capacity: 307 synthetic distinct packages processed in seven mocked
  batches; >1,000 rejected before network, partial batch failure incomplete.
  Actual OSV and VirusTotal data queries are not performed. No files uploaded.
- InstaFind preserved main/release snapshots: complete within scope using
  max_findings=5000, 312 files each, 166,756/166,710 lines; 0 critical, 0 high,
  1,394 medium (including two additional KCA303 candidates), 4 low; 307
  declared dependency packages in both. No validated vulnerability claim.
- Arrabha preserved corpus: 951 files, 300,369 lines, complete;
  4 high KCA101 review candidates in test paths, 184 medium, 1,230 low,
  0 critical. Structure read 884 Python files and observed 3 cycles.
- Integrated self-scan (before OSV capacity-only change): 37 supported
  files, 61 low candidates, no high/medium/critical, zero observed import cycles.

Outstanding: hosted CI exact integration head, actual authorized current
advisory database lookups, Windows signature and real antivirus evidence,
additional project audits, labeled real-world accuracy benchmarks. No signed
release or safety certification. PR #3 and PR #6 remain separate review
records; this integrated candidate is proposed without merging or publishing.

---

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

# Quality report — 0.6.1.dev0 (unpublished maintenance candidate)

- All 372 installed-wheel tests passed on Linux/Python 3.12.16, including
  the existing MCP stdio test and five focused new history regressions.
  No duplicate suite or additional scanner run was necessary.
- Wheel SHA-256: `65febc435f37ca5584ed1c2701ca0266291d7ac9f8353ecb6714ca75c087aa71`.
  Archive RECORD integrity, packaged schema resources and Python 3.10 grammar
  checked. Actual Python 3.10, Windows and macOS runtime tests remain pending.
- Static Python dependency graph is complete within the graph scope and
  reports zero cycles. Shared metadata and canonical package identity
  remove the previous deferred-import cycle.
- Scheduled refresh behavior exercised against simulated OSV responses only.
  Existing history is preserved; incomplete responses, dependency changes,
  malformed history, concurrent refresh attempts and missing consent are
  handled explicitly. No scheduler or live network query has been enabled.
  The operator-managed history directory is trusted, not authenticated.
- No actual final EXE, authenticode validation or real antivirus scan
  performed. No claim of zero malware, production readiness or complete
  implementation of all 100 tracked improvements.
- Previous GitHub workflow bytes remain unchanged. No new GitHub write,
  hosted CI execution, merge, tag, or release.

---

# Quality report — 0.6.0.dev0 (unpublished candidate)

- Installed wheel on Linux / Python 3.12.16 with optional MCP SDK: all
  367 tests passed, including actual MCP stdio. No unnecessary repeated
  test suite or duplicate wheel build was required.
- Wheel SHA-256: `41fb41e976c76b9715b427dfdd72da9b4fe83f4174c6985c4ba15fad6024eca8`.
  Wheel RECORD and packaged schemas verified. Ten representative result
  shapes passed Draft 2020-12 validation. Python 3.10 grammar compatibility
  checked; native runtime evidence on other platforms remains outstanding.
- Built-in self-scan: 34 supported files, complete within its limited scope;
  60 low-severity review candidates and no medium/high/critical candidates.
  Static Python graph: 27 files, 112 edges, one deferred-import cycle
  involving evidence.py, insights.py and supply_chain.py. This is an
  architectural follow-up, not an observed import failure.
- Imported external scanner reports and antivirus evidence were tested
  using controlled fixtures. No live OSV/VirusTotal queries, actual
  ClamAV/Defender scan, Authenticode validation, external scanner engine
  execution or signed final EXE verification took place. Local declared
  evidence is not independently authenticated. A clean result is not
  proof of security or authorization to publish.
- OSV watch and literal rule-pack support are available by explicit operator
  choice; no new recurring job or automatic remote installation enabled.
- Existing CI workflow bytes remain unchanged. Previous PR #2 CI is not
  evidence for this local candidate. Exact hosted CI, approval and actual
  application-specific release evidence remain outstanding.
- DEVELOPMENT_TRACKER.md records the 100 requested improvements with
  conservative statuses: 12 local capabilities, 62 partial, 12 requiring
  external evidence/approval, 14 open. No claim of universal completion.

---

# Quality report — 0.5.1.dev0 (unpublished candidate)

- Linux/Python 3.12.16 with optional MCP SDK: 287/287 tests passed,
  including real MCP stdio transport and 19 added antivirus-contract tests.
  Existing optional SDK settings warning remains.
- Two offline wheel builds are byte-identical, RECORD and all packaged
  schema resources verified; a third wheel matches. Clean installation:
  286 passed and one optional MCP test skipped. SHA256:
  `9db97cd68031e9aaae7e818466fa49b17e81ac629bb8e50c2114feed89a0f814`.
- Both insights schema copies match and five representative new/incomplete/
  flagged/combined/previously compatible results pass Draft 2020-12
  validation. Python 3.10 grammar check: 35 source/test files, not runtime
  evidence on Python 3.10.
- Built-in self-scan complete: 30 supported files, 45 low-severity candidates,
  zero medium/high/critical within the limited scanner coverage. Static
  graph: 23 Python files, 92 observed edges, zero cycles.
- Antivirus invocation tested with simulated engine results and an actual
  benign synthetic process for its invocation contract. ClamAV is not
  installed in this development environment. No real antivirus detection,
  live VirusTotal/OSV lookup, Authenticode verification or final signed EXE
  scan was performed. The candidate supplies functionality, not proof of
  zero malware.
- Existing CI workflow remains unchanged. The preceding GitHub PR #2 head
  has one 17/17 successful run and one 16/17 run with a cancelled macOS 3.10
  job (read-only observation). Neither is hosted CI for this candidate.
  No GitHub mutation, merge, tag or release was performed.

---

# Quality report — 0.5.0.dev0 (unpublished candidate)

- Linux/Python 3.12.16 with optional MCP SDK: 268/268 tests passed, including
  actual stdio transport; 39 more tests than the preceding 0.4.0rc1 candidate.
  The existing SDK Pydantic settings warning remains.
- Two offline wheel builds byte-identical, RECORD and packaged schemas
  validated. Fresh dependency-free install: 267 passed, one optional MCP
  test intentionally skipped. SHA256:
  `1a2735d7631dc0cc13410fa7e628ea95cd3b777ea5f85999628254e51267686a`.
- Draft 2020-12 insights schema validated against ten representative new and
  existing result documents, including missing/hash-mismatch evidence.
  Source/test grammar compatible with Python 3.10 (33 files); this is not an
  actual Python 3.10 runtime test.
- Built-in package self-scan complete (29 supported files): 43 low-severity
  review candidates, zero medium/high/critical within scanner coverage.
  Static Python graph has no observed cycles. These checks are not a
  certification of security.
- EXE checks use synthetic PE fixtures only. OSV and VirusTotal service calls
  use mocked responses. No real malware scan, Windows signature validation,
  signed final EXE, external service availability or authenticated evidence
  was tested. Inactive security workflow YAML and full action pins checked;
  existing CI workflow unchanged; hosted CI has not run for this candidate.
- Security evidence is advisory, never release authorization. No GitHub
  writes, merge, tag, or release performed for this development candidate.

---

# Historical quality report — 0.4.0rc1 (published pre-release)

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
