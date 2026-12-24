# FastKiwi DevTools roadmap

## Completed in 0.2.0
- 28 independently implemented built-in rules with location evidence and confidence.
- Explicit all/new quality gates; required analyzer artifacts; severity budgets; expiring suppressions.
- JSON, safe offline HTML, SARIF output; versioned schema and fingerprint.
- Ten external report formats; report error containment, normalization, redaction and deduplication.
- POSIX anchored file reads, portable link/junction checks, path normalization and bounded parsing.
- Multi-project CLI and MCP; three read-only MCP tools.
- Real-project calibration using exact public GitHub source blobs.

## Completed in 0.2.1
- Verified seven upstream golden outputs; fixed local-file SARIF interoperability, indexed artifact and driver-rule references, and ambiguity/traversal rejection.
- Packaged three queryable JSON schemas.
- Added offline reproducibility/RECORD checking and clean-wheel installation gates.
- Prepared CI probes for seven real analyzer binaries and Chromium responsive smoke testing (not yet run).

## Completed in 0.3.0 development
- Metadata-only multi-language plan and six FastKiwi profiles.
- Bounded selected-file review, compact model-friendly tasks and six MCP tools.
- Explicit optional static snapshot execution for Ruff, Bandit and Gitleaks; RDJSON export for Reviewdog.
- Full local release gate verifying declared check states/commit and required engine artifacts; offline multi-project dashboard.

## Next
- Verify adapter compatibility with installed, pinned analyzers and representative source repositories on all platforms.
- Add optional isolated analyzer execution only after a reviewed sandbox/threat model, typed fixed commands and explicit operator approval; never run untrusted repository scripts by default.
- Add semantic identity across source movements without hashing secret text; richer structured locations and rule taxonomy.
- Add reviewed dependency and license inventory adapters, coverage ingestion and source-change detection.
- Performance benchmarks on large Rust/.NET/TypeScript repositories; false-positive triage with labeled fixtures and rule profiles.
- Run hosted CI on Linux, Windows and macOS; SBOM, signed provenance and publish after review.

## 0.4.0.dev0 candidate implemented locally

- Bounded static Python import graph, cycle and reverse-impact analysis.
- Four dependency declaration formats, incomplete CycloneDX component inventory,
  explicit test and coverage evidence, GitLab Code Quality and diagnostic doctor.
- Four read-only MCP tools, bounded paginated findings and advisory line-move hints.
- Seven additional rules and three product profiles.

Still open: authenticated evidence, real installed dependency/relationship and
license inventory, offline/live advisory databases with version matching,
deep cross-language semantic/data-flow engines, safe proposed patch verification,
incremental caching, fuzz/mutation campaign, larger labeled precision benchmarks,
central portfolio rollout, real device tests, IDE integrations, PyPI publishing,
signed attestations and full candidate hosted CI. No claims of completion here.

## 0.4.0rc1 candidate

Local OSV record matching (exact version and supported SemVer timelines) and
limited npm declared-license policy are implemented, with fail-closed results
and budget tests. Nested JUnit aggregate validation and seeded graph/interval
probes are included. Full ecosystem range resolution, authenticated/up-to-date
OSV databases, installed-license verification and exhaustive fuzz/mutation
testing remain future work. Hosted CI for this candidate is required.

## 0.5.0.dev0 (unpublished)

Implemented: bounded Python input-flow rules, exact-hash reputation, explicit
online OSV lookup, PE preflight, local candidate snapshot verification, CodeQL
severity mapping and GitHub alert evidence review. Remaining: live service
validation under permitted credentials, full installed dependency graph,
cross-language/global taint analysis, authenticated CI/security evidence,
fuzz/mutation and precision benchmarks, Windows antivirus and Authenticode
verification using actual signed release binaries, multi-platform hosted CI
and approved publishing. No preflight result certifies absence of malware.

## 0.5.1.dev0

Local ClamAV invocation and evidence cross-checking are implemented. Validate
the actual scanner on an isolated machine with a current official database,
actual final release artifacts and independent antivirus/Authenticode checks.
Run hosted CI for the exact new commit before considering a release.

## 0.6.0.dev0

See DEVELOPMENT_TRACKER.md for the 100-item backlog. The priority development
candidate implements new local code, update, dependency and release-review
capabilities. External engines, Windows scans, actual-device tests, hosted CI,
signed provenance, independent benchmarks and portfolio rollout remain
separate evidence or authorization requirements. Avoid redundant testing:
use focused regression tests for meaningful changes, a final suite, and
platform/external validation only where needed.
