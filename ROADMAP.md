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
