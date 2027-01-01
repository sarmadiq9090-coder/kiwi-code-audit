# Changelog

## 0.4.0rc3 — candidate

- Classify narrowly recognized shell PEM-boundary processing as a separate medium-severity review candidate (KCA005); all other private-key markers keep KCA002.
- Report vendor/test/other path counts for Rust unsafe and transmute candidates and prioritize other paths in compact review without suppressing findings or changing Rust gate severity.
- Add positive and negative regression cases. No release approval claimed.

## 0.4.0rc2 — candidate

- Distinguish total/per-file read budget exhaustion from unreadable or unparseable source.
- Expand bounded structure and finding-page defaults; configurable CLI structure/impact budget.
- Improve empty HTML-clear precision and test-context review guidance without weakening gate policy.
- Add regression and transport coverage; no release approval claimed.

## 0.3.0

- Stack discovery and FastKiwi profile-specific quality check recommendations.
- Truly selected-file, fail-closed incremental review; compact AI repair tasks, bounded locations and omission counts.
- Six read-only MCP tools, strict schema resources, offline portfolio dashboard.
- Explicit static snapshot execution for trusted Ruff, Bandit and Gitleaks binaries.
- Local full release policy and declared CI/commit evidence gate; no release publishing or provenance claims.
- Reviewdog RDJSON export and real parser CI probe.

## 0.2.1

### Fixed
- Import native local SARIF file URIs within the approved project root without dereferencing them.
- Resolve single-level artifact indexes and driver rule indexes, rejecting invalid, conflicting, cyclic and duplicate references.
- Reject remote authorities and encoded absolute paths under explicit relative SARIF source bases.

### Added
- Offline installed schemas: `kiwi-code-audit --schema report|policy|batch`.
- Seven upstream golden-output compatibility observations with exact blob identifiers.
- CI probes for seven analyzers on self-generated fixtures and a Chromium responsive smoke test.
- Deterministic wheel/RECORD verification and clean-install gate.
- Sixteen new regression tests; refreshed examples and quality documentation.

## 0.2.0
- Twenty-eight built-in rules, ten external report formats, three MCP tools.
- Multi-project batch audit, versioned reports, policies, baseline and suppression workflows.

## 0.4.0.dev0 — unpublished candidate

- Seven additional review rules (four Python AST candidates, three Android/Kotlin lexical candidates).
- Graph, changed-file impact, finding pagination, explicit quality evidence, dependency inventory, declaration-only CycloneDX export, advisory relocation hints and doctor.
- Four read-only MCP tools, seven packaged schemas, GitLab Code Quality output and three additional product profiles.
- Older 0.3.0 baselines intentionally remain version-incompatible. No weakening of release gates.

## 0.4.0rc1 — candidate for review

- Explicit offline OSV advisory records, exact-version and bounded SemVer timeline matching, unsupported range diagnostics.
- Declared npm license review against an explicit limited allowlist; unknown or conflicting declarations fail closed.
- Reject ambiguous npm alias identities and mismatched nested JUnit aggregates; strengthen malformed-evidence handling.
- Deterministic randomized regression probes for SCC and SemVer intervals.
- No network-based advisory coverage, verified license text, release authorization, or modified CI gates.
