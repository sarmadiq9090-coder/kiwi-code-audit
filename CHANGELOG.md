# Changelog

## 0.6.2.dev0 — integrated review candidate

- Consolidate 0.6.1.dev0 security, executable/reputation, advisory history, data-only rule packs, expanded inventories and 13 MCP tools with rc2/rc3 coverage and precision fixes.
- Preserve the current main CI matrix, not the obsolete macOS runner requirements.
- Increase explicit OSV query capacity to 1,000 distinct packages (batches of 50), including validated complete history comparisons; partial failures remain incomplete.
- Integration and package evidence is in QUALITY.md. No release approval claimed.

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

## 0.5.0.dev0 — unpublished security candidate

- Three bounded Python input-flow rules, for 38 built-in checks.
- CodeQL SARIF severity and precision support; explicit GitHub alert review.
- Opt-in OSV batch lookup and VirusTotal hash-only reputation lookup.
- Final EXE SHA-256 and PE preflight, same-hash historical reputation and age guard.
- Read-only two-snapshot candidate verification and an eleventh MCP tool.
- Inactive full-commit-pinned GitHub CodeQL and Dependency Review example.
- Additive insight schemas and regression tests.

## 0.5.1.dev0 — unpublished artifact-security candidate

- Optional local ClamAV execution against a bounded private byte snapshot,
  with official-signature and freshness flags, explicit isolation, and no shell.
- Cross-check single-file verdict, scan counts, signatures, exit status,
  original and snapshot bytes. Missing, contradictory or failed evidence is
  incomplete; detections remain visible without raw engine messages.
- Combine the local scan and VirusTotal hash evidence with EXE preflight.
- Additive insight schema, synthetic execution-contract and regression tests.
- No real scanner availability or malware-free result claimed.

## 0.6.0.dev0 — priority development candidate (unpublished)

- Twenty-five additional bounded native review rules (63 total), more
  language detection and five additional declaration formats.
- Release artifact sets and hash-bound declared security evidence; Windows
  signature/Defender example exporters pending actual Windows validation.
- Grype/Trivy package reports and flat CycloneDX component evidence.
- Dependency snapshot comparison and project-health summary, two new
  read-only MCP tools (13 total), finance and web project profiles.
- Explicit OSV watch comparisons and reviewed digest-pinned data-only literal
  packs for continuous updates, optional offline HTML reports.
- Inactive Dependabot example; no automatic executable or library updates.

## 0.6.1.dev0 — unpublished maintenance candidate

- Scheduler-ready OSV refresh command with a bounded, append-only local
  history, automatic same-inventory comparison, and explicit network consent.
  Incomplete live results never replace the latest complete baseline.
  Inventory changes are reported distinctly and begin a separate comparison
  baseline; missing advisory matches are not evidence of remediation.
- Shared review metadata and package identity helpers remove the observed
  deferred-import cycle without changing existing public report shapes.
- No background scheduler, remote code installation, hosted workflow,
  publication or release is enabled by default.
