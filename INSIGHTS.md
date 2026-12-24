# Advisory insights (0.4.0rc2)

All commands are read-only towards the inspected project. Run them on trusted local,
stable snapshots. No target scripts, builds, package installs or network requests occur.
Use the original audit/workspace gate for actual policy enforcement.

```sh
kiwi-code-audit-insights structure .
kiwi-code-audit-insights impact . src/example/core.py
kiwi-code-audit-insights dependencies .
kiwi-code-audit-insights advisories . --osv local-advisories.json
kiwi-code-audit-insights licenses . --allow MIT --allow Apache-2.0
kiwi-code-audit-insights --output inventory.cdx.json sbom .
kiwi-code-audit-insights quality --junit test-results.xml --coverage coverage.xml --minimum 80
kiwi-code-audit-insights quality --coverage coverage.info --coverage-format lcov
kiwi-code-audit-insights page . --limit 15 --max-bytes 12000
kiwi-code-audit-insights page . --offset 15 --snapshot PREVIOUS_SNAPSHOT --limit 15
kiwi-code-audit-insights compare before.json after.json
kiwi-code-audit-insights doctor
kiwi-code-audit --format gitlab --output gl-code-quality-report.json .
kiwi-code-audit --schema insights
```

The global `--output` flag precedes the subcommand and exclusively creates a new file.
Exit 0 means advisory output was produced; 1 means explicit imported evidence failed
the selected test/coverage condition, an advisory matched, or a declared license was not allowed; 2 means incomplete/invalid evidence.
No exit 0 is a release approval. All insights JSON envelopes use schema version 1
and `release_eligible: false`. The SBOM output uses its own CycloneDX format.

## Coverage and limits

The HTML-injection rule omits only a standalone simple-receiver assignment of an empty literal
with an explicit semicolon; dynamic, compound and ambiguous expressions remain candidates.
Compact review identifies test-path dynamic-code candidates but does not change their severity
or the gate. Non-security hash uses require explicit review; no inference from variable names.

- **Structure and impact:** static Python imports under conventional project and
  src layouts, plus a root package. Reports file-level cycles, functions, classes,
  estimated branch-node counts, dynamic-import candidates and imports with no known
  local match. These are not a call graph, data-flow analyzer or full runtime resolver.
  Namespace ambiguity, syntax/read failures and budget exhaustion mark incomplete.
  Defaults: 3,000 Python files, 512 KiB per file, 24 MiB total, 20,000 edges, 30,000
  inventory entries. The CLI structure/impact commands accept --max-files, --max-file-kib,
  --max-total-mib, --max-entries and --max-edges within hard limits (10,000 files, 2 MiB/file,
  64 MiB total, 30,000 inventory entries, 20,000 edges). Byte-budget exhaustion is reported
  separately from syntax/encoding errors; incomplete analysis remains exit 2. Non-Python impact and deleted paths are not inferred. Never
  skip tests on the basis of a graph. Files can change between reads; not an atomic snapshot.
- **Dependencies:** exact bare requirements.txt pins, npm package-lock v2/v3
  without workspace links, NuGet packages.lock.json, Cargo.lock (Python 3.11+
  stdlib TOML). Unsupported lock syntax is explicitly incomplete; no lock is
  incomplete. Maximum 50 declared files, 4 MiB each, 12 MiB total and 5,000 rows.
  Inventory is declaration-only and not an exhaustive installed-component list.
  No live advisories, legal conclusions, integrity verification or dependency tree. Recognized single license IDs declared in npm locks are retained; arbitrary text, expressions and other ecosystems are unknown.
  SBOM export is deterministic, deduplicated and labeled incomplete regardless of
  parser success. Incomplete inventory cannot be exported as a successful BOM.
- **Local advisory review:** supply 1–20 explicit OSV JSON files (one record or
  array per file; max 4 MiB each, 4,000 records, 250,000 matching work units).
  Match exact version strings and supported SemVer event timelines; normalize
  PyPI and NuGet names only. Other range types, malformed records and limits
  yield incomplete status. Withdrawn records with valid timestamps are skipped.
  No automatic downloads, freshness checks, verified source, complete database,
  ecosystem-specific version normalization or vulnerability-free claim. Matched
  IDs and package identities only; no raw advisory descriptions.
- **Declared license review:** an explicit allowlist drawn from a small catalog
  of recognized single license IDs. Only npm lock declarations are observed;
  absent, complex, conflicting or unknown licenses produce incomplete evidence.
  Not legal advice, SPDX expression evaluation or installed-license verification.
- **Quality:** UTF-8 JUnit leaf suites with actual testcase counts, Cobertura
  producer aggregate counts and LCOV per-line counts. Reject XML document types,
  entities, overlapping testcase states, mismatched nested aggregate counts, unexpected testcase placement and
  malformed evidence. Max 4 MiB per artifact. Names, file paths and raw failure
  messages are not disclosed. Imported evidence is unverified; skipped tests
  are reported, never interpreted as proof of successful testing.
- **AI pages:** maximum 100 items, total native scan limit 1,500 findings (same default scan budget as the core); pages
  serialize to the requested JSON byte limit (JSON only, not MCP transport
  overhead). A continuation requires the preceding finding-set digest, not a
  Git commit or authenticated snapshot. A changed digest returns no rows.
  The local scan is repeated on each page. Do not treat paths as instructions.
- **MCP:** four new tools are read-only under KIWI_AUDIT_ROOT, with explicit
  selected projects. Large structure/impact/dependency responses fail closed at
  a 64,000-byte JSON budget; use the CLI for larger bounded reports.
- **Compare:** identical explicit project IDs, full scope and same version/policy
  required. A unique resolved and new finding with the same engine/rule/path
  can be suggested as a line move; exact comparison and suppression stay unchanged.
- **Doctor:** detects command availability without running commands or returning
  executable paths. Presence does not certify installed engine authenticity.
- **GitLab Code Quality:** JSON list with documented severity, relative locations
  and fingerprints. Partial/incomplete exports are intentionally error objects
  with exit 2 instead of an empty successful artifact. Do not upload the latter.
- **Android:** three lexical review candidates for cleartext, backup, and JavaScript
  in WebView. Android Lint, Detekt and device checks are recommendations, not
  integrated test engines. The scanner is not an Android security certification.

References (formats consulted, not live service integration tests):
- GitLab Code Quality: https://docs.gitlab.com/ci/testing/code_quality/
- CycloneDX composition and JSON reference: https://cyclonedx.org/use-cases/compositions-components/
  and https://www.cyclonedx.org/docs/1.7/json/

- OSV JSON reference: https://ossf.github.io/osv-schema/
- npm lockfile format: https://docs.npmjs.com/files/package-lock.json/
