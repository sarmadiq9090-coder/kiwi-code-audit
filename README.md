# Kiwi Code Audit 0.6.0 development candidate

**A bounded, read-only code review and quality-gate orchestrator for developers, CI pipelines, and AI coding agents.**

Kiwi Code Audit is a component of the proposed FastKiwi DevTools collection. It provides 64 independently implemented review rules, a common report format, explicit policy gates, regression comparisons, ten external import formats, offline dashboards, and a restricted optional MCP server. The core requires Python 3.10+ and has no runtime dependencies.

> **Status:** unpublished development candidate. A passing policy is not evidence that a repository has no vulnerabilities. Built-in lexical checks have limited semantic accuracy. External reports are imported, not independently authenticated or executed.

## Installation

From a source tree:
```sh
python -m pip install .
kiwi-code-audit --version
```
From the bundled wheel:
```sh
python -m pip install kiwi_code_audit-0.6.2.dev0-py3-none-any.whl
```

## Workspace and AI-agent integration

**0.6.2.dev0 (unpublished integration candidate):** combines the independently reviewed rc3 precision/coverage changes with the 0.6.1 development security and advisory features. No merged release or live security certification.

**0.4.0rc3 (unpublished candidate):** narrow PEM-boundary processing review and advisory Rust vendor/test/other path hints; all other private-key markers retain high severity. This is not a semantic shell or Rust analysis, and no finding is validated solely by its path.

**0.4.0rc2:** larger bounded Python structure and findings-page budgets, explicit byte-limit diagnostics, configurable CLI structure budgets, conservative empty-HTML-clear precision and contextual review guidance. No test or hash finding is automatically suppressed.

**0.6.0.dev0 (unpublished):** expanded local security candidates and declaration formats; release-directory SHA-256 evidence review; local Grype, Trivy and CycloneDX report import; comparison of exact dependency snapshots; digest-pinned data-only rule packs; opt-in OSV refresh and advisory comparisons; offline HTML insight reports. See [SECURITY_REVIEW.md](SECURITY_REVIEW.md), [UPDATE_POLICY.md](UPDATE_POLICY.md) and [DEVELOPMENT_TRACKER.md](DEVELOPMENT_TRACKER.md). Windows exporter examples and external engines require independent runtime verification.

**0.5.1.dev0 (unpublished security development):** opt-in local ClamAV scanning of an exact artifact snapshot, integrated with EXE preflight and fail-closed scanner evidence. Prior 0.5.0 development adds bounded local input-flow checks, CodeQL security severity, explicit local GitHub alert review, opt-in OSV querybatch, VirusTotal SHA-256 reputation, PE executable preflight and read-only candidate snapshot verification. See [SECURITY_REVIEW.md](SECURITY_REVIEW.md). No automated upload, target-program execution, or release authorization. Trusted external analyzers require explicit opt-in.

**0.4.0rc1 (preceding release candidate):** static Python dependency graph and reverse-impact review, four declared dependency formats, a declaration-only CycloneDX SBOM, explicit JUnit/Cobertura/LCOV evidence, model-friendly bounded finding pages, GitLab Code Quality export, doctor and advisory line-move hints. Seven additional local rules and three profiles. The candidate also supports explicitly selected local OSV records with exact/SemVer matching, and a limited declared-license allowlist review. See [INSIGHTS.md](INSIGHTS.md). These are advisory capabilities; they never replace build, security or release gates.

Version 0.3.0 adds stack discovery, compact repair tasks, changed-file review, opt-in static analyzer execution on bounded source copies, product-specific release gates and an offline portfolio dashboard. The CLI also exports Reviewdog RDJSON. See [WORKSPACE.md](WORKSPACE.md) for usage, mandatory safety boundaries, and example manifests.

## Quick start

```sh
kiwi-code-audit path/to/project
kiwi-code-audit path/to/project --format json --fail-on high
kiwi-code-audit path/to/project --format html --output review.html
kiwi-code-audit path/to/project --format sarif --output review.sarif
kiwi-code-audit --list-rules --format json
kiwi-code-audit --schema report
kiwi-code-audit --schema policy
kiwi-code-audit --schema batch
```

Reports are structured and deterministic for the same inputs and date-dependent policy. Output files are created exclusively and never overwritten. Source files are not modified. JSON/HTML/SARIF do not include raw source excerpts, secret values or arbitrary diagnostic messages. Relative paths and rule IDs can themselves contain sensitive data: inspect output before sharing.

Exit 0: policy passed; exit 1: finding threshold exceeded; exit 2: incomplete scan, incompatible baseline, or invalid input. Exit 2 takes precedence. A scan with no supported sources is incomplete. Incomplete reasons are explicit.

## Built-in scope

Python AST checks include dynamic execution, subprocess/shell execution, unsafe deserialization, TLS verification, temporary files, legacy hashes, archive extraction review and estimated function complexity. JS/TS, Rust, C#, Go, Java, Docker and GitHub Actions checks are lexical review candidates. Common configuration and dependency manifest files receive credential-pattern checks. Run `--list-rules` for IDs, severity, confidence and suggested review actions.

The scanner counts files, lines, dependency manifests, exclusions, and incomplete reasons. Python handles source encoding declarations; other supported text is UTF-8. POSIX source reads are anchored to a checked directory identity and opened without following link components; the portable fallback checks symlinks/reparse points and containment. This is not a filesystem sandbox for an actively mutating, attacker-controlled workspace.

Default budgets are 3,000 attempted source files, 512 KiB per file, 24 MiB total source bytes, 30,000 entries and 1,500 native findings. Limits may be lowered or increased within fixed ceilings. Explicit exclusions are exact directory names; common generated folders are excluded by default. No .gitignore interpretation, repository execution, dependency install, network access, archive expansion or automatic fixes.

## Policy and regression gates

```sh
kiwi-code-audit ./project --policy examples/strict-policy.json --format json --output before.json
# After a reviewed edit, scan again under the same policy and scope:
kiwi-code-audit ./project --policy examples/strict-policy.json --baseline before.json --gate new --format json --output after.json
```

Edit the example's project ID and threshold for your project. The default gate evaluates all active findings; `--gate new` is opt-in and requires a complete, compatible baseline with an explicit matching project ID. It gates new and worsened findings only. Reports keep existing and suppressed findings visible. Baseline comparison uses exact location identities (source, rule, relative path, line); a line move can appear as one resolved and one new finding. This conservative interpretation does not prove semantic identity or authenticate the baseline artifact. Policy or scope changes invalidate comparison; switching only from the all gate to the new gate is permitted.

Policy files use strict JSON with duplicate keys rejected. Supported fields:
- `fail_on`: minimum gate severity; `max_findings_at_or_above`: allowed count (default zero).
- `required_engines`: expected complete imported analyzer artifacts; a missing or incomplete artifact fails closed. This verifies artifact presence/structure, **not** that a scanner actually ran or that its artifact was genuine.
- `suppressions`: exact fingerprint, nonempty reason, owner and ISO expiry date. Suppressions expire automatically and are visible in the report. Fingerprints are location-based, not source hashes; review suppressions after edits. Suppression owner/reason are not copied to output.
- Explicit CLI overrides can change the policy, so keep CI policy and arguments under review.

Schemas: `policy.schema.json`, `report.schema.json`, `batch.schema.json` (manifest), `checks.schema.json`, `changes.schema.json`, and `advisor.schema.json`. The new `insights.schema.json` describes advisory insights. All seven are packaged in the wheel and available offline using `--schema`. The v2 report schema is not baseline-compatible with v0.1 reports.

## External analyzer adapters

Import **explicitly supplied local reports**. The core audit command never starts external programs, installs them, runs project builds, contacts vulnerability databases, or trusts repository commands. The separate opt-in workspace static runner supports three fixed analyzers only (see WORKSPACE.md). Run selected analyzers separately in an isolated, trusted CI job with versions, configs and outputs reviewed.

| Driver | Accepted input |
|---|---|
| bandit | JSON (severity, confidence, errors) |
| ruff | JSON diagnostics |
| eslint | JSON or JSON-with-metadata |
| gitleaks | JSON array |
| clippy | Cargo newline-delimited JSON diagnostics; requires one successful build-finished event |
| semgrep | SARIF 2.1.0, named Semgrep driver |
| codeql | SARIF 2.1.0, named CodeQL driver |
| osv | SARIF 2.1.0, named OSV driver |
| dotnet | SARIF 2.1.0, named C# compiler/Roslyn driver |
| sarif | Generic SARIF 2.1.0 |

```sh
kiwi-code-audit ./project --import-report bandit=bandit.json --import-report ruff=ruff.json --require-engine bandit --format json
kiwi-code-audit ./project --import-report clippy=clippy.jsonl --format html --output rust-review.html
kiwi-code-audit ./project --import-report dotnet=compiler.sarif --format sarif --output combined.sarif
kiwi-code-audit ./project --sarif third-party.sarif --format json
```

Adapters implement documented subsets, tested against independently written fixtures and seven public upstream golden outputs from Ruff, Gitleaks, OSV-Scanner and Semgrep (see UPSTREAM_VERIFICATION.md). For SARIF, relative URI paths, checked native local file URIs inside the selected source root, standard source-root markers, and single-level indexed artifacts and driver rules are supported. No URI is ever dereferenced. Foreign drives, remote authorities and inconsistent index references are rejected. Other URI bases, malformed entries, out-of-scope absolute paths, missing physical locations, traversal and unsupported shapes fail closed. Adapters discard raw code, rendered messages, author data, URLs and secrets. Same location/rule/source is deduplicated, with strongest severity then confidence retained. External severity is normalized; lint or compiler errors are not necessarily security issues. A report may declare success incorrectly; Kiwi cannot detect fabricated or filtered artifacts. OSV import provides dependency findings only when a suitable OSV report is supplied, not a dependency scanner or fresh advisory database.

## Multiple projects

```sh
kiwi-code-audit-batch /absolute/path/to/projects examples/batch-manifest.json
```

Edit manifest names and relative folders. The batch command supports up to ten projects with independent scan gates, bounded per-project limits, and aggregate status. An unavailable project cannot hide other results. The batch command does not run external analyzers or accept baseline paths.

## MCP integration

```sh
python -m pip install '.[mcp]'
```

Configure a local client:
```json
{
  "mcpServers": {
    "kiwi-code-audit": {
      "command": "/absolute/path/to/venv/bin/python",
      "args": ["-m", "kiwi_code_audit.mcp_server"],
      "env": {"KIWI_AUDIT_ROOT": "/absolute/path/to/approved/projects"}
    }
  }
}
```

Use the virtual environment's Windows interpreter path on Windows. The local stdio server exposes thirteen tools: `audit_project`, `audit_projects` (up to five), `list_rules`, `plan_project`, `review_compact`, `review_changes`, `analyze_structure`, `impacted_files`, `audit_page`, `inventory_dependencies`,  `verify_candidate_snapshots`, `compare_dependency_snapshots`, and `review_project_health`. Projects must be explicit relative directories below the configured root. Traversal, symlinks and junctions in project path components are denied. MCP uses smaller response/scan budgets and cannot import arbitrary report files, write files or override suppression/baseline policies.

## Real-project calibration and testing

A read-only calibration was performed against all 30 retrieved supported source/configuration files from GH Release Preflight v0.3.0 at commit `4cdb284bf19d822652926d97558ec1c869cc2040`. Each Git blob digest was independently checked. See the report example and QUALITY.md. This is a limited static observation, not an independent security audit.

```sh
python -m pip install -e '.[mcp]'
python -m unittest discover -s tests -v
```

A multi-platform GitHub Actions test definition is included, with seven pinned or runner-provided analyzer probes on generated fixtures, three production static-runner probes, Reviewdog parser verification, deterministic wheel/RECORD verification and Chromium layout checks. See the current GitHub Actions run for hosted results. The standalone probes execute only self-generated test fixtures, and are not part of the production scanner. See QUALITY.md, UPSTREAM_VERIFICATION.md, COMPETITIVE_REVIEW.md and ROADMAP.md.

MIT license. No third-party source or rule packs were imported.

### Recurring advisory checks

Use `kiwi-code-audit-insights osv-refresh PROJECT --history-dir TRUSTED_DIRECTORY --allow-network` with an explicitly approved scheduler. It saves each report outside the project, reuses only a complete baseline, flags changed inventories and never downloads executable updates. See [UPDATE_POLICY.md](UPDATE_POLICY.md).
