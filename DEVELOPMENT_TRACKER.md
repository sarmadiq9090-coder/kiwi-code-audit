# FastKiwi development tracker — the 100 requested improvements

Status is deliberately conservative: **L** = local capability implemented (not
a security certification); **P** = partial capability; **E** = external
engine/platform/data/approval needed; **O** = open. Previous local features
remain included. Prioritize correctness, security and real product use. Do
not add redundant tests, run expensive scans without clear benefit, or infer
production readiness from a benchmark or number of rules.

| # | Improvement | Status and next action |
|---:|---|---|
| 1 | Hosted CI | E — new exact commit needs authorized GitHub upload and CI. |
| 2 | AST analysis | P — bounded Python AST; broaden semantic coverage only where useful. |
| 3 | Interprocedural data flow | P — modeled local flow; full cross-file analysis remains open. |
| 4 | SQL injection | P — local source-to-sink and lexical candidates; use specialist SAST. |
| 5 | XSS | P — unsafe HTML/template candidates; review escapes and framework semantics. |
| 6 | Command injection | P — multiple language candidates; specialist analysis remains needed. |
| 7 | SSRF | P — local input-to-HTTP review, not full network policy proof. |
| 8 | Path traversal | P — local input-to-file operations; verify containment and authorization. |
| 9 | Authentication/authorization | O — product-specific test cases and review. |
| 10 | Weak cryptography/storage | P — selected hash/TLS findings; storage policies need product tests. |
| 11 | Exposed API keys/passwords | P — built-in patterns and Gitleaks integration; no universal detection. |
| 12 | Git history secrets | E — authorized history scan on approved local clone. |
| 13 | CodeQL | P — SARIF severity mapping, alert import and inactive workflow; hosted run needed. |
| 14 | Semgrep | P — SARIF adapter and CI probe; real project calibration needed. |
| 15 | Gitleaks | P — JSON import and trusted static runner; real history coverage open. |
| 16 | Bandit/Ruff | P — existing imports/runners; exact candidate hosted probes needed. |
| 17 | Trivy | P — package report subset and planner hint; run actual engine separately. |
| 18 | Syft/Grype | P — CycloneDX graph and Grype report subset; actual runtime validation needed. |
| 19 | OSV-Scanner | P — SARIF and opt-in querybatch/watch; live service validation needed. |
| 20 | GitHub advisories | P — OSV matches and explicit Code Scanning alerts; authenticated advisory feed open. |
| 21 | Dependabot | E — inactive example; enable and review per repository with owner. |
| 22 | Rust audit/Clippy | P — lexical rules, Clippy adapter, planner hints; Cargo Audit integration pending. |
| 23 | C#/.NET/Roslyn | P — lexical rules and SARIF import; actual project build required. |
| 24 | Python | P — AST and scoped input-flow; no full data flow guarantee. |
| 25 | JS/TS/Electron | P — lexical security candidates and ESLint import; deep browser/IPC review open. |
| 26 | C/C++ | P — source detection, selected string/shell rules; dedicated compiler analysis open. |
| 27 | Java/Kotlin/Android | P — selected rules and device checklist; actual Android tests open. |
| 28 | Go/Dart/Flutter | P — language detection, TLS rules and hints, no exhaustive semantic analysis. |
| 29 | Docker/GitHub Actions | P — pinning, permissions and inline risk candidates; full config parsing open. |
| 30 | Old/unused dependencies | P — exact inventory/changes; freshness and usage analysis open. |
| 31 | Direct/transitive dependencies | P — nine declaration subsets and declared SBOM edges, no verified installed graph. |
| 32 | Vulnerable code reachability | O — dedicated engine/verified call graph needed. |
| 33 | Vulnerability prioritization | P — severity preserved; reliable exploitability/context evidence open. |
| 34 | Offline vulnerability data | P — explicit local OSV records; maintained offline database distribution open. |
| 35 | CycloneDX/SPDX | P — declaration-only CycloneDX export and graph import; full SPDX export open. |
| 36 | License policy | P — selected declared SPDX IDs; actual installed license and legal review open. |
| 37 | Suspicious packages | P — source-format checks, advisory review; provenance/publisher trust open. |
| 38 | VirusTotal | P — hash-only API/report paths; permitted real API access needed. |
| 39 | ClamAV | E — trusted wrapper tested synthetically; real scanner and current signatures needed. |
| 40 | Microsoft Defender | E — interactive Windows example and evidence checks; Windows runtime unavailable. |
| 41 | EXE/DLL/MSI | P — bounded PE EXE preflight, package SHA/evidence checks; real artifacts required. |
| 42 | APK/AAB | P — release manifest and antivirus evidence; Android signing/device checks open. |
| 43 | Archive/installers | P — bounded ClamAV request limits; actual unpacker coverage not verified. |
| 44 | Suspicious executable behavior | P — PE structure and antivirus evidence; runtime behavior review open. |
| 45 | Authenticode | E — Windows exporter and expected certificate requirement; actual signature check needed. |
| 46 | Release SHA-256 | L — bounded manifest covers all selected output files. |
| 47 | Detect changed release files | L — compare exact path, size and digest; recheck mutable observations. |
| 48 | Sandbox tests | E — use a real isolated, explicitly authorized environment; no automatic target execution. |
| 49 | Unified antivirus evidence | P — ClamAV, Defender and reputation evidence checks; independent trust needed. |
| 50 | Release evidence gate | P — nonzero for incomplete or flagged evidence; actual publish gate needs authorized CI. |
| 51 | Logic defects | P — selected static quality checks; behavior requires product tests. |
| 52 | Memory/resources | O — focused language-specific profilers/analyzers. |
| 53 | Performance bottlenecks | O — measure actual usage first; avoid synthetic busywork. |
| 54 | Race conditions | O — concurrency-specific analysis only for relevant products. |
| 55 | Dead/duplicate code | P — dedicated engine recommendations; semantic duplicate detection open. |
| 56 | Complexity | P — estimated Python functions; broader metrics open. |
| 57 | Project architecture | P — static Python graph, cycle/impact and metadata planning; shared helpers remove the observed deferred-import cycle. |
| 58 | Database transactions | O — product-specific consistency tests. |
| 59 | API contracts | P — web profile checklist; real schemas/tests needed. |
| 60 | Finance precision and reconciliation | P — finance profile checklist; real ledgers and invariants needed. |
| 61 | Test coverage | P — Cobertura/LCOV evidence import; actual coverage run needed. |
| 62 | Fuzz testing | O — use targeted fuzzing only for high-risk input parsers. |
| 63 | Mutation testing | O — use selectively when test weakness warrants cost. |
| 64 | Input boundaries | L — meaningful bounded parsing and regression fixtures; no exhaustive claim. |
| 65 | Flaky tests | O — use real CI history only when instability observed. |
| 66 | Cross-platform compatibility | E — exact candidate Windows/macOS CI and appropriate device checks. |
| 67 | Scan speed/memory | O — measure representative repositories when needed. |
| 68 | Parallel scanning | O — only if measured latency warrants complexity. |
| 69 | Incremental cache | O — only with safe invalidation and measured benefit. |
| 70 | Changed-file impact | P — selected-file review and static Python reverse imports. |
| 71 | Reduce duplicate/false positives | P — deduplication, confidence and explicit candidate wording. |
| 72 | OWASP benchmark | O — a labeled representative benchmark, not just synthetic fixture counts. |
| 73 | Competitor benchmarking | E — installed versions, representative corpora and consistent conditions. |
| 74 | MCP | L — 13 read-only tools; actual local stdio integration tested. |
| 75 | AI-agent compatibility | P — standard local MCP; vendor-specific client integration open. |
| 76 | Token-efficient reports | L — compact grouped tasks, byte-bounded pages and project summary. |
| 77 | File/line/function location | P — source path/line; richer function context open. |
| 78 | Suggested remediation | L — fixed native remediation and verification tasks. |
| 79 | Prioritized repair tasks | L — compact severity/occurrence ranking. |
| 80 | Agent repair instructions | L — compact suggested actions; no automatic trusted fix. |
| 81 | Proposed change verification | P — bounded before/after comparisons, not functional proof. |
| 82 | Re-audit and compare | L — compatible prior baseline and exact dependency snapshots. |
| 83 | Prompt-injection protection | P — no raw source/messages or executable rules; agent trust boundaries still required. |
| 84 | Permissions | L — read-only MCP, controlled CLI, no publishing or automatic editing. |
| 85 | GUI | P — offline HTML insight dashboards; desktop GUI not built. |
| 86 | Portfolio dashboard | P — existing offline batch dashboard; central deployment open. |
| 87 | Independent domain assessments | P — source severity and coverage summary; no arbitrary numeric score. |
| 88 | Historical tracking | P — scheduler-ready append-only OSV history and explicit dependency snapshots; central service open. |
| 89 | Export reports | P — JSON, HTML, SARIF; PDF not required for current workflow. |
| 90 | IDE integrations | O — prioritize VS Code only if users need it. |
| 91 | GitHub/GitLab/CI | P — existing exports/templates; actual activation needs approval. |
| 92 | Product profiles | L — FastKiwi, finance and web review checklists. |
| 93 | Custom policies | L — explicit policies and separately reviewed data-only literal packs. |
| 94 | Signed build provenance | E — verify actual attestations from authorized build. |
| 95 | Release readiness | P — hash sets and declared evidence checks, not a publication decision. |
| 96 | Installer/update/uninstall | E — run actual signed installers on approved test devices. |
| 97 | Extensible plugins | P — data-only rule packs, not arbitrary executable plugins. |
| 98 | Official packages/documentation | P — local wheel and English docs; publish only after approval and CI. |
| 99 | Independent self-review | P — local agent/code review and regression tests; external professional audit open. |
| 100 | Apply to FastKiwi products | E — individually approved repositories, purpose-specific policies and real builds. |

## Continuous updates added after the 100-item request

The OSV watch command, digest-pinned local rule packs and inactive Dependabot
template are included. No remote code is automatically executed, and the
schedule must be explicitly configured. Live service checks and external
platform evidence remain outstanding.
