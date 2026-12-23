# Competitive design review

The approach is to combine specialized engines rather than claim parity with them. Reviewed documented capabilities and independently implemented the orchestration and limited review rules; no competitor source code or rule packs were copied.

| Reference | Useful concept | Kiwi 0.2 implementation / remaining gap |
| --- | --- | --- |
| [SonarQube Community Build quality gates](https://docs.sonarsource.com/sonarqube-community-build/quality-standards-administration/managing-quality-gates/introduction-to-quality-gates) | Gate whole project or new code | All/new explicit gates, severity budgets; no Sonar semantic metrics or coverage engine |
| [Semgrep Community Edition](https://docs.semgrep.dev/deployment/oss-deployment) | Custom rules, CI and machine-readable outputs | SARIF import and native catalog; no Semgrep rule parser or dataflow engine |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Redaction, baselines, explicit allowlists | Provider-pattern candidates, no raw snippets, expiring exact suppressions, Gitleaks JSON import; no Git-history scanning |
| [Bandit JSON](https://bandit.readthedocs.io/en/latest/formatters/json.html) | Separate severity and confidence | Normalize severity/confidence and surface errors; AST helper rules; no Bandit execution |
| [Ruff](https://docs.astral.sh/ruff/integrations/) | CI-friendly diagnostic aggregation | Ruff JSON import; no formatting, fixes or linter performance claims |
| [ESLint formatters](https://eslint.org/docs/latest/use/formatters/) | JS/TS diagnostics | JSON import; no plugin execution or full JS parser |
| [OSV-Scanner](https://google.github.io/osv-scanner/) | Dependency advisory matching | SARIF adapter and manifest count; no live advisory lookup or package parsing |
| [GitHub SARIF](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support) | Consistent rule IDs and fingerprints | SARIF input/output and location-based identity; not tested against hosted upload |
| [Cargo external tool integration](https://doc.rust-lang.org/cargo/reference/external-tools.html) | Compiler diagnostic JSON stream | Clippy JSONL import with build-finished check; never starts Cargo |
| [.NET compiler ErrorLog](https://learn.microsoft.com/dotnet/csharp/language-reference/compiler-options/errors-warnings) | Compiler and analyzer SARIF diagnostics | Named .NET SARIF input; no project build |

Adapters normalize documented subsets. They do not prove that tools were executed, that reports were not filtered, or that databases were current. Real-tool interoperability testing, robust parser/data-flow integration, and independent security review remain planned.
