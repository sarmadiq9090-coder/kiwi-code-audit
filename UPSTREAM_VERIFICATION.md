# Upstream interchange verification — 0.2.1

The following public golden outputs were fetched through GitHub and read as data, never executed. The original third-party fixture payloads are not bundled. Each row identifies the repository path and exact Git blob SHA (not a commit SHA). The Ruff stdout JSON and first OSV SARIF object were extracted from their snapshot wrappers. OSV and Ruff used the synthetic lexical source root `/path/to` supplied by their snapshots; no corresponding files were opened.

| Fixture | Repository path | Git blob SHA | Result |
|---|---|---|---|
| Gitleaks JSON empty | [gitleaks/gitleaks/testdata/expected/report/empty.json](https://github.com/gitleaks/gitleaks/blob/HEAD/testdata/expected/report/empty.json) | `fe51488c7066f6687ef680d6bfaa4f7768ef205c` | 0 findings; complete |
| Gitleaks JSON | [gitleaks/gitleaks/testdata/expected/report/json_simple.json](https://github.com/gitleaks/gitleaks/blob/HEAD/testdata/expected/report/json_simple.json) | `21e3c604fa86f090acb44627ef88752ff47f9dd0` | 1 finding; complete |
| Gitleaks SARIF (generic adapter) | [gitleaks/gitleaks/testdata/expected/report/sarif_simple.sarif](https://github.com/gitleaks/gitleaks/blob/HEAD/testdata/expected/report/sarif_simple.sarif) | `8197de32f768e3253b61338f550c8db20d7454af` | 1 finding; complete |
| Ruff check JSON (stdout snapshot) | [astral-sh/ruff/crates/ruff/tests/snapshots/integration_test__stdin_json.snap](https://github.com/astral-sh/ruff/blob/HEAD/crates/ruff/tests/snapshots/integration_test__stdin_json.snap) | `832bc6ee2f78fa730aa92d0f31404c2aed588080` | 1 finding; complete |
| OSV-Scanner SARIF (first snapshot object) | [google/osv-scanner/internal/output/__snapshots__/sarif_test.snap](https://github.com/google/osv-scanner/blob/HEAD/internal/output/__snapshots__/sarif_test.snap) | `99dfe531e5199fe5745f05e1d13e862d2ed0e3a1` | 2 findings; complete |
| Semgrep SARIF | [semgrep/semgrep/cli/tests/default/e2e/snapshots/test_output_sarif/test_sarif_output/notrace-eqeq/results.sarif](https://github.com/semgrep/semgrep/blob/HEAD/cli/tests/default/e2e/snapshots/test_output_sarif/test_sarif_output/notrace-eqeq/results.sarif) | `c6fbece79d02b4720c246823ebf941bb03309de5` | 1 finding; complete |
| Semgrep SARIF (error notification) | [semgrep/semgrep/cli/tests/default/e2e/snapshots/test_output_sarif/test_sarif_output_when_errors/results.sarif](https://github.com/semgrep/semgrep/blob/HEAD/cli/tests/default/e2e/snapshots/test_output_sarif/test_sarif_output_when_errors/results.sarif) | `c8b69f9dedcf3f7c0a7a0180f0f86e5cfb55fad2` | 0 findings; incomplete, 1 reported error |

All seven import observations matched expectations. In particular, the OSV snapshot exposed a genuine compatibility gap in 0.2.0: local absolute file URIs were previously rejected. 0.2.1 accepts only lexically in-scope native local file URIs; remote authorities, traversals, unrecognized bases, inconsistent references and malformed indexes remain rejected. The Semgrep error snapshot confirms that an error notification makes a report incomplete even when its executionSuccessful field is true.

These observations demonstrate report-interchange compatibility with those particular upstream golden outputs, **not** execution of the analyzers or verification of current live advisory data. Independently written tests reproduce the relevant format shapes.
