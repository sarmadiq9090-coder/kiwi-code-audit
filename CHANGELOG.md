# Changelog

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
