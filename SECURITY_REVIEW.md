# Security and executable review — 0.6.0.dev0

This is an unpublished development candidate. Use its findings as review
candidates, not a security certificate. The tool never executes a target program, installs its dependencies, uploads a file, changes a repository, or authorizes a release. Optional local ClamAV invokes only a trusted operator-selected scanner on a private byte snapshot in an isolated runner.

## Source and dependency security

- KCA115: local input flowing into an SQL-like execution call.
- KCA116: local input flowing into a recognized shell execution call.
- KCA117: local input flowing into dynamic Python execution.
- Imported CodeQL SARIF maintains security-severity and precision metadata.

The new AST checks are bounded, intra-scope approximations of selected Python
sources, assignments and sinks. SQL-like methods are not necessarily SQL;
frameworks, complex control flow, wrappers and other languages are not fully
modeled. No finding does not establish non-exploitability. Use dedicated
analyzers and human review.

```sh
kiwi-code-audit path/to/project --fail-on high
kiwi-code-audit-insights osv-online path/to/project --allow-network
kiwi-code-audit-insights verify-candidate before-source after-source --project-id demo
```

The OSV query sends only normalized declared ecosystem/package/version tuples
to api.osv.dev, not source files or credentials. Package names can themselves
be private. Use this opt-in only when their disclosure is permitted. Maximum
1,000 distinct tuples in batches of 50; incomplete inventory, service failures or additional result pages
are incomplete, not a clean result. Declared dependencies are not equivalent
to all installed or transitive dependencies. Offline OSV evidence remains
available. The candidate verification compares two explicit local directories;
it neither applies a patch nor proves Git identity or functional correctness.
The MCP server exposes this local operation, but no new network operations.

## GitHub integration

Review [examples/github-security.yml](examples/github-security.yml) before
enabling anything. It is an inactive template, not an installed workflow.
It uses full commit pins, a Python CodeQL security-extended configuration and
Dependency Review for pull requests. Enable only with owner authorization,
appropriate GitHub Code Security availability and compatible CodeQL settings.
Review Dependabot and secret-scanning settings separately. Import existing
CodeQL SARIF through the regular external analyzer interface. For previously
exported GitHub Code Scanning alert pages use:

```sh
kiwi-code-audit-insights github-alerts --input alerts-page-1.json --ref refs/heads/main --commit YOUR_EXACT_40_CHARACTER_COMMIT
```

Add one --input per explicitly exported page. The import checks the ref and
commit of open alert instances, location, severity and duplicate identities;
it cannot prove pagination completeness, scanner execution or authenticated
provenance. No GitHub token is requested by this command. The GitHub example
has not been run in hosted CI.

## Final Windows executable preflight

Build and sign the final release artifact in an authorized clean build system.
Inspect that exact artifact (maximum 128 MiB; larger installers require other
tools). Never execute an unknown binary as a safety test.

```sh
kiwi-code-audit-insights artifact-hash dist/app.exe
kiwi-code-audit-insights exe-preflight dist/app.exe
kiwi-code-audit-insights exe-preflight dist/app.exe --vt-report private-vt-report.json
```

The report checks SHA-256, byte length, PE architecture, header/section bounds,
writable-executable sections and the structural presence of an embedded
PKCS#7 certificate table. It does **not** verify the Authenticode signature,
certificate trust, revocation, timestamp, all loader semantics or malware.
No binary is launched or modified. The explicitly selected local VirusTotal
file report must use the API v3 file object envelope, match the final SHA-256
and contain documented analysis statistics and timestamp. Local evidence
provenance is unverified. Reports more than 30 days old (configurable from
1 to 365 days) or over five minutes in the future are incomplete.

### Optional local ClamAV scan

Use a current, trusted ClamAV installation and a freshly updated official
signature database. Update that installation separately using FreshClam.
Do not download or install software from the audited project. A credential-free
isolated, network-restricted runner with resource/disk quotas is required; the
flag is an operator acknowledgement, not a sandbox.

```sh
kiwi-code-audit-insights scan-artifact dist/app.exe --clamav-dir /usr/bin --isolated-runner
kiwi-code-audit-insights exe-preflight dist/app.exe --clamav-dir /usr/bin --isolated-runner --vt-report private-vt-report.json
```

On Windows substitute the installed trusted ClamAV directory containing
clamscan.exe. Supply an absolute scanner directory outside the artifact's
directory. The scanner receives a private snapshot of the selected bytes,
not the original pathname, and no shell or credential environment. It cannot
quarantine or remove the original using this fixed command. The original and
snapshot bytes are checked again after scanning. The tool requests official
signatures, a maximum database age of three days, bounded scan size,
time and recursion, and alerts for encrypted, broken and limit-exceeding
content. The local executable/database remain operator-trusted, not
cryptographically authenticated by Kiwi. Missing installations, errors,
timeouts, oversized/unrecognized logs, changed bytes, warnings and
contradictory or absent single-file verdicts are incomplete. Detections
(including heuristic or limit alerts) require review; engine exit 0 alone is
insufficient. Raw output and detection strings are discarded. Logs are
bounded at ingestion; enforce disk quotas on the isolated runner during
scanning as well. A zero-detection review is not a proof of zero malware.

Test coverage includes mocked scanner outputs and an actual synthetic
process harness for the invocation contract. This is not an executed ClamAV
malware test; real engine validation is required on an isolated machine.

### Optional direct VirusTotal reputation

Use only with a VirusTotal API plan/terms that permit your use. The public API
has restrictions on commercial products/services and business workflows.
Set KIWI_VT_API_KEY securely in the local process environment, never in the
repository, command line, report or chat. The confirmation flag acknowledges
the operator's permitted use; it is not an automated license check.

```sh
kiwi-code-audit-insights vt-lookup --sha256 YOUR_EXACT_LOWERCASE_SHA256 --allow-network --confirm-permitted-use
kiwi-code-audit-insights exe-preflight dist/app.exe --vt-lookup --allow-network --confirm-permitted-use
kiwi-code-audit-insights vt-report private-vt-report.json --sha256 YOUR_EXACT_LOWERCASE_SHA256
```

A single HTTPS GET to the fixed VirusTotal host sends the hash, never the
binary. A hash can disclose that an organization uses a particular artifact;
authorize even hash lookups. No automatic submission, rescan, redirect or
retry. Unknown hashes, malformed evidence, unavailable service, missing
completed verdicts or stale reports must not be read as clean. Malicious or
suspicious detections must be investigated; isolated false positives are
possible, and zero detections are not proof of zero malware.

### Required independent checks for a release

1. Record SHA-256 of each final EXE/installer and retain the exact artifact.
2. On an isolated updated Windows test environment, scan a copy with current
   Microsoft Defender or an approved antivirus; confirm protection and
   security-intelligence currency. Scanning software may quarantine a copy.
   Review the actual scan results and protection history; do not infer
   “clean” from a command returning successfully.
3. Check the original artifact with PowerShell
   `Get-AuthenticodeSignature -LiteralPath 'C:\\Release\\app.exe'`. Verify
   Valid status and expected trusted signer, timestamp and chain requirements.
   Also review dependencies, build provenance and signing process.
4. Compare the hash again before delivery. Obtain appropriately licensed
   multi-engine evidence for the exact hash if available, and investigate
   flagged, unknown or incomplete results. Keep the test and release evidence
   bound to the same binary. A new build/signature needs new evidence.
5. Complete independent hosted CI, application smoke tests and authorized
   release approval. Do not ship on the strength of preflight alone.

A report with exit 0 is advisory, not release permission. Exit 1 indicates a
finding or flagged reputation/review, and exit 2 indicates incomplete evidence
or invalid input, including if a flagged artifact also has incomplete evidence.
The advisory JSON always has release_eligible=false. EXE reports include an optional antivirus result; antivirus_scan_executed is true only when the local requested scanner run has complete evidence. signature_verified remains false. The scanner report alone does not establish safety.

## References

- [GitHub CodeQL advanced setup](https://docs.github.com/en/code-security/code-scanning/creating-an-advanced-setup-for-code-scanning/about-advanced-setup-for-code-scanning)
- [Dependency Review](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/about-dependency-review)
- [GitHub Code Scanning REST API](https://docs.github.com/en/rest/code-scanning/code-scanning)
- [OSV API](https://google.github.io/osv.dev/api/)
- [VirusTotal file report](https://docs.virustotal.com/reference/file-info)
- [VirusTotal public vs premium API](https://docs.virustotal.com/reference/public-vs-premium-api)
- [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [Get-AuthenticodeSignature](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature)
- [Get-MpComputerStatus](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus)

- [ClamAV scanning](https://docs.clamav.net/manual/Usage/Scanning.html)
- [ClamAV signature updates](https://docs.clamav.net/manual/Usage/SignatureManagement.html)
- [ClamScan options](https://manpages.debian.org/experimental/clamav/clamscan.1.en.html)


## Release manifest and declared security evidence

Use a dedicated, immutable release-output directory, never a project root.
The manifest covers every bounded regular file in that directory, including
documentation. Keep the manifest and evidence files outside the directory.
The tool detects missing, added or changed paths/bytes, unsafe links and
incomplete inventories. Limits: 100 files, 1,000 entries, 128 MiB per file
and 512 MiB cumulative. The selected directory is not an OS sandbox.

```sh
kiwi-code-audit-insights --output release-manifest.json release-manifest dist/
kiwi-code-audit-insights --output scan.json scan-artifact dist/app.whl --clamav-dir /usr/bin --isolated-runner
kiwi-code-audit-insights --output review.json verify-release dist/ --manifest release-manifest.json --evidence scan.json
```

Supply one explicit evidence option per report. A package requires fresh
same-byte ClamAV evidence; a Windows executable/installer also requires a
fresh Authenticode report and an independently supplied expected signing
certificate SHA-256. Add --require-reputation to require current historical
VirusTotal reports of the same files; unknown or stale reports are incomplete.
The optional Microsoft Defender evidence report is separate and does not
erase a ClamAV or VirusTotal flag. The Windows-only scripts in examples/
were prepared but cannot be executed or validated on this Linux environment.
Use an isolated trusted Windows runner, investigate findings and verify the
expected signer independently. A script exporting Defender evidence requires
operator review; an ambiguous nonzero exit is incomplete, never considered
clean. Do not execute unknown binaries or bypass protection.

The tool cannot authenticate locally exported evidence or verify GitHub
attestations. Evidence with matching hashes can still be fabricated. Use
trusted runner records, independent verification and approved release
policies. A result of review is not release authorization; incomplete
or flagged evidence returns a nonzero exit. No product can certify zero
malware from these checks.

## Additional security review

```sh
kiwi-code-audit-insights scanner-report grype grype-report.json
kiwi-code-audit-insights scanner-report trivy trivy-report.json
kiwi-code-audit-insights sbom-import syft-cyclonedx.json
kiwi-code-audit-insights dependency-changes before/ after/
kiwi-code-audit-insights --format html --output project-review.html project-health project/ --profile finance-balance
```

The package scanner imports bounded, explicitly selected documented subsets
of the JSON formats. They do not execute Trivy/Grype/Syft or validate full
scanner scope. Grype suppressed matches, unsupported Trivy categories,
missing rows, unknown severities and graph inconsistencies are surfaced;
raw descriptions, target paths and secret data are not copied. CycloneDX
import reports flat declared components and references; no installed-state
claim. Declarations cover nine supported formats subject to exact syntax
and parser/version limits. TOML parsing requires Python 3.11+; unsupported
ecosystems or lock formats stay incomplete. Go uses go.mod requirements,
not go.sum checksum records as a resolved package inventory.

Local built-in rules are review candidates. Cross-language rules are
lexical, and Python taint is limited to modeled operations and local
scopes; use specialist analyzers for comprehensive semantic coverage.
The new offline HTML reports escape all dynamic values and use no
scripts or network requests.

- [Grype result interpretation](https://oss.anchore.com/docs/guides/vulnerability/interpreting-results/)
- [Syft output formats](https://oss.anchore.com/docs/guides/sbom/formats/)
- [Microsoft Defender command-line options](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)
