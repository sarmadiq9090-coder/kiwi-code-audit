# Continuous security updates

Kiwi Code Audit separates vulnerability data, trusted tools and executable
program updates. The default audit is offline; it never auto-installs code,
runs repository build scripts, uploads files, or fetches a remote rule pack.

## Current advisory data

Run an explicit current OSV query on the approved project's declared package
identities. This discloses package ecosystem, name and version, but no files
or source. Private package names may be sensitive. Approve the disclosure
before invoking or scheduling the command.

```sh
kiwi-code-audit-insights --output osv-first.json osv-watch ./project --allow-network
kiwi-code-audit-insights --output osv-next.json osv-watch ./project --previous osv-first.json --allow-network
```

Retain timestamped reports. The query is bounded, and incomplete service or
inventory evidence is not a clean result. A comparison only reports new and
no-longer-reported advisory matches when both complete snapshots have the
same exact declared inventory fingerprint. Different dependencies require
a new baseline; an advisory no longer reported is not proof of repair.
The prior saved report is not cryptographically authenticated.

For automated recurring audits, configure your approved local scheduler
(Windows Task Scheduler, cron or CI) to run the command at a chosen cadence
and store a new uniquely named output outside the source tree. Alert on
nonzero status and review whether the result is flagged or incomplete.
Do not overwrite a known-good baseline with an incomplete or changed-
inventory report. Scheduling is not enabled automatically by the program.

## Add local security rules without executing unknown code

The data-only literal rule format is illustrated in
examples/literal-rule-pack.json. Each rule has an operator-reviewed ID,
language, severity and an ASCII literal, without arbitrary regexes, scripts,
callbacks, URLs or commands. Maximum rules and source budgets apply.
Compute and approve the exact SHA-256 independently, keep the original
pack under version control, and invoke:

```sh
kiwi-code-audit-insights --output custom-review.json rule-pack ./project --pack reviewed-pack.json --sha256 YOUR_REVIEWED_LOWERCASE_SHA256
```

Any changed byte invalidates the previous approval. Reports contain fixed
IDs, locations and severity but not the literal patterns or source excerpts.
A digest pins the selected bytes, not their origin or quality; verify both
the content and its provenance. This is a separate advisory review, not a
silently changed standard policy or a semantic analyzer.

## Update packages and the program

- Configure Dependabot after reviewing the example and actual ecosystems,
  project directories and repository settings with the GitHub owner.
- Review and test dependency PRs; no auto-merge or forced upgrades.
- Refresh trusted antivirus signature databases through their official
  update mechanisms separately, before scanning.
- Update scanner installations using reviewed pinned releases.
- Adopt Kiwi code/rule and schema upgrades only from reviewed releases,
  ideally signed and with independently verified build provenance and CI
  on the same commit. No automatic download-and-execute updater exists.
- Keep executable release SHA-256 and evidence in the release workflow.

The templates are inactive, and no scheduled job, GitHub changes or live
service calls have been activated for this local development candidate.

Official references:
- https://google.github.io/osv.dev/api/
- https://docs.github.com/en/code-security/dependabot/dependabot-version-updates
- https://docs.github.com/en/actions/concepts/security/artifact-attestations
- https://docs.clamav.net/manual/Usage/SignatureManagement.html

## Choose checks by task, not by quantity

```sh
kiwi-code-audit-workspace plan ./project --phase quick
kiwi-code-audit-workspace plan ./project --phase standard
kiwi-code-audit-workspace plan ./project --phase release
```

The economical engine plan is a recommendation, not automatic execution.
Quick review concentrates on relevant source quality and secrets; standard
adds applicable security and one dependency-advisory engine; release adds
relevant inventory/container review. Do not duplicate overlapping scanners
without a demonstrated risk, and do not skip policy-mandated build, test,
security, signing or product-specific gates. The original required checks
remain unchanged across phases. 

## Scheduler-ready history (0.6.1.dev0)

Create a dedicated trusted local directory outside all audited projects,
accessible only to the operator. Run one command per scheduled interval:

```sh
kiwi-code-audit-insights osv-refresh /approved/project --history-dir /private/kiwi-history --allow-network
```

The command performs one bounded advisory refresh (batched only when needed)
and appends a uniquely named JSON watch report. Local history is namespaced by
a hash of the canonical project path; the path itself is not sent to OSV.
The most recent valid complete current snapshot is used for comparison. A
temporary service failure is recorded without replacing that baseline.
Changed dependencies produce an incomplete comparison on that run, while its
complete current snapshot becomes the new baseline for later checks. No
fix is inferred across inventory changes. Nonzero status still requires
attention even if a new baseline is being established.

Use a daily cadence as a starting point; no daemon is necessary. For example,
an operator may add this to an existing private cron configuration using
absolute paths to the installed executable and approved directories:

```cron
15 3 * * * /opt/kiwi/bin/kiwi-code-audit-insights osv-refresh /approved/project --history-dir /private/kiwi-history --allow-network
```

On Windows Task Scheduler, select a daily trigger, the absolute path to
`kiwi-code-audit-insights.exe`, and arguments
`osv-refresh "C:\\Approved\\Project" --history-dir "C:\\Private\\KiwiHistory" --allow-network`.
Configure the scheduler to avoid overlapping runs and capture exit status
(0 = advisory review, 1 = current matches, 2 = incomplete/error). The
program also uses an exclusive per-project lock. Review and remove stale
locks manually only after verifying that no refresh is still running.

The history directory is operator-trusted, not an authenticated evidence
store. No historical file is silently overwritten or removed; archive older
records deliberately. A maximum of 1,000 directory entries and 30 recent
matching reports are considered. Invalid recent history fails closed, and
an inaccessible or unwritable directory is not a successful refresh.
An initial schedule must be enabled explicitly on an approved machine or
CI environment; the example above has not been installed.
