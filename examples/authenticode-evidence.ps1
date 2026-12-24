# Run only on an approved isolated Windows runner. The target is never executed.
# The caller independently supplies the expected signing certificate SHA-256.
# Pipe JSON to an evidence path OUTSIDE the dedicated release directory.
param(
    [Parameter(Mandatory=$true)][string]$Path,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedSignerSha256
)
$ErrorActionPreference = 'Stop'
$report = [ordered]@{
    schema_version = '1'
    kind = 'authenticode_review'
    complete = $false
    incomplete_reasons = @{windows_evidence_unavailable=1}
    release_eligible = $false
    sha256 = $null
    size_bytes = $null
    expected_signer_sha256 = $ExpectedSignerSha256
    signer_sha256 = $null
    windows_status = 'Unavailable'
    timestamp_present = $false
    checked_epoch = $null
    result = 'incomplete'
    scope = 'Operator-exported Windows evidence; provenance not authenticated by Kiwi'
}
try {
    if ($env:OS -ne 'Windows_NT') { throw 'Windows required' }
    if ($Path -notmatch '^[A-Za-z]:[\\/]') { throw 'Choose absolute local path' }
    $file = Get-Item -LiteralPath $Path -Force
    if ($file.PSIsContainer -or $file.PSProvider.Name -ne 'FileSystem' -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $file.Length -le 0 -or $file.Length -gt 128MB) { throw 'Unsupported artifact' }
    $report.sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $report.size_bytes = $file.Length
    $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
    $status = [string]$signature.Status
    if ($status -in @('Valid','NotSigned','HashMismatch','NotTrusted','UnknownError','NotSupportedFileFormat','Incompatible')) {
        $report.windows_status = $status
    }
    if ($null -ne $signature.SignerCertificate) {
        $hasher = [Security.Cryptography.SHA256]::Create()
        try {
            $report.signer_sha256 = ([BitConverter]::ToString($hasher.ComputeHash($signature.SignerCertificate.RawData))).Replace('-','').ToLowerInvariant()
        } finally { $hasher.Dispose() }
    }
    $report.timestamp_present = ($null -ne $signature.TimeStamperCertificate)
    $after = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($after -ne $report.sha256) { throw 'Artifact changed' }
    $report.checked_epoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $report.complete = $true
    $report.incomplete_reasons = @{}
    if ($status -eq 'Valid' -and $report.signer_sha256 -eq $ExpectedSignerSha256 -and $report.timestamp_present) {
        $report.result = 'review'
    } else { $report.result = 'fail' }
} catch {
    # No raw exception text, path, certificate subject or other personal data.
    $report.complete = $false
    $report.incomplete_reasons = @{windows_evidence_unavailable=1}
    $report.result = 'incomplete'
}
$report | ConvertTo-Json -Depth 5 -Compress
if (-not $report.complete) { exit 2 }
if ($report.result -eq 'fail') { exit 1 }
exit 0
