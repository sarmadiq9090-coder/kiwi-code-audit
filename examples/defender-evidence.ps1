# Windows-only operator workflow for a trusted isolated runner.
# This example is intentionally interactive: exit codes alone are insufficient.
# No target is executed. Defender scans a private copy without remediation;
# the operator must review actual engine output before attesting to no detections.
# Run with explicit trusted installed Microsoft scanner path, e.g. platform's
# MpCmdRun.exe. Do not direct this script at software from the audited project.
param(
  [Parameter(Mandatory=$true)][string]$Path,
  [Parameter(Mandatory=$true)][string]$ScannerPath
)
$ErrorActionPreference='Stop'
$report=[ordered]@{
 schema_version='1';kind='defender_review';complete=$false
 incomplete_reasons=@{defender_evidence_unavailable=1};release_eligible=$false
 sha256=$null;size_bytes=$null;scan_exit_code=$null;active_mode=$false
 signature_age_days=$null;operator_confirmed_no_detection=$false
 checked_epoch=$null;result='incomplete'
 scope='Operator-exported Defender evidence, not authenticated by Kiwi'
}
$temp=$null
try {
 if($env:OS -ne 'Windows_NT'){throw 'Windows required'}
 if($Path -notmatch '^[A-Za-z]:[\\/]' -or $ScannerPath -notmatch '^[A-Za-z]:[\\/]'){throw 'Absolute local paths required'}
 $source=Get-Item -LiteralPath $Path
 $scanner=Get-Item -LiteralPath $ScannerPath
 if($source.PSIsContainer -or ($source.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $source.Length -le 0 -or $source.Length -gt 128MB){throw 'Unsupported artifact'}
 if($scanner.PSIsContainer -or $scanner.Name -ne 'MpCmdRun.exe' -or ($scanner.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unsupported scanner'}
 $allowed=$scanner.FullName.StartsWith((Join-Path $env:ProgramFiles 'Windows Defender')+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -or $scanner.FullName.StartsWith((Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform')+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)
 if(-not $allowed -or (Get-AuthenticodeSignature -LiteralPath $scanner.FullName).Status -ne 'Valid'){throw 'Trusted installed scanner required'}
 $state=Get-MpComputerStatus
 if($state.AMRunningMode -ne 'Normal' -or -not $state.AntivirusEnabled -or -not $state.AMServiceEnabled){throw 'Active protection required'}
 $age=[int]$state.AntivirusSignatureAge
 if($age -lt 0 -or $age -gt 3){throw 'Refresh security intelligence separately'}
 $report.active_mode=$true;$report.signature_age_days=$age
 $report.sha256=(Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
 $report.size_bytes=$source.Length
 $temp=Join-Path ([IO.Path]::GetTempPath()) ('kiwi-defender-'+[guid]::NewGuid().ToString('N'))
 New-Item -Path $temp -ItemType Directory | Out-Null
 $copy=Join-Path $temp ('artifact'+$source.Extension)
 Copy-Item -LiteralPath $source.FullName -Destination $copy
 if((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant() -ne $report.sha256){throw 'Snapshot changed'}
 # Send engine diagnostics only to the local operator, not into the JSON.
 & $scanner.FullName -Scan -ScanType 3 -File $copy -DisableRemediation | Out-Host
 $report.scan_exit_code=$LASTEXITCODE
 if((Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -ne $report.sha256 -or
    (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant() -ne $report.sha256){throw 'Artifact changed'}
 $afterState=Get-MpComputerStatus
 if($afterState.AMRunningMode -ne 'Normal' -or -not $afterState.AntivirusEnabled -or [int]$afterState.AntivirusSignatureAge -gt 3){throw 'Protection status changed'}
 $report.checked_epoch=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
 if($report.scan_exit_code -eq 0) {
   $answer=Read-Host 'Review the actual scanner output. Type REVIEWED only if scan completed with no detections, warnings, or errors'
   if($answer -eq 'REVIEWED') {
     $report.operator_confirmed_no_detection=$true
     $report.complete=$true;$report.incomplete_reasons=@{};$report.result='review'
   }
 } else {
   $report.incomplete_reasons=@{defender_nonzero_exit=1}
   # Nonzero may be detection OR an engine error, not proof of malware.
 }
} catch {
 $report.complete=$false;$report.incomplete_reasons=@{defender_evidence_unavailable=1};$report.result='incomplete'
} finally {
 if($null -ne $temp -and (Test-Path -LiteralPath $temp)) {
   Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
 }
}
$report | ConvertTo-Json -Depth 4 -Compress
if(-not $report.complete){exit 2}
if($report.result -eq 'fail'){exit 1}
exit 0
