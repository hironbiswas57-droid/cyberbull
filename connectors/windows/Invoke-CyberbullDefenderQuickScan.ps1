[CmdletBinding()]
param(
    [ValidateRange(1, 180)]
    [int]$WaitMinutes = 90
)

$ErrorActionPreference = 'Stop'

if (-not $IsWindows -and $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'This connector runs on Windows PowerShell or PowerShell 7 on Windows.'
}
if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
    throw 'Microsoft Defender Antivirus PowerShell commands are unavailable on this PC.'
}

$apiUrl = [Environment]::GetEnvironmentVariable('CYBERBULL_API_URL')
$token = [Environment]::GetEnvironmentVariable('CYBERBULL_INGEST_TOKEN')
if ([string]::IsNullOrWhiteSpace($apiUrl) -or [string]::IsNullOrWhiteSpace($token)) {
    throw 'Set CYBERBULL_API_URL and CYBERBULL_INGEST_TOKEN for this PowerShell session before running the scan.'
}
$apiUri = $null
if (-not [Uri]::TryCreate($apiUrl, [UriKind]::Absolute, [ref]$apiUri)) {
    throw 'CYBERBULL_API_URL must be an absolute URL.'
}
$loopback = $apiUri.Scheme -eq 'http' -and $apiUri.Host -in @('localhost', '127.0.0.1', '::1')
if ($apiUri.Scheme -ne 'https' -and -not $loopback) {
    throw 'The Cyberbull API must use HTTPS. HTTP is allowed only for loopback development.'
}

$before = Get-MpComputerStatus
if (-not $before.AntivirusEnabled -or -not $before.RealTimeProtectionEnabled) {
    throw 'Microsoft Defender Antivirus or real-time protection is not enabled. No scan was started.'
}

$startedAt = Get-Date
Start-MpScan -ScanType QuickScan
$deadline = $startedAt.AddMinutes($WaitMinutes)
$completed = $false
do {
    Start-Sleep -Seconds 10
    $current = Get-MpComputerStatus
    if ($current.QuickScanEndTime -and $current.QuickScanEndTime -ge $startedAt) {
        $completed = $true
        break
    }
} while ((Get-Date) -lt $deadline)

$detections = @(Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $startedAt })
if (-not $completed) {
    $code = 'defender_scan_incomplete'
} elseif ($detections.Count -gt 0) {
    $code = 'defender_scan_detections'
} else {
    $code = 'defender_scan_clear'
}

$payload = @{
    source = 'windows_defender'
    code = $code
    count = $detections.Count
} | ConvertTo-Json -Compress

$headers = @{ Authorization = "Bearer $token" }
$result = Invoke-RestMethod -Method Post -Uri ($apiUrl.TrimEnd('/') + '/api/v1/events/ingest') `
    -Headers $headers -ContentType 'application/json' -Body $payload -TimeoutSec 15

[pscustomobject]@{
    ScanCompletionConfirmed = $completed
    DetectionRecordsReported = $detections.Count
    CyberbullEventId = $result.id
    ApiAccepted = $result.accepted
}
