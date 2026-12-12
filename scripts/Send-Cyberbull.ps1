[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $SourcePath,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\\\\[^\\]+\\[^\\]+')]
    [string] $RemoteInbox,

    [string] $Sender = $env:USERNAME
)

$ErrorActionPreference = 'Stop'

$source = (Resolve-Path -LiteralPath $SourcePath).Path
if (-not (Test-Path -LiteralPath $source -PathType Container)) {
    throw "SourcePath must be an existing directory: $SourcePath"
}
if ($source -match '^\\\\') {
    throw 'Send from a local working copy, not from a network share.'
}

$safeSender = $Sender -replace '[^A-Za-z0-9._-]', '_'
if ([string]::IsNullOrWhiteSpace($safeSender)) {
    throw 'Sender must contain at least one letter or number.'
}

$inbox = $RemoteInbox.TrimEnd('\')
$senderRoot = Join-Path $inbox $safeSender
$stamp = '{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), ([guid]::NewGuid().ToString('N').Substring(0, 8))
$batch = Join-Path $senderRoot $stamp
New-Item -ItemType Directory -Path $batch -Force | Out-Null

$excludedDirectories = @('.git', '.svn', '.hg', 'node_modules', '.venv', 'venv', '__pycache__')
$excludedFiles = @('.env', '.env.*', '*.pem', '*.key', '*.pfx', '*.p12', 'id_rsa*', 'id_ed25519*', '*.credentials*')
$robocopyArgs = @($source, $batch, '/E', '/COPY:DAT', '/DCOPY:DAT', '/R:2', '/W:2', '/XJ', '/NFL', '/NDL', '/NP', '/XD') + $excludedDirectories + @('/XF') + $excludedFiles

& robocopy @robocopyArgs
$copyCode = $LASTEXITCODE
if ($copyCode -ge 8) {
    throw "Robocopy reported a copy failure (exit code $copyCode). The partial batch is at: $batch"
}

Write-Output "Batch sent to: $batch"
Write-Output 'Review this batch on the receiving computer before applying its files.'
