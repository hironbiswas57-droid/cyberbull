[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\\\\[^\\]+\\[^\\]+')]
    [string] $RemoteBatch,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $DestinationRoot
)

$ErrorActionPreference = 'Stop'

$destination = [System.IO.Path]::GetFullPath($DestinationRoot)
if ($destination -match '^\\\\') {
    throw 'DestinationRoot must be a local folder. Receive first, then review and apply locally.'
}
if (-not (Test-Path -LiteralPath $RemoteBatch -PathType Container)) {
    throw "RemoteBatch is not reachable or is not a directory: $RemoteBatch"
}

New-Item -ItemType Directory -Path $destination -Force | Out-Null
$batchName = Split-Path -Path $RemoteBatch.TrimEnd('\') -Leaf
$parentName = Split-Path -Path (Split-Path -Path $RemoteBatch.TrimEnd('\') -Parent) -Leaf
$localBatchName = "${parentName}_${batchName}"
$localBatch = Join-Path $destination $localBatchName
if (Test-Path -LiteralPath $localBatch) {
    throw "Destination already exists; refusing to overwrite: $localBatch"
}

New-Item -ItemType Directory -Path $localBatch | Out-Null
$excludedDirectories = @('.git', '.svn', '.hg', 'node_modules', '.venv', 'venv', '__pycache__')
$excludedFiles = @('.env', '.env.*', '*.pem', '*.key', '*.pfx', '*.p12', 'id_rsa*', 'id_ed25519*', '*.credentials*')
$robocopyArgs = @($RemoteBatch, $localBatch, '/E', '/COPY:DAT', '/DCOPY:DAT', '/R:2', '/W:2', '/XJ', '/NFL', '/NDL', '/NP', '/XD') + $excludedDirectories + @('/XF') + $excludedFiles

& robocopy @robocopyArgs
$copyCode = $LASTEXITCODE
if ($copyCode -ge 8) {
    throw "Robocopy reported a copy failure (exit code $copyCode). Inspect the partial folder: $localBatch"
}

Write-Output "Batch received to: $localBatch"
Write-Output 'Review the files before copying them into your project working tree.'
