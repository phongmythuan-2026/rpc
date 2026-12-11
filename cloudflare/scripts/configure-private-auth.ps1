#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$WorkerUrl,
    [string]$GoogleClientId = "630940998339-udse6kl06iur45isafkrmd53got13093.apps.googleusercontent.com",
    [switch]$ResetAppPassword
)

$ErrorActionPreference = "Stop"

if ($WorkerUrl -notmatch "^https://[a-zA-Z0-9.-]+$") {
    throw "WorkerUrl must be the HTTPS origin of the deployed Worker."
}

$cloudflareDirectory = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$projectRoot = Split-Path -Parent $cloudflareDirectory
if (-not (Get-Command npx.cmd -ErrorAction SilentlyContinue)) {
    throw "npx is required. Install Node.js LTS and npm first."
}

function ConvertTo-Base64Url([byte[]]$Bytes) {
    return [Convert]::ToBase64String($Bytes).TrimEnd("=").Replace("+", "-").Replace("/", "_")
}

function Get-RandomBytes([int]$Count) {
    $bytes = New-Object byte[] $Count
    $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $generator.GetBytes($bytes) } finally { $generator.Dispose() }
    return ,$bytes
}

function ConvertFrom-SecureInput([System.Security.SecureString]$Value) {
    $pointer = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
    try { return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
}

function Set-CloudflareSecret([string]$Name, [string]$Value) {
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $env:ComSpec
    $startInfo.Arguments = "/d /s /c `"npx --yes wrangler@4.173.1 secret put $Name`""
    $startInfo.WorkingDirectory = $cloudflareDirectory
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    if (-not $process.Start()) { throw "Could not start Wrangler for secret $Name." }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.StandardInput.WriteLine($Value)
    $process.StandardInput.Close()
    $process.WaitForExit()
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    if ($process.ExitCode -ne 0) {
        throw "Wrangler could not set $Name. $($stderr.Trim()) $($stdout.Trim())"
    }
    Write-Host "Configured Worker secret: $Name"
}

$clientId = $GoogleClientId
if ($clientId -notmatch "^[0-9]+-[a-zA-Z0-9_-]+\.apps\.googleusercontent\.com$") {
    throw "That does not look like a Google OAuth Web client ID."
}

$passwordSecure = Read-Host "Choose an app password (at least 14 characters)" -AsSecureString
$confirmSecure = Read-Host "Confirm the app password" -AsSecureString
$password = ConvertFrom-SecureInput $passwordSecure
$confirmation = ConvertFrom-SecureInput $confirmSecure
$passwordSecure = $null
$confirmSecure = $null
if ($password.Length -lt 14) {
    $password = $null
    $confirmation = $null
    [GC]::Collect()
    throw "The app password must contain at least 14 characters."
}
if ($password -cne $confirmation) {
    $password = $null
    $confirmation = $null
    [GC]::Collect()
    throw "The app password confirmation did not match."
}

$salt = Get-RandomBytes 16
$passwordBytes = [System.Text.Encoding]::UTF8.GetBytes($password)
$deriver = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
    $passwordBytes,
    $salt,
    310000,
    [System.Security.Cryptography.HashAlgorithmName]::SHA256
)
try { $passwordHash = ConvertTo-Base64Url ($deriver.GetBytes(32)) }
finally {
    $deriver.Dispose()
    [Array]::Clear($passwordBytes, 0, $passwordBytes.Length)
}
$passwordHashSecret = "$(ConvertTo-Base64Url $salt).$passwordHash"
$password = $null
$confirmation = $null
[GC]::Collect()

if ($ResetAppPassword) {
    Set-CloudflareSecret "APP_PASSWORD_HASH" $passwordHashSecret
    Push-Location $cloudflareDirectory
    try {
        & npx.cmd --yes wrangler@4.173.1 deploy
        if ($LASTEXITCODE -ne 0) { throw "Cloudflare Worker deployment failed." }
    }
    finally {
        Pop-Location
    }
    Write-Host "Application password updated; Google authentication and agent token were left unchanged."
    return
}

$googleSecretSecure = Read-Host "Google OAuth client secret" -AsSecureString
$googleSecret = ConvertFrom-SecureInput $googleSecretSecure
$googleSecretSecure = $null
if (-not $googleSecret) { throw "The Google OAuth client secret is required." }

$apiToken = ConvertTo-Base64Url (Get-RandomBytes 48)
$signingKey = ConvertTo-Base64Url (Get-RandomBytes 48)
Set-CloudflareSecret "API_TOKEN" $apiToken
Set-CloudflareSecret "AUTH_SIGNING_KEY" $signingKey
Set-CloudflareSecret "APP_PASSWORD_HASH" $passwordHashSecret
Set-CloudflareSecret "GOOGLE_CLIENT_ID" $clientId
Set-CloudflareSecret "GOOGLE_CLIENT_SECRET" $googleSecret

Push-Location $cloudflareDirectory
try {
    & npx.cmd --yes wrangler@4.173.1 deploy
    if ($LASTEXITCODE -ne 0) { throw "Cloudflare Worker deployment failed." }
}
finally {
    Pop-Location
}

$agentDirectory = Join-Path $projectRoot "win11-agent"
$configPath = Join-Path $agentDirectory "config.json"
$config = [ordered]@{
    api_base_url = $WorkerUrl.TrimEnd("/")
    api_token = $apiToken
    machine_id = "win11-main"
    poll_interval_sec = 8
    network_retry_count = 6
    network_retry_delay_sec = 5
    default_sleep_delay_sec = 15
    log_file = "logs/power_agent.log"
}
$configJson = $config | ConvertTo-Json
[System.IO.File]::WriteAllText(
    $configPath,
    $configJson,
    [System.Text.UTF8Encoding]::new($false)
)

$password = $null
$confirmation = $null
$googleSecret = $null
[GC]::Collect()
Write-Host "Private authentication configured; the app password and OAuth client secret were not displayed."
Write-Host "The agent token was saved only to the gitignored file win11-agent\config.json."
