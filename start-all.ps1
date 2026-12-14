<#
.SYNOPSIS
    Boot the full AEGIS Compose stack, wait for health/readiness, and seed demo data.

.DESCRIPTION
    Windows PowerShell equivalent of `make demo` / `make up-full` / `make down`.
    Starts Docker Compose services from ops/compose/compose.yaml, waits for core and
    observability readiness endpoints, optionally seeds 90-day multi-tenant demo data
    via `tools.seed.demo`, and prints local service URLs without logging secrets.

.EXAMPLE
    .\start-all.ps1
    Boots the full stack (--profile full), waits for all services, and seeds demo data.

.EXAMPLE
    .\start-all.ps1 -Profile core -SkipSeed
    Boots only Postgres, Redis, migrate, API, and Celery worker.

.EXAMPLE
    .\start-all.ps1 -Stop
    Stops all Compose services and removes volumes.
#>
[CmdletBinding()]
param(
    [ValidateSet('full', 'core', 'obs', 'idp')]
    [string]$Profile = 'full',

    [switch]$SkipSeed,

    [switch]$Walkthrough,

    [switch]$NoBuild,

    [switch]$Logs,

    [switch]$Stop,

    [switch]$NoAutoStartDocker,

    [switch]$Share,

    [ValidateRange(15, 900)]
    [int]$TimeoutSeconds = 180
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = $PSScriptRoot
$ComposeFile = 'ops/compose/compose.yaml'

function Add-ToolSearchPaths {
    $candidates = @()
    if ($env:LOCALAPPDATA) {
        $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\resources\bin')
        $candidates += (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links')
    }
    if ($env:ProgramFiles) {
        $candidates += (Join-Path $env:ProgramFiles 'Docker\Docker\resources\bin')
        $candidates += (Join-Path $env:ProgramFiles 'cloudflared')
    }
    if (${env:ProgramFiles(x86)}) {
        $candidates += (Join-Path ${env:ProgramFiles(x86)} 'cloudflared')
    }
    if ($env:USERPROFILE) {
        $candidates += (Join-Path $env:USERPROFILE '.local\bin')
    }

    $sep = [System.IO.Path]::PathSeparator
    $currentEntries = @()
    if ($env:PATH) {
        $currentEntries = $env:PATH.Split($sep)
    }

    foreach ($dir in $candidates) {
        if ((Test-Path -LiteralPath $dir) -and ($dir -notin $currentEntries)) {
            $env:PATH = "$dir$sep$env:PATH"
            $currentEntries = @($dir) + $currentEntries
        }
    }
}

function Find-DockerDesktopExe {
    $candidates = @()
    if ($env:LOCALAPPDATA) {
        $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\Docker Desktop.exe')
    }
    if ($env:ProgramFiles) {
        $candidates += (Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe')
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            return $candidate
        }
    }
    return $null
}

function Assert-CommandAvailable {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$InstallHint
    )

    if (-not (Get-Command -Name $Name -ErrorAction SilentlyContinue)) {
        throw "Required tool '$Name' was not found on PATH. $InstallHint"
    }
}

function Invoke-NativeChecked {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$FailureMessage
    )

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Executable @Arguments
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($exitCode -ne 0) {
        throw "$FailureMessage (exit code $exitCode)."
    }
}

function Test-LocalPortListening {
    param([Parameter(Mandatory = $true)][int]$Port)

    foreach ($addr in @('127.0.0.1', '::1')) {
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $iar = $client.BeginConnect($addr, $Port, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(200, $false)) {
                $client.EndConnect($iar)
                return $true
            }
        }
        catch {
        }
        finally {
            $client.Dispose()
        }
    }
    return $false
}

function Resolve-ComposePostgresPort {
    if ($env:AEGIS_PG_PORT) {
        return $env:AEGIS_PG_PORT
    }

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $pgCid = (& docker compose -f $ComposeFile --profile $Profile ps -q postgres 2>$null | Select-Object -First 1)
    if ($pgCid) {
        $portLine = (& docker port $pgCid 5432/tcp 2>$null | Select-Object -First 1)
        $ErrorActionPreference = $prevEap
        if ($portLine -and ($portLine -match ':(\d+)$')) {
            return $Matches[1]
        }
    }
    else {
        $ErrorActionPreference = $prevEap
    }

    if (Test-LocalPortListening -Port 5432) {
        Write-Host '[INFO] Host port 5432 is already in use; binding Compose Postgres to 127.0.0.1:55432.' -ForegroundColor Yellow
        return '55432'
    }

    return '5432'
}

function Test-HttpEndpointReady {
    param([Parameter(Mandatory = $true)][string]$Url)

    try {
        $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 3
        return ($resp.StatusCode -eq 200)
    }
    catch {
        return $false
    }
}

function Wait-ForEndpointsReady {
    param(
        [Parameter(Mandatory = $true)][hashtable[]]$Checks,
        [Parameter(Mandatory = $true)][int]$MaxWaitSeconds
    )

    $deadline = (Get-Date).AddSeconds($MaxWaitSeconds)
    $remaining = @($Checks)

    while ($remaining.Count -gt 0) {
        $nextRemaining = @()
        foreach ($item in $remaining) {
            if (Test-HttpEndpointReady -Url $item.Url) {
                Write-Host "[OK]   $($item.Name) ready ($($item.Url))" -ForegroundColor Green
            }
            else {
                $nextRemaining += $item
            }
        }

        if ($nextRemaining.Count -eq 0) {
            return
        }

        if ((Get-Date) -ge $deadline) {
            $pendingList = ($nextRemaining | ForEach-Object { "$($_.Name) ($($_.Url))" }) -join ', '
            & docker compose -f $ComposeFile --profile $Profile ps
            throw "Timed out after ${MaxWaitSeconds}s waiting for: $pendingList"
        }

        $remaining = $nextRemaining
        Start-Sleep -Seconds 2
    }
}

Push-Location $RepoRoot
try {
    Add-ToolSearchPaths
    Assert-CommandAvailable -Name 'docker' -InstallHint 'Install Docker Desktop with WSL 2 integration and ensure `docker` is on PATH.'

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & docker compose version *> $null
    $composeOk = ($LASTEXITCODE -eq 0)
    & docker info *> $null
    $daemonOk = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = $prevEap

    if (-not $composeOk) {
        throw 'Docker Compose v2 (`docker compose`) is required.'
    }
    if (-not $daemonOk) {
        $desktopExe = Find-DockerDesktopExe
        if ($Stop -or $NoAutoStartDocker -or (-not $desktopExe)) {
            throw 'Docker daemon is not running. Start Docker Desktop and retry.'
        }

        Write-Host "Docker daemon is stopped; starting Docker Desktop ($desktopExe)..." -ForegroundColor Cyan
        Start-Process -FilePath $desktopExe | Out-Null

        $dockerDeadline = (Get-Date).AddSeconds(90)
        while (-not $daemonOk -and (Get-Date) -lt $dockerDeadline) {
            Start-Sleep -Seconds 2
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            & docker info *> $null
            $daemonOk = ($LASTEXITCODE -eq 0)
            $ErrorActionPreference = $prevEap
        }

        if (-not $daemonOk) {
            throw 'Docker daemon did not become ready within 90s. Check Docker Desktop and retry.'
        }
        Write-Host '[OK]   Docker daemon is running.' -ForegroundColor Green
    }

    if ($Stop) {
        Write-Host "Stopping AEGIS Compose stack ($ComposeFile)..." -ForegroundColor Cyan
        Invoke-NativeChecked -Executable 'docker' `
            -Arguments @('compose', '-f', $ComposeFile, '--profile', 'full', 'down', '-v') `
            -FailureMessage 'Failed to stop AEGIS Compose stack'
        Write-Host 'AEGIS stack stopped and volumes removed.' -ForegroundColor Green
        return
    }

    Assert-CommandAvailable -Name 'uv' -InstallHint 'Install uv from https://docs.astral.sh/uv/ and ensure it is on PATH.'

    if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot '.venv'))) {
        Write-Host 'Syncing Python environment with `uv sync --frozen`...' -ForegroundColor Cyan
        Invoke-NativeChecked -Executable 'uv' `
            -Arguments @('sync', '--frozen') `
            -FailureMessage 'uv sync failed'
    }

    $pgPort = Resolve-ComposePostgresPort
    $env:AEGIS_PG_PORT = $pgPort
    if (-not $env:AEGIS_DATABASE_URL) {
        $env:AEGIS_DATABASE_URL = "postgresql+asyncpg://aegis:aegis@127.0.0.1:${pgPort}/aegis"
    }

    Write-Host "Starting AEGIS Compose stack (profile='$Profile', postgres_port=$pgPort)..." -ForegroundColor Cyan
    if (-not $NoBuild -and $Profile -in @('core', 'full')) {
        # Pre-build `api` once so sibling services sharing ops/compose/Dockerfile reuse layer cache
        # without triggering parallel Windows containerd snapshotter extraction races.
        Invoke-NativeChecked -Executable 'docker' `
            -Arguments @('compose', '-f', $ComposeFile, 'build', 'api') `
            -FailureMessage 'docker compose build api failed'
    }
    $upArgs = @('compose', '-f', $ComposeFile, '--profile', $Profile, 'up', '-d')
    if (-not $NoBuild) {
        $upArgs += '--build'
    }
    Invoke-NativeChecked -Executable 'docker' -Arguments $upArgs -FailureMessage 'docker compose up failed'

    $checks = @()
    if ($Profile -in @('core', 'full')) {
        $checks += @{ Name = 'AEGIS API'; Url = 'http://localhost:8000/v1/readyz' }
    }
    if ($Profile -in @('obs', 'full')) {
        $checks += @(
            @{ Name = 'Grafana'; Url = 'http://localhost:3000/api/health' },
            @{ Name = 'Prometheus'; Url = 'http://localhost:9090/-/ready' },
            @{ Name = 'Alertmanager'; Url = 'http://localhost:9093/-/ready' },
            @{ Name = 'Tempo'; Url = 'http://localhost:3200/ready' },
            @{ Name = 'Loki'; Url = 'http://localhost:3100/ready' }
        )
    }
    if ($Profile -in @('idp', 'full')) {
        $checks += @{ Name = 'Keycloak OIDC'; Url = 'http://localhost:8080/realms/aegis/.well-known/openid-configuration' }
    }

    if ($checks.Count -gt 0) {
        Write-Host "Waiting up to ${TimeoutSeconds}s for service readiness..." -ForegroundColor Cyan
        Wait-ForEndpointsReady -Checks $checks -MaxWaitSeconds $TimeoutSeconds
    }

    if (-not $SkipSeed -and $Profile -eq 'full') {
        Write-Host 'Seeding colliding demo tenants and 90-day usage ledger (`tools.seed.demo`)...' -ForegroundColor Cyan
        Invoke-NativeChecked -Executable 'uv' `
            -Arguments @('run', '--no-sync', 'python', '-m', 'tools.seed.demo', '--base-url', 'http://localhost:8000', '--grafana-url', 'http://localhost:3000') `
            -FailureMessage 'Demo seed script failed'
    }

    if ($Walkthrough -and $Profile -in @('core', 'full')) {
        Write-Host 'Running 5-moment demo walkthrough verification (`tools.seed.demo_walkthrough`)...' -ForegroundColor Cyan
        Invoke-NativeChecked -Executable 'uv' `
            -Arguments @('run', '--no-sync', 'python', '-m', 'tools.seed.demo_walkthrough') `
            -FailureMessage 'Demo walkthrough verification failed'
    }

    Write-Host ''
    Write-Host 'AEGIS is up:' -ForegroundColor Green
    if ($Profile -in @('core', 'full')) {
        Write-Host "  Postgres     : 127.0.0.1:$pgPort"
        Write-Host '  API Readyz   : http://localhost:8000/v1/readyz'
        Write-Host '  Swagger Docs : http://localhost:8000/v1/docs'
    }
    if ($Profile -in @('obs', 'full')) {
        Write-Host '  Grafana      : http://localhost:3000 (admin / admin)'
        Write-Host '  Prometheus   : http://localhost:9090'
        Write-Host '  Alertmanager : http://localhost:9093'
    }
    if ($Profile -in @('idp', 'full')) {
        Write-Host '  Keycloak     : http://localhost:8080/realms/aegis'
    }
    Write-Host '  Stop all     : .\start-all.ps1 -Stop'

    if ($Logs -and $Share) {
        throw 'Cannot combine -Logs and -Share in the same foreground session.'
    }
    if ($Logs) {
        & docker compose -f $ComposeFile --profile $Profile logs -f
    }
    if ($Share) {
        if ($Profile -notin @('core', 'full')) {
            throw 'The -Share switch requires the AEGIS API on :8000 (-Profile full or core).'
        }
        Assert-CommandAvailable -Name 'cloudflared' -InstallHint 'Install cloudflared via `winget install Cloudflare.cloudflared` and retry.'
        Write-Host ''
        Write-Host 'Starting temporary Cloudflare Quick Tunnel -> http://127.0.0.1:8000 (Grafana :3000 stays local-only; press Ctrl+C to stop)...' -ForegroundColor Cyan
        & cloudflared tunnel --url http://127.0.0.1:8000
    }
}
finally {
    Pop-Location
}
