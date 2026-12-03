# Standalone Diranalyser Environment frontend for Micromamba.
param(
    [ValidateSet('managed', 'install', 'update', 'remove', 'info', 'doctor', 'validate')]
    [string]$Action = 'managed',
    [string]$Root = $env:MAMBA_ROOT_PREFIX,
    [string]$Micromamba = $env:MAMBA_EXE
)
$ErrorActionPreference = 'Stop'
$Spec = Join-Path $PSScriptRoot 'environment.yml'
$Optional = ((Get-Content -LiteralPath $Spec | Where-Object { $_ -like '# Optional packages: *' }) -replace '^# Optional packages: ') -split '\s+'
$Store = if ($env:DIRANALYSER_MAMBA_HOME) { $env:DIRANALYSER_MAMBA_HOME } else {
    Join-Path $env:LOCALAPPDATA 'Diranalyser-Mamba'
}
$Owned = Join-Path $Store 'micromamba.exe'
$Owner = Join-Path $Store 'root-prefix'
$Asset = 'micromamba-win-64.exe'
$Assets = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'micromamba-assets.txt')
$Version = $Assets[0]
$Digest = ($Assets | Where-Object { $_.StartsWith("$Asset ") }).Split(' ')[1]

function Test-MambaAsset([string]$Path) {
    (Test-Path -LiteralPath $Path -PathType Leaf) -and
        -not (Test-Redirect $Path) -and
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ieq $Digest
}

function Test-Redirect([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    $item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
}

if (-not $Micromamba) {
    $Micromamba = (Get-Command micromamba.exe -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1).Source
}
if (-not $Micromamba -and $Action -eq 'managed' -and (Test-MambaAsset $Owned)) {
    $Micromamba = $Owned
}
if ($Micromamba) {
    $Micromamba = (Get-Command $Micromamba -CommandType Application).Source
    & $Micromamba --version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Micromamba could not be run.' }
}
if (-not $Root -and $Micromamba -eq $Owned -and (Test-Path -LiteralPath $Owner)) {
    $Root = Get-Content -LiteralPath $Owner -TotalCount 1 -Encoding UTF8
}
if (-not $Root -and $Micromamba) {
    $Root = (& $Micromamba info --base | Select-Object -Last 1)
    if ($LASTEXITCODE -ne 0 -or -not $Root) { throw 'Could not determine the Micromamba root.' }
}
if (-not $Root) { $Root = Join-Path $Store 'root' }
$Root = [IO.Path]::GetFullPath($Root)
$Envs = Join-Path $Root 'envs'
$Prefix = Join-Path $Envs 'diranalyser'
$Pending = Join-Path $Envs '.diranalyser-installing'
$History = Join-Path $Prefix 'conda-meta\history'

function Install-Mamba {
    if ($script:Micromamba) { return }
    if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Bootstrap requires Windows x64.' }
    if (Test-Path -LiteralPath $Owned) { throw 'The executable destination already exists.' }
    if ((Read-Host "Download verified Micromamba $Version into $Store? [y/N]") -ne 'y') {
        throw 'Download cancelled.'
    }
    [IO.Directory]::CreateDirectory($Store) | Out-Null
    $download = Join-Path $Store ('.micromamba-' + [guid]::NewGuid().ToString('N'))
    try {
        $url = "https://github.com/mamba-org/micromamba-releases/releases/download/$Version/$Asset"
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $download
        if (-not (Test-MambaAsset $download)) { throw 'Micromamba SHA-256 verification failed.' }
        if (-not (Test-Path -LiteralPath $Owner -PathType Leaf) -or (Test-Redirect $Owner) -or
            (Get-Content -LiteralPath $Owner -TotalCount 1 -Encoding UTF8) -ne $Root) {
            Write-CreateOnly $Owner $Root
        }
        [IO.File]::Move($download, $Owned)
        $script:Micromamba = $Owned
    } finally {
        if (Test-Path -LiteralPath $download) { Remove-Item -LiteralPath $download -Force }
    }
}

function Write-CreateOnly([string]$Path, [string]$Value) {
    $file = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    $writer = [IO.StreamWriter]::new($file)
    try { $writer.WriteLine($Value) } finally { $writer.Dispose() }
}

function Assert-Target {
    if (-not $Micromamba) { throw 'Micromamba is required. Use Managed or supply -Micromamba.' }
    if ($Root -eq [IO.Path]::GetPathRoot($Root) -or (Test-Redirect $Root) -or
        (Test-Redirect $Envs) -or (Test-Redirect $Prefix) -or (Test-Redirect $Pending) -or
        (Test-Redirect (Split-Path -Parent $History)) -or (Test-Redirect $History)) {
        throw 'The selected root or environment redirects to another location.'
    }
    if ($Micromamba -eq $Owned -and (Test-Path -LiteralPath $Owner) -and
        (Get-Content -LiteralPath $Owner -TotalCount 1 -Encoding UTF8) -ne $Root) {
        throw 'Use this managed executable with its recorded root.'
    }
}

function Invoke-Mamba([string[]]$Arguments) {
    & $Micromamba @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Micromamba exited with code $LASTEXITCODE." }
}

function Remove-Incomplete([string]$Directory) {
    foreach ($item in Get-ChildItem -LiteralPath $Directory -Force) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            if ($item.PSIsContainer) { [IO.Directory]::Delete($item.FullName) }
            else { [IO.File]::Delete($item.FullName) }
        } elseif ($item.PSIsContainer) {
            Remove-Incomplete $item.FullName
        } else {
            Remove-Item -LiteralPath $item.FullName -Force
        }
    }
    [IO.Directory]::Delete($Directory)
}

function Update-Environment([string]$Operation, [string[]]$Packages = @()) {
    Assert-Target
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $key = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Envs.ToUpperInvariant()))) }
    finally { $sha.Dispose() }
    $lock = [Threading.Mutex]::new($false, "Local\Diranalyser-$key")
    $held = $false
    try {
        try { $held = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $held = $true }
        if (-not $held) { throw 'Another installer is using this Micromamba root.' }
        Assert-Target
        $targetArgs = @('--root-prefix', $Root, '--prefix', $Prefix)
        $complete = (Test-Path -LiteralPath $History -PathType Leaf) -and
            (Get-Item -LiteralPath $History).Length -gt 0
        $present = Test-Path -LiteralPath $Prefix
        $interrupted = Test-Path -LiteralPath $Pending -PathType Leaf
        if ($Operation -eq 'remove') {
            if (-not $present -and -not $interrupted) {
                Write-Host 'Diranalyser environment is already absent.'
                return
            }
            if (-not $complete -and (-not $interrupted -or (Get-Content -LiteralPath $Pending -TotalCount 1 -Encoding UTF8) -ne $Prefix)) {
                throw 'Unknown directory. Ownership of an incomplete installation could not be established.'
            }
            if ((Read-Host "Remove $Prefix? Move any personal files out first. [y/N]") -ne 'y') {
                throw 'Removal cancelled.'
            }
            if ($complete) { Invoke-Mamba (@('env', 'remove', '--yes') + $targetArgs) }
            elseif ($present) { Remove-Incomplete $Prefix }
            if (Test-Path -LiteralPath $Prefix) { throw "Some files remain in $Prefix. Review their contents." }
            if ($interrupted) { Remove-Item -LiteralPath $Pending }
            return
        }
        if ($interrupted) { throw 'Interrupted first install. Choose Remove, then Install.' }
        Write-Host "Target: $Prefix"
        if ($complete -and $Operation -ne 'install') {
            Invoke-Mamba (@('env', 'update', '--file', $Spec) + $targetArgs)
        } elseif (-not $present -and $Operation -ne 'update') {
            [IO.Directory]::CreateDirectory($Envs) | Out-Null
            Write-CreateOnly $Pending $Prefix
            Invoke-Mamba (@('create', '--file', $Spec) + $targetArgs)
            if (-not (Test-Path -LiteralPath $History -PathType Leaf) -or
                (Get-Item -LiteralPath $History).Length -eq 0) {
                throw 'Creation did not complete. Review or remove the pending installation.'
            }
            Remove-Item -LiteralPath $Pending
        } else { throw 'Install requires a new prefix. Use Update for an existing Diranalyser environment.' }
        if ($Packages.Count) {
            Invoke-Mamba (@('install', '--override-channels', '-c', 'conda-forge') + $targetArgs + $Packages)
        }
    } finally {
        if ($held) { $lock.ReleaseMutex() }
        $lock.Dispose()
    }
}

function Remove-Mamba {
    if (-not (Test-MambaAsset $Owned) -or -not (Test-Path -LiteralPath $Owner -PathType Leaf) -or
        (Test-Redirect $Owner) -or (Get-Content -LiteralPath $Owner -TotalCount 1 -Encoding UTF8) -ne $Root) {
        throw 'No verified Diranalyser-managed Micromamba owns the selected root.'
    }
    if ((Test-Redirect $Envs) -or (Test-Path -LiteralPath (Join-Path $Root 'conda-meta\history')) -or
        ((Test-Path -LiteralPath $Envs) -and (Get-ChildItem -LiteralPath $Envs -Force | Select-Object -First 1))) {
        throw 'The root is still in use. Remove its environments before removing this executable.'
    }
    if ((Read-Host "Remove $Owned? [y/N]") -ne 'y') { throw 'Removal cancelled.' }
    Remove-Item -LiteralPath $Owned, $Owner
    if ($script:Micromamba -eq $Owned) { $script:Micromamba = '' }
    Write-Host 'The Micromamba root and its package cache remain available.'
}

function Show-Info {
    Write-Host "Micromamba: $Micromamba`nRoot: $Root`nEnvironment: $Prefix`nPackages: $Spec"
    if (Test-Path -LiteralPath $Pending) { Write-Host 'An initial installation is pending recovery.' }
    $longPaths = Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' `
        -Name LongPathsEnabled -ErrorAction SilentlyContinue
    Write-Host "Windows long paths enabled: $($longPaths -eq 1). See README.md for Safe root and long path setup."
}

function Test-Environment {
    Assert-Target
    Invoke-Mamba @('run', '--root-prefix', $Root, '--prefix', $Prefix, 'python', '-B', (Join-Path $PSScriptRoot 'validate.py'))
}

switch ($Action) {
    'info' { Show-Info }
    { $_ -in 'doctor', 'validate' } { Test-Environment }
    'managed' {
        Show-Info
        while ($true) {
            Write-Host "`nDiranalyser Environment`n1  Install/update`nO  Add optional packages and install/update`n2  Remove environment`n3  Remove managed Micromamba`nI  Info`nD  Diagnostics`nV  Validation`nC  Package definition`nQ  Quit"
            $option = Read-Host 'Select'
            if (-not $option -or $option -eq 'Q') { break }
            try {
                switch ($option) {
                    '1' { Install-Mamba; Update-Environment 'auto' }
                    'O' {
                        $packages = (Read-Host "Optional packages ($($Optional -join ' '))").Trim() -split '\s+'
                        if ($packages | Where-Object { $_ -notin $Optional }) {
                            throw 'Choose one or more of the listed packages.'
                        }
                        Install-Mamba
                        Update-Environment 'auto' $packages
                    }
                    '2' { Update-Environment 'remove' }
                    '3' { Remove-Mamba }
                    'I' { Show-Info }
                    'D' { Show-Info; Assert-Target; Invoke-Mamba @('info', '--root-prefix', $Root, '--envs') }
                    'V' { Test-Environment }
                    'C' { Write-Host $Spec }
                }
            } catch { Write-Host $_.Exception.Message }
        }
    }
    default { Update-Environment $Action }
}
