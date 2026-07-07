# Sero C2 - Build & package for distribution
# Usage: powershell -ExecutionPolicy Bypass -File build.ps1
# Or:    double-click build.bat

$ErrorActionPreference = "Stop"
$Root   = $PSScriptRoot
$Server = Join-Path $Root "server"
$Out    = Join-Path $Root "dist"

function Write-Step($msg) { Write-Host "[*] $msg" -ForegroundColor Cyan }
function Write-OK($msg)   { Write-Host "[+] $msg" -ForegroundColor Green }
function Write-Err($msg)  { Write-Host "[!] $msg" -ForegroundColor Red; exit 1 }

Write-Host "=== Sero C2 - Build ===" -ForegroundColor Yellow

# Clean output
if (Test-Path $Out) { Remove-Item $Out -Recurse -Force }
New-Item -ItemType Directory -Path $Out | Out-Null

# Build server (self-contained, no runtime needed on target)
Write-Step "Building server (net10.0-windows)..."
$csproj = Get-ChildItem $Server -Filter "*.csproj" | Select-Object -First 1
if (-not $csproj) { Write-Err "No .csproj found in server/" }

$tmpOut = Join-Path $env:TEMP "sero_publish_$(Get-Random)"
dotnet publish $csproj.FullName `
    -c Release `
    -r win-x64 `
    --self-contained `
    -p:DebugType=None `
    -p:PublishTrimmed=false `
    -o $tmpOut

if ($LASTEXITCODE -ne 0) { Write-Err "Server build failed" }

# Copy the entire publish folder as dist\server\
$serverOut = Join-Path $Out "server"
if (Test-Path $serverOut) { Remove-Item $serverOut -Recurse -Force }
Copy-Item $tmpOut $serverOut -Recurse
Write-OK "Server -> dist\server\SeroServer.exe"

# ── Crypter.cs stub check ──────────────────────────────────────────────────
$crypterCs = Join-Path $Server "Builder\Crypter.cs"
if (Test-Path $crypterCs) {
    $firstLine = Get-Content $crypterCs -TotalCount 1
    if ($firstLine -match '// STUB') {
        Write-Host "[!] WARNING: server/Builder/Crypter.cs is the public stub." -ForegroundColor Yellow
        Write-Host "    Replace it with your real Crypter.cs before distributing." -ForegroundColor Yellow
        Write-Host "    Run: git update-index --assume-unchanged server/Builder/Crypter.cs" -ForegroundColor DarkGray
    } else {
        Write-OK "Crypter.cs: real implementation detected."
    }
}

# Copy Stubs (needed by crypter/loader at runtime — csproj already marks them PreserveNewest,
# but we copy explicitly here too in case of edge cases with the publish pipeline)
$stubsSrc = Join-Path $Server "Stubs"
$stubsDst = Join-Path $serverOut "Stubs"
if (Test-Path $stubsSrc) {
    New-Item -ItemType Directory -Path $stubsDst -Force | Out-Null
    Copy-Item (Join-Path $stubsSrc "*") $stubsDst -ErrorAction SilentlyContinue
    Write-OK "Stubs -> dist\server\Stubs\"
}

# ── Pre-compile C++ plugins (plugin_*.cpp in Stubs/) ──────────────────────
# Requires MSVC cl.exe — searches common VS installation paths.
# Plugin DLLs are placed in dist\server\Stubs\ so they can be loaded at runtime
# without needing the user to have a compiler installed on the target server.

function Find-ClExe {
    # Try cl.exe on PATH first (VS Developer Command Prompt)
    try {
        $cl = (Get-Command cl.exe -ErrorAction Stop).Source
        return $cl
    } catch { }
    # Search common VS install roots
    $vsRoots = @(
        "${env:ProgramFiles}\Microsoft Visual Studio",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio"
    )
    foreach ($vsRoot in $vsRoots) {
        if (-not (Test-Path $vsRoot)) { continue }
        $found = Get-ChildItem $vsRoot -Recurse -Filter "cl.exe" -ErrorAction SilentlyContinue |
                 Where-Object { $_.FullName -match "Hostx64\\x64|Hostx86\\x64" } |
                 Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    return $null
}

$pluginCpps = Get-ChildItem $stubsSrc -Filter "plugin_*.cpp" -ErrorAction SilentlyContinue
if ($pluginCpps -and $pluginCpps.Count -gt 0) {
    Write-Step "Pre-compiling $($pluginCpps.Count) plugin(s) from Stubs/..."
    $clExe = Find-ClExe
    if ($clExe) {
        Write-Host "  cl.exe: $clExe" -ForegroundColor DarkGray
        foreach ($cpp in $pluginCpps) {
            $baseName = [System.IO.Path]::GetFileNameWithoutExtension($cpp.Name)
            $dllOut   = Join-Path $stubsDst "$baseName.dll"
            $objOut   = Join-Path $stubsDst "$baseName.obj"
            $args     = "`"$($cpp.FullName)`" /LD /O2 /GS- /MT /W0 /nologo /Fe`"$dllOut`" /Fo`"$objOut`" kernel32.lib /link /INCREMENTAL:NO /OPT:REF /OPT:ICF"
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName               = $clExe
            $psi.Arguments              = $args
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError  = $true
            $psi.UseShellExecute        = $false
            $psi.CreateNoWindow         = $true
            $proc = [System.Diagnostics.Process]::Start($psi)
            $stdout = $proc.StandardOutput.ReadToEnd()
            $stderr = $proc.StandardError.ReadToEnd()
            $proc.WaitForExit()
            if ($proc.ExitCode -eq 0 -and (Test-Path $dllOut)) {
                $sz = [math]::Round((Get-Item $dllOut).Length / 1KB, 0)
                Write-OK "  $baseName.dll ($sz KB)"
                # Remove intermediate .obj so Stubs stay clean
                Remove-Item $objOut -ErrorAction SilentlyContinue
            } else {
                Write-Host "  [!] $baseName compile failed (exit $($proc.ExitCode))" -ForegroundColor Yellow
                if ($stdout) { Write-Host $stdout.TrimEnd() -ForegroundColor DarkGray }
                if ($stderr) { Write-Host $stderr.TrimEnd() -ForegroundColor DarkGray }
            }
        }
    } else {
        Write-Host "[!] cl.exe not found — plugin DLLs not pre-compiled." -ForegroundColor Yellow
        Write-Host "    Open a VS x64 Developer Command Prompt and re-run build.ps1." -ForegroundColor DarkGray
    }
}


# Copy stub source (needed by builder at runtime)
$stubSrc = Join-Path $Root "stub"
$stubOut = Join-Path $Out "stub"
if (Test-Path $stubSrc) {
    New-Item -ItemType Directory -Path $stubOut | Out-Null
    Copy-Item (Join-Path $stubSrc "*.cs")     $stubOut -ErrorAction SilentlyContinue
    Copy-Item (Join-Path $stubSrc "*.csproj") $stubOut -ErrorAction SilentlyContinue
    Copy-Item (Join-Path $stubSrc "*.xml")    $stubOut -ErrorAction SilentlyContinue
    Write-OK "Stub sources -> dist\stub\"
} else {
    Write-Host "[!] Warning: stub/ directory not found - builder tab will not work." -ForegroundColor Yellow
}


# Create xmrig-release placeholder (place xmrig.exe here before packaging)
$xmrigOut = Join-Path $Out "xmrig-release"
New-Item -ItemType Directory -Path $xmrigOut -Force | Out-Null
$xmrigSrc = Join-Path $Root "xmrig-release"
if (Test-Path $xmrigSrc) {
    Get-ChildItem $xmrigSrc -File | ForEach-Object {
        Copy-Item $_.FullName $xmrigOut -ErrorAction SilentlyContinue
    }
}
Write-OK "xmrig-release -> dist\xmrig-release\"

# Copy icon
Get-ChildItem $Root -Filter "*.ico" | ForEach-Object { Copy-Item $_.FullName $Out -ErrorAction SilentlyContinue }

# Copy setup files so recipients can install prerequisites before running
Copy-Item (Join-Path $Root "setup.bat")               $Out -ErrorAction SilentlyContinue
Copy-Item (Join-Path $Root "setup-prerequisites.ps1") $Out -ErrorAction SilentlyContinue
Write-OK "setup.bat + setup-prerequisites.ps1 -> dist\"

# Cleanup temp
Remove-Item $tmpOut -Recurse -Force -ErrorAction SilentlyContinue

Write-OK "Build complete -> dist\"
Write-Host ""
Get-ChildItem $Out -Recurse | ForEach-Object {
    Write-Host ("  " + $_.FullName.Replace($Out + "\", ""))
}
Write-Host ""
Write-Host "No prerequisites on target machine (self-contained)." -ForegroundColor Gray
