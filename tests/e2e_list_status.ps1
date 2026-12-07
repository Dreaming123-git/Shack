# End-to-end check for `shack list` and `shack status`.
# Usage: powershell -File tests/e2e_list_status.ps1 [-Shack <path-to-shack.exe>]
# Creates a throwaway vault under $env:TEMP, exercises the full
# init/mount/import/list/status/unmount cycle plus negative cases, and
# cleans up. Exits nonzero if any check fails.
param([string]$Shack)

# shack writes routine diagnostics to stderr; do not let those become
# terminating errors. Success is judged by exit code and output text.
$ErrorActionPreference = "Continue"
if (-not $Shack) {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $Shack = Join-Path $repoRoot "out\build\VS2022_x64\Debug\shack.exe"
}
if (-not (Test-Path -LiteralPath $Shack)) {
    Write-Error "shack.exe not found at $Shack (build it first or pass -Shack)"
    exit 1
}
$Shack = (Resolve-Path -LiteralPath $Shack).Path

$failures = 0
function Check([bool]$cond, [string]$what) {
    if ($cond) { Write-Host "ok   - $what" }
    else { Write-Host "FAIL - $what"; $script:failures++ }
}

# Run shack, capture stdout+stderr and the exit code.
function Invoke-Shack([string[]]$argv, [string]$stdin) {
    $out = $null
    if ($null -ne $stdin) {
        $out = ($stdin | & $Shack @argv 2>&1 | Out-String)
    } else {
        $out = (& $Shack @argv 2>&1 | Out-String)
    }
    return @{ Text = $out; Code = $LASTEXITCODE }
}

$tmp = Join-Path $env:TEMP ("shack_e2e_list_status_" + $PID)
$vault = Join-Path $tmp "vault"
$src = Join-Path $tmp "src"
$mounted = $false
try {
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $src "photos") -Force | Out-Null

    # Source files: a multi-block file, an empty file, a nested small file.
    $bigSize = 2 * 1024 * 1024 + 512 * 1024   # 2.5 MiB
    [System.IO.File]::WriteAllBytes((Join-Path $src "movie.mp4"),
        (New-Object byte[] $bigSize))
    [System.IO.File]::WriteAllText((Join-Path $src "note.txt"), "")
    [System.IO.File]::WriteAllText((Join-Path $src "photos\pic.jpg"),
        ("p" * 777))

    # Pass the passphrase via a file redirected by cmd, not a PowerShell pipe:
    # piping re-encodes through [Console]::OutputEncoding and can corrupt the
    # trailing bytes. File redirection also avoids capturing mount's detached
    # child stdout (which would block a PowerShell pipe until the child exits).
    $passFile = Join-Path $tmp "pass.txt"
    [System.IO.File]::WriteAllText($passFile, "e2e-pass`n")
    $initOut = Join-Path $tmp "init.out"
    & cmd /c "`"$Shack`" init `"$vault`" --password-stdin < `"$passFile`" > `"$initOut`" 2>&1"
    Check ($LASTEXITCODE -eq 0) "init succeeds"

    $outFile = Join-Path $tmp "mount.out"
    & cmd /c "`"$Shack`" mount `"$vault`" --password-stdin < `"$passFile`" > `"$outFile`" 2>&1"
    $mountCode = $LASTEXITCODE
    $mountText = Get-Content -LiteralPath $outFile -Raw
    Check ($mountCode -eq 0) "mount succeeds"
    $mounted = $true
    Check ($mountText -match "drive ([A-Z]): ready") "mount reports a drive letter"
    $drive = if ($mountText -match "drive ([A-Z]): ready") { $Matches[1] } else { "Z" }

    $r = Invoke-Shack @("import", $vault, $src) $null
    Check ($r.Code -eq 0) "import succeeds"
    Check (Test-Path -LiteralPath (Join-Path $vault "photos\pic.jpg")) `
        "import mirrors the source directory structure"

    $r = Invoke-Shack @("list", $vault) $null
    Check ($r.Code -eq 0) "list (unlocked) succeeds"
    Check ($r.Text -match "\(unlocked, drive $drive`:\)") "list shows unlocked + drive"
    Check ($r.Text -match "movie\.mp4") "list shows movie.mp4"
    Check ($r.Text -match [regex]::Escape("$bigSize")) "list shows movie plaintext size"
    Check ($r.Text -match "note\.txt") "list shows empty note.txt"
    Check ($r.Text -match "<dir>\s+photos") "list shows photos as dir"
    Check ($r.Text -match [regex]::Escape("photos\pic.jpg")) "list shows nested pic"
    Check ($r.Text -notmatch "\.shack") "list hides .shack"
    Check ($r.Text -notmatch "movie\.mp4\\meta") "list hides container innards"

    $r = Invoke-Shack @("status") $null
    Check ($r.Code -eq 0) "status succeeds"
    Check ($r.Text -match [regex]::Escape($vault)) "status lists the vault path"
    Check ($r.Text -match "$drive`:") "status lists the drive"

    # Stray plaintext and staging leftovers must not appear in the view.
    [System.IO.File]::WriteAllText((Join-Path $vault "stray.txt"), "loose")
    New-Item -ItemType Directory -Path (Join-Path $vault "left.shack-tmp") -Force | Out-Null
    $r = Invoke-Shack @("list", $vault) $null
    Check ($r.Text -notmatch "stray\.txt") "list hides stray plaintext"
    Check ($r.Text -notmatch "left\.shack-tmp") "list hides staging leftovers"

    $r = Invoke-Shack @("unmount", $vault) $null
    Check ($r.Code -eq 0) "unmount succeeds"
    $mounted = $false

    $r = Invoke-Shack @("list", $vault) $null
    Check ($r.Code -eq 0) "list (locked) succeeds"
    Check ($r.Text -match "\(locked\)") "list shows locked"
    Check ($r.Text -match "movie\.mp4") "locked list still shows files"
    Check ($r.Text -match [regex]::Escape("$bigSize")) "locked list still shows sizes"

    $r = Invoke-Shack @("status") $null
    Check ($r.Text -match "no vaults are mounted") "status empty after unmount"

    # Negative cases.
    $r = Invoke-Shack @("list", $tmp) $null
    Check ($r.Code -eq 1) "list on non-vault exits 1"
    Check ($r.Text -match "not a vault") "list on non-vault explains why"
    $r = Invoke-Shack @("status", "foo") $null
    Check ($r.Code -eq 1) "status with argument exits 1"
}
finally {
    if ($mounted) { Invoke-Shack @("unmount", $vault) $null | Out-Null }
    if ($tmp.StartsWith($env:TEMP) -and (Test-Path -LiteralPath $tmp)) {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($failures) {
    Write-Host "$failures FAILURE(S)"
    exit 1
}
Write-Host "all checks passed"
exit 0
