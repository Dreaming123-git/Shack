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
    # Assign inside the function so stderr ErrorRecords (2>&1) cannot leak
    # into the function's output stream and turn the return value into an
    # array (a Windows PowerShell 5.1 member-enumeration trap).
    if ($null -ne $stdin) {
        $text = $stdin | & $Shack @argv 2>&1 | Out-String
    } else {
        $text = & $Shack @argv 2>&1 | Out-String
    }
    $code = $LASTEXITCODE
    return @{ Text = $text; Code = $code }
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

    # Pass the passphrase through a PowerShell pipe. Windows PowerShell 5.1
    # prepends a UTF-8 BOM; shack strips it, so init and mount agree. mount's
    # detached serve no longer inherits our stdout, so capturing mount's
    # output through a pipe returns promptly instead of waiting on the child.
    $r = Invoke-Shack @("init", $vault, "--password-stdin") "e2e-pass"
    Check ($r.Code -eq 0) "init succeeds (piped passphrase, BOM tolerated)"

    $r = Invoke-Shack @("mount", $vault, "--password-stdin") "e2e-pass"
    Check ($r.Code -eq 0) "mount succeeds (piped passphrase)"
    $mounted = $true
    Check ($r.Text -match "drive ([A-Z]): ready") "mount reports a drive letter"
    $drive = if ($r.Text -match "drive ([A-Z]): ready") { $Matches[1] } else { "Z" }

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
    # status is machine-wide; other vaults (e.g. the developer's own mount)
    # may legitimately be listed. Assert only that THIS vault is gone.
    Check ($r.Text -notmatch [regex]::Escape($vault)) "status no longer lists this vault"

    # Negative cases.
    $r = Invoke-Shack @("list", $tmp) $null
    Check ($r.Code -eq 1) "list on non-vault exits 1"
    Check ($r.Text -match "not a vault") "list on non-vault explains why"
    $r = Invoke-Shack @("status", "foo") $null
    Check ($r.Code -eq 1) "status with argument exits 1"
    # From the vault's parent (not a vault), import must say "not a vault",
    # not the misleading "not unlocked".
    Push-Location $tmp
    $r = Invoke-Shack @("import", (Join-Path $src "note.txt")) $null
    Pop-Location
    Check ($r.Code -eq 1) "import from non-vault cwd exits 1"
    Check ($r.Text -match "not a vault") "import from non-vault cwd explains why"

    # Regression: a vault path typed with trailing backslashes must mount,
    # list and unmount just like the clean path (command-line quote escaping
    # and pipe-name canonicalization). Remove the stray plaintext the negative
    # cases left behind so the adopt gate does not prompt on this re-mount.
    Remove-Item -LiteralPath (Join-Path $vault "stray.txt") -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $vault "left.shack-tmp") -Recurse -Force -ErrorAction SilentlyContinue
    $vaultBs = $vault + '\'
    $r = Invoke-Shack @("mount", $vaultBs, "--password-stdin") "e2e-pass"
    Check ($r.Code -eq 0) "mount with trailing-backslash path succeeds"
    $mounted = $true
    $r = Invoke-Shack @("list", $vaultBs) $null
    Check ($r.Code -eq 0) "list with trailing-backslash path succeeds"
    Check ($r.Text -match "movie\.mp4") "trailing-backslash list shows files"
    $r = Invoke-Shack @("unmount", $vaultBs) $null
    Check ($r.Code -eq 0) "unmount with trailing-backslash path succeeds"
    $mounted = $false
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
