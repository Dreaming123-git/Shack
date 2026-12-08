# End-to-end check for the writable WinFsp drive.
# Usage: powershell -File tests/e2e_write_drive.ps1 [-Shack <path-to-shack.exe>]
# Creates a throwaway vault under $env:TEMP, mounts it, exercises copy-in,
# in-place create/append/overwrite, rename, delete and mkdir on the drive,
# then verifies every change persisted in the locked vault (and survives a
# remount). Exits nonzero if any check fails.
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
    $line = if ($cond) { "ok   - $what" } else { "FAIL - $what"; $script:failures++ }
    Write-Host $line
    [Console]::Out.Flush()
    Add-Content -LiteralPath (Join-Path $env:TEMP "e2e_write_progress.log") -Value $line
}

# Run a file-system operation that may legitimately fail (negative cases):
# capture success flag and error text without terminating the script.
function Try-Op([scriptblock]$op) {
    # Make cmdlet errors terminating inside the probe so a failed operation
    # cannot slip through as success under the script-wide Continue setting.
    $ErrorActionPreference = "Stop"
    $err = $null
    try { & $op | Out-Null } catch { $err = $_ }
    return @{ Ok = ($null -eq $err); Error = $err }
}

# Read a file's bytes; returns $null on any failure so checks stay simple.
function Read-Bytes([string]$path) {
    # Text read-back via Ascii -Raw: the Byte encoding path returns empty on
    # this WinFsp volume under PS 5.1, and raw ReadAllBytes can race the async
    # Cleanup commit. Ascii -Raw issues tolerant QueryInformation+Read IRPs.
    try {
        $t = Get-Content -LiteralPath $path -Encoding Ascii -Raw -ErrorAction Stop
        if ($null -eq $t) { return ,@() }
        return ,[System.Text.Encoding]::ASCII.GetBytes([string]$t)
    } catch { return $null }
}
function Write-AllBytes([string]$path, [byte[]]$bytes) {
    # FileMode.Create issues FILE_OVERWRITE_IF (truncate), unlike Set-Content
    # which on WinFsp opens with FILE_OPEN_IF and appends.
    $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Create,
                                 [System.IO.FileAccess]::Write)
    try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Close() }
}

$tmp = Join-Path $env:TEMP ("shack_e2e_write_drive_" + [guid]::NewGuid().ToString("N"))
$vault = Join-Path $tmp "vault"
$src = Join-Path $tmp "src"
$passFile = Join-Path $tmp "pass.txt"
$outFile = Join-Path $tmp "shack_out.txt"
$mounted = $false
$drive = $null

# Run shack via cmd.exe with the passphrase and all output redirected
# through files. PowerShell 5.1 pipes rewrite encoding (BOM/CRLF) of native
# stdin, and a pipe capture of mount would wait on the detached serve child;
# file redirection avoids both. ASCII passphrase file, no BOM.
function Invoke-Shack([string[]]$argv, [bool]$withPass) {
    $quoted = @()
    foreach ($a in $argv) { $quoted += '"' + $a + '"' }
    $line = '"' + $Shack + '" ' + ($quoted -join ' ')
    if ($withPass) { $line += ' < "' + $passFile + '"' }
    $line += ' > "' + $outFile + '" 2>&1'
    if (Test-Path -LiteralPath $outFile) {
        Remove-Item -LiteralPath $outFile -Force
    }
    & cmd.exe /c $line
    $code = $LASTEXITCODE
    $text = ""
    if (Test-Path -LiteralPath $outFile) {
        $text = Get-Content -LiteralPath $outFile -Raw -ErrorAction SilentlyContinue
        if ($null -eq $text) { $text = "" }
    }
    return @{ Text = $text; Code = $code }
}

try {
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    New-Item -ItemType Directory -Path $src -Force | Out-Null
    [System.IO.File]::WriteAllText($passFile, "e2e-write-pass`n",
        (New-Object System.Text.UTF8Encoding($false)))

    # Deterministic 3 MiB source file (multi-chunk, not all zeros). Build a
    # 251-byte pattern once and block-copy it; a per-byte PS loop is slow.
    $bigSize = 3 * 1024 * 1024
    $pattern = New-Object byte[] 251
    for ($i = 0; $i -lt $pattern.Length; $i++) { $pattern[$i] = [byte]$i }
    $bigBytes = New-Object byte[] $bigSize
    $pos = 0
    while ($pos -lt $bigSize) {
        $n = [Math]::Min($pattern.Length, $bigSize - $pos)
        [Array]::Copy($pattern, 0, $bigBytes, $pos, $n)
        $pos += $n
    }
    $srcBig = Join-Path $src "payload.bin"
    [System.IO.File]::WriteAllBytes($srcBig, $bigBytes)
    $srcBigHash = (Get-FileHash -LiteralPath $srcBig -Algorithm SHA256).Hash
    $srcBigTime = [datetime]'2020-01-02T03:04:05Z'
    [System.IO.File]::SetLastWriteTimeUtc($srcBig, $srcBigTime)

    $r = Invoke-Shack @("init", $vault, "--password-stdin") $true
    Check ($r.Code -eq 0) "init succeeds (passphrase via file redirection)"

    $r = Invoke-Shack @("mount", $vault, "--password-stdin") $true
    Check ($r.Code -eq 0) "mount succeeds"
    if ($r.Code -eq 0) { $mounted = $true }
    Check ($r.Text -match "drive ([A-Z]): ready") "mount reports a drive letter"
    if ($r.Text -match "drive ([A-Z]): ready") { $drive = $Matches[1] }
    if (-not $drive) {
        Write-Host "cannot determine drive letter; aborting"
        $failures++
    } else {
        $root = $drive + ":\"

        # Copy a 3 MiB file onto the drive (Create + Write + Cleanup commit).
        $dstBig = Join-Path $root "payload.bin"
        $op = Try-Op { Copy-Item -LiteralPath $srcBig -Destination $dstBig -Force }
        Check $op.Ok "Copy-Item of 3 MiB file onto the drive succeeds"
        Check (Test-Path -LiteralPath $dstBig) "copied file is visible on the drive"
        if (Test-Path -LiteralPath $dstBig) {
            $len = (Get-Item -LiteralPath $dstBig).Length
            Check ($len -eq $bigSize) "copied file length is 3 MiB"
            $h = (Get-FileHash -LiteralPath $dstBig -Algorithm SHA256).Hash
            Check ($h -eq $srcBigHash) "drive copy decrypts to the source SHA256"
            $dstTime = [System.IO.File]::GetLastWriteTimeUtc($dstBig)
            $srcTimeUtc = [System.IO.File]::GetLastWriteTimeUtc($srcBig)
            Check ([math]::Abs(($dstTime - $srcTimeUtc).TotalSeconds) -lt 2) `
                "drive copy preserves the source mtime"
        }

        # Explorer-style drag/drop path: Shell.Application.CopyHere copies a
        # whole folder tree asynchronously, unlike Copy-Item.
        $dragSrc = Join-Path $src "drag-folder"
        $dragNested = Join-Path $dragSrc "nested"
        New-Item -ItemType Directory -Path $dragNested -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dragSrc "hello.txt") `
            -Value "drag hello" -NoNewline -Encoding Ascii
        $dragBytes = New-Object byte[] 300000
        for ($i = 0; $i -lt $dragBytes.Length; $i++) {
            $dragBytes[$i] = [byte]($i % 251)
        }
        $dragBin = Join-Path $dragNested "nested.bin"
        [System.IO.File]::WriteAllBytes($dragBin, $dragBytes)
        $dragHash = (Get-FileHash -LiteralPath $dragBin -Algorithm SHA256).Hash

        $dragDst = Join-Path $root "drag-folder"
        $shell = New-Object -ComObject Shell.Application
        $shell.NameSpace($root).CopyHere($dragSrc, 0x14)
        $dragDeadline = (Get-Date).AddSeconds(20)
        do {
            Start-Sleep -Milliseconds 250
            $dragReady = Test-Path -LiteralPath (Join-Path $dragDst "nested\nested.bin") -PathType Leaf
        } while (-not $dragReady -and (Get-Date) -lt $dragDeadline)
        Check $dragReady "Shell.Application folder copy appears on the drive"
        if ($dragReady) {
            $h = (Get-FileHash -LiteralPath (Join-Path $dragDst "nested\nested.bin") -Algorithm SHA256).Hash
            Check ($h -eq $dragHash) "Shell-copied nested file matches source hash"
            $txt = Get-Content -LiteralPath (Join-Path $dragDst "hello.txt") -Encoding Ascii -Raw
            Check ($txt -eq "drag hello") "Shell-copied text file reads back"
        }

        $dragRenamed = Join-Path $root "drag-renamed"
        $op = Try-Op { Rename-Item -LiteralPath $dragDst -NewName "drag-renamed" }
        Check $op.Ok "Rename-Item of a copied folder succeeds"
        Check (Test-Path -LiteralPath (Join-Path $dragRenamed "nested\nested.bin")) `
            "renamed folder keeps nested content"
        $op = Try-Op { Remove-Item -LiteralPath (Join-Path $dragRenamed "hello.txt") -Force }
        Check $op.Ok "deleting a file inside a copied folder succeeds"
        Check (-not (Test-Path -LiteralPath (Join-Path $dragRenamed "hello.txt"))) `
            "deleted nested file is gone"

        # Create a text file directly on the drive and read it back.
        $notePath = Join-Path $root "note.txt"
        $noteText = "hello from the writable drive"
        $op = Try-Op { New-Item -ItemType File -Path $notePath | Out-Null;
                       Set-Content -LiteralPath $notePath -Value $noteText -NoNewline -Encoding Ascii }
        Check $op.Ok "New-Item + Set-Content on the drive succeeds"
        $back = Read-Bytes $notePath
        $backText = if ($null -ne $back) { [System.Text.Encoding]::ASCII.GetString($back) } else { $null }
        Check ($backText -eq $noteText) "created text file reads back identical"

        # Append to the existing drive file, then read back.
        $appendText = " + appended"
        $op = Try-Op { Add-Content -LiteralPath $notePath -Value $appendText -NoNewline -Encoding Ascii }
        Check $op.Ok "Add-Content (append) on the drive succeeds"
        $back = Read-Bytes $notePath
        $backText = if ($null -ne $back) { [System.Text.Encoding]::ASCII.GetString($back) } else { $null }
        Check ($backText -eq ($noteText + $appendText)) "appended content reads back identical"

        # Flush commits a new container with a fresh per-file key; the same
        # handle must still be able to read it afterwards.
        $rwPath = Join-Path $root "flush-read.txt"
        $rwText = "write flush read"
        $rwBytes = [System.Text.Encoding]::ASCII.GetBytes($rwText)
        $fs = [System.IO.File]::Open($rwPath,
            [System.IO.FileMode]::Create,
            [System.IO.FileAccess]::ReadWrite,
            [System.IO.FileShare]::ReadWrite)
        try {
            $fs.Write($rwBytes, 0, $rwBytes.Length)
            $fs.Flush($true)
            $fs.Position = 0
            $readBytes = New-Object byte[] $rwBytes.Length
            $got = $fs.Read($readBytes, 0, $readBytes.Length)
            $readText = [System.Text.Encoding]::ASCII.GetString($readBytes, 0, $got)
        } finally {
            $fs.Close()
        }
        Check ($readText -eq $rwText) "same handle reads back after Flush commit"

        # Create an empty file: it must still commit on close.
        $emptyFile = Join-Path $root "empty.txt"
        $op = Try-Op { [System.IO.File]::WriteAllBytes($emptyFile, [byte[]]@()) }
        Check $op.Ok "creating an empty file succeeds"
        Check ((Test-Path -LiteralPath $emptyFile) -and
               (Get-Item -LiteralPath $emptyFile).Length -eq 0) `
            "empty file exists with zero length"

        # Rename a newly-created file while its write handle is still open.
        $pendingPath = Join-Path $root "pending.tmp"
        $pendingFinal = Join-Path $root "pending-final.bin"
        $pendingBytes = [System.Text.Encoding]::ASCII.GetBytes("pending rename")
        $fs = [System.IO.File]::Open($pendingPath,
            [System.IO.FileMode]::Create,
            [System.IO.FileAccess]::Write,
            ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        try {
            $fs.Write($pendingBytes, 0, $pendingBytes.Length)
            $op = Try-Op { Rename-Item -LiteralPath $pendingPath -NewName "pending-final.bin" }
            Check $op.Ok "renaming an open new file succeeds"
        } finally {
            $fs.Close()
        }
        $back = Read-Bytes $pendingFinal
        $backText = if ($null -ne $back) { [System.Text.Encoding]::ASCII.GetString($back) } else { $null }
        Check ($backText -eq "pending rename") "renamed open file commits at final name"

        # Overwrite the same drive file with new content, then read back.
        $overText = "fully replaced"
        $op = Try-Op { Write-AllBytes $notePath ([System.Text.Encoding]::ASCII.GetBytes($overText)) }
        Check $op.Ok "FileMode.Create (overwrite) on the drive succeeds"
        $back = Read-Bytes $notePath
        $backText = if ($null -ne $back) { [System.Text.Encoding]::ASCII.GetString($back) } else { $null }
        Check ($backText -eq $overText) "overwritten content reads back identical"

        # Same-name overwrite of an existing container: either the write is
        # rejected cleanly or it replaces the content; both are acceptable,
        # but a silent partial/corrupt result is not.
        $replaceText = "same-name replacement payload"
        $op = Try-Op { Write-AllBytes $dstBig ([System.Text.Encoding]::ASCII.GetBytes($replaceText)) }
        if ($op.Ok) {
            $back = Read-Bytes $dstBig
            $backText = if ($null -ne $back) { [System.Text.Encoding]::ASCII.GetString($back) } else { $null }
            Check ($backText -eq $replaceText) "same-name overwrite yields the new content"
            $bigOverwritten = $true
        } else {
            Check $true "same-name overwrite rejected cleanly ($($op.Error.Exception.Message))"
            $h = (Get-FileHash -LiteralPath $dstBig -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            Check ($h -eq $srcBigHash) "rejected overwrite leaves the original container intact"
            $bigOverwritten = $false
        }
        $replaceSrc = Join-Path $src "replace.txt"
        [System.IO.File]::WriteAllText($replaceSrc, $replaceText)
        $replaceHash = (Get-FileHash -LiteralPath $replaceSrc -Algorithm SHA256).Hash

        # Rename on the drive.
        $renamedPath = Join-Path $root "renamed.txt"
        $op = Try-Op { Rename-Item -LiteralPath $notePath -NewName "renamed.txt" }
        Check $op.Ok "Rename-Item on the drive succeeds"
        Check (Test-Path -LiteralPath $renamedPath) "renamed file exists under the new name"
        Check (-not (Test-Path -LiteralPath $notePath)) "old name is gone after rename"
        $back = Read-Bytes $renamedPath
        $backText = if ($null -ne $back) { [System.Text.Encoding]::ASCII.GetString($back) } else { $null }
        Check ($backText -eq $overText) "renamed file keeps its content"

        # Delete on the drive.
        $doomedPath = Join-Path $root "doomed.txt"
        $op = Try-Op { Set-Content -LiteralPath $doomedPath -Value "delete me" -NoNewline -Encoding Ascii }
        Check $op.Ok "create file slated for deletion succeeds"
        $op = Try-Op { Remove-Item -LiteralPath $doomedPath -Force }
        Check $op.Ok "Remove-Item on the drive succeeds"
        Check (-not (Test-Path -LiteralPath $doomedPath)) "deleted file is gone from the drive"

        # Directory creation on the drive.
        $dirPath = Join-Path $root "subdir"
        $op = Try-Op { New-Item -ItemType Directory -Path $dirPath | Out-Null }
        Check $op.Ok "New-Item -ItemType Directory on the drive succeeds"
        Check (Test-Path -LiteralPath $dirPath -PathType Container) "created directory exists on the drive"
        $innerPath = Join-Path $dirPath "inner.txt"
        $op = Try-Op { Set-Content -LiteralPath $innerPath -Value "nested" -NoNewline -Encoding Ascii }
        Check $op.Ok "write inside the new directory succeeds"
        $back = Read-Bytes $innerPath
        $backText = if ($null -ne $back) { [System.Text.Encoding]::ASCII.GetString($back) } else { $null }
        Check ($backText -eq "nested") "nested file reads back identical"

        # Empty directory deletion.
        $emptyDir = Join-Path $root "empty-dir"
        $op = Try-Op { New-Item -ItemType Directory -Path $emptyDir | Out-Null }
        Check $op.Ok "creating an empty directory succeeds"
        $op = Try-Op { Remove-Item -LiteralPath $emptyDir -Force }
        Check $op.Ok "deleting an empty directory succeeds"
        Check (-not (Test-Path -LiteralPath $emptyDir)) "empty directory is gone"

        # Hidden vault internals must remain unreachable for creation too.
        $hiddenPath = Join-Path $root ".shack\evil.txt"
        $op = Try-Op { [System.IO.File]::WriteAllText($hiddenPath, "nope") }
        Check (-not $op.Ok) "creating a file under .shack is refused"

        # Lock and verify every change persisted in the vault.
        $r = Invoke-Shack @("unmount", $vault) $false
        Check ($r.Code -eq 0) "unmount succeeds"
        if ($r.Code -eq 0) { $mounted = $false }

        $r = Invoke-Shack @("list", $vault) $false
        Check ($r.Code -eq 0) "list (locked) succeeds"
        Check ($r.Text -match "\(locked\)") "list shows locked"
        Check ($r.Text -match "payload\.bin") "locked list shows the copied file"
        if ($bigOverwritten) {
            Check ($r.Text -match "\s+$($replaceText.Length)\s+payload\.bin") "locked list shows overwritten payload size"
        } else {
            Check ($r.Text -match "\s+$bigSize\s+payload\.bin") "locked list still shows original 3 MiB size"
        }
        Check ($r.Text -match "renamed\.txt") "locked list shows the renamed file"
        Check ($r.Text -notmatch "note\.txt") "locked list has no pre-rename name"
        Check ($r.Text -notmatch "doomed\.txt") "locked list has no deleted file"
        Check ($r.Text -match "pending-final\.bin") "locked list shows the renamed open file"
        Check ($r.Text -notmatch "pending\.tmp") "locked list has no pre-rename open-file name"
        Check ($r.Text -match "\s+0\s+empty\.txt") "locked list shows the zero-byte file"
        Check ($r.Text -match "drag-renamed") "locked list shows the renamed drag folder"
        Check ($r.Text -match [regex]::Escape("drag-renamed\nested\nested.bin")) `
            "locked list shows the Shell-copied nested file"
        Check ($r.Text -match "<dir>\s+subdir") "locked list shows the new directory"
        Check ($r.Text -match [regex]::Escape("subdir\inner.txt")) "locked list shows the nested file"

        # Remount and read everything back: proves the committed ciphertext
        # decrypts to the final content, not just that names persisted.
        $r = Invoke-Shack @("mount", $vault, "--password-stdin") $true
        Check ($r.Code -eq 0) "remount succeeds"
        if ($r.Code -eq 0) { $mounted = $true }
        if ($r.Text -match "drive ([A-Z]): ready") { $drive = $Matches[1] }
        $root = $drive + ":\"
        $back = Read-Bytes (Join-Path $root "renamed.txt")
        $backText = if ($null -ne $back) { [System.Text.Encoding]::ASCII.GetString($back) } else { $null }
        Check ($backText -eq $overText) "remounted renamed file decrypts to final content"
        $back = Read-Bytes (Join-Path $root "subdir\inner.txt")
        $backText = if ($null -ne $back) { [System.Text.Encoding]::ASCII.GetString($back) } else { $null }
        Check ($backText -eq "nested") "remounted nested file decrypts correctly"
        $back = Read-Bytes (Join-Path $root "pending-final.bin")
        $backText = if ($null -ne $back) { [System.Text.Encoding]::ASCII.GetString($back) } else { $null }
        Check ($backText -eq "pending rename") "remounted open-renamed file keeps content"
        Check ((Test-Path -LiteralPath (Join-Path $root "empty.txt")) -and
               (Get-Item -LiteralPath (Join-Path $root "empty.txt")).Length -eq 0) `
            "remounted zero-byte file stays empty"
        $h = (Get-FileHash -LiteralPath (Join-Path $root "drag-renamed\nested\nested.bin") `
              -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        Check ($h -eq $dragHash) "remounted Shell-copied folder content matches"
        $h = (Get-FileHash -LiteralPath (Join-Path $root "payload.bin") -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
        if ($bigOverwritten) {
            Check ($h -eq $replaceHash) "remounted overwritten payload decrypts to new content"
        } else {
            Check ($h -eq $srcBigHash) "remounted payload still decrypts to the original 3 MiB"
        }
        Check (-not (Test-Path -LiteralPath (Join-Path $root "doomed.txt"))) "deleted file stays deleted after remount"

        $r = Invoke-Shack @("unmount", $vault) $false
        Check ($r.Code -eq 0) "final unmount succeeds"
        if ($r.Code -eq 0) { $mounted = $false }
    }
}
finally {
    if ($mounted) { Invoke-Shack @("unmount", $vault) $false | Out-Null }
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
