# shack

A simple folder vault: point it at a directory, set a passphrase, and every
file inside is encrypted on disk. Unlock it to browse the folder like normal
(double-click a video, play it straight off the encrypted store), lock it and
everything is ciphertext again.

- CLI-first, git-style: one `shack` executable does everything from
  PowerShell/CMD. A thin GUI is planned on top of the same commands.
- Read-only virtual drive (WinFsp): read, import, export; edit in place is
  out of scope by design.
- File and directory names, structure, sizes and timestamps stay plaintext;
  file contents are encrypted (XChaCha20-Poly1305, 1 MiB chunks, per-file
  keys under an Argon2id-wrapped master key).
- Windows now; the on-disk format is designed so an Android port can share
  the exact same vaults.

## Status

Pre-alpha. Working today: `init`, `import`, `list`, `status`, and the full
`mount`/`unmount` lifecycle with a read-only WinFsp drive.

## Using

Run inside the vault folder to omit paths, git-style:

```text
shack init              # create a vault in the current folder
shack mount             # unlock; spawns a background host and a drive
shack import ..\photos  # encrypt files/folders into the unlocked vault
shack list              # browse names/sizes without unlocking
shack status            # show mounted vaults (drive, pid, path)
shack unmount           # lock; the drive disappears
```

`mount` asks for the passphrase once, offers to adopt (encrypt) any stray
plaintext files, then returns immediately: the vault is served by a
detached background process and exposed as a read-only drive letter
(first free from Z: down, or `--drive X`). `--foreground` keeps the old
blocking behavior for scripts and debugging.

## Building

Requirements:

- Windows with Visual Studio 2022 (MSVC v143 toolset)
- CMake 3.28+
- [vcpkg](https://github.com/microsoft/vcpkg), with the `VCPKG_ROOT`
  environment variable pointing at your vcpkg checkout
- [WinFsp](https://winfsp.dev) installed with developer files:
  `msiexec /i winfsp-2.1.25156.msi INSTALLLEVEL=1000`
  (override the install location with `-DWINFSP_ROOT=...` or the
  `WINFSP_ROOT` environment variable if it is not in the default place)

Dependencies are declared in `vcpkg.json` (manifest mode) and installed
automatically into the build tree on first configure. Nothing is baked
into `CMakePresets.json` about where your vcpkg lives.

Command line:

```text
cmake --preset VS2022_x64
cmake --build --preset VS2022_x64-debug
```

The output binary lands in `out/build/VS2022_x64/Debug/shack.exe`.

IDE notes (all read the same `CMakePresets.json`; pick any one):

- VS Code: CMake Tools extension, select the `VS2022_x64` configure preset.
- Visual Studio 2022: "Open a local folder" on the repo root, then pick the
  `VS2022_x64` preset. Do not open the generated .sln under `out/`; those
  files are regenerated and manual edits to them are lost.
- Rider / CLion: open the repo root as a CMake project and select the
  `VS2022_x64` profile.

`out/` is disposable build output: deleting it and re-running configure
recreates everything. Project structure changes go through
`CMakeLists.txt`, never through IDE project settings.

Mounting drives needs the WinFsp runtime on the machine where shack runs;
shack will point you at it when it is missing.

## License

MIT. Uses libsodium (ISC) and
[WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos](https://github.com/winfsp/winfsp)
(GPLv3 with a FLOSS exception, satisfied by this project's open-source
license; WinFsp is delay-loaded from its system installation).
