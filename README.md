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

Pre-alpha: CLI skeleton and format definition only. Nothing encrypts yet.

## Building

Requirements:

- Windows with Visual Studio 2022 (MSVC v143 toolset)
- CMake 3.28+
- [vcpkg](https://github.com/microsoft/vcpkg), with the `VCPKG_ROOT`
  environment variable pointing at your vcpkg checkout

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

Mounting drives additionally needs the WinFsp runtime installed system-wide;
shack will point you at it when it is missing.

## License

MIT. Uses WinFsp (GPLv3 with a FLOSS exception, satisfied by this project's
open-source license) and libsodium (ISC).
