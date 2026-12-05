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

Requires Visual Studio 2022 (MSVC), CMake, and [vcpkg](https://github.com/microsoft/vcpkg)
bootstrapped at `D:/vcpkg` (edit `CMakePresets.json` if yours lives elsewhere).
Libsodium is pulled in automatically through the vcpkg toolchain.

```text
cmake --preset VS2022_x64
cmake --build out/build/VS2022_x64 --config Debug
```

Mounting drives additionally needs the WinFsp runtime installed system-wide;
shack will point you at it when it is missing.

## License

MIT. Uses WinFsp (GPLv3 with a FLOSS exception, satisfied by this project's
open-source license) and libsodium (ISC).
