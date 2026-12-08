// WinFsp read-write drive: exposes an unlocked vault as a normal Windows
// drive. Real directories pass through; container folders appear as files
// with their original names; .shack and container internals are hidden.
// Reads decrypt block-by-block; writes go to a plaintext working copy and
// are re-encrypted + atomically committed when the file is closed.
#ifndef SHACK_DRIVE_H
#define SHACK_DRIVE_H

#include <cstdint>
#include <filesystem>
#include <string>

#include "shack/format.h"

namespace shack::drive {

// Opaque WinFsp file system handle.
struct Handle;

// True if the WinFsp runtime (driver + DLL) is installed.
bool IsAvailable();

// Pick a free drive letter, searching from 'Z' down to 'D'. Returns 0 if
// none is free.
wchar_t PickFreeLetter();

// Create and mount a read-write file system for vaultDir at driveLetter
// (e.g. L'X'). Blocks are decrypted with masterKey. The dispatcher runs
// on WinFsp's own threads; this call returns once the drive is live.
Handle* Start(const std::filesystem::path& vaultDir,
              const std::uint8_t masterKey[kKeyBytes], wchar_t driveLetter,
              std::string& error);

// Stop the dispatcher, unmount, and free. Safe with nullptr.
void Stop(Handle* handle);

}  // namespace shack::drive

#endif  // SHACK_DRIVE_H
