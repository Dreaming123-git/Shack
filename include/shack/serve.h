// Key-hosting daemon ("shack serve"). While a vault is unlocked, serve
// holds the master key in memory, hosts the WinFsp read-only drive, and
// answers local clients over a named pipe, so import/list never re-prompt
// for the passphrase.
//
// Wire protocol (little-endian, one request/response per connection):
//   request:  u8 op | u64 vaultPathLen | vaultPath bytes
//   response: u8 status | u64 payloadLen | payload bytes
//   op 1 = get master key (payload = 32-byte key)
//   op 2 = ping          (payload empty)
//   op 3 = stop          (payload empty; serve exits after responding)
//   op 4 = get drive     (payload = "X" letter, or empty if no drive)
//   status 0 = ok, 1 = error (payload = UTF-8 message)
#ifndef SHACK_SERVE_H
#define SHACK_SERVE_H

#include <cstdint>
#include <filesystem>
#include <string>

#include "shack/format.h"

namespace shack::serve {

// How the daemon receives its master key at startup.
enum class KeySource {
    Memory,  // caller passes the key directly (foreground mount)
    Stdin,   // read exactly 32 raw bytes from stdin (detached spawn)
};

// Run the daemon, holding masterKey for vaultDir. Blocks until a stop
// request. Writes .shack/serve.pid on start. When driveLetter is nonzero
// (e.g. L'X'), also hosts a read-only WinFsp drive; startup fails if the
// letter is taken or WinFsp is missing. keyIn=Stdin ignores masterKey and
// reads the key from stdin instead (never via argv). startupError, when
// given, receives a human-readable reason on failure.
int Run(const std::filesystem::path& vaultDir,
        const std::uint8_t masterKey[kKeyBytes],
        wchar_t driveLetter = 0, KeySource keyIn = KeySource::Memory,
        std::string* startupError = nullptr);

// Client: ask the running serve for the master key. Fails if not unlocked.
bool RequestMasterKey(const std::filesystem::path& vaultDir,
                      std::uint8_t masterKeyOut[kKeyBytes],
                      std::string& error);

// Client: ask the running serve to stop (vault locks). Fails if not running.
bool RequestStop(const std::filesystem::path& vaultDir, std::string& error);

// Client: ask the running serve for its drive letter. Returns 0 if the
// serve runs without a drive; fails if no serve is running.
bool RequestDriveLetter(const std::filesystem::path& vaultDir,
                        wchar_t& letterOut, std::string& error);

// True if a serve process appears to be running for this vault.
bool IsRunning(const std::filesystem::path& vaultDir);

}  // namespace shack::serve

#endif  // SHACK_SERVE_H
