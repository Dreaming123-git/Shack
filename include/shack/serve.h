// Key-hosting daemon ("shack serve"). While a vault is unlocked, serve
// holds the master key in memory, hosts the WinFsp read-write drive, and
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
//   op 5 = status        (payload = u8 letter(0 if none) | u32 pid |
//                         u32 pathLen | vaultPath bytes)
//   status 0 = ok, 1 = error (payload = UTF-8 message)
#ifndef SHACK_SERVE_H
#define SHACK_SERVE_H

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "shack/format.h"

namespace shack::serve {

// How the daemon receives its master key at startup.
enum class KeySource {
    Memory,  // caller passes the key directly (foreground mount)
    Stdin,   // read exactly 32 raw bytes from stdin (detached spawn)
};

// Run the daemon, holding masterKey for vaultDir. Blocks until a stop
// request. Writes .shack/serve.pid on start. When driveLetter is nonzero
// (e.g. L'X'), also hosts a read-write WinFsp drive; startup fails if the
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

// One live serve discovered by scanning the system named-pipe namespace.
struct RunningServe {
    wchar_t letter = 0;               // 0 if the serve hosts no drive
    std::uint32_t pid = 0;
    std::filesystem::path vaultDir;   // absolute, as the serve knows it
};

// Client: enumerate every running shack serve on this machine by scanning
// \\.\pipe\shack-* and asking each for its status (op 5). Pipes that do not
// answer are skipped. Sorted by drive letter then vault path. Machine-wide
// query; takes no vault argument.
bool ListRunning(std::vector<RunningServe>& out, std::string& error);

}  // namespace shack::serve

#endif  // SHACK_SERVE_H
