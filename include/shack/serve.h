// Minimal key-hosting daemon ("shack serve"). While a vault is unlocked,
// serve holds the master key in memory and answers local clients over a
// named pipe, so import/list never re-prompt for the passphrase.
//
// This step implements key hosting only; the WinFsp read-only drive and
// the full mount/unmount lifecycle arrive in step 4.
//
// Wire protocol (little-endian, one request/response per connection):
//   request:  u8 op | u64 vaultPathLen | vaultPath bytes
//   response: u8 status | u64 payloadLen | payload bytes
//   op 1 = get master key (payload = 32-byte key)
//   op 2 = ping          (payload empty)
//   op 3 = stop          (payload empty; serve exits after responding)
//   status 0 = ok, 1 = error (payload = UTF-8 message)
#ifndef SHACK_SERVE_H
#define SHACK_SERVE_H

#include <cstdint>
#include <filesystem>
#include <string>

#include "shack/format.h"

namespace shack::serve {

// Run the daemon in the foreground, holding masterKey for vaultDir.
// Blocks until a stop request. Writes .shack/serve.pid on start.
int Run(const std::filesystem::path& vaultDir,
        const std::uint8_t masterKey[kKeyBytes]);

// Client: ask the running serve for the master key. Fails if not unlocked.
bool RequestMasterKey(const std::filesystem::path& vaultDir,
                      std::uint8_t masterKeyOut[kKeyBytes],
                      std::string& error);

// Client: ask the running serve to stop (vault locks). Fails if not running.
bool RequestStop(const std::filesystem::path& vaultDir, std::string& error);

// True if a serve process appears to be running for this vault.
bool IsRunning(const std::filesystem::path& vaultDir);

}  // namespace shack::serve

#endif  // SHACK_SERVE_H
