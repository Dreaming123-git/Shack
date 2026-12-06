// shack key management: passphrase -> Argon2id wrapping key -> wrapped
// random master key, stored in the 98-byte .shack/vault header.
#ifndef SHACK_KEY_H
#define SHACK_KEY_H

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

#include "shack/format.h"

namespace shack::key {

// Argon2id parameters, libsodium "moderate" (3 passes, 256 MiB). Fixed for
// format v1: the 98-byte header has no room for per-vault KDF parameters,
// so changing these is a format-version bump.
inline constexpr std::uint64_t kKdfOpsLimit = 3;
inline constexpr std::size_t kKdfMemLimit = 268435456;

// Derive the 32-byte wrapping key from a passphrase and salt.
bool DeriveWrappingKey(std::string_view passphrase,
                       const std::uint8_t salt[kSaltBytes],
                       std::uint8_t out[kKeyBytes]);

// Create <vaultDir>/.shack/vault with a fresh random master key wrapped
// under the passphrase. The directory is created if missing. Fails if the
// vault file already exists or the passphrase is empty.
bool CreateVault(const std::filesystem::path& vaultDir,
                 std::string_view passphrase, std::string& error);

// Read the vault header and recover the master key. Fails on missing or
// corrupt header, unsupported version, or wrong passphrase (AEAD tag).
bool UnlockVault(const std::filesystem::path& vaultDir,
                 std::string_view passphrase,
                 std::uint8_t masterKeyOut[kKeyBytes], std::string& error);

}  // namespace shack::key

#endif  // SHACK_KEY_H
