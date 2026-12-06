#include "shack/key.h"

#include <cstring>
#include <fstream>
#include <iterator>
#include <vector>

#include <sodium.h>

namespace shack::key {
namespace {

namespace fs = std::filesystem;

static_assert(kKdfOpsLimit == crypto_pwhash_OPSLIMIT_MODERATE,
              "kKdfOpsLimit must match libsodium moderate");
static_assert(kKdfMemLimit == crypto_pwhash_MEMLIMIT_MODERATE,
              "kKdfMemLimit must match libsodium moderate");
static_assert(kVaultHeaderBytes == 8 + 1 + 1 + kSaltBytes + kNonceBytes +
                                       kKeyBytes + kTagBytes,
              "vault header layout must stay 98 bytes");

fs::path VaultFilePath(const fs::path& vaultDir) {
    return vaultDir / ".shack" / "vault";
}

void Zero(std::string& s) {
    if (!s.empty()) {
        sodium_memzero(s.data(), s.size());
    }
}

}  // namespace

bool DeriveWrappingKey(std::string_view passphrase,
                       const std::uint8_t salt[kSaltBytes],
                       std::uint8_t out[kKeyBytes]) {
    return crypto_pwhash(out, kKeyBytes, passphrase.data(),
                         static_cast<unsigned long long>(passphrase.size()),
                         salt, kKdfOpsLimit, kKdfMemLimit,
                         crypto_pwhash_ALG_ARGON2ID13) == 0;
}

bool CreateVault(const fs::path& vaultDir, std::string_view passphrase,
                 std::string& error) {
    if (passphrase.empty()) {
        error = "passphrase must not be empty";
        return false;
    }

    std::error_code ec;
    const fs::path vaultFile = VaultFilePath(vaultDir);
    if (fs::exists(vaultFile, ec)) {
        error = "vault already initialized: " + vaultFile.string();
        return false;
    }
    fs::create_directories(vaultFile.parent_path(), ec);
    if (ec) {
        error = "cannot create .shack directory: " + ec.message();
        return false;
    }

    std::uint8_t salt[kSaltBytes];
    std::uint8_t nonce[kNonceBytes];
    std::uint8_t masterKey[kKeyBytes];
    std::uint8_t wrappingKey[kKeyBytes];
    std::uint8_t wrapped[kKeyBytes + kTagBytes];
    randombytes_buf(salt, sizeof salt);
    randombytes_buf(nonce, sizeof nonce);
    randombytes_buf(masterKey, sizeof masterKey);

    bool ok = DeriveWrappingKey(passphrase, salt, wrappingKey);
    unsigned long long wrappedLen = 0;
    if (ok) {
        ok = crypto_aead_xchacha20poly1305_ietf_encrypt(
                 wrapped, &wrappedLen, masterKey, kKeyBytes, nullptr, 0,
                 nullptr, nonce, wrappingKey) == 0 &&
             wrappedLen == kKeyBytes + kTagBytes;
    }
    sodium_memzero(wrappingKey, sizeof wrappingKey);
    if (!ok) {
        sodium_memzero(masterKey, sizeof masterKey);
        error = "key derivation or wrapping failed (out of memory?)";
        return false;
    }

    // Fixed little-endian layout from format.h.
    std::uint8_t header[kVaultHeaderBytes];
    std::memcpy(header, kVaultMagic, 8);
    header[8] = kFormatVersion;
    header[9] = 0;
    std::memcpy(header + 10, salt, kSaltBytes);
    std::memcpy(header + 26, nonce, kNonceBytes);
    std::memcpy(header + 50, wrapped, kKeyBytes + kTagBytes);
    sodium_memzero(masterKey, sizeof masterKey);

    // Atomic commit: write a temp file, then rename over the final name.
    const fs::path tmpFile = vaultFile.string() + ".tmp";
    {
        std::ofstream out(tmpFile, std::ios::binary | std::ios::trunc);
        if (out) {
            out.write(reinterpret_cast<const char*>(header), sizeof header);
            out.close();
        }
        if (!out) {
            sodium_memzero(header, sizeof header);
            fs::remove(tmpFile, ec);
            error = "cannot write vault header: " + tmpFile.string();
            return false;
        }
    }
    sodium_memzero(header, sizeof header);
    fs::rename(tmpFile, vaultFile, ec);
    if (ec) {
        std::error_code ec2;
        fs::remove(tmpFile, ec2);
        error = "cannot commit vault header: " + ec.message();
        return false;
    }
    return true;
}

bool UnlockVault(const fs::path& vaultDir, std::string_view passphrase,
                 std::uint8_t masterKeyOut[kKeyBytes], std::string& error) {
    const fs::path vaultFile = VaultFilePath(vaultDir);
    std::ifstream in(vaultFile, std::ios::binary);
    if (!in) {
        error = "cannot open vault (is this a shack vault?): " +
                vaultFile.string();
        return false;
    }
    std::vector<std::uint8_t> buf{std::istreambuf_iterator<char>(in),
                                  std::istreambuf_iterator<char>()};
    if (buf.size() != kVaultHeaderBytes) {
        error = "corrupt vault header: expected 98 bytes, got " +
                std::to_string(buf.size());
        return false;
    }
    if (std::memcmp(buf.data(), kVaultMagic, 8) != 0) {
        error = "not a shack vault (bad magic)";
        return false;
    }
    if (buf[8] != kFormatVersion) {
        error = "unsupported vault format version: " +
                std::to_string(buf[8]);
        return false;
    }
    if (buf[9] != 0) {
        error = "corrupt vault header: reserved byte is not zero";
        return false;
    }

    std::uint8_t wrappingKey[kKeyBytes];
    const bool derived = DeriveWrappingKey(passphrase, buf.data() + 10,
                                           wrappingKey);
    unsigned long long masterLen = 0;
    const bool opened =
        derived &&
        crypto_aead_xchacha20poly1305_ietf_decrypt(
            masterKeyOut, &masterLen, nullptr, buf.data() + 50,
            kKeyBytes + kTagBytes, nullptr, 0, buf.data() + 26,
            wrappingKey) == 0 &&
        masterLen == kKeyBytes;
    sodium_memzero(wrappingKey, sizeof wrappingKey);
    if (!opened) {
        error = derived ? "wrong passphrase or corrupt vault"
                        : "key derivation failed (out of memory?)";
        return false;
    }
    return true;
}

}  // namespace shack::key
