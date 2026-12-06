// Key module smoke test: create -> unlock -> wrong passphrase -> re-init
// refused -> tampered header refused. Runs under CTest.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>

#include <sodium.h>

#include "shack/format.h"
#include "shack/key.h"

namespace fs = std::filesystem;

int main() {
    if (sodium_init() < 0) {
        std::fprintf(stderr, "sodium_init failed\n");
        return 1;
    }
    int failures = 0;
    auto check = [&](bool cond, const char* what) {
        if (cond) {
            std::printf("ok   - %s\n", what);
        } else {
            std::printf("FAIL - %s\n", what);
            ++failures;
        }
    };

    const fs::path dir = fs::temp_directory_path() / "shack_key_test";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    std::string err;
    check(shack::key::CreateVault(dir, "correct horse battery staple", err),
          "create vault");
    if (!err.empty()) std::printf("       (%s)\n", err.c_str());

    const fs::path vaultFile = dir / ".shack" / "vault";
    check(fs::exists(vaultFile), "vault file exists");
    check(fs::file_size(vaultFile) == shack::kVaultHeaderBytes,
          "vault header is 98 bytes");
    check(!fs::exists(vaultFile.string() + ".tmp"), "no temp file left");

    std::uint8_t key[shack::kKeyBytes];
    err.clear();
    check(shack::key::UnlockVault(dir, "correct horse battery staple", key,
                                  err),
          "unlock with right passphrase");
    sodium_memzero(key, sizeof key);

    err.clear();
    check(!shack::key::UnlockVault(dir, "wrong passphrase", key, err),
          "wrong passphrase refused");
    check(!err.empty(), "wrong passphrase reports an error");

    err.clear();
    check(!shack::key::CreateVault(dir, "another", err),
          "re-init refused");

    err.clear();
    check(!shack::key::CreateVault(dir / "sub", "", err),
          "empty passphrase refused");

    // Tamper one byte of the wrapped key: AEAD must reject it.
    {
        std::fstream f(vaultFile, std::ios::binary | std::ios::in |
                                      std::ios::out);
        f.seekp(60);
        char c = 0;
        f.read(&c, 1);
        c ^= 0x01;
        f.seekp(60);
        f.write(&c, 1);
    }
    err.clear();
    check(!shack::key::UnlockVault(dir, "correct horse battery staple", key,
                                   err),
          "tampered header refused");

    fs::remove_all(dir, ec);
    std::printf(failures ? "%d FAILURE(S)\n" : "all checks passed\n",
                failures);
    return failures ? 1 : 0;
}
