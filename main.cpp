// shack CLI skeleton. Design contract (2026-12-05 round):
//   - every feature reachable from PowerShell/CMD; the GUI is a thin shell.
//   - passphrase never appears in argv: interactive prompt or --password-stdin.
//   - mount is background (model A, revised same day from B): after the
//     passphrase check and the adopt gate pass, the command spawns a detached
//     serving process (internal "shack serve"), prints the drive letter, and
//     returns; the terminal stays free. The vault stays open until
//     "shack unmount" signals the serving process over its named-pipe control
//     channel. Hidden --foreground keeps blocking behavior for scripts/debug.
//   - mount scans for plaintext files first; y = adopt (recursive, streaming,
//     atomic per file: container committed before the plaintext is deleted),
//     N = abort the whole mount. A mounted vault therefore contains zero
//     plaintext.
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include <sodium.h>

#include "shack/container.h"
#include "shack/format.h"
#include "shack/key.h"
#include "shack/prompt.h"
#include "shack/serve.h"

namespace {

namespace fs = std::filesystem;

void PrintUsage() {
    std::cout <<
        "shack - folder vault (like Cryptomator, but simpler)\n"
        "format v" << static_cast<int>(shack::kFormatVersion) << "\n\n"
        "usage:\n"
        "  shack init <vault-dir> [--password-stdin]\n"
        "                                      create an empty vault\n"
        "  shack mount <vault-dir> [--password-stdin]\n"
        "                                      unlock and hold the vault open\n"
        "  shack unmount <vault-dir>           lock the vault\n"
        "  shack import <vault-dir> <src>...   encrypt into an unlocked vault\n"
        "  shack list <vault-dir>              browse without unlocking\n"
        "  shack status                        list mounted vaults\n"
        "  shack serve ...                     internal: background drive host\n";
}

int CmdInit(int argc, char** argv) {
    std::string dir;
    bool stdinMode = false;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--password-stdin") {
            stdinMode = true;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "shack init: unknown option: " << arg << "\n";
            return 1;
        } else if (dir.empty()) {
            dir = arg;
        } else {
            std::cerr << "shack init: unexpected argument: " << arg << "\n";
            return 1;
        }
    }
    if (dir.empty()) {
        std::cerr << "usage: shack init <vault-dir> [--password-stdin]\n";
        return 1;
    }

    std::string pass;
    std::string confirm;
    if (stdinMode) {
        if (!shack::ReadStdinLine(pass)) {
            std::cerr << "shack init: no passphrase on stdin\n";
            return 1;
        }
    } else {
        if (!shack::ReadHiddenLine("passphrase: ", pass) ||
            !shack::ReadHiddenLine("confirm passphrase: ", confirm)) {
            std::cerr << "shack init: cannot read passphrase from console\n";
            return 1;
        }
        if (pass != confirm) {
            shack::Wipe(pass);
            shack::Wipe(confirm);
            std::cerr << "shack init: passphrases do not match\n";
            return 1;
        }
        shack::Wipe(confirm);
    }
    if (pass.empty()) {
        std::cerr << "shack init: passphrase must not be empty\n";
        return 1;
    }

    std::string error;
    const bool ok = shack::key::CreateVault(dir, pass, error);
    shack::Wipe(pass);
    if (!ok) {
        std::cerr << "shack init: " << error << "\n";
        return 1;
    }
    std::cout << "vault created: " << dir << "\n";
    return 0;
}

// Read the passphrase (interactive or stdin) and unlock the vault, returning
// the master key. Shared by mount.
bool UnlockWithPrompt(bool stdinMode, const fs::path& dir,
                      std::uint8_t masterKey[shack::kKeyBytes],
                      std::string& error) {
    std::string pass;
    if (stdinMode) {
        if (!shack::ReadStdinLine(pass)) {
            error = "no passphrase on stdin";
            return false;
        }
    } else if (!shack::ReadHiddenLine("passphrase: ", pass)) {
        error = "cannot read passphrase from console";
        return false;
    }
    const bool ok = shack::key::UnlockVault(dir, pass, masterKey, error);
    shack::Wipe(pass);
    return ok;
}

int CmdMount(int argc, char** argv) {
    std::string dir;
    bool stdinMode = false;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--password-stdin") {
            stdinMode = true;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "shack mount: unknown option: " << arg << "\n";
            return 1;
        } else if (dir.empty()) {
            dir = arg;
        } else {
            std::cerr << "shack mount: unexpected argument: " << arg << "\n";
            return 1;
        }
    }
    if (dir.empty()) {
        std::cerr << "usage: shack mount <vault-dir> [--password-stdin]\n";
        return 1;
    }
    if (shack::serve::IsRunning(dir)) {
        std::cerr << "shack mount: vault is already unlocked\n";
        return 1;
    }

    std::uint8_t masterKey[shack::kKeyBytes];
    std::string error;
    if (!UnlockWithPrompt(stdinMode, dir, masterKey, error)) {
        std::cerr << "shack mount: " << error << "\n";
        return 1;
    }

    // Step 2: hold the key in a foreground serve. The detached background
    // spawn and the WinFsp drive arrive in step 4; --foreground is implicit
    // here so the lifecycle is testable now.
    std::cout << "vault unlocked: " << dir
              << " (serving; Ctrl+C or 'shack unmount' to lock)\n";
    const int rc = shack::serve::Run(dir, masterKey);
    sodium_memzero(masterKey, sizeof masterKey);
    return rc;
}

int CmdUnmount(int argc, char** argv) {
    if (argc != 3) {
        std::cerr << "usage: shack unmount <vault-dir>\n";
        return 1;
    }
    std::string error;
    if (!shack::serve::RequestStop(argv[2], error)) {
        std::cerr << "shack unmount: " << error << "\n";
        return 1;
    }
    std::cout << "vault locked: " << argv[2] << "\n";
    return 0;
}

int CmdImport(int argc, char** argv) {
    if (argc < 4) {
        std::cerr << "usage: shack import <vault-dir> <src>...\n";
        return 1;
    }
    const fs::path dir = argv[2];
    std::uint8_t masterKey[shack::kKeyBytes];
    std::string error;
    if (!shack::serve::RequestMasterKey(dir, masterKey, error)) {
        std::cerr << "shack import: " << error << "\n";
        return 1;
    }

    int failures = 0;
    for (int i = 3; i < argc; ++i) {
        const fs::path src = argv[i];
        std::error_code ec;
        if (fs::is_directory(src, ec)) {
            // Recursive import: mirror the tree, containers at the leaves.
            for (const auto& entry :
                 fs::recursive_directory_iterator(src, ec)) {
                if (!entry.is_regular_file()) {
                    continue;
                }
                const fs::path rel =
                    fs::relative(entry.path(), src, ec);
                const fs::path destParent = dir / rel.parent_path();
                std::string err;
                if (!shack::container::ImportFile(entry.path(), destParent,
                                                  masterKey, err)) {
                    std::cerr << "shack import: " << entry.path().string()
                              << ": " << err << "\n";
                    ++failures;
                } else {
                    std::cout << "imported: " << rel.string() << "\n";
                }
            }
        } else if (fs::is_regular_file(src, ec)) {
            std::string err;
            if (!shack::container::ImportFile(src, dir, masterKey, err)) {
                std::cerr << "shack import: " << src.string() << ": "
                          << err << "\n";
                ++failures;
            } else {
                std::cout << "imported: " << src.filename().string() << "\n";
            }
        } else {
            std::cerr << "shack import: not a file or directory: "
                      << src.string() << "\n";
            ++failures;
        }
    }
    sodium_memzero(masterKey, sizeof masterKey);
    return failures ? 1 : 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (sodium_init() < 0) {
        std::cerr << "shack: libsodium init failed\n";
        return 1;
    }
    if (argc < 2) {
        PrintUsage();
        return 1;
    }
    const std::string cmd = argv[1];
    if (cmd == "init") {
        return CmdInit(argc, argv);
    }
    if (cmd == "mount") {
        return CmdMount(argc, argv);
    }
    if (cmd == "unmount") {
        return CmdUnmount(argc, argv);
    }
    if (cmd == "import") {
        return CmdImport(argc, argv);
    }
    if (cmd == "list" || cmd == "status" || cmd == "serve") {
        std::cout << "shack " << cmd << ": not implemented yet\n";
        return 2;
    }
    std::cerr << "unknown command: " << cmd << "\n";
    PrintUsage();
    return 1;
}
