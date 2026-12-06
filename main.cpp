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
#include <iostream>
#include <string>

#include <sodium.h>

#include "shack/format.h"
#include "shack/key.h"
#include "shack/prompt.h"

namespace {

void PrintUsage() {
    std::cout <<
        "shack - folder vault (like Cryptomator, but simpler)\n"
        "format v" << static_cast<int>(shack::kFormatVersion) << "\n\n"
        "usage:\n"
        "  shack init <vault-dir> [--password-stdin]\n"
        "                                      create an empty vault\n"
        "  shack mount <vault-dir>             unlock, serve read-only drive\n"
        "  shack unmount <drive-letter>        lock\n"
        "  shack import <vault-dir> <src>...   encrypt into the vault (-C path)\n"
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
    if (cmd == "mount" || cmd == "unmount" || cmd == "import" ||
        cmd == "list" || cmd == "status" || cmd == "serve") {
        std::cout << "shack " << cmd << ": not implemented yet\n";
        return 2;
    }
    std::cerr << "unknown command: " << cmd << "\n";
    PrintUsage();
    return 1;
}
