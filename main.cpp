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

namespace {

void PrintUsage() {
    std::cout <<
        "shack - folder vault (like Cryptomator, but simpler)\n"
        "format v" << static_cast<int>(shack::kFormatVersion) << "\n\n"
        "usage:\n"
        "  shack init <vault-dir>              create an empty vault\n"
        "  shack mount <vault-dir>             unlock, serve read-only drive\n"
        "  shack unmount <drive-letter>        lock\n"
        "  shack import <vault-dir> <src>...   encrypt into the vault (-C path)\n"
        "  shack list <vault-dir>              browse without unlocking\n"
        "  shack status                        list mounted vaults\n"
        "  shack serve ...                     internal: background drive host\n";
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
    if (cmd == "init" || cmd == "mount" || cmd == "unmount" ||
        cmd == "import" || cmd == "list" || cmd == "status" ||
        cmd == "serve") {
        std::cout << "shack " << cmd << ": not implemented yet\n";
        return 2;
    }
    std::cerr << "unknown command: " << cmd << "\n";
    PrintUsage();
    return 1;
}
