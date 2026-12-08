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
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <sodium.h>

#include "shack/container.h"
#include "shack/drive.h"
#include "shack/format.h"
#include "shack/key.h"
#include "shack/prompt.h"
#include "shack/serve.h"

namespace {

namespace fs = std::filesystem;

void PrintUsage() {
    std::cout <<
        "shack - folder vault (like Cryptomator, but simpler)\n"
        "format v" << static_cast<int>(shack::kFormatVersion) << "\n"
        "uses WinFsp - Windows File System Proxy, Copyright (C) Bill "
        "Zissimopoulos\n"
        "https://github.com/winfsp/winfsp\n\n"
        "Run inside the vault folder to omit <vault-dir> (defaults to '.',\n"
        "like git). For import, the first argument is then a source path.\n\n"
        "usage:\n"
        "  shack init [<vault-dir>] [--password-stdin]\n"
        "                                      create an empty vault here\n"
        "  shack mount [<vault-dir>] [--password-stdin] [--drive X]\n"
        "              [--foreground]          unlock; serve a read-write\n"
        "                                      drive in the background\n"
        "  shack unmount [<vault-dir>]         lock the vault\n"
        "  shack import [<vault-dir>] <src>... encrypt into an unlocked vault\n"
        "  shack list [<vault-dir>]            browse without unlocking\n"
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
        dir = ".";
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
    std::error_code ec;
    const fs::path shown = fs::absolute(dir, ec);
    std::cout << "vault created: " << (ec ? dir : shown.string()) << "\n";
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

// Every command except init needs an initialized vault. Fail early with a
// clear message: "not unlocked" would be misleading for a directory that
// was never a vault (e.g. running import from the vault's parent folder).
bool RequireVault(const std::string& dir, std::string& error) {
    std::error_code ec;
    if (fs::is_regular_file(fs::path(dir) / ".shack" / "vault", ec)) {
        return true;
    }
    error = "not a vault (no .shack/vault): " + dir +
            "; run inside the vault or pass <vault-dir> (shack init creates one)";
    return false;
}

// Collect stray plaintext files in the vault (excluding .shack and any
// container internals). A mounted vault must contain zero plaintext.
std::vector<fs::path> ScanPlaintext(const fs::path& dir) {
    std::vector<fs::path> out;
    std::error_code ec;
    for (auto it = fs::recursive_directory_iterator(dir, ec);
         it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (ec) break;
        const fs::path p = it->path();
        const std::string name = p.filename().string();
        if (it->is_directory(ec)) {
            if (name == ".shack" || shack::container::IsContainer(p) ||
                (name.size() > 10 &&
                 name.compare(name.size() - 10, 10, ".shack-tmp") == 0)) {
                it.disable_recursion_pending();
            }
            continue;
        }
        if (it->is_regular_file(ec)) {
            out.push_back(p);
        }
    }
    return out;
}

// The adopt gate: y = encrypt every plaintext file in place (streaming,
// atomic per file), N = abort the mount. Runs after the passphrase check.
bool AdoptGate(const fs::path& dir,
               const std::uint8_t masterKey[shack::kKeyBytes]) {
    const std::vector<fs::path> files = ScanPlaintext(dir);
    if (files.empty()) {
        return true;
    }
    std::cout << "found " << files.size()
              << " plaintext file(s) in the vault:\n";
    const std::size_t shown = files.size() < 10 ? files.size() : 10;
    for (std::size_t i = 0; i < shown; ++i) {
        std::error_code ec;
        std::cout << "  " << fs::relative(files[i], dir, ec).string() << "\n";
    }
    if (shown < files.size()) {
        std::cout << "  ... and " << (files.size() - shown) << " more\n";
    }
    std::cout << "adopt (encrypt) them into the vault? [y/N]: ";
    std::cout.flush();
    std::string answer;
    if (!std::getline(std::cin, answer)) {
        std::cerr << "shack mount: cannot read answer; aborting\n";
        return false;
    }
    if (answer != "y" && answer != "Y" && answer != "yes") {
        std::cerr << "shack mount: aborted; nothing was changed\n";
        return false;
    }
    for (const auto& f : files) {
        std::string err;
        if (!shack::container::AdoptFile(f, masterKey, err)) {
            std::cerr << "shack mount: adopt failed: " << f.string()
                      << ": " << err << "\naborting mount\n";
            return false;
        }
        std::cout << "adopted: " << f.filename().string() << "\n";
    }
    return true;
}

// Spawn a detached serve process. The master key travels over an
// anonymous pipe into the child's stdin, never through argv or disk.
// Returns the child process handle (caller closes) or INVALID_HANDLE_VALUE.

// Quote one argument for a Windows command line (CommandLineToArgvW rules):
// backslashes are literal except immediately before a double quote, where
// each must be doubled and the quote itself escaped. A path ending in '\'
// would otherwise escape the closing quote and swallow the next argument.
std::wstring QuoteArg(const std::wstring& arg) {
    std::wstring out = L"\"";
    std::size_t backslashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++backslashes;
        } else if (c == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(c);
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            backslashes = 0;
            out.push_back(c);
        }
    }
    out.append(backslashes * 2, L'\\');  // double trailing slashes before "
    out.push_back(L'"');
    return out;
}

// Drop trailing separators so a user-typed "vault\\" does not become a
// quoted argument ending in a backslash. Keep a bare drive root ("D:\")
// and UNC roots intact.
std::wstring TrimTrailingSeps(std::wstring p) {
    while (p.size() > 1 && (p.back() == L'\\' || p.back() == L'/')) {
        // Preserve "X:\" (drive root) and "\\server\share\" style roots.
        if (p.size() == 3 && p[1] == L':' && p[2] == L'\\') break;
        p.pop_back();
    }
    return p;
}

HANDLE SpawnServe(const fs::path& dir, wchar_t letter,
                  const std::uint8_t masterKey[shack::kKeyBytes],
                  std::string& error) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof sa;
    sa.bInheritHandle = TRUE;
    HANDLE rd = nullptr;
    HANDLE wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) {
        error = "cannot create key pipe";
        return INVALID_HANDLE_VALUE;
    }
    SetHandleInformation(wr, HANDLE_FLAG_INHERIT, 0);

    wchar_t exePath[MAX_PATH * 2];
    const DWORD n = GetModuleFileNameW(nullptr, exePath,
                                       static_cast<DWORD>(std::size(exePath)));
    if (n == 0 || n >= std::size(exePath)) {
        CloseHandle(rd);
        CloseHandle(wr);
        error = "cannot locate shack executable";
        return INVALID_HANDLE_VALUE;
    }
    std::error_code ec;
    const fs::path absDir = fs::absolute(dir, ec);
    const std::wstring vaultArg = TrimTrailingSeps(absDir.wstring());
    std::wstring cmd = QuoteArg(exePath) + L" serve " + QuoteArg(vaultArg) +
                       L" --key-stdin";
    if (letter != 0) {
        cmd += L" --drive ";
        cmd += letter;
    }
    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(L'\0');

    // The detached serve must not hold any of the parent's pipe handles: when
    // a script captures mount's output, bInheritHandles=TRUE would otherwise
    // hand the child every inheritable handle (including the capture pipe's
    // write end), keeping it open for the serve's lifetime so the capture
    // never sees EOF. Use an explicit inherit list (key read end + NUL) via
    // STARTUPINFOEX, and point the child's std output/error at NUL.
    SECURITY_ATTRIBUTES nulSa{};
    nulSa.nLength = sizeof nulSa;
    nulSa.bInheritHandle = TRUE;
    HANDLE nul = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_WRITE, &nulSa,
                             OPEN_EXISTING, 0, nullptr);
    if (nul == INVALID_HANDLE_VALUE) {
        CloseHandle(rd);
        CloseHandle(wr);
        error = "cannot open NUL for serve output";
        return INVALID_HANDLE_VALUE;
    }
    // The read end must be inheritable to travel via the handle list.
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
    std::vector<unsigned char> attrBuf(attrSize);
    auto* attrList =
        reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
    HANDLE inherit[] = {rd, nul};
    if (!InitializeProcThreadAttributeList(attrList, 1, 0, &attrSize) ||
        !UpdateProcThreadAttribute(attrList, 0,
                                   PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit,
                                   sizeof inherit, nullptr, nullptr)) {
        CloseHandle(rd);
        CloseHandle(wr);
        CloseHandle(nul);
        error = "cannot build serve handle inherit list";
        return INVALID_HANDLE_VALUE;
    }

    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof si;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = rd;
    si.StartupInfo.hStdOutput = nul;
    si.StartupInfo.hStdError = nul;
    si.lpAttributeList = attrList;
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(
        nullptr, cmdBuf.data(), nullptr, nullptr, TRUE,
        DETACHED_PROCESS | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
        nullptr, vaultArg.c_str(), &si.StartupInfo, &pi);
    DeleteProcThreadAttributeList(attrList);
    CloseHandle(rd);
    CloseHandle(nul);
    if (!ok) {
        CloseHandle(wr);
        error = "cannot spawn serve process (error " +
                std::to_string(GetLastError()) + ")";
        return INVALID_HANDLE_VALUE;
    }
    DWORD put = 0;
    const BOOL sent = WriteFile(wr, masterKey, shack::kKeyBytes, &put, nullptr);
    CloseHandle(wr);
    CloseHandle(pi.hThread);
    if (!sent || put != shack::kKeyBytes) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hProcess);
        error = "cannot hand master key to serve";
        return INVALID_HANDLE_VALUE;
    }
    return pi.hProcess;
}

int CmdMount(int argc, char** argv) {
    std::string dir;
    bool stdinMode = false;
    bool foreground = false;
    wchar_t letter = 0;
    bool letterGiven = false;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--password-stdin") {
            stdinMode = true;
        } else if (arg == "--foreground") {
            foreground = true;
        } else if (arg == "--drive") {
            if (i + 1 >= argc) {
                std::cerr << "shack mount: --drive needs a letter\n";
                return 1;
            }
            const std::string v = argv[++i];
            if (v.size() != 1 || !std::isalpha(static_cast<unsigned char>(v[0]))) {
                std::cerr << "shack mount: bad drive letter: " << v << "\n";
                return 1;
            }
            letter = static_cast<wchar_t>(
                std::toupper(static_cast<unsigned char>(v[0])));
            letterGiven = true;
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
        dir = ".";
    }
    std::string error;
    if (!RequireVault(dir, error)) {
        std::cerr << "shack mount: " << error << "\n";
        return 1;
    }
    if (shack::serve::IsRunning(dir)) {
        std::cerr << "shack mount: vault is already unlocked\n";
        return 1;
    }
    if (!letterGiven) {
        letter = shack::drive::PickFreeLetter();
    }
    if (letter == 0) {
        std::cerr << "shack mount: no free drive letter (D:..Z:)\n";
        return 1;
    }
    if (!shack::drive::IsAvailable()) {
        std::cerr << "shack mount: WinFsp is not installed; get it at "
                     "https://winfsp.dev\n";
        return 1;
    }

    std::uint8_t masterKey[shack::kKeyBytes];
    if (!UnlockWithPrompt(stdinMode, dir, masterKey, error)) {
        std::cerr << "shack mount: " << error << "\n";
        return 1;
    }

    // Adopt gate: a mounted vault contains zero plaintext.
    if (!AdoptGate(dir, masterKey)) {
        sodium_memzero(masterKey, sizeof masterKey);
        return 1;
    }

    std::error_code ec;
    const fs::path shown = fs::absolute(dir, ec);
    const std::string shownStr = ec ? dir : shown.string();

    if (foreground) {
        // Debug/script mode: block here, Ctrl+C or unmount to lock.
        std::cout << "vault unlocked: " << shownStr << " on "
                  << static_cast<char>(letter) << ": (foreground serve)\n";
        const int rc = shack::serve::Run(dir, masterKey, letter);
        sodium_memzero(masterKey, sizeof masterKey);
        return rc;
    }

    const HANDLE child = SpawnServe(dir, letter, masterKey, error);
    sodium_memzero(masterKey, sizeof masterKey);
    if (child == INVALID_HANDLE_VALUE) {
        std::cerr << "shack mount: " << error << "\n";
        return 1;
    }

    // Wait for the child's pipe to answer with its drive letter.
    wchar_t liveLetter = 0;
    bool up = false;
    for (int i = 0; i < 100; ++i) {
        if (WaitForSingleObject(child, 0) == WAIT_OBJECT_0) {
            DWORD code = 1;
            GetExitCodeProcess(child, &code);
            std::cerr << "shack mount: serve exited early (code " << code
                      << "); run 'shack serve' in a console to debug\n";
            CloseHandle(child);
            return 1;
        }
        std::string qerr;
        if (shack::serve::RequestDriveLetter(dir, liveLetter, qerr)) {
            up = true;
            break;
        }
        Sleep(100);
    }
    if (!up) {
        // Reap the serve we spawned so a failed mount leaves no orphan
        // holding a drive letter.
        TerminateProcess(child, 1);
        CloseHandle(child);
        std::cerr << "shack mount: serve did not come up in time\n";
        return 1;
    }
    CloseHandle(child);
    std::cout << "vault unlocked: " << shownStr << "\n"
              << "drive " << static_cast<char>(liveLetter ? liveLetter : letter)
              << ": ready (read-write); 'shack unmount' to lock\n";
    return 0;
}

// Internal: the detached background host spawned by mount. Not for
// direct use; the master key arrives as 32 raw bytes on stdin.
int CmdServe(int argc, char** argv) {
    std::string dir;
    wchar_t letter = 0;
    bool keyStdin = false;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--key-stdin") {
            keyStdin = true;
        } else if (arg == "--drive") {
            if (i + 1 >= argc || std::strlen(argv[i + 1]) != 1) {
                std::cerr << "shack serve: --drive needs a letter\n";
                return 1;
            }
            letter = static_cast<wchar_t>(
                std::toupper(static_cast<unsigned char>(argv[++i][0])));
        } else if (arg == "--foreground") {
            // Debug helper: run in this console instead of detached,
            // reading the key from stdin as usual.
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "shack serve: unknown option: " << arg << "\n";
            return 1;
        } else if (dir.empty()) {
            dir = arg;
        } else {
            std::cerr << "shack serve: unexpected argument: " << arg << "\n";
            return 1;
        }
    }
    if (dir.empty() || !keyStdin) {
        std::cerr << "usage: shack serve <vault-dir> --key-stdin "
                     "[--drive X]   (internal)\n";
        return 1;
    }
    std::uint8_t unused[shack::kKeyBytes]{};
    return shack::serve::Run(dir, unused, letter,
                             shack::serve::KeySource::Stdin);
}

int CmdUnmount(int argc, char** argv) {
    std::string dir;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (!arg.empty() && arg[0] == '-') {
            std::cerr << "shack unmount: unknown option: " << arg << "\n";
            return 1;
        }
        if (!dir.empty()) {
            std::cerr << "shack unmount: unexpected argument: " << arg
                      << "\n";
            return 1;
        }
        dir = arg;
    }
    if (dir.empty()) {
        dir = ".";
    }
    std::string error;
    if (!RequireVault(dir, error)) {
        std::cerr << "shack unmount: " << error << "\n";
        return 1;
    }
    if (!shack::serve::RequestStop(dir, error)) {
        std::cerr << "shack unmount: " << error << "\n";
        return 1;
    }
    std::error_code ec;
    const fs::path shown = fs::absolute(dir, ec);
    std::cout << "vault locked: " << (ec ? dir : shown.string()) << "\n";
    return 0;
}

int CmdImport(int argc, char** argv) {
    // The first argument names the vault only if it is an initialized
    // vault directory (.shack/vault present); anything else is a source
    // and the vault defaults to the current directory, git-style.
    std::vector<std::string> positional;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (!arg.empty() && arg[0] == '-') {
            std::cerr << "shack import: unknown option: " << arg << "\n";
            return 1;
        }
        positional.push_back(arg);
    }
    std::string dir = ".";
    std::size_t first = 0;
    if (!positional.empty()) {
        std::error_code probe;
        const fs::path marker =
            fs::path(positional[0]) / ".shack" / "vault";
        if (fs::is_regular_file(marker, probe)) {
            dir = positional[0];
            first = 1;
        }
    }
    if (first >= positional.size()) {
        std::cerr << "usage: shack import [<vault-dir>] <src>...\n"
                  << "       run inside the vault: shack import <src>...\n";
        return 1;
    }
    std::uint8_t masterKey[shack::kKeyBytes];
    std::string error;
    if (!RequireVault(dir, error)) {
        std::cerr << "shack import: " << error << "\n";
        return 1;
    }
    if (!shack::serve::RequestMasterKey(dir, masterKey, error)) {
        std::cerr << "shack import: " << error << "\n";
        return 1;
    }

    // Guard against importing the vault into itself (e.g. a parent folder
    // that contains it): never encrypt files already inside the vault.
    std::error_code canonEc;
    const fs::path vaultCanon = fs::weakly_canonical(dir, canonEc);
    const auto insideVault = [&](const fs::path& p) {
        if (canonEc) return false;
        std::error_code ec;
        const fs::path c = fs::weakly_canonical(p, ec);
        if (ec) return false;
        auto vi = vaultCanon.begin();
        auto pi = c.begin();
        for (; vi != vaultCanon.end(); ++vi, ++pi) {
            if (pi == c.end() || *vi != *pi) return false;
        }
        return true;
    };

    int failures = 0;
    for (std::size_t i = first; i < positional.size(); ++i) {
        const fs::path src = positional[i];
        std::error_code ec;
        if (fs::is_directory(src, ec)) {
            // Recursive import: mirror the tree, containers at the leaves.
            for (const auto& entry :
                 fs::recursive_directory_iterator(src, ec)) {
                if (!entry.is_regular_file()) {
                    continue;
                }
                if (insideVault(entry.path())) {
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
            if (insideVault(src)) {
                std::cerr << "shack import: source is inside the vault: "
                          << src.string() << "\n";
                ++failures;
                continue;
            }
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

// Browse the vault without unlocking: names, structure and plaintext sizes
// come from the container meta headers, no passphrase needed.
int CmdList(int argc, char** argv) {
    std::string dir;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (!arg.empty() && arg[0] == '-') {
            std::cerr << "shack list: unknown option: " << arg << "\n";
            return 1;
        }
        if (!dir.empty()) {
            std::cerr << "shack list: unexpected argument: " << arg << "\n";
            return 1;
        }
        dir = arg;
    }
    if (dir.empty()) {
        dir = ".";
    }
    std::error_code ec;
    if (!fs::is_regular_file(fs::path(dir) / ".shack" / "vault", ec)) {
        std::cerr << "shack list: not a vault (no .shack/vault): " << dir
                  << "\n";
        return 1;
    }

    std::vector<shack::container::ListEntry> entries;
    std::string error;
    if (!shack::container::ListTree(dir, entries, error)) {
        std::cerr << "shack list: " << error << "\n";
        return 1;
    }

    std::error_code absEc;
    const fs::path shown = fs::absolute(dir, absEc);
    const std::string shownStr = absEc ? dir : shown.string();
    wchar_t letter = 0;
    std::string qerr;
    const bool unlocked = shack::serve::RequestDriveLetter(dir, letter, qerr);
    std::cout << "vault: " << shownStr;
    if (unlocked && letter != 0) {
        std::cout << " (unlocked, drive " << static_cast<char>(letter) << ":)";
    } else if (unlocked) {
        std::cout << " (unlocked)";
    } else {
        std::cout << " (locked)";
    }
    std::cout << "\n";

    std::uint64_t files = 0, dirs = 0, bytes = 0;
    for (const auto& e : entries) {
        if (e.isDir) {
            ++dirs;
            std::cout << "     <dir>  " << e.relPath.string() << "\n";
        } else {
            ++files;
            bytes += e.plainSize;
            std::cout << std::setw(10) << e.plainSize << "  "
                      << e.relPath.string() << "\n";
        }
    }
    std::cout << files << " file(s), " << dirs << " dir(s), " << bytes
              << " byte(s) total\n";
    return 0;
}

// Machine-wide: enumerate every running serve via the pipe namespace.
int CmdStatus(int argc, char** argv) {
    for (int i = 2; i < argc; ++i) {
        std::cerr << "shack status: unexpected argument: " << argv[i] << "\n";
        return 1;
    }
    std::vector<shack::serve::RunningServe> running;
    std::string error;
    if (!shack::serve::ListRunning(running, error)) {
        std::cerr << "shack status: " << error << "\n";
        return 1;
    }
    if (running.empty()) {
        std::cout << "no vaults are mounted\n";
        return 0;
    }
    std::cout << "drive   pid    vault\n";
    for (const auto& rs : running) {
        const std::string drive =
            rs.letter ? std::string(1, static_cast<char>(rs.letter)) + ":"
                      : "-";
        std::cout << std::left << std::setw(8) << drive << std::setw(7)
                  << rs.pid << rs.vaultDir.string() << "\n";
    }
    std::cout.flush();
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
    if (cmd == "mount") {
        return CmdMount(argc, argv);
    }
    if (cmd == "unmount") {
        return CmdUnmount(argc, argv);
    }
    if (cmd == "import") {
        return CmdImport(argc, argv);
    }
    if (cmd == "list") {
        return CmdList(argc, argv);
    }
    if (cmd == "status") {
        return CmdStatus(argc, argv);
    }
    if (cmd == "serve") {
        return CmdServe(argc, argv);
    }
    std::cerr << "unknown command: " << cmd << "\n";
    PrintUsage();
    return 1;
}
