#include "shack/serve.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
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
#include <sddl.h>

#include <sodium.h>

#include "shack/drive.h"

namespace shack::serve {
namespace {

namespace fs = std::filesystem;

// Absolute vault path with trailing separators stripped (drive roots like
// "D:\" kept). The pipe name is a hash of this string, so every client and
// the serve must agree on it regardless of how the user typed the path
// ("vault", "vault\", "vault\\\" all name the same vault).
fs::path CanonicalVaultPath(const fs::path& vaultDir) {
    std::error_code ec;
    fs::path p = fs::absolute(vaultDir, ec);
    std::wstring s = p.wstring();
    while (s.size() > 1 && (s.back() == L'\\' || s.back() == L'/')) {
        if (s.size() == 3 && s[1] == L':' && s[2] == L'\\') break;
        s.pop_back();
    }
    return fs::path(s);
}

fs::path PidFile(const fs::path& vaultDir) {
    return vaultDir / ".shack" / "serve.pid";
}

// Machine-wide vault registry: one marker file per running serve, named by
// the pipe-name hash, holding the canonical vault path. status reads these
// instead of enumerating the pipe namespace (which proved unreliable across
// process generations); a marker whose pipe does not answer is a fossil and
// is removed.
fs::path RegistryDir() {
    wchar_t buf[MAX_PATH * 2];
    const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf,
                                            static_cast<DWORD>(std::size(buf)));
    if (n == 0 || n >= std::size(buf)) return fs::path();
    return fs::path(buf) / "shack" / "vaults";
}

std::wstring PipeHash(const fs::path& vaultDir) {
    const std::string abs = CanonicalVaultPath(vaultDir).string();
    std::uint64_t h = 1469598103934665603ull;
    for (unsigned char c : abs) {
        h ^= c;
        h *= 1099511628211ull;
    }
    wchar_t buf[32];
    swprintf(buf, 32, L"%016llx", static_cast<unsigned long long>(h));
    return std::wstring(buf);
}

void RegisterVault(const fs::path& canonDir) {
    const fs::path dir = RegistryDir();
    if (dir.empty()) return;
    std::error_code ec;
    fs::create_directories(dir, ec);
    std::ofstream f(dir / (PipeHash(canonDir) + L".vault"), std::ios::trunc);
    f << canonDir.string();
}

void UnregisterVault(const fs::path& canonDir) {
    const fs::path dir = RegistryDir();
    if (dir.empty()) return;
    std::error_code ec;
    fs::remove(dir / (PipeHash(canonDir) + L".vault"), ec);
}

// Pipe name derived from the absolute vault path so each vault has its own
// channel. Restricted to the current user via the security descriptor.
std::wstring PipeName(const fs::path& vaultDir) {
    // FNV-1a hash keeps the name short and pipe-safe.
    return L"\\\\.\\pipe\\shack-" + PipeHash(vaultDir);
}

bool ReadExact(HANDLE h, void* buf, DWORD n) {
    auto* p = static_cast<std::uint8_t*>(buf);
    DWORD done = 0;
    while (done < n) {
        DWORD got = 0;
        if (!ReadFile(h, p + done, n - done, &got, nullptr) || got == 0) {
            return false;
        }
        done += got;
    }
    return true;
}

bool WriteExact(HANDLE h, const void* buf, DWORD n) {
    const auto* p = static_cast<const std::uint8_t*>(buf);
    DWORD done = 0;
    while (done < n) {
        DWORD put = 0;
        if (!WriteFile(h, p + done, n - done, &put, nullptr) || put == 0) {
            return false;
        }
        done += put;
    }
    return true;
}

bool WriteU64Handle(HANDLE h, std::uint64_t v) {
    char b[8];
    for (int i = 0; i < 8; ++i) {
        b[i] = static_cast<char>(v & 0xff);
        v >>= 8;
    }
    return WriteExact(h, b, 8);
}

bool SendResponse(HANDLE h, std::uint8_t status, const std::string& payload) {
    if (!WriteExact(h, &status, 1)) return false;
    if (!WriteU64Handle(h, payload.size())) return false;
    return payload.empty() ||
           WriteExact(h, payload.data(),
                      static_cast<DWORD>(payload.size()));
}

bool SendRequest(HANDLE h, std::uint8_t op, const std::string& vaultPath) {
    if (!WriteExact(h, &op, 1)) return false;
    if (!WriteU64Handle(h, vaultPath.size())) return false;
    return vaultPath.empty() ||
           WriteExact(h, vaultPath.data(),
                      static_cast<DWORD>(vaultPath.size()));
}

bool RecvResponse(HANDLE h, std::uint8_t& status, std::string& payload) {
    std::uint64_t plen = 0;
    if (!ReadExact(h, &status, 1) || !ReadExact(h, &plen, 8)) {
        return false;
    }
    if (plen > 4096) return false;
    payload.resize(static_cast<std::size_t>(plen));
    if (plen != 0 &&
        !ReadExact(h, payload.data(), static_cast<DWORD>(plen))) {
        return false;
    }
    return true;
}

// Self-relative security descriptor granting only the current user access.
bool MakeUserOnlySd(PSECURITY_DESCRIPTOR& relSd) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    DWORD len = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &len);
    std::vector<std::uint8_t> buf(len);
    const bool ok =
        GetTokenInformation(token, TokenUser, buf.data(), len, &len);
    CloseHandle(token);
    if (!ok) return false;
    const auto* tu = reinterpret_cast<const TOKEN_USER*>(buf.data());

    SECURITY_DESCRIPTOR abs{};
    if (!InitializeSecurityDescriptor(&abs, SECURITY_DESCRIPTOR_REVISION)) {
        return false;
    }
    const DWORD aclSize = sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) -
                          sizeof(DWORD) + GetLengthSid(tu->User.Sid);
    PACL dacl = static_cast<PACL>(LocalAlloc(LPTR, aclSize));
    if (!dacl) return false;
    bool built = InitializeAcl(dacl, aclSize, ACL_REVISION) &&
                 AddAccessAllowedAce(dacl, ACL_REVISION, GENERIC_ALL,
                                     tu->User.Sid) &&
                 SetSecurityDescriptorDacl(&abs, TRUE, dacl, FALSE);
    if (built) {
        DWORD need = 0;
        MakeSelfRelativeSD(&abs, nullptr, &need);
        relSd = static_cast<PSECURITY_DESCRIPTOR>(LocalAlloc(LPTR, need));
        built = relSd && MakeSelfRelativeSD(&abs, relSd, &need);
    }
    LocalFree(dacl);
    if (!built && relSd) {
        LocalFree(relSd);
        relSd = nullptr;
    }
    return built;
}

}  // namespace

bool IsRunning(const fs::path& vaultDir) {
    std::error_code ec;
    const fs::path pid = PidFile(vaultDir);
    if (!fs::exists(pid, ec)) {
        return false;
    }
    // Probe the pipe: a live serve answers ping.
    const std::wstring name = PipeName(vaultDir);
    HANDLE h = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    const std::string abs = CanonicalVaultPath(vaultDir).string();
    std::uint8_t status = 1;
    std::string payload;
    const bool ok = SendRequest(h, 2, abs) && RecvResponse(h, status, payload);
    CloseHandle(h);
    return ok && status == 0;
}

int Run(const fs::path& vaultDir, const std::uint8_t masterKey[kKeyBytes],
        wchar_t driveLetter, KeySource keyIn, std::string* startupError) {
    const fs::path canonDir = CanonicalVaultPath(vaultDir);
    const auto fail = [&](const std::string& msg) {
        if (startupError) *startupError = msg;
        std::fprintf(stderr, "shack serve: %s\n", msg.c_str());
        return 1;
    };

    std::uint8_t key[kKeyBytes];
    if (keyIn == KeySource::Stdin) {
        // Detached spawn: the parent writes exactly 32 raw key bytes to
        // our stdin over an anonymous pipe (never argv).
        HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
        DWORD done = 0;
        if (in == INVALID_HANDLE_VALUE ||
            !ReadFile(in, key, kKeyBytes, &done, nullptr) ||
            done != kKeyBytes) {
            return fail("cannot read master key from stdin");
        }
    } else {
        std::memcpy(key, masterKey, kKeyBytes);
    }

    // Host the read-write drive before accepting clients, so a live pipe
    // always implies a live drive.
    drive::Handle* driveHandle = nullptr;
    if (driveLetter != 0) {
        std::string derr;
        driveHandle = drive::Start(canonDir, key, driveLetter, derr);
        if (!driveHandle) {
            sodium_memzero(key, sizeof key);
            return fail(derr);
        }
    }

    const std::wstring name = PipeName(vaultDir);
    const std::string abs = CanonicalVaultPath(vaultDir).string();

    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa{};
    if (MakeUserOnlySd(sd)) {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
    }

    // Record our PID so clients can find us / detect a stale lock.
    {
        std::ofstream pf(PidFile(canonDir), std::ios::trunc);
        pf << GetCurrentProcessId();
    }
    RegisterVault(canonDir);

    bool stopping = false;
    while (!stopping) {
        HANDLE h = CreateNamedPipeW(
            name.c_str(), PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0,
            sa.lpSecurityDescriptor ? &sa : nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            std::fprintf(stderr, "shack serve: CreateNamedPipe failed (%lu)\n",
                         GetLastError());
            break;
        }
        const BOOL connected = ConnectNamedPipe(h, nullptr);
        if (!connected && GetLastError() != ERROR_PIPE_CONNECTED) {
            CloseHandle(h);
            continue;
        }

        std::uint8_t op = 0;
        std::uint64_t pathLen = 0;
        bool ok = ReadExact(h, &op, 1) && ReadExact(h, &pathLen, 8);
        std::string reqPath;
        if (ok && pathLen <= 4096) {
            reqPath.resize(static_cast<std::size_t>(pathLen));
            ok = pathLen == 0 ||
                 ReadExact(h, reqPath.data(), static_cast<DWORD>(pathLen));
        } else {
            ok = false;
        }
        if (!ok) {
            SendResponse(h, 1, "malformed request");
        } else {
            // Ops 2 (ping) and 5 (status) are discovery queries and need no
            // vault path; the secret-bearing / state-changing ops must name
            // the exact vault this serve hosts.
            const bool pathOk = (op == 2 || op == 5) || reqPath == abs;
            if (!pathOk) {
                SendResponse(h, 1, "vault path mismatch");
            } else if (op == 1) {
                SendResponse(h, 0,
                             std::string(reinterpret_cast<const char*>(key),
                                         kKeyBytes));
            } else if (op == 2) {
                SendResponse(h, 0, "");
            } else if (op == 3) {
                SendResponse(h, 0, "");
                stopping = true;
            } else if (op == 4) {
                SendResponse(h, 0, driveLetter
                                       ? std::string(1, static_cast<char>(
                                                          driveLetter))
                                       : std::string());
            } else if (op == 5) {
                // Machine-wide status query: drive letter, PID, vault path.
                // Path-independent: the caller discovers the path from us.
                std::string body;
                body.push_back(static_cast<char>(driveLetter));
                const std::uint32_t pid = GetCurrentProcessId();
                for (int i = 0; i < 4; ++i) {
                    body.push_back(
                        static_cast<char>((pid >> (8 * i)) & 0xff));
                }
                const std::uint32_t plen =
                    static_cast<std::uint32_t>(abs.size());
                for (int i = 0; i < 4; ++i) {
                    body.push_back(
                        static_cast<char>((plen >> (8 * i)) & 0xff));
                }
                body += abs;
                SendResponse(h, 0, body);
            } else {
                SendResponse(h, 1, "unknown op");
            }
        }
        FlushFileBuffers(h);
        DisconnectNamedPipe(h);
        CloseHandle(h);
    }

    sodium_memzero(key, sizeof key);
    drive::Stop(driveHandle);
    std::error_code ec;
    fs::remove(PidFile(canonDir), ec);
    UnregisterVault(canonDir);
    if (sd) LocalFree(sd);
    return 0;
}

bool RequestMasterKey(const fs::path& vaultDir,
                      std::uint8_t masterKeyOut[kKeyBytes],
                      std::string& error) {
    const std::wstring name = PipeName(vaultDir);
    HANDLE h = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        error = "vault is not unlocked (no serve running); mount it first";
        return false;
    }
    const std::string abs = CanonicalVaultPath(vaultDir).string();
    std::uint8_t status = 1;
    std::string payload;
    const bool ok = SendRequest(h, 1, abs) && RecvResponse(h, status, payload);
    CloseHandle(h);
    if (!ok) {
        error = "serve connection failed";
        return false;
    }
    if (status != 0) {
        error = payload.empty() ? "serve error" : payload;
        return false;
    }
    if (payload.size() != kKeyBytes) {
        error = "serve returned a bad key length";
        return false;
    }
    std::memcpy(masterKeyOut, payload.data(), kKeyBytes);
    sodium_memzero(payload.data(), payload.size());
    return true;
}

bool RequestStop(const fs::path& vaultDir, std::string& error) {
    const std::wstring name = PipeName(vaultDir);
    HANDLE h = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        error = "vault is not unlocked (no serve running)";
        return false;
    }
    const std::string abs = CanonicalVaultPath(vaultDir).string();
    std::uint8_t status = 1;
    std::string payload;
    const bool ok = SendRequest(h, 3, abs) && RecvResponse(h, status, payload);
    CloseHandle(h);
    if (!ok) {
        error = "serve connection failed";
        return false;
    }
    if (status != 0) {
        error = payload.empty() ? "serve error" : payload;
        return false;
    }
    return true;
}

bool RequestDriveLetter(const fs::path& vaultDir, wchar_t& letterOut,
                        std::string& error) {
    letterOut = 0;
    const std::wstring name = PipeName(vaultDir);
    HANDLE h = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        error = "vault is not unlocked (no serve running)";
        return false;
    }
    const std::string abs = CanonicalVaultPath(vaultDir).string();
    std::uint8_t status = 1;
    std::string payload;
    const bool ok = SendRequest(h, 4, abs) && RecvResponse(h, status, payload);
    CloseHandle(h);
    if (!ok) {
        error = "serve connection failed";
        return false;
    }
    if (status != 0) {
        error = payload.empty() ? "serve error" : payload;
        return false;
    }
    if (!payload.empty()) {
        letterOut = static_cast<wchar_t>(payload[0]);
    }
    return true;
}

bool ListRunning(std::vector<RunningServe>& out, std::string& error) {
    out.clear();
    // Read the vault registry (one marker per running serve), then confirm
    // each candidate over its control pipe. A marker whose pipe does not
    // answer belongs to a dead serve: drop it (fossil cleanup).
    const fs::path reg = RegistryDir();
    if (reg.empty()) return true;
    std::error_code ec;
    if (!fs::is_directory(reg, ec)) return true;
    for (const auto& entry : fs::directory_iterator(reg, ec)) {
        if (entry.path().extension() != L".vault") continue;
        std::ifstream f(entry.path());
        std::string pathStr;
        std::getline(f, pathStr);
        if (pathStr.empty()) continue;
        const fs::path vaultDir(pathStr);
        const std::wstring name = PipeName(vaultDir);
        HANDLE h = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            std::error_code rmEc;
            fs::remove(entry.path(), rmEc);  // fossil of a dead serve
            continue;
        }
        std::uint8_t status = 1;
        std::string payload;
        // op 5 is path-independent: the vault path is part of the answer.
        const bool ok = SendRequest(h, 5, "") && RecvResponse(h, status, payload);
        CloseHandle(h);
        if (!ok || status != 0 || payload.size() < 9) {
            std::error_code rmEc;
            fs::remove(entry.path(), rmEc);
            continue;
        }
        const auto getU32 = [&](std::size_t off) {
            std::uint32_t v = 0;
            for (int i = 3; i >= 0; --i) {
                v = (v << 8) | static_cast<std::uint8_t>(payload[off + i]);
            }
            return v;
        };
        const std::uint32_t pathLen = getU32(5);
        if (payload.size() != 9 + static_cast<std::size_t>(pathLen)) continue;
        RunningServe rs;
        rs.letter = static_cast<wchar_t>(static_cast<std::uint8_t>(payload[0]));
        rs.pid = getU32(1);
        rs.vaultDir = fs::path(payload.substr(9, pathLen));
        out.push_back(std::move(rs));
    }
    std::sort(out.begin(), out.end(),
              [](const RunningServe& a, const RunningServe& b) {
                  if (a.letter != b.letter) return a.letter < b.letter;
                  return a.vaultDir < b.vaultDir;
              });
    return true;
}

}  // namespace shack::serve
