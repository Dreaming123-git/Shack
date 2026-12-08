#include "shack/container.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <sodium.h>

namespace shack::container {
namespace {

namespace fs = std::filesystem;

// Drive commits and CLI imports share the deterministic staging names for a
// target. Serialize them within this process so two writers cannot swap the
// same staging directory concurrently.
std::mutex g_commitMutex;

// --- Native Win32 helpers -------------------------------------------------
// std::filesystem attribute queries lack FILE_FLAG_BACKUP_SEMANTICS and
// misreport directories on a mounted WinFsp volume; when called from a
// dispatcher thread they can also re-enter the user-mode dispatcher and
// deadlock. All backing-store manipulation here uses native handles.

HANDLE COpen(const fs::path& p, DWORD access, DWORD share, DWORD disp) {
    return CreateFileW(p.c_str(), access, share, nullptr, disp,
                       FILE_FLAG_BACKUP_SEMANTICS, nullptr);
}

int CKind(const fs::path& p) {
    HANDLE h = COpen(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE |
                         FILE_SHARE_DELETE, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BY_HANDLE_FILE_INFORMATION bi{};
    const BOOL ok = GetFileInformationByHandle(h, &bi);
    CloseHandle(h);
    if (!ok) return 0;
    return (bi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 2 : 1;
}

std::uint64_t CSize(const fs::path& p) {
    HANDLE h = COpen(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE |
                         FILE_SHARE_DELETE, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER li{};
    const BOOL ok = GetFileSizeEx(h, &li);
    CloseHandle(h);
    return ok ? static_cast<std::uint64_t>(li.QuadPart) : 0;
}

FILETIME CTime(const fs::path& p) {
    FILETIME ft{};
    HANDLE h = COpen(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE |
                         FILE_SHARE_DELETE, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return ft;
    BY_HANDLE_FILE_INFORMATION bi{};
    if (GetFileInformationByHandle(h, &bi)) ft = bi.ftLastWriteTime;
    CloseHandle(h);
    return ft;
}

bool CSetTime(const fs::path& p, FILETIME ft) {
    HANDLE h = COpen(p, FILE_WRITE_ATTRIBUTES, 0, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return false;
    const BOOL ok = SetFileTime(h, nullptr, nullptr, &ft);
    CloseHandle(h);
    return ok != 0;
}

bool CRemoveTree(const fs::path& p) {
    const int kind = CKind(p);
    if (kind == 0) return true;
    if (kind == 1) return DeleteFileW(p.c_str()) != 0;
    WIN32_FIND_DATAW fd{};
    HANDLE f = FindFirstFileW((p / L"*").c_str(), &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            const std::wstring nm = fd.cFileName;
            if (nm == L"." || nm == L"..") continue;
            CRemoveTree(p / nm);
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    return RemoveDirectoryW(p.c_str()) != 0;
}

bool CCreateDirs(const fs::path& p) {
    if (p.empty()) return true;
    if (CKind(p) == 2) return true;
    CCreateDirs(p.parent_path());
    return CreateDirectoryW(p.c_str(), nullptr) != 0 || CKind(p) == 2;
}

void PutU64(std::uint8_t* p, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<std::uint8_t>(v & 0xff);
        v >>= 8;
    }
}

std::uint64_t GetU64(const std::uint8_t* p) {
    std::uint64_t v = 0;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | p[i];
    }
    return v;
}

// Block nonce = 24-byte little-endian block index.
void BlockNonce(std::uint64_t index, std::uint8_t out[kNonceBytes]) {
    std::memset(out, 0, kNonceBytes);
    PutU64(out, index);
}

}  // namespace

bool IsContainer(const fs::path& dir) {
    std::error_code ec;
    if (CKind(dir) != 2) {
        return false;
    }
    std::ifstream meta(dir / "meta", std::ios::binary);
    if (!meta) {
        return false;
    }
    char magic[8];
    meta.read(magic, 8);
    return meta.gcount() == 8 &&
           std::memcmp(magic, kMetaMagic, 8) == 0;
}

bool PeekPlainSize(const fs::path& containerDir, std::uint64_t& sizeOut) {
    std::ifstream meta(containerDir / "meta", std::ios::binary);
    if (!meta) {
        return false;
    }
    std::uint8_t header[kMetaHeaderBytes];
    meta.read(reinterpret_cast<char*>(header), sizeof header);
    if (meta.gcount() != static_cast<std::streamsize>(sizeof header) ||
        std::memcmp(header, kMetaMagic, 8) != 0 ||
        header[8] != kFormatVersion) {
        return false;
    }
    sizeOut = GetU64(header + 10);
    return true;
}

namespace {

// Vault internals and staging leftovers, hidden exactly like on the drive
// (case-insensitive). Real paths named "meta"/"data" stay visible: the
// container boundary, not the name, protects container innards.
bool IsHiddenName(const std::string& name) {
    const auto eqIgnoreCase = [](const std::string& a, const char* b) {
        const std::size_t n = std::strlen(b);
        if (a.size() != n) return false;
        for (std::size_t i = 0; i < n; ++i) {
            if (std::tolower(static_cast<unsigned char>(a[i])) !=
                std::tolower(static_cast<unsigned char>(b[i]))) {
                return false;
            }
        }
        return true;
    };
    if (eqIgnoreCase(name, ".shack")) return true;
    return name.size() > 10 &&
           eqIgnoreCase(name.substr(name.size() - 10), ".shack-tmp");
}

// Depth-first walk; containers are leaves. Returns false on unreadable
// directories or containers with a broken meta header.
bool WalkList(const fs::path& dir, const fs::path& rel,
              std::vector<ListEntry>& out, std::string& error) {
    std::error_code ec;
    std::vector<fs::directory_entry> entries;
    for (const auto& e : fs::directory_iterator(dir, ec)) {
        entries.push_back(e);
    }
    if (ec) {
        error = "cannot read directory " + dir.string() + ": " + ec.message();
        return false;
    }
    std::sort(entries.begin(), entries.end(),
              [](const fs::directory_entry& a, const fs::directory_entry& b) {
                  const std::string x = a.path().filename().string();
                  const std::string y = b.path().filename().string();
                  const auto lower = [](std::string s) {
                      for (char& c : s) {
                          c = static_cast<char>(
                              std::tolower(static_cast<unsigned char>(c)));
                      }
                      return s;
                  };
                  return lower(x) < lower(y);
              });
    for (const auto& e : entries) {
        const std::string name = e.path().filename().string();
        if (IsHiddenName(name)) continue;
        const fs::path childRel = rel.empty() ? fs::path(name) : rel / name;
        if (IsContainer(e.path())) {
            ListEntry le;
            le.relPath = childRel;
            le.isDir = false;
            if (!PeekPlainSize(e.path(), le.plainSize)) {
                error = "corrupt container (unreadable meta): " +
                        e.path().string();
                return false;
            }
            out.push_back(std::move(le));
            continue;  // container innards are not part of the view
        }
        if (e.is_directory(ec)) {
            ListEntry le;
            le.relPath = childRel;
            le.isDir = true;
            out.push_back(std::move(le));
            if (!WalkList(e.path(), childRel, out, error)) return false;
        }
        // Stray plaintext files are not part of the view (adopt gate
        // invariant); a locked vault may hold them, but list shows the
        // decrypted view only.
    }
    return true;
}

}  // namespace

bool ListTree(const fs::path& vaultDir, std::vector<ListEntry>& out,
              std::string& error) {
    out.clear();
    std::error_code ec;
    if (!fs::is_directory(vaultDir, ec)) {
        error = "not a directory: " + vaultDir.string();
        return false;
    }
    return WalkList(vaultDir, fs::path(), out, error);
}

namespace {

// Build a complete container (meta + data) in tmpDir from srcFile.
bool StageContainer(const fs::path& srcFile, const fs::path& tmpDir,
                    const std::uint8_t masterKey[kKeyBytes],
                    std::string& error) {
    std::error_code ec;
    const std::uint64_t plainSize = CSize(srcFile);
    if (CKind(srcFile) != 1) {
        error = "cannot stat source: " + srcFile.string();
        return false;
    }
    const std::uint64_t blockCount =
        plainSize == 0 ? 1 : (plainSize + kBlockSize - 1) / kBlockSize;

    // Per-file key: random, wrapped under the master key.
    std::uint8_t fileKey[kKeyBytes];
    std::uint8_t wrapNonce[kNonceBytes];
    std::uint8_t wrapped[kKeyBytes + kTagBytes];
    randombytes_buf(fileKey, sizeof fileKey);
    randombytes_buf(wrapNonce, sizeof wrapNonce);
    unsigned long long wrappedLen = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            wrapped, &wrappedLen, fileKey, kKeyBytes, nullptr, 0, nullptr,
            wrapNonce, masterKey) != 0 ||
        wrappedLen != kKeyBytes + kTagBytes) {
        sodium_memzero(fileKey, sizeof fileKey);
        error = "per-file key wrapping failed";
        return false;
    }

    // meta header
    {
        std::uint8_t header[kMetaHeaderBytes];
        std::memcpy(header, kMetaMagic, 8);
        header[8] = kFormatVersion;
        header[9] = 0;
        PutU64(header + 10, plainSize);
        PutU64(header + 18, blockCount);
        std::memcpy(header + 26, wrapNonce, kNonceBytes);
        std::memcpy(header + 50, wrapped, kKeyBytes + kTagBytes);
        std::ofstream meta(tmpDir / "meta", std::ios::binary |
                                                 std::ios::trunc);
        meta.write(reinterpret_cast<const char*>(header), sizeof header);
        meta.close();
        if (!meta) {
            sodium_memzero(fileKey, sizeof fileKey);
            CRemoveTree(tmpDir);
            error = "cannot write meta";
            return false;
        }
    }

    // data: stream plaintext in 1 MiB blocks
    {
        std::ifstream src(srcFile, std::ios::binary);
        std::ofstream data(tmpDir / "data", std::ios::binary |
                                                std::ios::trunc);
        if (!src || !data) {
            sodium_memzero(fileKey, sizeof fileKey);
            CRemoveTree(tmpDir);
            error = "cannot open source or data file";
            return false;
        }
        std::vector<std::uint8_t> plain(kBlockSize);
        std::vector<std::uint8_t> cipher(kBlockSize + kTagBytes);
        std::uint8_t nonce[kNonceBytes];
        std::uint64_t written = 0;
        for (std::uint64_t i = 0; i < blockCount; ++i) {
            const std::size_t want = static_cast<std::size_t>(
                std::min<std::uint64_t>(kBlockSize, plainSize - written));
            src.read(reinterpret_cast<char*>(plain.data()),
                     static_cast<std::streamsize>(want));
            const std::size_t got =
                static_cast<std::size_t>(src.gcount());
            if (got != want) {
                sodium_memzero(fileKey, sizeof fileKey);
                CRemoveTree(tmpDir);
                error = "short read on source (file changed during import?)";
                return false;
            }
            BlockNonce(i, nonce);
            unsigned long long clen = 0;
            if (crypto_aead_xchacha20poly1305_ietf_encrypt(
                    cipher.data(), &clen, plain.data(), want, nullptr, 0,
                    nullptr, nonce, fileKey) != 0 ||
                clen != want + kTagBytes) {
                sodium_memzero(fileKey, sizeof fileKey);
                CRemoveTree(tmpDir);
                error = "encryption failed";
                return false;
            }
            data.write(reinterpret_cast<const char*>(cipher.data()),
                       static_cast<std::streamsize>(clen));
            written += want;
        }
        data.close();
        if (!data) {
            sodium_memzero(fileKey, sizeof fileKey);
            CRemoveTree(tmpDir);
            error = "cannot write data";
            return false;
        }
    }
    sodium_memzero(fileKey, sizeof fileKey);
    return true;
}

// Stage a complete container from srcFile and put it at containerPath,
// replacing an existing container through a hidden backup. If the final
// rename fails, the previous container is restored.
bool CommitContainer(const fs::path& srcFile, const fs::path& containerPath,
                     const std::uint8_t masterKey[kKeyBytes],
                     std::string& error) {
    std::lock_guard<std::mutex> commitLock(g_commitMutex);
    std::error_code ec;
    // A root-relative container path ("\name") has an empty parent; anchor
    // it to the current directory (the vault root for drive commits) so all
    // downstream fs ops use absolute paths.
    fs::path absContainer = containerPath;
    if (!absContainer.has_parent_path()) {
        absContainer = fs::current_path(ec) / absContainer.filename();
    }
    const fs::path parent = absContainer.parent_path();
    fs::create_directories(parent, ec);
    if (ec) {
        error = "cannot create destination: " + ec.message();
        return false;
    }
    const std::wstring name = absContainer.filename().wstring();
    const fs::path tmpDir = parent / fs::path(name + L".shack-tmp");
    const fs::path backup =
        parent / fs::path(name + L".shack-bak.shack-tmp");

    std::error_code ec2;
    // Recover a backup left by an interrupted replacement.
    if (fs::exists(backup, ec2) && !ec2) {
        if (!fs::exists(absContainer, ec2)) {
            fs::rename(backup, absContainer, ec2);
            if (ec2) {
                error = "cannot restore interrupted container commit: " +
                        ec2.message();
                return false;
            }
        } else {
            fs::remove_all(backup, ec2);
        }
    }
    fs::remove_all(tmpDir, ec);
    if (ec) {
        error = "cannot clean staging container: " + ec.message();
        return false;
    }
    fs::create_directories(tmpDir, ec);
    if (ec) {
        error = "cannot stage container: " + ec.message();
        return false;
    }
    if (!StageContainer(srcFile, tmpDir, masterKey, error)) {
        std::error_code cleanup;
        fs::remove_all(tmpDir, cleanup);
        return false;
    }
    const auto srcTime = fs::last_write_time(srcFile, ec);
    const bool timeKnown = !ec;
    const bool existed = fs::exists(absContainer, ec2);
    if (ec2) {
        std::error_code cleanup;
        fs::remove_all(tmpDir, cleanup);
        error = "cannot inspect destination: " + ec2.message();
        return false;
    }

    if (existed) {
        fs::rename(absContainer, backup, ec);
        if (ec) {
            std::error_code cleanup;
            fs::remove_all(tmpDir, cleanup);
            error = "cannot back up existing container: " + ec.message();
            return false;
        }
    }

    fs::rename(tmpDir, absContainer, ec);
    if (ec) {
        std::error_code restore;
        if (existed) fs::rename(backup, absContainer, restore);
        std::error_code cleanup;
        fs::remove_all(tmpDir, cleanup);
        error = "cannot commit container: " + ec.message();
        if (existed) {
            error += restore ? " (old container kept at " + backup.string() +
                                    ")"
                             : " (old container restored)";
        }
        return false;
    }

    if (existed) {
        std::error_code cleanup;
        fs::remove_all(backup, cleanup);
    }
    if (timeKnown) {
        std::error_code timeEc;
        fs::last_write_time(absContainer, srcTime, timeEc);
    }
    return true;
}

}  // namespace

bool ImportFile(const fs::path& srcFile, const fs::path& destDir,
                const std::uint8_t masterKey[kKeyBytes], std::string& error) {
    std::error_code ec;
    if (CKind(srcFile) != 1) {
        error = "not a regular file: " + srcFile.string();
        return false;
    }
    const fs::path container = destDir / srcFile.filename();
    if (CKind(container) != 0) {
        error = "already exists (use --force in the future): " +
                container.string();
        return false;
    }
    return CommitContainer(srcFile, container, masterKey, error);
}

bool AdoptFile(const fs::path& srcFile,
               const std::uint8_t masterKey[kKeyBytes], std::string& error) {
    std::error_code ec;
    if (CKind(srcFile) != 1) {
        error = "not a regular file: " + srcFile.string();
        return false;
    }
    // Stage beside the plaintext, then remove the plaintext and rename the
    // container into its exact place (the container takes the file's name).
    const fs::path parent = srcFile.parent_path();
    const fs::path tmpDir =
        parent / (srcFile.filename().string() + ".shack-tmp");
    CRemoveTree(tmpDir);
    CCreateDirs(tmpDir);
    if (ec) {
        error = "cannot stage container: " + ec.message();
        return false;
    }
    if (!StageContainer(srcFile, tmpDir, masterKey, error)) {
        std::error_code ec2;
        CRemoveTree(tmpDir);
        return false;
    }
    const FILETIME srcTime = CTime(srcFile);
    // Container is complete: only now remove the plaintext, then commit.
    if (!DeleteFileW(srcFile.c_str())) {
        std::error_code ec2;
        CRemoveTree(tmpDir);
        error = "cannot remove plaintext after encrypting: " + ec.message();
        return false;
    }
    MoveFileW(tmpDir.c_str(), srcFile.c_str());
    if (ec) {
        // Plaintext already gone; keep the staged container recoverable.
        error = "plaintext removed but commit failed; encrypted data kept "
                "at " + tmpDir.string() + ": " + ec.message();
        return false;
    }
    std::error_code ec2;
    CSetTime(srcFile, srcTime);
    return true;
}

bool ReadMeta(const fs::path& containerDir,
              const std::uint8_t masterKey[kKeyBytes], Info& info,
              std::uint8_t fileKeyOut[kKeyBytes], std::string& error) {
    std::ifstream meta(containerDir / "meta", std::ios::binary);
    if (!meta) {
        error = "cannot open meta";
        return false;
    }
    std::uint8_t header[kMetaHeaderBytes];
    meta.read(reinterpret_cast<char*>(header), sizeof header);
    if (meta.gcount() != static_cast<std::streamsize>(sizeof header)) {
        error = "corrupt meta header (truncated)";
        return false;
    }
    if (std::memcmp(header, kMetaMagic, 8) != 0) {
        error = "not a container (bad meta magic)";
        return false;
    }
    if (header[8] != kFormatVersion || header[9] != 0) {
        error = "unsupported or corrupt meta version";
        return false;
    }
    info.plainSize = GetU64(header + 10);
    info.blockCount = GetU64(header + 18);
    unsigned long long keyLen = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            fileKeyOut, &keyLen, nullptr, header + 50, kKeyBytes + kTagBytes,
            nullptr, 0, header + 26, masterKey) != 0 ||
        keyLen != kKeyBytes) {
        error = "cannot unwrap per-file key (wrong master key or corrupt)";
        return false;
    }
    return true;
}

bool ReadBlock(const fs::path& containerDir,
               const std::uint8_t fileKey[kKeyBytes],
               std::uint64_t blockIndex, std::vector<std::uint8_t>& out,
               std::string& error) {
    // The file key is already unwrapped by the caller; read size and block
    // count straight from the header.
    std::ifstream meta(containerDir / "meta", std::ios::binary);
    std::uint8_t header[kMetaHeaderBytes];
    meta.read(reinterpret_cast<char*>(header), sizeof header);
    if (meta.gcount() != static_cast<std::streamsize>(sizeof header)) {
        error = "corrupt meta header";
        return false;
    }
    const std::uint64_t plainSize = GetU64(header + 10);
    const std::uint64_t blockCount = GetU64(header + 18);
    if (blockIndex >= blockCount) {
        error = "block index out of range";
        return false;
    }
    const std::uint64_t offset = blockIndex * kBlockSize;
    const std::size_t want = static_cast<std::size_t>(
        std::min<std::uint64_t>(kBlockSize, plainSize - offset));

    std::ifstream data(containerDir / "data", std::ios::binary);
    if (!data) {
        error = "cannot open data";
        return false;
    }
    data.seekg(static_cast<std::streamoff>(offset + blockIndex * kTagBytes));
    std::vector<std::uint8_t> cipher(want + kTagBytes);
    data.read(reinterpret_cast<char*>(cipher.data()),
              static_cast<std::streamsize>(cipher.size()));
    if (static_cast<std::size_t>(data.gcount()) != cipher.size()) {
        error = "corrupt data (truncated block)";
        return false;
    }
    out.resize(want);
    std::uint8_t nonce[kNonceBytes];
    BlockNonce(blockIndex, nonce);
    unsigned long long plen = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            out.data(), &plen, nullptr, cipher.data(), cipher.size(),
            nullptr, 0, nonce, fileKey) != 0 ||
        plen != want) {
        out.clear();
        error = "block authentication failed (I/O error, no plaintext)";
        return false;
    }
    return true;
}

bool DecryptToFile(const fs::path& containerDir,
                   const std::uint8_t masterKey[kKeyBytes],
                   const fs::path& destFile, std::string& error) {
    Info info;
    std::uint8_t fileKey[kKeyBytes];
    if (!ReadMeta(containerDir, masterKey, info, fileKey, error)) {
        return false;
    }
    std::error_code ec;
    CCreateDirs(destFile.parent_path());
    std::ofstream out(destFile, std::ios::binary | std::ios::trunc);
    if (!out) {
        sodium_memzero(fileKey, sizeof fileKey);
        error = "cannot create working copy: " + destFile.string();
        return false;
    }
    std::vector<std::uint8_t> block;
    for (std::uint64_t i = 0; i < info.blockCount; ++i) {
        if (!ReadBlock(containerDir, fileKey, i, block, error)) {
            sodium_memzero(fileKey, sizeof fileKey);
            out.close();
            DeleteFileW(destFile.c_str());
            return false;
        }
        if (!block.empty()) {
            out.write(reinterpret_cast<const char*>(block.data()),
                      static_cast<std::streamsize>(block.size()));
        }
    }
    out.close();
    sodium_memzero(fileKey, sizeof fileKey);
    if (!out) {
        DeleteFileW(destFile.c_str());
        error = "cannot write working copy";
        return false;
    }
    return true;
}

bool WriteFile(const fs::path& srcFile, const fs::path& containerPath,
               const std::uint8_t masterKey[kKeyBytes], std::string& error) {
    return CommitContainer(srcFile, containerPath, masterKey, error);
}

}  // namespace shack::container
