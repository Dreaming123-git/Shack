#include "shack/drive.h"

#include <algorithm>
#include <cstring>
#include <cwctype>
#include <fstream>
#include <mutex>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
// winfsp.h defines WIN32_NO_STATUS itself and then pulls <ntstatus.h>;
// <windows.h> must not have been included first without it, or NTSTATUS
// pointer typedefs (PNTSTATUS) go missing.
#ifndef WIN32_NO_STATUS
#define WIN32_NO_STATUS
#endif
#include <windows.h>
#undef WIN32_NO_STATUS
#include <winternl.h>
#include <ntstatus.h>
#include <sddl.h>

#include <winfsp/winfsp.h>

#include <sodium.h>

#include "shack/container.h"

namespace shack::drive {
namespace {

namespace fs = std::filesystem;

// One open file or directory on the drive. For a container file the node
// holds the unwrapped per-file key and a single-block decryption cache
// (sequential media reads hit the same 1 MiB block repeatedly).
struct Node {
    fs::path backing;      // real dir, or container folder
    bool isContainer = false;
    bool isPlain = false;  // loose plaintext file (normally none in a vault)
    std::uint64_t plainSize = 0;
    UINT64 lastWrite = 0;  // FILETIME of the backing path
    std::uint8_t fileKey[kKeyBytes]{};
    std::mutex ioMutex;
    bool cacheValid = false;
    std::uint64_t cacheIndex = 0;
    std::vector<std::uint8_t> cache;
    // Writable-drive working copy: when a file is opened for write we
    // decrypt it to tempPath and do all I/O there; on close we re-encrypt
    // and atomically commit back to backing.
    bool writable = false;
    bool dirty = false;
    fs::path tempPath;
};

struct Drive {
    FSP_FILE_SYSTEM* fsys = nullptr;
    fs::path root;
    std::uint8_t masterKey[kKeyBytes]{};
    PSECURITY_DESCRIPTOR sd = nullptr;  // current user only, self-relative
    std::wstring label;
    fs::path editDir;  // vault/.shack/edit, working copies live here
    std::mutex nodesMutex;
    std::vector<Node*> nodes;  // all live open contexts, for rename rebasing
};

UINT64 FileTimeOf(const fs::path& p) {
    HANDLE h = CreateFileW(p.c_str(), 0,
                           FILE_SHARE_READ | FILE_SHARE_WRITE |
                               FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BY_HANDLE_FILE_INFORMATION bi{};
    const BOOL ok = GetFileInformationByHandle(h, &bi);
    CloseHandle(h);
    if (!ok) return 0;
    return (static_cast<UINT64>(bi.ftLastWriteTime.dwHighDateTime) << 32) |
           bi.ftLastWriteTime.dwLowDateTime;
}

// --- Native Win32 helpers -------------------------------------------------
// std::filesystem status queries use GetFileAttributesExW WITHOUT
// FILE_FLAG_BACKUP_SEMANTICS, which fails with ACCESS_DENIED on directories
// of our own mounted volume and makes is_directory() misreport, sending
// Open/Resolve into retry loops. All attribute probes on the backing store
// therefore go through CreateFileW with BACKUP_SEMANTICS, and all I/O uses
// native handles so dispatcher threads never re-enter the WinFsp user-mode
// dispatcher (which would deadlock).

HANDLE OpenNative(const fs::path& p, DWORD access, DWORD share,
                  DWORD disposition) {
    return CreateFileW(p.c_str(), access, share, nullptr, disposition,
                       FILE_FLAG_BACKUP_SEMANTICS, nullptr);
}

// 0 = missing, 1 = file, 2 = directory.
int NativeKind(const fs::path& p) {
    HANDLE h = OpenNative(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE |
                              FILE_SHARE_DELETE, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BY_HANDLE_FILE_INFORMATION bi{};
    const BOOL ok = GetFileInformationByHandle(h, &bi);
    CloseHandle(h);
    if (!ok) return 0;
    return (bi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 2 : 1;
}

UINT64 NativeFileTime(const fs::path& p) {
    HANDLE h = OpenNative(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE |
                              FILE_SHARE_DELETE, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BY_HANDLE_FILE_INFORMATION bi{};
    const BOOL ok = GetFileInformationByHandle(h, &bi);
    CloseHandle(h);
    if (!ok) return 0;
    return (static_cast<UINT64>(bi.ftLastWriteTime.dwHighDateTime) << 32) |
           bi.ftLastWriteTime.dwLowDateTime;
}

std::uint64_t NativeFileSize(const fs::path& p) {
    HANDLE h = OpenNative(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE |
                              FILE_SHARE_DELETE, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER li{};
    const BOOL ok = GetFileSizeEx(h, &li);
    CloseHandle(h);
    return ok ? static_cast<std::uint64_t>(li.QuadPart) : 0;
}

bool NativeReadFileBytes(const fs::path& p, std::vector<std::uint8_t>& out) {
    HANDLE h = OpenNative(p, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER li{};
    if (!GetFileSizeEx(h, &li)) { CloseHandle(h); return false; }
    out.resize(static_cast<std::size_t>(li.QuadPart));
    DWORD got = 0;
    const BOOL ok = out.empty() ||
                    ReadFile(h, out.data(), static_cast<DWORD>(out.size()),
                             &got, nullptr);
    CloseHandle(h);
    return ok && got == out.size();
}

bool NativeWriteFileBytes(const fs::path& p, const void* data, std::size_t n) {
    HANDLE h = OpenNative(p, GENERIC_WRITE, 0, CREATE_ALWAYS);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD put = 0;
    const BOOL ok = n == 0 ||
                    WriteFile(h, data, static_cast<DWORD>(n), &put, nullptr);
    CloseHandle(h);
    return ok && put == n;
}

bool NativeRemoveTree(const fs::path& p) {
    const int kind = NativeKind(p);
    if (kind == 0) return true;
    if (kind == 1) return RemoveDirectoryW(p.c_str()) || DeleteFileW(p.c_str());
    // directory: remove children first
    WIN32_FIND_DATAW fd{};
    HANDLE f = FindFirstFileW((p / L"*").c_str(), &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            const std::wstring nm = fd.cFileName;
            if (nm == L"." || nm == L"..") continue;
            NativeRemoveTree(p / nm);
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    return RemoveDirectoryW(p.c_str()) != 0;
}

// Copy a file byte-for-byte using native handles.
bool NativeCopyFile(const fs::path& from, const fs::path& to) {
    return CopyFileW(from.c_str(), to.c_str(), FALSE) != 0;
}

// Resize a file (extend with zeros / truncate) via native handle.
bool NativeResize(const fs::path& p, std::uint64_t size) {
    HANDLE h = OpenNative(p, GENERIC_WRITE, 0, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(size);
    const BOOL ok = SetFilePointerEx(h, li, nullptr, FILE_BEGIN) &&
                    SetEndOfFile(h);
    CloseHandle(h);
    return ok != 0;
}

// Read a range from a plaintext working copy.
ULONG NativePread(const fs::path& p, std::uint64_t off, void* buf, ULONG n) {
    HANDLE h = OpenNative(p, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(off);
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) { CloseHandle(h); return 0; }
    DWORD got = 0;
    ReadFile(h, buf, n, &got, nullptr);
    CloseHandle(h);
    return got;
}

// Write a range to a plaintext working copy (caller extends first if needed).
bool NativePwrite(const fs::path& p, std::uint64_t off, const void* buf,
                  ULONG n) {
    HANDLE h = OpenNative(p, GENERIC_WRITE, 0, OPEN_EXISTING);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(off);
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) { CloseHandle(h); return false; }
    DWORD put = 0;
    const BOOL ok = WriteFile(h, buf, n, &put, nullptr);
    CloseHandle(h);
    return ok && put == n;
}

// List immediate children names (native FindFirstFile, no std::filesystem).
std::vector<std::wstring> NativeListDir(const fs::path& p) {
    std::vector<std::wstring> out;
    WIN32_FIND_DATAW fd{};
    HANDLE f = FindFirstFileW((p / L"*").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return out;
    do {
        const std::wstring nm = fd.cFileName;
        if (nm == L"." || nm == L"..") continue;
        out.push_back(nm);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    return out;
}

bool IEquals(const std::wstring& a, const std::wstring& b) {
    return a.size() == b.size() &&
           std::equal(a.begin(), a.end(), b.begin(), [](wchar_t x, wchar_t y) {
               return std::towlower(x) == std::towlower(y);
           });
}

// Components hidden from the drive: vault internals and staging
// leftovers. Container innards (meta/data) are already unreachable via
// the container boundary in Resolve, so real paths named "meta" or
// "data" stay visible. Names are plaintext by design; hiding these is a
// usability measure, not a security one.
bool HiddenComponent(const std::wstring& name) {
    return IEquals(name, L".shack") ||
           (name.size() > 10 &&
            IEquals(name.substr(name.size() - 10), L".shack-tmp"));
}

bool HasHiddenComponent(PWSTR fileName) {
    std::wstring name(fileName ? fileName : L"");
    std::size_t pos = 1;
    while (pos < name.size()) {
        const std::size_t next = name.find(L'\\', pos);
        const std::wstring comp =
            name.substr(pos, next == std::wstring::npos ? next : next - pos);
        if (HiddenComponent(comp)) return true;
        pos = next == std::wstring::npos ? name.size() : next + 1;
    }
    return false;
}

bool SamePathI(const fs::path& a, const fs::path& b) {
    return _wcsicmp(a.c_str(), b.c_str()) == 0;
}

// True when p is root or a descendant of root, compared by components.
bool PathInsideI(const fs::path& p, const fs::path& root) {
    auto pi = p.begin();
    for (auto ri = root.begin(); ri != root.end(); ++ri, ++pi) {
        if (pi == p.end() || _wcsicmp(pi->c_str(), ri->c_str()) != 0) {
            return false;
        }
    }
    return true;
}

void RegisterNode(Drive* d, Node* n) {
    std::lock_guard<std::mutex> lock(d->nodesMutex);
    d->nodes.push_back(n);
}

void UnregisterNode(Drive* d, Node* n) {
    std::lock_guard<std::mutex> lock(d->nodesMutex);
    d->nodes.erase(std::remove(d->nodes.begin(), d->nodes.end(), n),
                   d->nodes.end());
}

// Rename moves the backing path in one handle, but other handles may still
// point at the old name (Explorer opens a second handle to perform rename).
// Rebase every live node so the original write handle commits to the new name.
void RebaseOpenNodes(Drive* d, const fs::path& from, const fs::path& to,
                     bool subtree) {
    std::lock_guard<std::mutex> lock(d->nodesMutex);
    for (Node* n : d->nodes) {
        if (subtree ? PathInsideI(n->backing, from)
                    : SamePathI(n->backing, from)) {
            if (subtree) {
                const fs::path rel = n->backing.lexically_relative(from);
                n->backing = rel.empty() || rel == fs::path(L".")
                                  ? to
                                  : to / rel;
            } else {
                n->backing = to;
            }
            n->lastWrite = FileTimeOf(n->backing);
        }
    }
}

// Map a drive path ("\a\b.txt") to a backing path, honoring container
// boundaries: once a path component resolves to a container folder, any
// deeper component is invalid (containers are files on the drive).
// Returns: 0 = ok, negative NTSTATUS on failure.
NTSTATUS Resolve(Drive* d, PWSTR fileName, fs::path& backingOut,
                 bool& isContainerOut, std::uint64_t& plainSizeOut,
                 bool& isPlainOut) {
    isContainerOut = false;
    isPlainOut = false;
    plainSizeOut = 0;
    std::wstring name(fileName ? fileName : L"");
    if (name.empty() || name[0] != L'\\') {
        return STATUS_OBJECT_NAME_INVALID;
    }
    fs::path cur = d->root;
    std::size_t pos = 1;
    if (pos >= name.size()) {
        // The root itself.
        backingOut = cur;
        return STATUS_SUCCESS;
    }
    while (pos < name.size()) {
        const std::size_t next = name.find(L'\\', pos);
        const std::wstring comp =
            name.substr(pos, next == std::wstring::npos ? next : next - pos);
        if (comp.empty() || comp == L"." || comp == L"..") {
            return STATUS_OBJECT_NAME_INVALID;
        }
        if (HiddenComponent(comp)) {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if (container::IsContainer(cur)) {
            // A container is a leaf file; nothing lives "inside" it.
            return STATUS_OBJECT_PATH_NOT_FOUND;
        }
        cur /= comp;
        pos = next == std::wstring::npos ? name.size() : next + 1;
    }
    std::error_code ec;
    // Anchor root-relative paths ("\name") to the vault root so every fs op
    // downstream uses an absolute path. Assign even on NOT_FOUND: Create
    // needs the target path for a file that does not exist yet.
    backingOut = cur.is_absolute() ? cur : (d->root / cur.relative_path());
    const int kind = NativeKind(cur);
    if (kind == 2 && container::IsContainer(cur)) {
        isContainerOut = true;
        if (!container::PeekPlainSize(cur, plainSizeOut)) {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    } else if (kind == 0) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    } else if (kind == 1) {
        // A loose plaintext file: visible on the writable drive and adopted
        // (encrypted) when it is opened for write and committed.
        isPlainOut = true;
        plainSizeOut = NativeFileSize(cur);
    }
    return STATUS_SUCCESS;
}

// True if the requested access includes any write/modify right.
bool WantsWrite(UINT32 grantedAccess) {
    return (grantedAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA |
                             FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA |
                             DELETE | WRITE_DAC | WRITE_OWNER |
                             GENERIC_WRITE | GENERIC_ALL)) != 0;
}

// Unique working-copy path under the vault's edit dir.
fs::path MakeTempPath(Drive* d) {
    std::error_code ec;
    fs::create_directories(d->editDir, ec);
    for (int i = 0; i < 64; ++i) {
        std::uint64_t r = 0;
        randombytes_buf(&r, sizeof r);
        wchar_t buf[32];
        swprintf(buf, 32, L"%016llx.edit", static_cast<unsigned long long>(r));
        fs::path p = d->editDir / buf;
        if (NativeKind(p) == 0) return p;
    }
    return fs::path();
}

// Prepare a writable working copy for a container or plaintext node.
bool SetupWorkingCopy(Drive* d, Node* n, std::string& err) {
    n->tempPath = MakeTempPath(d);
    if (n->tempPath.empty()) {
        err = "cannot allocate working copy";
        return false;
    }
    if (n->isContainer) {
        // Decrypt block-by-block into the working copy with native I/O so we
        // never call std::filesystem on the mounted backing store.
        container::Info ci;
        std::uint8_t fk[kKeyBytes];
        if (!container::ReadMeta(n->backing, d->masterKey, ci, fk, err)) {
            return false;
        }
        HANDLE out = OpenNative(n->tempPath, GENERIC_WRITE, 0, CREATE_ALWAYS);
        if (out == INVALID_HANDLE_VALUE) {
            sodium_memzero(fk, sizeof fk);
            err = "cannot create working copy";
            return false;
        }
        std::vector<std::uint8_t> blk;
        bool ok = true;
        for (std::uint64_t i = 0; i < ci.blockCount && ok; ++i) {
            if (!container::ReadBlock(n->backing, fk, i, blk, err)) { ok = false; break; }
            DWORD put = 0;
            if (!blk.empty() &&
                !WriteFile(out, blk.data(), static_cast<DWORD>(blk.size()), &put, nullptr)) {
                ok = false;
            }
        }
        CloseHandle(out);
        if (!ok) {
            sodium_memzero(fk, sizeof fk);
            DeleteFileW(n->tempPath.c_str());
            return false;
        }
        std::memcpy(n->fileKey, fk, sizeof fk);
        sodium_memzero(fk, sizeof fk);
    } else {
        if (!NativeCopyFile(n->backing, n->tempPath)) {
            err = "cannot copy plaintext";
            return false;
        }
    }
    n->writable = true;
    return true;
}

// The path all read/write I/O goes to: working copy if writable, else the
// container (read via block cache) or plaintext.
fs::path IoPath(Node* n) {
    return n->writable ? n->tempPath : n->backing;
}

void FillInfo(Node* n, FSP_FSCTL_FILE_INFO* info) {
    std::memset(info, 0, sizeof *info);
    if (n->isContainer || n->isPlain || n->writable) {
        info->FileAttributes = FILE_ATTRIBUTE_ARCHIVE;
        info->FileSize = n->plainSize;
        info->AllocationSize =
            (n->plainSize + 4095) / 4096 * 4096;
    } else {
        info->FileAttributes = FILE_ATTRIBUTE_DIRECTORY;
        info->FileSize = 0;
        info->AllocationSize = 0;
    }
    info->CreationTime = n->lastWrite;
    info->LastAccessTime = n->lastWrite;
    info->LastWriteTime = n->lastWrite;
    info->ChangeTime = n->lastWrite;
    // Stable unique file id per path. PowerShell's provider dedups directory
    // entries by FileId; an all-zero IndexNumber makes it loop forever.
    {
        const std::wstring s = n->backing.wstring();
        std::uint64_t h = 1469598103934665603ull;
        for (wchar_t c : s) {
            h ^= static_cast<std::uint64_t>(c);
            h *= 1099511628211ull;
        }
        info->IndexNumber = h ? h : 1;
    }
}

NTSTATUS GetVolumeInfo(FSP_FILE_SYSTEM* fsys,
                       FSP_FSCTL_VOLUME_INFO* vi) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    std::memset(vi, 0, sizeof *vi);
    std::error_code ec;
    const auto space = fs::space(d->root, ec);
    vi->TotalSize = ec ? (1ull << 30) : space.capacity;
    vi->FreeSize = ec ? 0 : space.free;
    vi->VolumeLabelLength =
        static_cast<UINT16>(d->label.size() * sizeof(WCHAR));
    std::memcpy(vi->VolumeLabel, d->label.data(), vi->VolumeLabelLength);
    return STATUS_SUCCESS;
}

NTSTATUS GetSecurityByName(FSP_FILE_SYSTEM* fsys, PWSTR fileName,
                           PUINT32 attrs, PSECURITY_DESCRIPTOR sd,
                           SIZE_T* sdSize) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    fs::path backing;
    bool isContainer = false;
    std::uint64_t plainSize = 0;
    bool isPlain = false;
    const NTSTATUS st =
        Resolve(d, fileName, backing, isContainer, plainSize, isPlain);
    if (!NT_SUCCESS(st)) return st;
    if (attrs) {
        *attrs = (isContainer || isPlain) ? FILE_ATTRIBUTE_ARCHIVE
                                          : FILE_ATTRIBUTE_DIRECTORY;
    }
    if (sd && sdSize) {
        const DWORD need = GetSecurityDescriptorLength(d->sd);
        if (*sdSize < need) {
            *sdSize = need;
            return STATUS_BUFFER_OVERFLOW;
        }
        std::memcpy(sd, d->sd, need);
        *sdSize = need;
    }
    return STATUS_SUCCESS;
}

NTSTATUS Open(FSP_FILE_SYSTEM* fsys, PWSTR fileName, UINT32 createOptions,
              UINT32 grantedAccess, PVOID* nodeOut,
              FSP_FSCTL_FILE_INFO* info) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    fs::path backing;
    bool isContainer = false;
    std::uint64_t plainSize = 0;
    bool isPlain = false;
    const NTSTATUS st =
        Resolve(d, fileName, backing, isContainer, plainSize, isPlain);
    if (!NT_SUCCESS(st)) return st;
    const bool isFile = isContainer || isPlain;
    // Opening a file as a directory is impossible.
    if (isFile && (createOptions & FILE_DIRECTORY_FILE)) {
        return STATUS_NOT_A_DIRECTORY;
    }
    auto n = std::make_unique<Node>();
    n->backing = backing;
    n->isContainer = isContainer;
    n->isPlain = isPlain;
    n->plainSize = plainSize;
    n->lastWrite = FileTimeOf(backing);
    if (isContainer) {
        container::Info ci;
        std::string err;
        if (!container::ReadMeta(backing, d->masterKey, ci, n->fileKey,
                                 err)) {
            return STATUS_FILE_CORRUPT_ERROR;
        }
        n->plainSize = ci.plainSize;
    }
    if (isFile && WantsWrite(grantedAccess)) {
        std::string err;
        if (!SetupWorkingCopy(d, n.get(), err)) {
            return STATUS_IO_DEVICE_ERROR;
        }
    }
    FillInfo(n.get(), info);
    Node* raw = n.release();
    RegisterNode(d, raw);
    *nodeOut = raw;
    return STATUS_SUCCESS;
}

// Re-encrypt a dirty working copy back into its container (or adopt a
// plaintext file) and drop the temp. Returns NTSTATUS.
NTSTATUS CommitNode(Drive* d, Node* n) {
    if (!n->writable || !n->dirty) return STATUS_SUCCESS;
    std::string err;
    // Whether backing was a container or a loose plaintext file, committing
    // writes a fresh container at the same path (atomic replace).
    const bool ok =
        container::WriteFile(n->tempPath, n->backing, d->masterKey, err);
    if (!ok) {
        // Keep the plaintext working copy and dirty state so a later Flush
        // can retry; the previous container was restored by WriteFile.
        return STATUS_IO_DEVICE_ERROR;
    }
    DeleteFileW(n->tempPath.c_str());
    n->writable = false;
    n->dirty = false;
    n->isContainer = true;
    n->isPlain = false;
    n->cacheValid = false;
    if (!n->cache.empty()) {
        sodium_memzero(n->cache.data(), n->cache.size());
        n->cache.clear();
    }
    container::Info ci;
    std::string metaErr;
    if (!container::ReadMeta(n->backing, d->masterKey, ci, n->fileKey,
                             metaErr)) {
        return STATUS_IO_DEVICE_ERROR;
    }
    n->plainSize = ci.plainSize;
    n->lastWrite = FileTimeOf(n->backing);
    return STATUS_SUCCESS;
}

VOID Close(FSP_FILE_SYSTEM* fsys, PVOID node) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    auto* n = static_cast<Node*>(node);
    if (n->writable && n->dirty) CommitNode(d, n);
    UnregisterNode(d, n);
    sodium_memzero(n->fileKey, sizeof n->fileKey);
    if (!n->cache.empty()) {
        sodium_memzero(n->cache.data(), n->cache.size());
    }
    if (n->writable && !n->tempPath.empty()) {
        DeleteFileW(n->tempPath.c_str());
    }
    delete n;
}

NTSTATUS Read(FSP_FILE_SYSTEM* fsys, PVOID node, PVOID buffer,
              UINT64 offset, ULONG length, ULONG* done) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    auto* n = static_cast<Node*>(node);
    *done = 0;
    if (!n->isContainer && !n->isPlain && !n->writable)
        return STATUS_INVALID_DEVICE_REQUEST;
    if (offset >= n->plainSize) return STATUS_END_OF_FILE;
    length = static_cast<ULONG>(
        std::min<std::uint64_t>(length, n->plainSize - offset));
    auto* out = static_cast<std::uint8_t*>(buffer);
    std::lock_guard<std::mutex> lock(n->ioMutex);
    if (n->writable) {
        // Read straight from the plaintext working copy.
        *done = NativePread(n->tempPath, offset, out, length);
        return *done ? STATUS_SUCCESS : STATUS_IO_DEVICE_ERROR;
    }
    if (n->isPlain) {
        *done = NativePread(n->backing, offset, out, length);
        return *done ? STATUS_SUCCESS : STATUS_IO_DEVICE_ERROR;
    }
    while (length > 0) {
        const std::uint64_t index = offset / kBlockSize;
        if (!n->cacheValid || n->cacheIndex != index) {
            std::string err;
            if (!container::ReadBlock(n->backing, n->fileKey, index,
                                      n->cache, err)) {
                if (!n->cache.empty()) {
                    sodium_memzero(n->cache.data(), n->cache.size());
                }
                n->cacheValid = false;
                // Authentication failure surfaces as an I/O error; no
                // partial plaintext ever reaches the caller.
                return *done ? STATUS_SUCCESS : STATUS_IO_DEVICE_ERROR;
            }
            n->cacheIndex = index;
            n->cacheValid = true;
        }
        const std::size_t inBlock =
            static_cast<std::size_t>(offset % kBlockSize);
        const std::size_t take =
            std::min<std::size_t>(length, n->cache.size() - inBlock);
        if (take == 0) return STATUS_FILE_CORRUPT_ERROR;
        std::memcpy(out, n->cache.data() + inBlock, take);
        out += take;
        offset += take;
        length -= static_cast<ULONG>(take);
        *done += static_cast<ULONG>(take);
    }
    (void)d;
    return STATUS_SUCCESS;
}

NTSTATUS GetFileInfo(FSP_FILE_SYSTEM*, PVOID node,
                     FSP_FSCTL_FILE_INFO* info) {
    FillInfo(static_cast<Node*>(node), info);
    return STATUS_SUCCESS;
}

// Create a new file or directory, or open-existing per CreateOptions.
NTSTATUS Create(FSP_FILE_SYSTEM* fsys, PWSTR fileName, UINT32 createOptions,
                UINT32 grantedAccess, UINT32 fileAttributes,
                PSECURITY_DESCRIPTOR, UINT64 allocationSize, PVOID* nodeOut,
                FSP_FSCTL_FILE_INFO* info) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    if (HasHiddenComponent(fileName)) return STATUS_OBJECT_NAME_NOT_FOUND;
    fs::path backing;
    bool isContainer = false, isPlain = false;
    std::uint64_t plainSize = 0;
    const NTSTATUS rst =
        Resolve(d, fileName, backing, isContainer, plainSize, isPlain);
    const bool exists = NT_SUCCESS(rst);
    const bool wantDir = (createOptions & FILE_DIRECTORY_FILE) != 0;
    if (exists) {
        if (createOptions & FILE_CREATE) return STATUS_OBJECT_NAME_COLLISION;
        // Open existing: delegate to Open.
        return Open(fsys, fileName, createOptions, grantedAccess, nodeOut,
                    info);
    }
    if (rst != STATUS_OBJECT_NAME_NOT_FOUND) return rst;
    // Parent must exist and be a directory (not a container).
    std::error_code ec;
    fs::path parent = backing.parent_path();
    if (parent.empty()) parent = d->root;  // "\name" lives at the volume root
    if (NativeKind(parent) != 2 || container::IsContainer(parent)) {
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }
    auto n = std::make_unique<Node>();
    n->backing = backing;
    n->lastWrite = FileTimeOf(parent);
    if (wantDir) {
        if (!CreateDirectoryW(backing.c_str(), nullptr)) {
            return STATUS_IO_DEVICE_ERROR;
        }
        n->isContainer = false;
    } else {
        // New file: create a real empty container immediately so the name is
        // visible for rename/get-info while the write handle is still open.
        // The working copy remains the mutable view until close.
        n->tempPath = MakeTempPath(d);
        if (n->tempPath.empty()) return STATUS_IO_DEVICE_ERROR;
        std::ofstream f(n->tempPath, std::ios::binary | std::ios::trunc);
        if (!f) return STATUS_IO_DEVICE_ERROR;
        f.close();
        std::string err;
        if (!container::WriteFile(n->tempPath, backing, d->masterKey, err)) {
            DeleteFileW(n->tempPath.c_str());
            return STATUS_IO_DEVICE_ERROR;
        }
        n->isContainer = true;
        n->writable = true;
        n->dirty = false;
        n->plainSize = 0;
        n->lastWrite = FileTimeOf(backing);
    }
    (void)fileAttributes;
    (void)allocationSize;
    FillInfo(n.get(), info);
    Node* raw = n.release();
    RegisterNode(d, raw);
    *nodeOut = raw;
    return STATUS_SUCCESS;
}

// Truncate an existing open file to zero (overwrite semantics).
NTSTATUS Overwrite(FSP_FILE_SYSTEM* fsys, PVOID node, UINT32, BOOLEAN,
                   UINT64, FSP_FSCTL_FILE_INFO* info) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    auto* n = static_cast<Node*>(node);
    if (!n->isContainer && !n->writable) return STATUS_INVALID_DEVICE_REQUEST;
    std::lock_guard<std::mutex> lock(n->ioMutex);
    if (!n->writable) {
        std::string err;
        if (!SetupWorkingCopy(d, n, err)) return STATUS_IO_DEVICE_ERROR;
    }
    std::error_code ec;
    if (!NativeResize(n->tempPath, 0)) return STATUS_IO_DEVICE_ERROR;
    n->plainSize = 0;
    n->dirty = true;
    n->cacheValid = false;
    FillInfo(n, info);
    return STATUS_SUCCESS;
}

NTSTATUS Write(FSP_FILE_SYSTEM* fsys, PVOID node, PVOID buffer, UINT64 offset,
               ULONG length, BOOLEAN writeToEndOfFile, BOOLEAN constrainedIo,
               ULONG* done, FSP_FSCTL_FILE_INFO* info) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    auto* n = static_cast<Node*>(node);
    *done = 0;
    if (!n->isContainer && !n->writable) return STATUS_INVALID_DEVICE_REQUEST;
    std::lock_guard<std::mutex> lock(n->ioMutex);
    if (!n->writable) {
        std::string err;
        if (!SetupWorkingCopy(d, n, err)) return STATUS_IO_DEVICE_ERROR;
    }
    if (writeToEndOfFile) offset = n->plainSize;
    if (constrainedIo && offset >= n->plainSize) {
        FillInfo(n, info);
        return STATUS_SUCCESS;
    }
    // Extend with zeros if writing past EOF.
    if (offset > n->plainSize) {
        if (!NativeResize(n->tempPath, offset)) return STATUS_IO_DEVICE_ERROR;
    }
    if (!NativePwrite(n->tempPath, offset, buffer, length)) {
        return STATUS_IO_DEVICE_ERROR;
    }
    *done = length;
    const std::uint64_t end = offset + length;
    if (end > n->plainSize) n->plainSize = end;
    n->dirty = true;
    n->cacheValid = false;
    FillInfo(n, info);
    return STATUS_SUCCESS;
}

NTSTATUS Flush(FSP_FILE_SYSTEM* fsys, PVOID node,
               FSP_FSCTL_FILE_INFO* info) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    auto* n = static_cast<Node*>(node);
    if (n) {
        // Do NOT hold ioMutex here: CommitNode issues filesystem ops that
        // re-enter the WinFsp dispatcher; holding the node mutex would
        // deadlock against dispatcher threads waiting on it.
        const NTSTATUS st = CommitNode(d, n);
        if (!NT_SUCCESS(st)) return st;
        FillInfo(n, info);
    }
    return STATUS_SUCCESS;
}

// Cleanup runs on last handle close: commit pending writes, honor delete
// (FspCleanupDelete flag is set when the caller requested deletion).
VOID Cleanup(FSP_FILE_SYSTEM* fsys, PVOID node, PWSTR, ULONG flags) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    auto* n = static_cast<Node*>(node);
    if (!n) return;
    // No ioMutex here: Cleanup runs at last-handle-close (no concurrent I/O
    // on this node) and CommitNode/fs ops re-enter the dispatcher.
    if (flags & FspCleanupDelete) {
        std::error_code ec;
        NativeRemoveTree(n->backing);
        if (!n->tempPath.empty()) DeleteFileW(n->tempPath.c_str());
        n->dirty = false;
        n->writable = false;
        return;
    }
    CommitNode(d, n);
}

NTSTATUS SetFileSize(FSP_FILE_SYSTEM* fsys, PVOID node, UINT64 newSize,
                     BOOLEAN setAllocationSize, FSP_FSCTL_FILE_INFO* info) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    auto* n = static_cast<Node*>(node);
    if (!n->isContainer && !n->writable) return STATUS_INVALID_DEVICE_REQUEST;
    std::lock_guard<std::mutex> lock(n->ioMutex);
    if (!n->writable) {
        std::string err;
        if (!SetupWorkingCopy(d, n, err)) return STATUS_IO_DEVICE_ERROR;
    }
    if (!setAllocationSize) {
        std::error_code ec;
        if (!NativeResize(n->tempPath, newSize)) return STATUS_IO_DEVICE_ERROR;
        n->plainSize = newSize;
        n->dirty = true;
        n->cacheValid = false;
    }
    FillInfo(n, info);
    return STATUS_SUCCESS;
}

NTSTATUS SetBasicInfo(FSP_FILE_SYSTEM* fsys, PVOID node, UINT32,
                      UINT64 creationTime, UINT64 lastAccessTime,
                      UINT64 lastWriteTime, UINT64 changeTime,
                      FSP_FSCTL_FILE_INFO* info) {
    auto* n = static_cast<Node*>(node);
    if (lastWriteTime) n->lastWrite = lastWriteTime;
    if (n->writable &&
        (creationTime || lastAccessTime || lastWriteTime || changeTime)) {
        n->dirty = true;
    }
    const fs::path target = n->writable ? n->tempPath : n->backing;
    if (!target.empty() &&
        (creationTime || lastAccessTime || lastWriteTime || changeTime)) {
        HANDLE h = OpenNative(target, FILE_WRITE_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              OPEN_EXISTING);
        if (h != INVALID_HANDLE_VALUE) {
            const auto ft = [](UINT64 v) {
                FILETIME out{};
                out.dwLowDateTime = static_cast<DWORD>(v & 0xffffffffu);
                out.dwHighDateTime = static_cast<DWORD>(v >> 32);
                return out;
            };
            FILETIME c = ft(creationTime), a = ft(lastAccessTime),
                     w = ft(lastWriteTime);
            SetFileTime(h, creationTime ? &c : nullptr,
                        lastAccessTime ? &a : nullptr,
                        lastWriteTime ? &w : nullptr);
            CloseHandle(h);
        }
    }
    FillInfo(n, info);
    return STATUS_SUCCESS;
}

NTSTATUS CanDelete(FSP_FILE_SYSTEM* fsys, PVOID node, PWSTR) {
    auto* n = static_cast<Node*>(node);
    if (n->isContainer) return STATUS_SUCCESS;
    // Directory: only if empty.
    std::error_code ec;
    if (NativeKind(n->backing) == 2) {
        for (const std::wstring& nm : NativeListDir(n->backing)) {
            if (!HiddenComponent(nm)) return STATUS_DIRECTORY_NOT_EMPTY;
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS Rename(FSP_FILE_SYSTEM* fsys, PVOID node, PWSTR fileName,
                PWSTR newFileName, BOOLEAN replaceIfExists) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    if (HasHiddenComponent(newFileName)) return STATUS_OBJECT_NAME_NOT_FOUND;
    auto* n = static_cast<Node*>(node);
    std::error_code ec;
    const fs::path src = n->backing;
    const fs::path dst = d->root / (newFileName + 1);  // skip leading '\'
    const int srcKind = NativeKind(src);
    if (SamePathI(src, dst)) {
        if (_wcsicmp(src.c_str(), dst.c_str()) == 0) return STATUS_SUCCESS;
        // Case-only rename: Windows cannot always rename directly, so move
        // through a hidden temporary name first.
        const fs::path tmp =
            dst.parent_path() /
            fs::path(dst.filename().wstring() + L".case.shack-tmp");
        NativeRemoveTree(tmp);
        if (!MoveFileW(src.c_str(), tmp.c_str()))
            return STATUS_IO_DEVICE_ERROR;
        if (!MoveFileW(tmp.c_str(), dst.c_str())) {
            MoveFileW(tmp.c_str(), src.c_str());
            return STATUS_IO_DEVICE_ERROR;
        }
        RebaseOpenNodes(d, src, dst, srcKind == 2);
        return STATUS_SUCCESS;
    }
    fs::path dstParent = dst.parent_path();
    if (dstParent.empty()) dstParent = d->root;
    if (NativeKind(dstParent) != 2 || container::IsContainer(dstParent)) {
        return STATUS_OBJECT_PATH_NOT_FOUND;
    }
    if (NativeKind(dst) != 0) {
        if (!replaceIfExists) return STATUS_OBJECT_NAME_COLLISION;
        if (!NativeRemoveTree(dst)) return STATUS_IO_DEVICE_ERROR;
    }
    // A newly-created file has only a working copy; its final container is
    // created later by CommitNode. Retarget the commit instead of moving a
    // backing path that does not exist yet.
    if (srcKind == 0) {
        if (!n->writable) return STATUS_OBJECT_NAME_NOT_FOUND;
        RebaseOpenNodes(d, src, dst, false);
        return STATUS_SUCCESS;
    }
    if (!MoveFileW(src.c_str(), dst.c_str())) return STATUS_IO_DEVICE_ERROR;
    RebaseOpenNodes(d, src, dst, srcKind == 2);
    return STATUS_SUCCESS;
}

BOOLEAN AddEntry(PWSTR name, const FSP_FSCTL_FILE_INFO& fi, PVOID buffer,
                 ULONG length, ULONG* done) {
    const std::size_t nameBytes = std::wcslen(name) * sizeof(WCHAR);
    std::vector<std::uint8_t> buf(sizeof(FSP_FSCTL_DIR_INFO) + nameBytes);
    auto* di = reinterpret_cast<FSP_FSCTL_DIR_INFO*>(buf.data());
    std::memset(di, 0, sizeof *di);
    di->Size = static_cast<UINT16>(buf.size());
    di->FileInfo = fi;
    std::memcpy(di->FileNameBuf, name, nameBytes);
    return FspFileSystemAddDirInfo(di, buffer, length, done);
}

NTSTATUS ReadDirectory(FSP_FILE_SYSTEM* fsys, PVOID node, PWSTR pattern,
                       PWSTR marker, PVOID buffer, ULONG length,
                       ULONG* done) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    auto* n = static_cast<Node*>(node);
    if (n->isContainer) return STATUS_INVALID_DEVICE_REQUEST;

    // Gather entries, then sort case-insensitively so Marker ordering is
    // stable across calls.
    struct Entry {
        std::wstring name;
        FSP_FSCTL_FILE_INFO info;
    };
    std::vector<Entry> entries;
    std::error_code ec;
    for (const std::wstring& name : NativeListDir(n->backing)) {
        const fs::path child = n->backing / name;
        if (HiddenComponent(name)) continue;
        Entry en;
        en.name = name;
        std::memset(&en.info, 0, sizeof en.info);
        en.info.LastWriteTime = NativeFileTime(child);
        en.info.CreationTime = en.info.LastWriteTime;
        en.info.LastAccessTime = en.info.LastWriteTime;
        en.info.ChangeTime = en.info.LastWriteTime;
        std::uint64_t plain = 0;
        const int kind = NativeKind(child);
        if (kind == 2 && container::IsContainer(child) &&
            container::PeekPlainSize(child, plain)) {
            en.info.FileAttributes = FILE_ATTRIBUTE_ARCHIVE;
            en.info.FileSize = plain;
            en.info.AllocationSize = (plain + 4095) / 4096 * 4096;
        } else if (kind == 2) {
            en.info.FileAttributes = FILE_ATTRIBUTE_DIRECTORY;
        } else if (kind == 1) {
            // Loose plaintext: visible on the writable drive.
            en.info.FileAttributes = FILE_ATTRIBUTE_ARCHIVE;
            plain = NativeFileSize(child);
            en.info.FileSize = plain;
            en.info.AllocationSize = (plain + 4095) / 4096 * 4096;
        } else {
            continue;
        }
        // Stable unique file id (PowerShell provider dedups by FileId).
        {
            std::uint64_t h = 1469598103934665603ull;
            for (wchar_t c : child.wstring()) {
                h ^= static_cast<std::uint64_t>(c);
                h *= 1099511628211ull;
            }
            en.info.IndexNumber = h ? h : 1;
        }
        entries.push_back(std::move(en));
    }
    std::sort(entries.begin(), entries.end(),
              [](const Entry& a, const Entry& b) {
                  return _wcsicmp(a.name.c_str(), b.name.c_str()) < 0;
              });

    // Dot entries for non-root directories (marker-aware, memfs style).
    if (n->backing != d->root) {
        FSP_FSCTL_FILE_INFO self;
        FillInfo(n, &self);
        if (!marker) {
            if (!AddEntry(L".", self, buffer, length, done))
                return STATUS_SUCCESS;
        }
        if (!marker || (marker[0] == L'.' && marker[1] == L'\0')) {
            if (!AddEntry(L"..", self, buffer, length, done))
                return STATUS_SUCCESS;
            marker = nullptr;
        }
    }
    for (const auto& en : entries) {
        if (marker &&
            _wcsicmp(en.name.c_str(), marker) <= 0) {
            continue;
        }
        if (!AddEntry(const_cast<PWSTR>(en.name.c_str()), en.info, buffer,
                      length, done)) {
            return STATUS_SUCCESS;
        }
    }
    FspFileSystemAddDirInfo(nullptr, buffer, length, done);
    return STATUS_SUCCESS;
}

// Self-relative SD granting only the current user (same construction as
// the serve pipe).
PSECURITY_DESCRIPTOR MakeUserOnlySd() {
    // SDDL: owner = current user (CU), primary group = current user's
    // primary group (CG), file-generic-all for that user. AccessCheck
    // maps file rights through the generic mapping, so FA is right here.
    // Build an absolute SD from the current user's SID, then convert to
    // self-relative; the SDDL convenience API misbehaves in this process.
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return nullptr;
    }
    DWORD len = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &len);
    std::vector<std::uint8_t> buf(len);
    const bool ok =
        GetTokenInformation(token, TokenUser, buf.data(), len, &len);
    CloseHandle(token);
    if (!ok) return nullptr;
    const auto* tu = reinterpret_cast<const TOKEN_USER*>(buf.data());

    SECURITY_DESCRIPTOR abs{};
    if (!InitializeSecurityDescriptor(&abs, SECURITY_DESCRIPTOR_REVISION)) {
        return nullptr;
    }
    const DWORD aclSize = sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) -
                          sizeof(DWORD) + GetLengthSid(tu->User.Sid);
    PACL dacl = static_cast<PACL>(LocalAlloc(LPTR, aclSize));
    if (!dacl) return nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (InitializeAcl(dacl, aclSize, ACL_REVISION) &&
        AddAccessAllowedAce(dacl, ACL_REVISION, FILE_ALL_ACCESS,
                            tu->User.Sid) &&
        SetSecurityDescriptorDacl(&abs, TRUE, dacl, FALSE) &&
        SetSecurityDescriptorOwner(&abs, tu->User.Sid, FALSE) &&
        SetSecurityDescriptorGroup(&abs, tu->User.Sid, FALSE)) {
        DWORD need = 0;
        MakeSelfRelativeSD(&abs, nullptr, &need);
        sd = static_cast<PSECURITY_DESCRIPTOR>(LocalAlloc(LPTR, need));
        if (sd && !MakeSelfRelativeSD(&abs, sd, &need)) {
            LocalFree(sd);
            sd = nullptr;
        }
    }
    LocalFree(dacl);
    return sd;
}

const FSP_FILE_SYSTEM_INTERFACE kInterface = [] {
    FSP_FILE_SYSTEM_INTERFACE i{};
    i.GetVolumeInfo = GetVolumeInfo;
    i.GetSecurityByName = GetSecurityByName;
    i.Create = Create;
    i.Open = Open;
    i.Overwrite = Overwrite;
    i.Close = Close;
    i.Read = Read;
    i.Write = Write;
    i.Flush = Flush;
    i.Cleanup = Cleanup;
    i.SetFileSize = SetFileSize;
    i.SetBasicInfo = SetBasicInfo;
    i.CanDelete = CanDelete;
    i.Rename = Rename;
    i.GetFileInfo = GetFileInfo;
    i.ReadDirectory = ReadDirectory;
    return i;
}();

}  // namespace

struct Handle {
    Drive drive;
};

bool IsAvailable() {
    PVOID module = nullptr;
    return NT_SUCCESS(FspLoad(&module));
}

wchar_t PickFreeLetter() {
    const DWORD mask = GetLogicalDrives();
    for (wchar_t c = L'Z'; c >= L'D'; --c) {
        if (!(mask & (1u << (c - L'A')))) return c;
    }
    return 0;
}

Handle* Start(const fs::path& vaultDir,
              const std::uint8_t masterKey[kKeyBytes], wchar_t driveLetter,
              std::string& error) {
    PVOID module = nullptr;
    NTSTATUS st = FspLoad(&module);
    if (!NT_SUCCESS(st)) {
        error = "WinFsp is not installed (https://winfsp.dev)";
        return nullptr;
    }
    auto h = std::make_unique<Handle>();
    Drive* d = &h->drive;
    std::error_code ec;
    d->root = fs::canonical(vaultDir, ec);
    if (ec) {
        error = "cannot resolve vault path: " + ec.message();
        return nullptr;
    }
    std::memcpy(d->masterKey, masterKey, kKeyBytes);
    d->sd = MakeUserOnlySd();
    if (!d->sd) {
        sodium_memzero(d->masterKey, sizeof d->masterKey);
        error = "cannot build security descriptor";
        return nullptr;
    }
    d->label = L"shack";
    d->editDir = d->root / ".shack" / "edit";
    // A crashed serve may have left plaintext working copies behind.
    NativeRemoveTree(d->editDir);

    FSP_FSCTL_VOLUME_PARAMS vp{};
    vp.Version = sizeof vp;
    vp.SectorSize = 512;
    vp.SectorsPerAllocationUnit = 1;
    vp.MaxComponentLength = 255 * sizeof(WCHAR);
    vp.VolumeSerialNumber = static_cast<UINT32>(GetTickCount64());
    // A writable file system must not report cached zero sizes/metadata after
    // a create+write+rename sequence. Keep metadata uncached.
    vp.FileInfoTimeout = 0;
    vp.DirInfoTimeoutValid = 1;
    vp.DirInfoTimeout = 0;
    vp.VolumeInfoTimeoutValid = 1;
    vp.VolumeInfoTimeout = 0;
    vp.SecurityTimeoutValid = 1;
    vp.SecurityTimeout = 0;
    vp.CaseSensitiveSearch = 0;
    vp.CasePreservedNames = 1;
    vp.UnicodeOnDisk = 1;
    vp.PersistentAcls = 1;
    vp.ReadOnlyVolume = 0;
    // Must be 0: with 1 the FSD posts Cleanup with a NULL FileContext for
    // newly-created files, so the commit-on-close would never see the Node.
    vp.PostCleanupWhenModifiedOnly = 1;
    // Per-open descriptor semantics: every Open/Create gets its own Node.
    vp.UmFileContextIsUserContext2 = 1;
    wcscpy_s(vp.FileSystemName, L"shack");

    // The device-name macro is a narrow literal; widen it.
    wchar_t deviceName[64];
    const char* narrowName = FSP_FSCTL_DISK_DEVICE_NAME;
    for (std::size_t i = 0; i < std::strlen(narrowName) + 1; ++i) {
        deviceName[i] = static_cast<wchar_t>(narrowName[i]);
    }
    st = FspFileSystemCreate(deviceName, &vp, &kInterface, &d->fsys);
    if (!NT_SUCCESS(st)) {
        sodium_memzero(d->masterKey, sizeof d->masterKey);
        LocalFree(d->sd);
        error = "FspFileSystemCreate failed (NTSTATUS " +
                std::to_string(static_cast<long>(st)) + ")";
        return nullptr;
    }
    d->fsys->UserContext = d;

    // SHACK_WINFSP_DEBUG=<hex mask> logs requests/responses to stderr.
    // Set before the dispatcher starts so early IRPs are captured too.
    char* dbg = nullptr;
    std::size_t dbgLen = 0;
    if (_dupenv_s(&dbg, &dbgLen, "SHACK_WINFSP_DEBUG") == 0 && dbg) {
        const UINT32 mask =
            static_cast<UINT32>(std::strtoul(dbg, nullptr, 16));
        if (mask != 0) {
            HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
            if (err && err != INVALID_HANDLE_VALUE) {
                FspDebugLogSetHandle(err);
            }
        }
        FspFileSystemSetDebugLog(d->fsys, mask);
        std::free(dbg);
    }

    // Drive mount points are "X:" without a trailing backslash (a
    // trailing slash makes WinFsp treat it as a directory mount point).
    wchar_t mountPoint[3] = {driveLetter, L':', L'\0'};
    st = FspFileSystemSetMountPoint(d->fsys, mountPoint);
    if (!NT_SUCCESS(st)) {
        FspFileSystemDelete(d->fsys);
        sodium_memzero(d->masterKey, sizeof d->masterKey);
        LocalFree(d->sd);
        error = "cannot mount drive " +
                std::string(1, static_cast<char>(driveLetter)) +
                ": (NTSTATUS " + std::to_string(static_cast<long>(st)) +
                "); letter may be in use";
        return nullptr;
    }
    st = FspFileSystemStartDispatcher(d->fsys, 0);
    if (!NT_SUCCESS(st)) {
        FspFileSystemDelete(d->fsys);
        sodium_memzero(d->masterKey, sizeof d->masterKey);
        LocalFree(d->sd);
        error = "FspFileSystemStartDispatcher failed (NTSTATUS " +
                std::to_string(static_cast<long>(st)) + ")";
        return nullptr;
    }
    return h.release();
}

void Stop(Handle* h) {
    if (!h) return;
    Drive* d = &h->drive;
    if (d->fsys) {
        FspFileSystemStopDispatcher(d->fsys);
        FspFileSystemDelete(d->fsys);
    }
    NativeRemoveTree(d->editDir);
    sodium_memzero(d->masterKey, sizeof d->masterKey);
    if (d->sd) LocalFree(d->sd);
    delete h;
}

}  // namespace shack::drive
