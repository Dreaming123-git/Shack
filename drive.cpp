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
    std::uint64_t plainSize = 0;
    UINT64 lastWrite = 0;  // FILETIME of the backing path
    std::uint8_t fileKey[kKeyBytes]{};
    std::mutex ioMutex;
    bool cacheValid = false;
    std::uint64_t cacheIndex = 0;
    std::vector<std::uint8_t> cache;
};

struct Drive {
    FSP_FILE_SYSTEM* fsys = nullptr;
    fs::path root;
    std::uint8_t masterKey[kKeyBytes]{};
    PSECURITY_DESCRIPTOR sd = nullptr;  // current user only, self-relative
    std::wstring label;
};

UINT64 FileTimeOf(const fs::path& p) {
    std::error_code ec;
    const auto t = fs::last_write_time(p, ec);
    if (ec) return 0;
    // MSVC's file_clock counts 100ns ticks from 1601-01-01: exactly
    // FILETIME units, so the count converts directly.
    return static_cast<UINT64>(t.time_since_epoch().count());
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

// Map a drive path ("\a\b.txt") to a backing path, honoring container
// boundaries: once a path component resolves to a container folder, any
// deeper component is invalid (containers are files on the drive).
// Returns: 0 = ok, negative NTSTATUS on failure.
NTSTATUS Resolve(Drive* d, PWSTR fileName, fs::path& backingOut,
                 bool& isContainerOut, std::uint64_t& plainSizeOut) {
    isContainerOut = false;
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
    if (container::IsContainer(cur)) {
        isContainerOut = true;
        if (!container::PeekPlainSize(cur, plainSizeOut)) {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    } else if (!fs::exists(cur, ec)) {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    } else if (!isContainerOut && !fs::is_directory(cur, ec)) {
        // Loose plaintext files do not exist in a mounted vault (adopt
        // gate); a stray non-container file is not part of the view.
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    backingOut = cur;
    return STATUS_SUCCESS;
}

void FillInfo(Node* n, FSP_FSCTL_FILE_INFO* info) {
    std::memset(info, 0, sizeof *info);
    if (n->isContainer) {
        info->FileAttributes = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_ARCHIVE;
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
    info->IndexNumber = 0;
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
    const NTSTATUS st = Resolve(d, fileName, backing, isContainer, plainSize);
    if (!NT_SUCCESS(st)) return st;
    if (attrs) {
        *attrs = isContainer
                     ? (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_ARCHIVE)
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
    const NTSTATUS st = Resolve(d, fileName, backing, isContainer, plainSize);
    if (!NT_SUCCESS(st)) return st;
    // Directory opens arrive in several shapes (volume opens have no
    // FILE_DIRECTORY_FILE bit), so only reject the impossible direction:
    // opening a container file as a directory.
    if (isContainer && (createOptions & FILE_DIRECTORY_FILE)) {
        return STATUS_NOT_A_DIRECTORY;
    }
    auto n = std::make_unique<Node>();
    n->backing = backing;
    n->isContainer = isContainer;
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
    FillInfo(n.get(), info);
    *nodeOut = n.release();
    return STATUS_SUCCESS;
}

VOID Close(FSP_FILE_SYSTEM*, PVOID node) {
    auto* n = static_cast<Node*>(node);
    sodium_memzero(n->fileKey, sizeof n->fileKey);
    if (!n->cache.empty()) {
        sodium_memzero(n->cache.data(), n->cache.size());
    }
    delete n;
}

NTSTATUS Read(FSP_FILE_SYSTEM* fsys, PVOID node, PVOID buffer,
              UINT64 offset, ULONG length, ULONG* done) {
    auto* d = static_cast<Drive*>(fsys->UserContext);
    auto* n = static_cast<Node*>(node);
    *done = 0;
    if (!n->isContainer) return STATUS_INVALID_DEVICE_REQUEST;
    if (offset >= n->plainSize) return STATUS_END_OF_FILE;
    length = static_cast<ULONG>(
        std::min<std::uint64_t>(length, n->plainSize - offset));
    auto* out = static_cast<std::uint8_t*>(buffer);
    std::lock_guard<std::mutex> lock(n->ioMutex);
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

// WinFsp's Create wrapper refuses to dispatch anything unless Create and
// Overwrite are non-null, even for pure opens. On a read-only volume they
// simply deny; the ReadOnlyVolume flag stops most writes in the FSD.
NTSTATUS Create(FSP_FILE_SYSTEM*, PWSTR, UINT32, UINT32, UINT32,
                PSECURITY_DESCRIPTOR, UINT64, PVOID*,
                FSP_FSCTL_FILE_INFO*) {
    return STATUS_MEDIA_WRITE_PROTECTED;
}

NTSTATUS Overwrite(FSP_FILE_SYSTEM*, PVOID, UINT32, BOOLEAN, UINT64,
                   FSP_FSCTL_FILE_INFO*) {
    return STATUS_MEDIA_WRITE_PROTECTED;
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
    for (const auto& e : fs::directory_iterator(n->backing, ec)) {
        const std::wstring name = e.path().filename().wstring();
        if (HiddenComponent(name)) continue;
        Entry en;
        en.name = name;
        std::memset(&en.info, 0, sizeof en.info);
        en.info.LastWriteTime = FileTimeOf(e.path());
        en.info.CreationTime = en.info.LastWriteTime;
        en.info.LastAccessTime = en.info.LastWriteTime;
        en.info.ChangeTime = en.info.LastWriteTime;
        std::uint64_t plain = 0;
        if (container::IsContainer(e.path()) &&
            container::PeekPlainSize(e.path(), plain)) {
            en.info.FileAttributes =
                FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_ARCHIVE;
            en.info.FileSize = plain;
            en.info.AllocationSize = (plain + 4095) / 4096 * 4096;
        } else if (e.is_directory(ec)) {
            en.info.FileAttributes = FILE_ATTRIBUTE_DIRECTORY;
        } else {
            continue;  // stray plaintext file: not part of the view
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

    FSP_FSCTL_VOLUME_PARAMS vp{};
    vp.Version = sizeof vp;
    vp.SectorSize = 512;
    vp.SectorsPerAllocationUnit = 1;
    vp.MaxComponentLength = 255 * sizeof(WCHAR);
    vp.VolumeSerialNumber = static_cast<UINT32>(GetTickCount64());
    vp.FileInfoTimeout = 1000;
    vp.CaseSensitiveSearch = 0;
    vp.CasePreservedNames = 1;
    vp.UnicodeOnDisk = 1;
    vp.PersistentAcls = 1;
    vp.ReadOnlyVolume = 1;
    vp.PostCleanupWhenModifiedOnly = 1;
    vp.UmFileContextIsUserContext2 = 1;  // per-open Node pointers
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
        FspFileSystemSetDebugLog(
            d->fsys, static_cast<UINT32>(std::strtoul(dbg, nullptr, 16)));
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
    sodium_memzero(d->masterKey, sizeof d->masterKey);
    if (d->sd) LocalFree(d->sd);
    delete h;
}

}  // namespace shack::drive
