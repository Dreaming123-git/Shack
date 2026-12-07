#include "shack/container.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>

#include <sodium.h>

namespace shack::container {
namespace {

namespace fs = std::filesystem;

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
    if (!fs::is_directory(dir, ec)) {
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
    const std::uint64_t plainSize = fs::file_size(srcFile, ec);
    if (ec) {
        error = "cannot stat source: " + ec.message();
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
            fs::remove_all(tmpDir, ec);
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
            fs::remove_all(tmpDir, ec);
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
                fs::remove_all(tmpDir, ec);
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
                fs::remove_all(tmpDir, ec);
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
            fs::remove_all(tmpDir, ec);
            error = "cannot write data";
            return false;
        }
    }
    sodium_memzero(fileKey, sizeof fileKey);
    return true;
}

}  // namespace

bool ImportFile(const fs::path& srcFile, const fs::path& destDir,
                const std::uint8_t masterKey[kKeyBytes], std::string& error) {
    std::error_code ec;
    if (!fs::is_regular_file(srcFile, ec)) {
        error = "not a regular file: " + srcFile.string();
        return false;
    }
    const fs::path container = destDir / srcFile.filename();
    if (fs::exists(container, ec)) {
        error = "already exists (use --force in the future): " +
                container.string();
        return false;
    }
    fs::create_directories(destDir, ec);
    if (ec) {
        error = "cannot create destination: " + ec.message();
        return false;
    }
    const fs::path tmpDir = destDir / (srcFile.filename().string() +
                                       ".shack-tmp");
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir, ec);
    if (ec) {
        error = "cannot stage container: " + ec.message();
        return false;
    }
    if (!StageContainer(srcFile, tmpDir, masterKey, error)) {
        std::error_code ec2;
        fs::remove_all(tmpDir, ec2);
        return false;
    }
    // Preserve the source mtime on the container folder (plaintext metadata).
    const auto srcTime = fs::last_write_time(srcFile, ec);
    fs::rename(tmpDir, container, ec);
    if (ec) {
        std::error_code ec2;
        fs::remove_all(tmpDir, ec2);
        error = "cannot commit container: " + ec.message();
        return false;
    }
    if (!ec) {
        fs::last_write_time(container, srcTime, ec);
    }
    return true;
}

bool AdoptFile(const fs::path& srcFile,
               const std::uint8_t masterKey[kKeyBytes], std::string& error) {
    std::error_code ec;
    if (!fs::is_regular_file(srcFile, ec)) {
        error = "not a regular file: " + srcFile.string();
        return false;
    }
    // The container takes the plaintext's exact name and place.
    const fs::path container = srcFile;
    const fs::path tmpDir =
        srcFile.parent_path() / (srcFile.filename().string() + ".shack-tmp");
    fs::remove_all(tmpDir, ec);
    fs::create_directories(tmpDir, ec);
    if (ec) {
        error = "cannot stage container: " + ec.message();
        return false;
    }
    if (!StageContainer(srcFile, tmpDir, masterKey, error)) {
        std::error_code ec2;
        fs::remove_all(tmpDir, ec2);
        return false;
    }
    const auto srcTime = fs::last_write_time(srcFile, ec);
    // Container is complete: only now remove the plaintext, then commit.
    const bool removed = fs::remove(srcFile, ec);
    if (!removed || ec) {
        std::error_code ec2;
        fs::remove_all(tmpDir, ec2);
        error = "cannot remove plaintext after encrypting: " + ec.message();
        return false;
    }
    fs::rename(tmpDir, container, ec);
    if (ec) {
        // Plaintext already gone; keep the staged container recoverable.
        error = "plaintext removed but commit failed; encrypted data kept "
                "at " + tmpDir.string() + ": " + ec.message();
        return false;
    }
    std::error_code ec2;
    fs::last_write_time(container, srcTime, ec2);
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

}  // namespace shack::container
