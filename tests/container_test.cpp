// Container round-trip test: import -> read back every block -> tamper
// detection -> collision refusal -> empty file. Selected by argv[1] ==
// "container" so it shares the shack_tests binary with the key test.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <sodium.h>

#include "shack/container.h"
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

    const fs::path root = fs::temp_directory_path() / "shack_container_test";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    const fs::path vault = root / "vault";
    const fs::path srcDir = root / "src";
    fs::create_directories(srcDir, ec);

    std::uint8_t master[shack::kKeyBytes];
    randombytes_buf(master, sizeof master);

    // A multi-block file (2.5 MiB) plus an empty file.
    const fs::path big = srcDir / "movie.mp4";
    const std::size_t bigSize = 2 * shack::kBlockSize + shack::kBlockSize / 2;
    std::vector<std::uint8_t> bigPlain(bigSize);
    for (std::size_t i = 0; i < bigSize; ++i) {
        bigPlain[i] = static_cast<std::uint8_t>((i * 31 + 7) & 0xff);
    }
    {
        std::ofstream f(big, std::ios::binary);
        f.write(reinterpret_cast<const char*>(bigPlain.data()), bigSize);
    }
    const fs::path empty = srcDir / "note.txt";
    { std::ofstream f(empty, std::ios::binary); }

    std::string err;
    check(shack::container::ImportFile(big, vault, master, err),
          "import multi-block file");
    check(shack::container::ImportFile(empty, vault, master, err),
          "import empty file");

    const fs::path bigContainer = vault / "movie.mp4";
    const fs::path emptyContainer = vault / "note.txt";
    check(shack::container::IsContainer(bigContainer), "big is a container");
    check(shack::container::IsContainer(emptyContainer),
          "empty is a container");
    check(fs::exists(bigContainer / "meta") &&
              fs::file_size(bigContainer / "meta") == shack::kMetaHeaderBytes,
          "meta header is 98 bytes");
    check(!fs::exists(vault / "movie.mp4.shack-tmp"), "no temp dir left");

    // Read back every block of the big file and compare.
    shack::container::Info info;
    std::uint8_t fileKey[shack::kKeyBytes];
    err.clear();
    check(shack::container::ReadMeta(bigContainer, master, info, fileKey, err),
          "read meta + unwrap file key");
    check(info.plainSize == bigSize, "plain size matches");
    check(info.blockCount == 3, "block count is 3");
    bool allMatch = true;
    for (std::uint64_t b = 0; b < info.blockCount; ++b) {
        std::vector<std::uint8_t> out;
        if (!shack::container::ReadBlock(bigContainer, fileKey, b, out, err)) {
            allMatch = false;
            break;
        }
        const std::size_t off = static_cast<std::size_t>(b * shack::kBlockSize);
        const std::size_t want =
            std::min<std::size_t>(shack::kBlockSize, bigSize - off);
        if (out.size() != want ||
            std::memcmp(out.data(), bigPlain.data() + off, want) != 0) {
            allMatch = false;
            break;
        }
    }
    check(allMatch, "all blocks decrypt to original plaintext");

    // Empty file: one block of zero length.
    shack::container::Info eInfo;
    std::uint8_t eKey[shack::kKeyBytes];
    check(shack::container::ReadMeta(emptyContainer, master, eInfo, eKey, err),
          "empty meta readable");
    check(eInfo.plainSize == 0 && eInfo.blockCount == 1,
          "empty file: size 0, block count 1");
    std::vector<std::uint8_t> eOut;
    check(shack::container::ReadBlock(emptyContainer, eKey, 0, eOut, err) &&
              eOut.empty(),
          "empty block decrypts to nothing");

    // Wrong master key must not unwrap the file key.
    std::uint8_t wrongMaster[shack::kKeyBytes];
    randombytes_buf(wrongMaster, sizeof wrongMaster);
    std::uint8_t scratch[shack::kKeyBytes];
    err.clear();
    check(!shack::container::ReadMeta(bigContainer, wrongMaster, info, scratch,
                                      err),
          "wrong master key refused");

    // Tamper one ciphertext byte: block auth must fail, no plaintext.
    {
        const fs::path data = bigContainer / "data";
        std::fstream f(data, std::ios::binary | std::ios::in | std::ios::out);
        f.seekp(100);
        char c = 0;
        f.read(&c, 1);
        c ^= 0x01;
        f.seekp(100);
        f.write(&c, 1);
    }
    std::vector<std::uint8_t> tampered;
    err.clear();
    check(!shack::container::ReadBlock(bigContainer, fileKey, 0, tampered, err),
          "tampered block refused");
    check(tampered.empty(), "no plaintext leaked on auth failure");

    // Collision: re-importing the same name must fail, not overwrite.
    err.clear();
    check(!shack::container::ImportFile(big, vault, master, err),
          "name collision refused");

    // WriteFile: create, then replace an existing container through staging.
    const fs::path writeSrc = root / "write-src.txt";
    const fs::path writeTarget = vault / "written.txt";
    {
        std::ofstream f(writeSrc, std::ios::binary | std::ios::trunc);
        f << "version one";
    }
    err.clear();
    check(shack::container::WriteFile(writeSrc, writeTarget, master, err),
          "WriteFile creates a container");
    {
        std::ofstream f(writeSrc, std::ios::binary | std::ios::trunc);
        f << "version two is longer";
    }
    err.clear();
    check(shack::container::WriteFile(writeSrc, writeTarget, master, err),
          "WriteFile replaces an existing container");
    shack::container::Info wInfo;
    std::uint8_t wKey[shack::kKeyBytes];
    check(shack::container::ReadMeta(writeTarget, master, wInfo, wKey, err),
          "replacement container meta readable");
    std::vector<std::uint8_t> wOut;
    const std::string wantWritten = "version two is longer";
    check(wInfo.plainSize == wantWritten.size() &&
              shack::container::ReadBlock(writeTarget, wKey, 0, wOut, err) &&
              wOut.size() == wantWritten.size() &&
              std::memcmp(wOut.data(), wantWritten.data(), wOut.size()) == 0,
          "replacement container decrypts to new content");
    check(!fs::exists(vault / "written.txt.shack-tmp") &&
              !fs::exists(vault / "written.txt.shack-bak.shack-tmp"),
          "WriteFile cleans staging and backup");

    // A failed replacement must leave the previous container intact.
    err.clear();
    check(!shack::container::WriteFile(root / "missing.bin", bigContainer,
                                       master, err),
          "WriteFile rejects a missing source");
    std::uint64_t preserved = 0;
    check(shack::container::PeekPlainSize(bigContainer, preserved) &&
              preserved == bigSize,
          "failed replacement preserves the old container");

    fs::remove_all(root, ec);
    std::printf(failures ? "%d FAILURE(S)\n" : "all checks passed\n", failures);
    return failures ? 1 : 0;
}
