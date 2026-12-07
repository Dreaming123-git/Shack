// ListTree test: no-key browse view of a vault. Containers appear as
// original-named files with plaintext sizes; .shack, *.shack-tmp and stray
// plaintext are hidden; container innards are unreachable; a corrupt meta
// is an error, not a silent drop.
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

namespace fs = std::filesystem;

namespace {

void WriteFile(const fs::path& p, const std::string& bytes) {
    fs::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary);
    f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

const shack::container::ListEntry* Find(
    const std::vector<shack::container::ListEntry>& v, const std::string& rel) {
    for (const auto& e : v) {
        if (e.relPath.string() == rel) return &e;
    }
    return nullptr;
}

}  // namespace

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

    const fs::path root = fs::temp_directory_path() / "shack_list_test";
    std::error_code ec;
    fs::remove_all(root, ec);
    const fs::path vault = root / "vault";
    const fs::path src = root / "src";
    fs::create_directories(src / "photos", ec);

    std::uint8_t master[shack::kKeyBytes];
    randombytes_buf(master, sizeof master);

    const std::size_t bigSize = shack::kBlockSize + 12345;
    WriteFile(src / "movie.mp4", std::string(bigSize, 'x'));
    WriteFile(src / "note.txt", "");
    WriteFile(src / "photos" / "pic.jpg", std::string(777, 'p'));

    std::string err;
    check(shack::container::ImportFile(src / "movie.mp4", vault, master, err),
          "import movie");
    check(shack::container::ImportFile(src / "note.txt", vault, master, err),
          "import empty note");
    check(shack::container::ImportFile(src / "photos" / "pic.jpg",
                                       vault / "photos", master, err),
          "import nested pic");

    // Vault identity dir and staging leftovers must stay hidden.
    fs::create_directories(vault / ".shack", ec);
    WriteFile(vault / ".shack" / "vault", std::string(98, '\0'));
    fs::create_directories(vault / "leftover.shack-tmp", ec);
    WriteFile(vault / "leftover.shack-tmp" / "meta", "junk");
    // A real directory named "meta" must remain visible (container boundary,
    // not the name, is what hides container innards).
    fs::create_directories(vault / "meta", ec);
    // Stray plaintext: not part of the decrypted view.
    WriteFile(vault / "stray.txt", "loose");

    std::vector<shack::container::ListEntry> entries;
    check(shack::container::ListTree(vault, entries, err), "list succeeds");

    const auto* movie = Find(entries, "movie.mp4");
    const auto* note = Find(entries, "note.txt");
    const auto* photos = Find(entries, "photos");
    const auto* pic = Find(entries, "photos\\pic.jpg");
    const auto* metaDir = Find(entries, "meta");
    check(movie && !movie->isDir && movie->plainSize == bigSize,
          "movie shown as file with plaintext size");
    check(note && !note->isDir && note->plainSize == 0,
          "empty file shown with size 0");
    check(photos && photos->isDir, "photos shown as directory");
    check(pic && !pic->isDir && pic->plainSize == 777,
          "nested pic shown with size");
    check(metaDir && metaDir->isDir, "real 'meta' dir stays visible");
    check(!Find(entries, ".shack"), ".shack hidden");
    check(!Find(entries, "leftover.shack-tmp"), "staging dir hidden");
    check(!Find(entries, "stray.txt"), "stray plaintext hidden");
    check(!Find(entries, "movie.mp4\\meta"), "container innards unreachable");
    check(!Find(entries, "movie.mp4\\data"), "container data unreachable");

    // Depth-first order: photos before its child; case-insensitive sort.
    std::size_t iPhotos = entries.size(), iPic = entries.size();
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (entries[i].relPath.string() == "photos") iPhotos = i;
        if (entries[i].relPath.string() == "photos\\pic.jpg") iPic = i;
    }
    check(iPhotos < iPic, "parent listed before child (depth-first)");

    // Non-directory input is an error.
    std::vector<shack::container::ListEntry> scratch;
    check(!shack::container::ListTree(vault / "stray.txt", scratch, err),
          "file path refused");
    check(!shack::container::ListTree(root / "missing", scratch, err),
          "missing dir refused");

    // Truncate a container meta header (magic intact, body gone): IsContainer
    // still says container, PeekPlainSize fails, list must error not drop it.
    {
        std::ofstream f(vault / "note.txt" / "meta",
                        std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(shack::kMetaMagic), 8);
    }
    check(fs::file_size(vault / "note.txt" / "meta", ec) == 8,
          "meta truncated to magic only");
    check(!shack::container::ListTree(vault, scratch, err),
          "truncated container meta is an error");

    fs::remove_all(root, ec);
    std::printf(failures ? "%d FAILURE(S)\n" : "all checks passed\n", failures);
    return failures ? 1 : 0;
}
