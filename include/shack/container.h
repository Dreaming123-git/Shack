// Container format: streaming import (encrypt) and block-level read
// (decrypt) for one file container (meta + data). Pure logic, no CLI or
// process concerns; the master key is supplied by the caller.
#ifndef SHACK_CONTAINER_H
#define SHACK_CONTAINER_H

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "shack/format.h"

namespace shack::container {

// Encrypt srcFile into a container folder named exactly like the source
// file (full name with extension), placed under destDir. The per-file key
// is random and stored wrapped under masterKey. Fails if the container
// already exists (no overwrite). Atomic: staged in a temp folder, renamed
// into place only after both meta and data are complete.
bool ImportFile(const std::filesystem::path& srcFile,
                const std::filesystem::path& destDir,
                const std::uint8_t masterKey[kKeyBytes], std::string& error);

// Adopt a plaintext file that already sits at its destination (the mount
// adopt gate): encrypt to a staging container, delete the plaintext only
// after the container is complete, then rename the container into place.
// On failure the plaintext is left untouched.
bool AdoptFile(const std::filesystem::path& srcFile,
               const std::uint8_t masterKey[kKeyBytes], std::string& error);

// True if dir is a container (holds a meta file with kMetaMagic).
bool IsContainer(const std::filesystem::path& dir);

// Read the plaintext size from the meta header without any key (the size
// field is plaintext by design, so a locked vault can be browsed).
bool PeekPlainSize(const std::filesystem::path& containerDir,
                   std::uint64_t& sizeOut);

struct Info {
    std::uint64_t plainSize = 0;
    std::uint64_t blockCount = 0;
};

// Read and validate the meta header, unwrapping the per-file key.
bool ReadMeta(const std::filesystem::path& containerDir,
              const std::uint8_t masterKey[kKeyBytes], Info& info,
              std::uint8_t fileKeyOut[kKeyBytes], std::string& error);

// Decrypt block blockIndex into out (resize to plaintext length).
// Authentication failure is an error; no partial plaintext is returned.
bool ReadBlock(const std::filesystem::path& containerDir,
               const std::uint8_t fileKey[kKeyBytes],
               std::uint64_t blockIndex, std::vector<std::uint8_t>& out,
               std::string& error);

}  // namespace shack::container

#endif  // SHACK_CONTAINER_H
