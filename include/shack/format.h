// shack vault on-disk format, v1 draft.
//
// Layout decided in the 2026-12-05 requirements round:
//
//   vault root/
//     .shack/            vault identity dir (the ".git" of shack)
//       vault            master key wrapped by passphrase
//       serve.pid        PID of the serving process while unlocked
//     real dirs...       mirrored 1:1; structure, names, mtimes plaintext
//     movie.mp4/         container folder, named exactly like the plaintext file
//       meta             container header; its magic marks a container
//       data             chunked ciphertext, never a plaintext temp file
//
// File names are NOT encrypted, so a locked vault browses like the decrypted
// view. A directory is a container iff it holds a "meta" file whose header
// matches kMetaMagic; otherwise it is a real directory passed through.
//
// Constants below mirror the crypto choices (delegated): libsodium
// XChaCha20-Poly1305 for content, Argon2id for the passphrase KDF, 32-byte
// random master key wrapped under the derived key.
#ifndef SHACK_FORMAT_H
#define SHACK_FORMAT_H

#include <cstddef>
#include <cstdint>

namespace shack {

inline constexpr std::uint8_t kFormatVersion = 1;

// Magic bytes: 8-byte fixed identifiers at the head of each managed file.
inline constexpr char kVaultMagic[8] = {'S', 'H', 'K', 'V', 'A', 'U', 'L', 'T'};
inline constexpr char kMetaMagic[8]  = {'S', 'H', 'K', 'M', 'E', 'T', 'A', 0x01};

// Crypto primitives (libsodium sizes).
inline constexpr std::size_t kKeyBytes   = 32;  // XChaCha20-Poly1305 key
inline constexpr std::size_t kNonceBytes = 24;  // XChaCha20-Poly1305 nonce
inline constexpr std::size_t kTagBytes   = 16;  // Poly1305 tag
inline constexpr std::size_t kSaltBytes  = 16;  // Argon2id salt

// Chunking: fixed 1 MiB plaintext blocks. Seeking inside a file is
// offset / kBlockSize; the last block may be short. Per-block nonce is the
// block index embedded in the 24-byte XChaCha20 nonce space, so the data
// file stores ciphertext + tag only, no inline nonces.
inline constexpr std::uint64_t kBlockSize = 1024ull * 1024ull;

// .shack/vault header (little-endian fields, fixed order):
//   [0..8)   kVaultMagic
//   [8]      format version
//   [9]      reserved, zero
//   [10..26) Argon2id salt
//   [26..50) wrapped master key nonce
//   [50..98) wrapped master key ciphertext + tag (32-byte key + 16-byte tag)
inline constexpr std::size_t kVaultHeaderBytes = 98;

// Container meta header (little-endian fields, fixed order). The per-file
// key is stored wrapped under the master key (same AEAD construction as
// the vault header), so a locked vault leaks no content keys.
//   [0..8)   kMetaMagic
//   [8]      format version
//   [9..10)  reserved, zero
//   [10..18) plaintext file size in bytes
//   [18..26) block count (ceil(size / kBlockSize), min 1 for empty files)
//   [26..50) per-file key wrapping nonce (24 bytes, random)
//   [50..98) wrapped per-file key: ciphertext + tag (32 + 16 bytes)
//
// Content nonces are deterministic: block i uses the 24-byte little-endian
// encoding of i. The per-file key is random and single-use, so no nonce
// base is needed. data stores ciphertext + tag per block, no inline nonces.
inline constexpr std::size_t kMetaHeaderBytes = 98;

}  // namespace shack

#endif  // SHACK_FORMAT_H
