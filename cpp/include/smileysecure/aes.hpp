// SmileySecure — a portable C++ library for the Smiley Secure Protocol (SSP/eSSP).
// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace smileysecure {

/// AES with a 128-bit key, one block at a time.
///
/// eSSP encrypts with AES-128 in ECB mode, which is just this applied to each 16-byte block in
/// turn, so a block cipher is all the library needs.  It is here rather than borrowed from a
/// platform crypto library so that the same code runs on a desktop, an ESP32 and anywhere else,
/// without a dependency to carry.
///
/// This is a plain implementation written for size and clarity: it indexes its S-box by secret
/// data, so it is not hardened against cache-timing attacks.  That is acceptable for eSSP, whose 64-bit key exchange is the weak link by design
/// and whose peer is a banknote validator on the same board, but it is worth knowing.
class Aes128 {
public:
    static constexpr size_t kBlockSize = 16;
    static constexpr size_t kKeySize = 16;

    using Block = std::array<uint8_t, kBlockSize>;
    using Key = std::array<uint8_t, kKeySize>;

    explicit Aes128(const Key& key) noexcept;
    Aes128(const Aes128&) = default;
    Aes128& operator=(const Aes128&) = default;

    /// Overwrites the expanded key, so it does not linger in freed memory.
    ~Aes128();

    Block encrypt_block(const Block& plain) const noexcept;
    Block decrypt_block(const Block& cipher) const noexcept;

private:
    // Eleven round keys of sixteen bytes.
    std::array<uint8_t, 176> round_keys_{};
};

}  // namespace smileysecure
