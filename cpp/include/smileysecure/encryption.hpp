// SmileySecure — a portable C++ library for the Smiley Secure Protocol (SSP/eSSP).
// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "smileysecure/aes.hpp"
#include "smileysecure/bytes.hpp"
#include "smileysecure/error.hpp"
#include "smileysecure/key_exchange.hpp"
#include "smileysecure/random.hpp"

namespace smileysecure {

/// How the four counter bytes inside an encrypted block are ordered.
///
/// The implementation guide says the counter is four bytes but its worked example does not make
/// the order unambiguous, and nothing here has been checked against a device.  The default is
/// little endian, like every other multi-byte value in the protocol; if a device stops answering encrypted commands from the second one after a successful key
/// exchange (the first carries a count of zero, which reads the same either way), try the other.
enum class CountByteOrder : uint8_t { LittleEndian = 0, BigEndian = 1 };

/// The 128-bit key two ends of an encrypted link share: a fixed half the manufacturer and
/// integrator agree, then a half that is new every session.
struct EncryptionKey {
    /// What a device leaves the factory with: the number 0x0123456701234567, which as key bytes,
    /// least significant first, is 67 45 23 01 67 45 23 01.  The manual prints the digits
    /// "0123456701234567", and whether that is a number or a byte string is not settled; this
    /// follows the Rust `ssp` crate and, from memory, ITL's own SDK.  See docs/protocol-support.md.
    static constexpr uint64_t kDefaultFixedHalf = 0x0123456701234567ULL;

    uint64_t fixed_half = kDefaultFixedHalf;
    uint64_t negotiated_half = 0;

    /// The sixteen bytes AES is keyed with.
    Aes128::Key to_array() const noexcept;

    bool operator==(const EncryptionKey& other) const noexcept {
        return fixed_half == other.fixed_half && negotiated_half == other.negotiated_half;
    }
    bool operator!=(const EncryptionKey& other) const noexcept { return !(*this == other); }
};

/// Settings for negotiating keys with a device.
struct EncryptionOptions {
    /// The fixed half of the key, which the device must already hold.  The factory value works
    /// until it has been changed with `Device::set_fixed_key()`.
    uint64_t fixed_key = EncryptionKey::kDefaultFixedHalf;

    CountByteOrder count_byte_order = CountByteOrder::LittleEndian;

    /// How wide the exchange primes are, 16 to 62.  The default is 32: a device raising a number to
    /// a power modulo a prime in plain 64-bit arithmetic overflows once the prime exceeds 32
    /// bits, ITL's own examples use 32-bit primes, and the same width is faster on a small
    /// microcontroller.  Wider is opt-in, for a device known to cope.
    unsigned prime_bits = 32;

    /// Use these exchange numbers instead of generating a pair.
    std::optional<KeyExchangeParameters> parameters;

    /// The random source for the exchange and the block padding; null means
    /// `RandomSource::system()`.  Not owned, and it must outlive anything it was given to.
    RandomSource* random = nullptr;
};

/// The encrypted block that travels in an ordinary packet's data field: STEX, then AES-128 over
/// eLENGTH, a four-byte counter, the data, random padding up to a 16-byte boundary, and a CRC.
namespace envelope {

constexpr uint8_t kStex = 0x7E;
constexpr size_t kBlockSize = 16;

/// The most command bytes one encrypted packet carries.
constexpr size_t kMaxDataLength = 233;

/// Encrypts `data` into a packet data field, STEX first.
/// @return Encryption if `data` is longer than `kMaxDataLength`.
Result<std::vector<uint8_t>> wrap(ByteView data, const Aes128& cipher, uint32_t count, CountByteOrder order,
                                  RandomSource& random);

struct Unwrapped {
    uint32_t count = 0;
    std::vector<uint8_t> data;
};

/// Decrypts a packet data field that starts with STEX.
/// @return Encryption if it is not a whole number of blocks, its CRC fails (it was encrypted
///         with a different key), or its length byte does not fit.
Result<Unwrapped> unwrap(ByteView packet_data, const Aes128& cipher, CountByteOrder order);

}  // namespace envelope

/// One end of an encrypted conversation: the key, and the packet counter that goes with it.
class EncryptionSession {
public:
    /// @param random Not owned; null means `RandomSource::system()`.
    EncryptionSession(const EncryptionKey& key, CountByteOrder order = CountByteOrder::LittleEndian,
                      RandomSource* random = nullptr);

    ~EncryptionSession();
    EncryptionSession(const EncryptionSession&) = delete;
    EncryptionSession& operator=(const EncryptionSession&) = delete;

    const EncryptionKey& key() const noexcept { return key_; }

    /// The count the next packet will carry: zero after negotiation, then one more for each packet
    /// sent or received.
    uint32_t count() const noexcept { return count_; }

    /// Encrypts a command, advancing the counter.  Call `decrypt()` for its reply before the next
    /// command so the counter keeps in step.  A command that is too long is refused without
    /// touching it.
    Result<std::vector<uint8_t>> encrypt(ByteView data);

    /// Decrypts a reply, checking its counter against the command it answers.
    ///
    /// The implementation guide can be read two ways: a reply counts itself one past its
    /// command's count, or repeats it.  Both are accepted, since a device only does one, and the
    /// session follows whichever it sees.  Either way the next command carries one more than the
    /// reply.  A counter anywhere else means the two ends have lost
    /// their place, and the keys need negotiating again.
    Result<std::vector<uint8_t>> decrypt(ByteView packet_data);

    /// Whether a packet's data field is an encrypted block rather than a plain reply.
    static bool is_encrypted(ByteView packet_data) noexcept {
        return !packet_data.empty() && packet_data[0] == envelope::kStex;
    }

private:
    EncryptionKey key_;
    Aes128 cipher_;
    CountByteOrder order_;
    RandomSource* random_;
    uint32_t count_ = 0;
};

}  // namespace smileysecure
