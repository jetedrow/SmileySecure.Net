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
/// little endian, like every other multi-byte value in the protocol; if a device rejects every
/// encrypted command straight after a successful key exchange, try the other.
enum class CountByteOrder : uint8_t { LittleEndian = 0, BigEndian = 1 };

/// The 128-bit key two ends of an encrypted link share: a fixed half the manufacturer and
/// integrator agree, then a half that is new every session.
struct EncryptionKey {
    /// What a device leaves the factory with.  Byte order matters: the sixteen key bytes are the
    /// fixed half least-significant byte first, then the negotiated half the same way, so this
    /// constant is the bytes 01 23 45 67 01 23 45 67.  (An independent Rust implementation lays
    /// it out as 67 45 23 01 ...; see docs/protocol-support.md.)
    static constexpr uint64_t kDefaultFixedHalf = 0x6745230167452301ULL;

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

    /// How wide the exchange primes are, 16 to 62.  Smaller exchanges faster, which matters on a
    /// small microcontroller; 62 is as wide as a device's 64-bit arithmetic safely takes.
    unsigned prime_bits = 62;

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

    const EncryptionKey& key() const noexcept { return key_; }

    /// The count of the last packet sent or accepted.
    uint32_t count() const noexcept { return count_; }

    /// Encrypts a command, advancing the counter.  A command that is too long is refused without
    /// touching it.
    Result<std::vector<uint8_t>> encrypt(ByteView data);

    /// Decrypts a reply, checking its counter against the command it answers.
    ///
    /// The implementation guide can be read two ways: a reply repeats its command's count, or
    /// counts itself one further.  Both are accepted, since a device only does one, and the
    /// session follows whichever it sees.  A counter anywhere else means the two ends have lost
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
