// SmileySecure — a portable C++ library for the Smiley Secure Protocol (SSP/eSSP).
// SPDX-License-Identifier: LGPL-3.0-or-later
#include "smileysecure/encryption.hpp"

#include "smileysecure/crc.hpp"

namespace smileysecure {

Aes128::Key EncryptionKey::to_array() const noexcept {
    Aes128::Key key{};
    for (size_t i = 0; i < 8; ++i) {
        key[i] = static_cast<uint8_t>(fixed_half >> (i * 8));
        key[8 + i] = static_cast<uint8_t>(negotiated_half >> (i * 8));
    }
    return key;
}

namespace envelope {
namespace {

// eLENGTH, four count bytes, and the two CRC bytes surround the data in every block.
constexpr size_t kOverhead = 1 + 4 + 2;

void write_count(uint8_t* block, uint32_t count, CountByteOrder order) noexcept {
    for (size_t i = 0; i < 4; ++i) {
        const size_t shift = order == CountByteOrder::LittleEndian ? i * 8 : (3 - i) * 8;
        block[1 + i] = static_cast<uint8_t>(count >> shift);
    }
}

uint32_t read_count(const uint8_t* block, CountByteOrder order) noexcept {
    uint32_t count = 0;
    for (size_t i = 0; i < 4; ++i) {
        const size_t shift = order == CountByteOrder::LittleEndian ? i * 8 : (3 - i) * 8;
        count |= static_cast<uint32_t>(block[1 + i]) << shift;
    }
    return count;
}

}  // namespace

Result<std::vector<uint8_t>> wrap(ByteView data, const Aes128& cipher, uint32_t count, CountByteOrder order,
                                  RandomSource& random) {
    if (data.size() > kMaxDataLength) {
        return Status::failure(Error::Encryption, "an encrypted packet carries at most 233 bytes of command");
    }

    const size_t unpadded = kOverhead + data.size();
    const size_t padding = (kBlockSize - (unpadded % kBlockSize)) % kBlockSize;

    std::vector<uint8_t> block(unpadded + padding);
    block[0] = static_cast<uint8_t>(data.size());
    write_count(block.data(), count, order);
    for (size_t i = 0; i < data.size(); ++i) block[5 + i] = data[i];

    // Random rather than zero.  A poll is one byte and goes out several times a second; constant
    // padding would make every one encrypt to the same ciphertext, which tells an observer
    // exactly where the polls are.
    if (padding > 0) random.fill(block.data() + 5 + data.size(), padding);

    const uint16_t crc = crc16(ByteView(block.data(), block.size() - 2));
    block[block.size() - 2] = crc_low(crc);
    block[block.size() - 1] = crc_high(crc);

    std::vector<uint8_t> packet;
    packet.reserve(1 + block.size());
    packet.push_back(kStex);

    for (size_t offset = 0; offset < block.size(); offset += kBlockSize) {
        Aes128::Block plain;
        for (size_t i = 0; i < kBlockSize; ++i) plain[i] = block[offset + i];
        const Aes128::Block encrypted = cipher.encrypt_block(plain);
        packet.insert(packet.end(), encrypted.begin(), encrypted.end());
    }

    return packet;
}

Result<Unwrapped> unwrap(ByteView packet_data, const Aes128& cipher, CountByteOrder order) {
    if (packet_data.empty() || packet_data[0] != kStex) {
        return Status::failure(Error::Encryption, "the packet does not start with STEX, so it is not an encrypted block");
    }

    const ByteView body = packet_data.subview(1);
    if (body.empty() || body.size() % kBlockSize != 0) {
        return Status::failure(Error::Encryption, "an encrypted block is a whole number of 16-byte units");
    }

    std::vector<uint8_t> block(body.size());
    for (size_t offset = 0; offset < body.size(); offset += kBlockSize) {
        Aes128::Block encrypted;
        for (size_t i = 0; i < kBlockSize; ++i) encrypted[i] = body[offset + i];
        const Aes128::Block plain = cipher.decrypt_block(encrypted);
        for (size_t i = 0; i < kBlockSize; ++i) block[offset + i] = plain[i];
    }

    // The manual describes this check as running the CRC over the whole decrypted block, CRC
    // bytes included, and expecting zero.  That only holds when the remainder is appended high
    // byte first, and eSSP sends eCRCL before eCRCH like the rest of the protocol, so
    // recalculating and comparing is the same test done the way the bytes actually arrive.
    const uint16_t crc = crc16(ByteView(block.data(), block.size() - 2));
    if (block[block.size() - 2] != crc_low(crc) || block[block.size() - 1] != crc_high(crc)) {
        // A device treats a block it cannot decrypt as tampering and goes out of service until it
        // is power cycled, so this is not worth retrying.
        return Status::failure(Error::Encryption, "the decrypted block failed its CRC: a different key was used");
    }

    const size_t length = block[0];
    if (kOverhead + length > block.size()) {
        return Status::failure(Error::Encryption, "the decrypted block claims more data than it holds");
    }

    Unwrapped result;
    result.count = read_count(block.data(), order);
    result.data.assign(block.begin() + 5, block.begin() + 5 + static_cast<std::ptrdiff_t>(length));
    return result;
}

}  // namespace envelope

EncryptionSession::EncryptionSession(const EncryptionKey& key, CountByteOrder order, RandomSource* random)
    : key_(key),
      cipher_(key.to_array()),
      order_(order),
      random_(random != nullptr ? random : &RandomSource::system()) {}

EncryptionSession::~EncryptionSession() {
    // Through volatile pointers, so the compiler cannot decide the stores are dead.
    volatile uint64_t* fixed = &key_.fixed_half;
    volatile uint64_t* negotiated = &key_.negotiated_half;
    *fixed = 0;
    *negotiated = 0;
}

Result<std::vector<uint8_t>> EncryptionSession::encrypt(ByteView data) {
    if (data.size() > envelope::kMaxDataLength) {
        return Status::failure(Error::Encryption, "an encrypted packet carries at most 233 bytes of command");
    }

    // The count starts at zero when the keys are negotiated and goes up after each packet sent
    // or received, so the first command carries zero.
    const uint32_t count = count_++;
    return envelope::wrap(data, cipher_, count, order_, *random_);
}

Result<std::vector<uint8_t>> EncryptionSession::decrypt(ByteView packet_data) {
    Result<envelope::Unwrapped> unwrapped = envelope::unwrap(packet_data, cipher_, order_);
    if (!unwrapped) return unwrapped.status();

    // After sending, `count_` is one past the command's count.  A reply counting itself carries
    // that; one repeating the command's carries one less.
    if (unwrapped->count != count_ && unwrapped->count != count_ - 1) {
        return Status::failure(Error::Encryption,
                               "the reply's packet counter does not follow the command's; negotiate the keys again");
    }

    count_ = unwrapped->count + 1;
    return std::move(unwrapped->data);
}

}  // namespace smileysecure
