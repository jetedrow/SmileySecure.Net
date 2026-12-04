// SmileySecure — a portable C++ library for the Smiley Secure Protocol (SSP/eSSP).
// SPDX-License-Identifier: LGPL-3.0-or-later
#include "smileysecure/aes.hpp"

namespace smileysecure {
namespace {

constexpr uint8_t xtime(uint8_t value) noexcept {
    return static_cast<uint8_t>((value << 1) ^ ((value & 0x80) != 0 ? 0x1B : 0x00));
}

// Multiplication in GF(2^8) with the AES polynomial.
constexpr uint8_t multiply(uint8_t a, uint8_t b) noexcept {
    uint8_t product = 0;
    for (int bit = 0; bit < 8; ++bit) {
        if ((b & 1) != 0) product = static_cast<uint8_t>(product ^ a);
        a = xtime(a);
        b = static_cast<uint8_t>(b >> 1);
    }
    return product;
}

constexpr uint8_t rotate_left(uint8_t value, int count) noexcept {
    return static_cast<uint8_t>((value << count) | (value >> (8 - count)));
}

// The S-box is derived rather than typed in: the multiplicative inverse in GF(2^8) followed by
// the affine transform FIPS 197 defines.  The FIPS-197 test vectors in the test suite prove it.
constexpr std::array<uint8_t, 256> make_sbox() noexcept {
    std::array<uint8_t, 256> sbox{};
    for (unsigned i = 0; i < 256; ++i) {
        // x^254 is x^-1 in GF(2^8), and zero maps to zero.  Square-and-multiply keeps this well
        // inside a compiler's constant-evaluation budget.
        uint8_t inverse = 1;
        uint8_t base = static_cast<uint8_t>(i);
        for (int bit = 1; bit < 8; ++bit) {  // 254 = 0b11111110
            base = multiply(base, base);
            inverse = multiply(inverse, base);
        }
        if (i == 0) inverse = 0;
        sbox[i] = static_cast<uint8_t>(inverse ^ rotate_left(inverse, 1) ^ rotate_left(inverse, 2) ^
                                       rotate_left(inverse, 3) ^ rotate_left(inverse, 4) ^ 0x63);
    }
    return sbox;
}

constexpr std::array<uint8_t, 256> make_inverse_sbox(const std::array<uint8_t, 256>& sbox) noexcept {
    std::array<uint8_t, 256> inverse{};
    for (unsigned i = 0; i < 256; ++i) inverse[sbox[i]] = static_cast<uint8_t>(i);
    return inverse;
}

// Built at compile time, so both tables live in flash on a microcontroller.
constexpr std::array<uint8_t, 256> kSbox = make_sbox();
constexpr std::array<uint8_t, 256> kInverseSbox = make_inverse_sbox(kSbox);

using State = Aes128::Block;

void add_round_key(State& state, const uint8_t* round_key) noexcept {
    for (size_t i = 0; i < 16; ++i) state[i] = static_cast<uint8_t>(state[i] ^ round_key[i]);
}

// The state is column-major, which is also the byte order of the block, so byte (row r, column c)
// is at index 4 * c + r.
void sub_bytes(State& state) noexcept {
    for (auto& byte : state) byte = kSbox[byte];
}

void inverse_sub_bytes(State& state) noexcept {
    for (auto& byte : state) byte = kInverseSbox[byte];
}

void shift_rows(State& state) noexcept {
    State out{};
    for (size_t column = 0; column < 4; ++column) {
        for (size_t row = 0; row < 4; ++row) out[4 * column + row] = state[4 * ((column + row) % 4) + row];
    }
    state = out;
}

void inverse_shift_rows(State& state) noexcept {
    State out{};
    for (size_t column = 0; column < 4; ++column) {
        for (size_t row = 0; row < 4; ++row) out[4 * ((column + row) % 4) + row] = state[4 * column + row];
    }
    state = out;
}

void mix_columns(State& state) noexcept {
    for (size_t column = 0; column < 4; ++column) {
        uint8_t* c = &state[4 * column];
        const uint8_t a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
        c[0] = static_cast<uint8_t>(xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3);
        c[1] = static_cast<uint8_t>(a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3);
        c[2] = static_cast<uint8_t>(a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3));
        c[3] = static_cast<uint8_t>((xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3));
    }
}

void inverse_mix_columns(State& state) noexcept {
    for (size_t column = 0; column < 4; ++column) {
        uint8_t* c = &state[4 * column];
        const uint8_t a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
        c[0] = static_cast<uint8_t>(multiply(a0, 14) ^ multiply(a1, 11) ^ multiply(a2, 13) ^ multiply(a3, 9));
        c[1] = static_cast<uint8_t>(multiply(a0, 9) ^ multiply(a1, 14) ^ multiply(a2, 11) ^ multiply(a3, 13));
        c[2] = static_cast<uint8_t>(multiply(a0, 13) ^ multiply(a1, 9) ^ multiply(a2, 14) ^ multiply(a3, 11));
        c[3] = static_cast<uint8_t>(multiply(a0, 11) ^ multiply(a1, 13) ^ multiply(a2, 9) ^ multiply(a3, 14));
    }
}

}  // namespace

Aes128::Aes128(const Key& key) noexcept {
    for (size_t i = 0; i < 16; ++i) round_keys_[i] = key[i];

    uint8_t round_constant = 1;
    for (size_t word = 4; word < 44; ++word) {
        uint8_t temp[4];
        for (size_t i = 0; i < 4; ++i) temp[i] = round_keys_[4 * (word - 1) + i];

        if (word % 4 == 0) {
            const uint8_t first = temp[0];
            temp[0] = static_cast<uint8_t>(kSbox[temp[1]] ^ round_constant);
            temp[1] = kSbox[temp[2]];
            temp[2] = kSbox[temp[3]];
            temp[3] = kSbox[first];
            round_constant = xtime(round_constant);
        }

        for (size_t i = 0; i < 4; ++i) {
            round_keys_[4 * word + i] = static_cast<uint8_t>(round_keys_[4 * (word - 4) + i] ^ temp[i]);
        }
    }
}

Aes128::~Aes128() {
    // Through a volatile pointer, so the compiler cannot decide the stores are dead.
    volatile uint8_t* bytes = round_keys_.data();
    for (size_t i = 0; i < round_keys_.size(); ++i) bytes[i] = 0;
}

Aes128::Block Aes128::encrypt_block(const Block& plain) const noexcept {
    State state = plain;
    add_round_key(state, &round_keys_[0]);

    for (size_t round = 1; round < 10; ++round) {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, &round_keys_[16 * round]);
    }

    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, &round_keys_[160]);
    return state;
}

Aes128::Block Aes128::decrypt_block(const Block& cipher) const noexcept {
    State state = cipher;
    add_round_key(state, &round_keys_[160]);

    for (size_t round = 9; round >= 1; --round) {
        inverse_shift_rows(state);
        inverse_sub_bytes(state);
        add_round_key(state, &round_keys_[16 * round]);
        inverse_mix_columns(state);
    }

    inverse_shift_rows(state);
    inverse_sub_bytes(state);
    add_round_key(state, &round_keys_[0]);
    return state;
}

}  // namespace smileysecure
