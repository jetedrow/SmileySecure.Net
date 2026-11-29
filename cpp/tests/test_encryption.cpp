// SPDX-License-Identifier: LGPL-3.0-or-later
#include <algorithm>
#include <map>

#include "smileysecure/crc.hpp"
#include "smileysecure/device.hpp"
#include "smileysecure/encryption.hpp"
#include "smileysecure/key_exchange.hpp"
#include "support.hpp"
#include "test.hpp"

using namespace smileysecure;
using V = std::vector<uint8_t>;

namespace {

constexpr uint8_t kOk = 0xF0;
constexpr uint8_t kFailure = 0xF8;
constexpr uint8_t kKeyNotSet = 0xFA;

uint8_t code(Command command) { return static_cast<uint8_t>(command); }

/// Fills with one value, so a block's padding is known and its ciphertext can be compared with an
/// independent implementation's.
class FixedRandom final : public RandomSource {
public:
    explicit FixedRandom(uint8_t value) : value_(value) {}
    void fill(uint8_t* out, size_t size) override { std::fill(out, out + size, value_); }

private:
    uint8_t value_;
};

Aes128::Key key_of(const std::string& text) {
    const V raw = sstest::bytes(text);
    Aes128::Key key{};
    for (size_t i = 0; i < key.size(); ++i) key[i] = raw[i];
    return key;
}

Aes128::Block block_of(const std::string& text) {
    const V raw = sstest::bytes(text);
    Aes128::Block block{};
    for (size_t i = 0; i < block.size(); ++i) block[i] = raw[i];
    return block;
}

const EncryptionKey kSessionKey{EncryptionKey::kDefaultFixedHalf, 0x0123456789ABCDEFULL};

Aes128 session_cipher() { return Aes128(kSessionKey.to_array()); }

}  // namespace

// ---- AES ------------------------------------------------------------------------------------

TEST(aes_matches_the_fips_197_example_in_appendix_c) {
    const Aes128 aes(key_of("00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F"));
    const auto plain = block_of("00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF");
    const auto cipher = block_of("69 C4 E0 D8 6A 7B 04 30 D8 CD B7 80 70 B4 C5 5A");

    CHECK(aes.encrypt_block(plain) == cipher);
    CHECK(aes.decrypt_block(cipher) == plain);
}

TEST(aes_matches_the_fips_197_example_in_appendix_b) {
    const Aes128 aes(key_of("2B 7E 15 16 28 AE D2 A6 AB F7 15 88 09 CF 4F 3C"));
    const auto plain = block_of("32 43 F6 A8 88 5A 30 8D 31 31 98 A2 E0 37 07 34");
    const auto cipher = block_of("39 25 84 1D 02 DC 09 FB DC 11 85 97 19 6A 0B 32");

    CHECK(aes.encrypt_block(plain) == cipher);
    CHECK(aes.decrypt_block(cipher) == plain);
}

TEST(aes_decrypts_what_it_encrypts_for_every_first_byte) {
    const Aes128 aes(key_of("A0 A1 A2 A3 A4 A5 A6 A7 A8 A9 AA AB AC AD AE AF"));
    for (unsigned first = 0; first < 256; ++first) {
        Aes128::Block plain{};
        plain[0] = static_cast<uint8_t>(first);
        plain[15] = static_cast<uint8_t>(255 - first);
        CHECK(aes.decrypt_block(aes.encrypt_block(plain)) == plain);
    }
}

// ---- the key ---------------------------------------------------------------------------------

TEST(the_key_is_the_fixed_half_then_the_negotiated_half_least_significant_byte_first) {
    const EncryptionKey key{0x0807060504030201ULL, 0x100F0E0D0C0B0A09ULL};
    const auto bytes = key.to_array();
    CHECK(bytes == key_of("01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10"));
}

// Assumed, not verified against a device: see docs/protocol-support.md.
TEST(the_factory_fixed_half_is_the_number_0123456701234567_written_least_significant_first) {
    const auto bytes = EncryptionKey{}.to_array();
    CHECK(bytes == key_of("67 45 23 01 67 45 23 01 00 00 00 00 00 00 00 00"));
}

// ---- the envelope ----------------------------------------------------------------------------

TEST(a_command_survives_the_round_trip) {
    FixedRandom random(0x11);
    const V command{0x0A, 0x01, 0x02, 0x03};

    auto packet = envelope::wrap(command, session_cipher(), 42, CountByteOrder::LittleEndian, random);
    REQUIRE(packet.ok());
    auto opened = envelope::unwrap(*packet, session_cipher(), CountByteOrder::LittleEndian);
    REQUIRE(opened.ok());

    CHECK_EQ(opened->count, 42u);
    CHECK_EQ(opened->data, command);
}

// Expected bytes come from an independent implementation (Python's `cryptography` package, with
// the same CRC), so these guard the layout rather than just the round trip.
TEST(a_wrapped_command_matches_an_independent_implementation) {
    FixedRandom random(0xEE);
    const Aes128 cipher = session_cipher();

    auto little = envelope::wrap(V{0x0A, 1, 2, 3}, cipher, 42, CountByteOrder::LittleEndian, random);
    REQUIRE(little.ok());
    CHECK_EQ(*little, sstest::bytes("7E 60 09 E4 4A BC 47 B0 0F 92 66 4F 0F DA B2 59 1E"));

    auto big = envelope::wrap(V{0x07}, cipher, 1, CountByteOrder::BigEndian, random);
    REQUIRE(big.ok());
    CHECK_EQ(*big, sstest::bytes("7E 7D 5A D6 08 05 FE CA 26 1F 05 72 42 3F A2 5D B2"));

    V twenty;
    for (uint8_t i = 0; i < 20; ++i) twenty.push_back(i);
    auto two_blocks = envelope::wrap(twenty, cipher, 0x01020304, CountByteOrder::LittleEndian, random);
    REQUIRE(two_blocks.ok());
    CHECK_EQ(*two_blocks, sstest::bytes("7E 20 04 BE 22 94 5F C4 2A 9A 95 0A 9D 5A 65 C1 21 "
                                        "5D 19 8B D6 F2 EB 21 DA D1 25 C5 1C 4E 75 A0 20"));
}

// The one encrypted packet the implementation guide prints in full carries a single command byte
// and declares seventeen data bytes: the STEX, then one AES block.
TEST(a_one_byte_poll_fills_exactly_one_block_behind_the_stex) {
    FixedRandom random(0);
    auto packet = envelope::wrap(V{0x07}, session_cipher(), 0xA7, CountByteOrder::LittleEndian, random);
    REQUIRE(packet.ok());
    CHECK_EQ(packet->size(), 0x11u);
    CHECK_EQ((*packet)[0], 0x7E);
}

TEST(every_length_pads_up_to_a_block_boundary_and_back_again) {
    FixedRandom random(0x5A);
    for (size_t length : {size_t{0}, size_t{1}, size_t{8}, size_t{9}, size_t{100}, size_t{233}}) {
        V command(length);
        for (size_t i = 0; i < length; ++i) command[i] = static_cast<uint8_t>(i * 7 + 3);

        auto packet = envelope::wrap(command, session_cipher(), 7, CountByteOrder::LittleEndian, random);
        REQUIRE(packet.ok());
        CHECK_EQ((packet->size() - 1) % 16, 0u);
        CHECK(packet->size() <= 255);

        auto opened = envelope::unwrap(*packet, session_cipher(), CountByteOrder::LittleEndian);
        REQUIRE(opened.ok());
        CHECK_EQ(opened->data, command);
    }
}

// The padding is random rather than zeroes, and it matters: a poll is one byte and goes out
// several times a second, so constant padding would make every one encrypt identically.
TEST(the_same_command_does_not_encrypt_to_the_same_bytes_twice) {
    RandomSource& random = RandomSource::system();
    auto first = envelope::wrap(V{0x07}, session_cipher(), 5, CountByteOrder::LittleEndian, random);
    auto second = envelope::wrap(V{0x07}, session_cipher(), 5, CountByteOrder::LittleEndian, random);
    REQUIRE(first.ok());
    REQUIRE(second.ok());
    CHECK(*first != *second);
}

TEST(a_block_encrypted_with_another_key_fails_its_crc) {
    FixedRandom random(1);
    const EncryptionKey other{EncryptionKey::kDefaultFixedHalf, 0xFEDCBA9876543210ULL};
    auto packet = envelope::wrap(V{0x0A}, Aes128(other.to_array()), 1, CountByteOrder::LittleEndian, random);
    REQUIRE(packet.ok());

    auto opened = envelope::unwrap(*packet, session_cipher(), CountByteOrder::LittleEndian);
    CHECK_EQ(opened.status().error, Error::Encryption);
}

TEST(a_block_written_one_way_round_does_not_read_the_other) {
    FixedRandom random(1);
    auto packet = envelope::wrap(V{0x07}, session_cipher(), 1, CountByteOrder::LittleEndian, random);
    REQUIRE(packet.ok());

    auto as_written = envelope::unwrap(*packet, session_cipher(), CountByteOrder::LittleEndian);
    auto the_other_way = envelope::unwrap(*packet, session_cipher(), CountByteOrder::BigEndian);
    REQUIRE(as_written.ok());
    REQUIRE(the_other_way.ok());
    CHECK_EQ(as_written->count, 1u);
    CHECK_EQ(the_other_way->count, 0x01000000u);
}

TEST(a_command_too_long_for_one_packet_is_refused) {
    FixedRandom random(1);
    auto packet = envelope::wrap(V(envelope::kMaxDataLength + 1), session_cipher(), 1, CountByteOrder::LittleEndian, random);
    CHECK_EQ(packet.status().error, Error::Encryption);
}

TEST(a_plain_packet_is_not_mistaken_for_an_encrypted_one) {
    auto opened = envelope::unwrap(V{kOk}, session_cipher(), CountByteOrder::LittleEndian);
    CHECK_EQ(opened.status().error, Error::Encryption);
    CHECK(!EncryptionSession::is_encrypted(V{kOk}));
    CHECK(EncryptionSession::is_encrypted(V{0x7E}));
    CHECK(!EncryptionSession::is_encrypted(V{}));
}

TEST(a_run_that_is_not_a_whole_number_of_blocks_is_refused) {
    V packet{0x7E};
    packet.resize(21);
    CHECK_EQ(envelope::unwrap(packet, session_cipher(), CountByteOrder::LittleEndian).status().error, Error::Encryption);

    // A STEX with nothing after it.
    CHECK_EQ(envelope::unwrap(V{0x7E}, session_cipher(), CountByteOrder::LittleEndian).status().error, Error::Encryption);
}

TEST(a_length_byte_that_does_not_fit_is_refused_even_with_a_good_crc) {
    // Hand-build a block whose eLENGTH claims more than it holds, with a correct CRC.
    V block(16, 0);
    block[0] = 0xF0;
    const uint16_t crc = crc16(ByteView(block.data(), 14));
    block[14] = crc_low(crc);
    block[15] = crc_high(crc);

    const Aes128 cipher = session_cipher();
    Aes128::Block plain;
    std::copy(block.begin(), block.end(), plain.begin());
    const auto encrypted = cipher.encrypt_block(plain);

    V packet{0x7E};
    packet.insert(packet.end(), encrypted.begin(), encrypted.end());
    CHECK_EQ(envelope::unwrap(packet, cipher, CountByteOrder::LittleEndian).status().error, Error::Encryption);
}

// ---- the session -----------------------------------------------------------------------------

TEST(a_session_counts_each_command_it_encrypts) {
    FixedRandom random(1);
    EncryptionSession session(kSessionKey, CountByteOrder::LittleEndian, &random);

    // The first command carries zero.
    for (uint32_t expected = 0; expected < 3; ++expected) {
        auto packet = session.encrypt(V{0x07});
        REQUIRE(packet.ok());
        auto opened = envelope::unwrap(*packet, session_cipher(), CountByteOrder::LittleEndian);
        REQUIRE(opened.ok());
        CHECK_EQ(opened->count, expected);
        CHECK_EQ(session.count(), expected + 1);
    }
}

TEST(a_command_too_long_is_refused_without_using_up_a_count) {
    EncryptionSession session(kSessionKey);
    CHECK_EQ(session.encrypt(V(envelope::kMaxDataLength + 1)).status().error, Error::Encryption);
    CHECK_EQ(session.count(), 0u);
}

TEST(a_reply_may_repeat_the_commands_count_or_count_itself_one_further) {
    FixedRandom random(1);
    for (uint32_t reply_count : {0u, 1u}) {
        EncryptionSession host(kSessionKey, CountByteOrder::LittleEndian, &random);
        REQUIRE(host.encrypt(V{0x07}).ok());  // carries 0

        auto reply = envelope::wrap(V{kOk}, session_cipher(), reply_count, CountByteOrder::LittleEndian, random);
        REQUIRE(reply.ok());
        auto opened = host.decrypt(*reply);
        REQUIRE(opened.ok());
        CHECK_EQ(*opened, V{kOk});
        CHECK_EQ(host.count(), reply_count + 1);  // the next command follows the reply
    }
}

TEST(a_reply_whose_count_has_drifted_is_refused) {
    FixedRandom random(1);
    EncryptionSession host(kSessionKey, CountByteOrder::LittleEndian, &random);
    REQUIRE(host.encrypt(V{0x07}).ok());

    for (uint32_t wrong : {2u, 3u, 1000u, 0xFFFFFFFFu}) {
        auto reply = envelope::wrap(V{kOk}, session_cipher(), wrong, CountByteOrder::LittleEndian, random);
        REQUIRE(reply.ok());
        CHECK_EQ(host.decrypt(*reply).status().error, Error::Encryption);
    }
    CHECK_EQ(host.count(), 1u);
}

// ---- the key exchange ------------------------------------------------------------------------

TEST(is_prime_agrees_with_known_values) {
    for (uint64_t prime : {2ULL, 3ULL, 37ULL, 41ULL, 982451653ULL, 1287821ULL, 2147483647ULL,
                           (1ULL << 61) - 1, 18446744073709551557ULL}) {
        CHECK(primes::is_prime(prime));
    }

    // Carmichael numbers and strong pseudoprimes to small bases are what weak tests miss.
    for (uint64_t composite : {0ULL, 1ULL, 4ULL, 561ULL, 1105ULL, 3215031751ULL, 3825123056546413051ULL,
                               (1ULL << 63), 18446744073709551615ULL, 1287821ULL * 2, 4294967297ULL}) {
        CHECK(!primes::is_prime(composite));
    }
}

TEST(mod_pow_does_not_overflow_near_the_top_of_64_bits) {
    // Reference values from Python's pow().
    CHECK_EQ(primes::mod_pow(18446744073709551556ULL, 0xFFFFFFFFFFFFFFFFULL, 18446744073709551557ULL),
             18446744073709551556ULL);
    CHECK_EQ(primes::mod_pow(3, (1ULL << 63) + 5, 18446744073709551557ULL), 18396712528610551850ULL);
    CHECK_EQ(primes::mod_pow(1ULL << 62, 12345678901234567ULL, (1ULL << 63) + 29), 5484192832499797322ULL);
    CHECK_EQ(primes::mod_pow(5, 0, 7), 1ULL);
    CHECK_EQ(primes::mod_pow(5, 3, 1), 0ULL);
}

TEST(both_sides_arrive_at_the_same_key_without_it_crossing_the_wire) {
    auto parameters = KeyExchangeParameters::generate(32, RandomSource::system());
    REQUIRE(parameters.ok());

    const KeyExchange host = KeyExchange::create(*parameters, RandomSource::system());

    // What a device does with what it is sent.
    constexpr uint64_t device_secret = 1234567;
    const uint64_t device_intermediate = primes::mod_pow(parameters->generator, device_secret, parameters->modulus);
    const uint64_t device_key = primes::mod_pow(host.host_intermediate(), device_secret, parameters->modulus);

    CHECK_EQ(host.create_shared_secret(device_intermediate), device_key);
}

TEST(the_secret_is_never_one_that_hands_the_key_to_an_observer) {
    auto parameters = KeyExchangeParameters::create(982451653ULL, 1287821ULL);
    REQUIRE(parameters.ok());

    // A random source that always returns zero would give a secret of zero before the offset.
    FixedRandom zeros(0);
    const KeyExchange exchange = KeyExchange::create(*parameters, zeros);
    CHECK(exchange.host_intermediate() != 1);
    CHECK(exchange.host_intermediate() != parameters->generator % parameters->modulus);
}

// Unusually for Diffie-Hellman, eSSP wants the generator to be the larger of the two primes.
TEST(the_generated_generator_is_always_larger_than_the_modulus) {
    for (int i = 0; i < 20; ++i) {
        auto parameters = KeyExchangeParameters::generate(24, RandomSource::system());
        REQUIRE(parameters.ok());
        CHECK(parameters->generator > parameters->modulus);
    }
}

TEST(both_generated_numbers_are_prime_and_the_right_width_because_a_device_checks) {
    for (int i = 0; i < 10; ++i) {
        auto parameters = KeyExchangeParameters::generate(28, RandomSource::system());
        REQUIRE(parameters.ok());
        CHECK(primes::is_prime(parameters->generator));
        CHECK(primes::is_prime(parameters->modulus));
        CHECK(parameters->modulus >= (1ULL << 27) && parameters->generator < (1ULL << 28));
    }
}

TEST(sixty_two_bit_primes_can_be_generated_and_used) {
    auto parameters = KeyExchangeParameters::generate(62, RandomSource::system());
    REQUIRE(parameters.ok());
    const KeyExchange exchange = KeyExchange::create(*parameters, RandomSource::system());
    CHECK(exchange.host_intermediate() < parameters->modulus);
}

TEST(parameters_outside_16_to_62_bits_are_refused) {
    CHECK_EQ(KeyExchangeParameters::generate(15, RandomSource::system()).status().error, Error::InvalidArgument);
    CHECK_EQ(KeyExchangeParameters::generate(63, RandomSource::system()).status().error, Error::InvalidArgument);
}

TEST(parameters_refuse_a_number_that_is_not_prime) {
    CHECK_EQ(KeyExchangeParameters::create(1287821 * 2, 1287821).status().error, Error::InvalidArgument);
    CHECK_EQ(KeyExchangeParameters::create(982451653, 1287823).status().error, Error::InvalidArgument);
}

TEST(parameters_refuse_a_generator_smaller_than_the_modulus) {
    CHECK_EQ(KeyExchangeParameters::create(1287821, 982451653).status().error, Error::InvalidArgument);
    CHECK_EQ(KeyExchangeParameters::create(982451653, 982451653).status().error, Error::InvalidArgument);
}

TEST(parameters_refuse_a_modulus_too_small_to_hide_a_secret_in) {
    CHECK_EQ(KeyExchangeParameters::create(7, 3).status().error, Error::InvalidArgument);
    CHECK_EQ(KeyExchangeParameters::create(11, 2).status().error, Error::InvalidArgument);
}

// ---- a device with eSSP fitted, for the tests below ------------------------------------------

namespace {

/// The device end of the encrypted layer, plugged into a `DeviceSimulator`: the key exchange,
/// then AES and the counter, checked the way a device checks them.
class EncryptedDevice {
public:
    explicit EncryptedDevice(sstest::DeviceSimulator& simulator, uint64_t fixed_key = EncryptionKey::kDefaultFixedHalf,
                             CountByteOrder order = CountByteOrder::LittleEndian)
        : fixed_key_(fixed_key), order_(order), random_(0x77) {
        simulator.handler = [this](const V& command) { return answer(command); };
    }

    /// When true the device answers every command but the key exchange with KEY_NOT_SET until a
    /// key has been agreed.
    bool require_key = false;

    /// Whether a reply repeats its command's count or counts itself one further.
    bool counts_reply_separately = false;

    /// When true it answers Set Fixed Encryption Key with PARAMETER_OUT_OF_RANGE.
    bool refuse_fixed_key_change = false;

    /// What it answers each plain command; anything not listed gets OK.
    std::map<uint8_t, V> replies;

    std::vector<bool> received_encrypted;
    std::vector<V> received_commands;
    std::optional<EncryptionKey> negotiated;
    std::optional<uint64_t> fixed_key_set;
    int resets_of_fixed_key = 0;

    // The device's own secret, fixed so tests are repeatable.
    uint64_t secret = 1234567;

private:
    V answer(const V& wire) {
        if (keyed_ && EncryptionSession::is_encrypted(wire)) return answer_encrypted(wire);

        received_encrypted.push_back(false);
        received_commands.push_back(wire);
        return answer_plain(wire);
    }

    V answer_encrypted(const V& wire) {
        const Aes128 cipher(negotiated->to_array());
        auto opened = envelope::unwrap(wire, cipher, order_);

        // A block that will not decrypt is a host using the wrong key.  A real device stops
        // answering and stays that way until it is power cycled; going quiet is the part a test
        // can see.
        if (!opened) return {};
        if (opened->count != count_) return {};

        // A reply repeats the command's count, or counts itself one further, as the reading goes.
        const uint32_t reply_count = counts_reply_separately ? opened->count + 1 : opened->count;
        count_ = reply_count + 1;

        received_encrypted.push_back(true);
        received_commands.push_back(opened->data);
        const V reply = answer_plain(opened->data);

        auto sealed = envelope::wrap(reply, cipher, reply_count, order_, random_);
        return *sealed;
    }

    V answer_plain(const V& command) {
        const uint8_t id = command.empty() ? 0 : command[0];

        switch (id) {
            case 0x4A: return store(command, generator_);
            case 0x4B: return store(command, modulus_);
            case 0x4C: return exchange(command);
            case 0x60:
                if (refuse_fixed_key_change) return {0xF4};
                if (command.size() == 9) {
                    uint64_t value = 0;
                    for (size_t i = 0; i < 8; ++i) value |= static_cast<uint64_t>(command[1 + i]) << (i * 8);
                    fixed_key_set = value;
                    fixed_key_ = value;
                }
                return {kOk};
            case 0x61:
                ++resets_of_fixed_key;
                fixed_key_ = EncryptionKey::kDefaultFixedHalf;
                return {kOk};
            default: break;
        }

        if (require_key && !keyed_) return {kKeyNotSet};
        const auto found = replies.find(id);
        return found != replies.end() ? found->second : V{kOk};
    }

    V store(const V& command, uint64_t& number) {
        if (command.size() != 9) return {0xF3};
        uint64_t value = 0;
        for (size_t i = 0; i < 8; ++i) value |= static_cast<uint64_t>(command[1 + i]) << (i * 8);
        if (!primes::is_prime(value)) return {0xF4};
        number = value;
        return {kOk};
    }

    V exchange(const V& command) {
        if (generator_ == 0 || modulus_ == 0) return {kFailure};
        if (generator_ <= modulus_) return {0xF4};
        if (command.size() != 9) return {0xF3};

        uint64_t host_intermediate = 0;
        for (size_t i = 0; i < 8; ++i) host_intermediate |= static_cast<uint64_t>(command[1 + i]) << (i * 8);

        const uint64_t intermediate = primes::mod_pow(generator_, secret, modulus_);
        const uint64_t shared = primes::mod_pow(host_intermediate, secret, modulus_);

        negotiated = EncryptionKey{fixed_key_, shared};
        keyed_ = true;
        count_ = 0;

        V reply{kOk};
        for (size_t i = 0; i < 8; ++i) reply.push_back(static_cast<uint8_t>(intermediate >> (i * 8)));
        return reply;
    }

    uint64_t fixed_key_;
    CountByteOrder order_;
    FixedRandom random_;
    uint64_t generator_ = 0;
    uint64_t modulus_ = 0;
    bool keyed_ = false;
    uint32_t count_ = 0;
};

struct EncryptedHarness {
    explicit EncryptedHarness(DeviceOptions options = small_primes(),
                              uint64_t device_fixed_key = EncryptionKey::kDefaultFixedHalf,
                              CountByteOrder device_order = CountByteOrder::LittleEndian)
        : simulator(clock),
          bus(simulator, with_fast_link(options), clock),
          device(bus.device(0)),
          far_end(simulator, device_fixed_key, device_order) {}

    static DeviceOptions small_primes() {
        DeviceOptions options;
        options.encryption.prime_bits = 32;
        return options;
    }

    static DeviceOptions with_fast_link(DeviceOptions options) {
        options.link.max_retries = 0;
        options.link.response_timeout_ms = 200;
        return options;
    }

    sstest::FakeClock clock;
    sstest::DeviceSimulator simulator;
    Bus bus;
    Device* device;
    EncryptedDevice far_end;
};

}  // namespace

// ---- negotiating keys with a device ----------------------------------------------------------

TEST(both_ends_finish_the_exchange_holding_the_same_key) {
    EncryptedHarness h;

    auto key = h.device->negotiate_keys();
    REQUIRE(key.ok());

    CHECK(h.device->is_encrypted());
    REQUIRE(h.far_end.negotiated.has_value());
    CHECK(*key == *h.far_end.negotiated);
}

TEST(the_key_is_different_every_session) {
    EncryptedHarness first;
    EncryptedHarness second;

    auto one = first.device->negotiate_keys();
    auto other = second.device->negotiate_keys();
    REQUIRE(one.ok());
    REQUIRE(other.ok());

    CHECK(one->negotiated_half != other->negotiated_half);
}

// The three numbers of the exchange go out in clear, and nothing before the key exists could
// have been encrypted anyway.  Everything after it is.
TEST(commands_go_out_encrypted_once_there_is_a_key_and_not_before) {
    EncryptedHarness h;

    CHECK(h.device->enable().ok());
    REQUIRE(h.device->negotiate_keys().ok());
    CHECK(h.device->enable().ok());

    CHECK_EQ(h.far_end.received_encrypted, (std::vector<bool>{false, false, false, false, true}));
}

TEST(the_device_reads_the_command_through_the_encryption) {
    EncryptedHarness h;

    REQUIRE(h.device->negotiate_keys().ok());
    CHECK(h.device->set_channel_inhibits(0x0005).ok());

    CHECK_EQ(h.far_end.received_commands.back(), (V{code(Command::SetChannelInhibits), 0x05, 0x00}));
}

TEST(an_encrypted_reply_comes_back_decoded_as_any_other_would) {
    EncryptedHarness h;
    h.far_end.replies[code(Command::Poll)] = V{kOk, 0xEE, 0x03};

    REQUIRE(h.device->negotiate_keys().ok());
    auto poll = h.device->send(Command::Poll);

    REQUIRE(poll.ok());
    CHECK_EQ(poll->data, (V{0xEE, 0x03}));
}

// A device with encryption fitted does not quietly ignore commands before a key exists: it
// answers every one of them KEY_NOT_SET, without doing what it was asked.
TEST(a_device_that_demands_a_key_refuses_everything_until_it_has_one) {
    EncryptedHarness h;
    h.far_end.require_key = true;

    const Status refused = h.device->enable();
    CHECK_EQ(refused.error, Error::Refused);
    CHECK_EQ(refused.response, kKeyNotSet);

    REQUIRE(h.device->negotiate_keys().ok());
    CHECK(h.device->enable().ok());
    CHECK(h.far_end.received_encrypted.back());
}

// Whichever way the device reads the counter rule -- a reply repeating the command's count or
// counting itself separately -- the conversation has to keep working, because the documents
// describe both and a device only does one.
TEST(a_long_conversation_survives_either_reading_of_the_counter_rule) {
    for (bool separately : {false, true}) {
        EncryptedHarness h;
        h.far_end.counts_reply_separately = separately;

        REQUIRE(h.device->negotiate_keys().ok());
        for (int i = 0; i < 20; ++i) CHECK(h.device->enable().ok());

        CHECK_EQ(std::count(h.far_end.received_encrypted.begin(), h.far_end.received_encrypted.end(), true), 20);
    }
}

TEST(a_conversation_works_when_both_ends_count_big_endian) {
    DeviceOptions options = EncryptedHarness::small_primes();
    options.encryption.count_byte_order = CountByteOrder::BigEndian;
    EncryptedHarness h(options, EncryptionKey::kDefaultFixedHalf, CountByteOrder::BigEndian);

    REQUIRE(h.device->negotiate_keys().ok());
    CHECK(h.device->enable().ok());
    CHECK(h.device->enable().ok());
    CHECK(h.far_end.received_encrypted.back());
}

TEST(a_host_reading_the_count_the_wrong_way_round_is_not_answered) {
    DeviceOptions options = EncryptedHarness::small_primes();
    options.encryption.count_byte_order = CountByteOrder::BigEndian;
    EncryptedHarness h(options);  // the far end counts little endian

    // The first command carries a count of zero, which reads the same either way round, so the
    // mismatch only shows from the second.
    REQUIRE(h.device->negotiate_keys().ok());
    CHECK(h.device->enable().ok());
    CHECK_EQ(h.device->enable().error, Error::NoUsableReply);
}

// A host that does not know the manufacturer's half of the key gets nothing: the device finds a
// block that will not decrypt and stops answering.
TEST(a_host_with_the_wrong_fixed_key_is_not_answered) {
    EncryptedHarness h;

    EncryptionOptions options = h.bus.options().encryption;
    options.fixed_key = 0xDEADBEEFDEADBEEFULL;
    REQUIRE(h.device->negotiate_keys(options).ok());

    CHECK_EQ(h.device->enable().error, Error::NoUsableReply);
}

// Encryption is a decision made per device and per session, so dropping it leaves the device
// keyed and simply stops using it.
TEST(giving_up_encryption_leaves_plain_commands_working) {
    EncryptedHarness h;

    REQUIRE(h.device->negotiate_keys().ok());
    h.device->stop_encrypting();
    CHECK(h.device->enable().ok());

    CHECK(!h.device->is_encrypted());
    CHECK(!h.far_end.received_encrypted.back());
}

TEST(the_fixed_key_cannot_be_changed_in_clear) {
    EncryptedHarness h;

    CHECK_EQ(h.device->set_fixed_key(0x1122334455667788ULL).error, Error::InvalidState);
    CHECK_EQ(h.device->reset_fixed_key().error, Error::InvalidState);
    CHECK(h.far_end.received_commands.empty());
}

// Changing the manufacturer's half ends the session: the two ends no longer share a key, so the
// only way on is to negotiate again with the new one.
TEST(changing_the_fixed_key_ends_the_session_and_the_new_key_then_works) {
    EncryptedHarness h;

    REQUIRE(h.device->negotiate_keys().ok());
    CHECK(h.device->set_fixed_key(0x1122334455667788ULL).ok());
    CHECK(!h.device->is_encrypted());
    CHECK(h.far_end.fixed_key_set == std::optional<uint64_t>(0x1122334455667788ULL));
    CHECK(h.far_end.received_encrypted.back());  // the change itself was sent encrypted

    EncryptionOptions options = h.bus.options().encryption;
    options.fixed_key = 0x1122334455667788ULL;
    REQUIRE(h.device->negotiate_keys(options).ok());
    CHECK(h.device->enable().ok());
    CHECK(h.far_end.received_encrypted.back());
}

TEST(resetting_the_fixed_key_ends_the_session_and_the_factory_key_then_works) {
    EncryptedHarness h(EncryptedHarness::small_primes(), 0x1122334455667788ULL);

    EncryptionOptions options = h.bus.options().encryption;
    options.fixed_key = 0x1122334455667788ULL;
    REQUIRE(h.device->negotiate_keys(options).ok());

    CHECK(h.device->reset_fixed_key().ok());
    CHECK(!h.device->is_encrypted());
    CHECK_EQ(h.far_end.resets_of_fixed_key, 1);

    REQUIRE(h.device->negotiate_keys().ok());  // the default fixed half again
    CHECK(h.device->enable().ok());
    CHECK(h.far_end.received_encrypted.back());
}

// A refused change must not end the session: the device still holds the old key.
TEST(a_refused_fixed_key_change_leaves_the_session_running) {
    EncryptedHarness h;
    h.far_end.refuse_fixed_key_change = true;
    REQUIRE(h.device->negotiate_keys().ok());

    const Status refused = h.device->set_fixed_key(0x1122334455667788ULL);
    CHECK_EQ(refused.error, Error::Refused);
    CHECK_EQ(refused.response, 0xF4);
    CHECK(h.device->is_encrypted());
    CHECK(h.device->enable().ok());
}

// Renegotiating is how a host gets back a conversation whose counter has drifted, so it has to
// work while a session is already running -- which means the exchange goes in clear.
TEST(renegotiating_goes_in_clear_even_with_a_session_already_running) {
    EncryptedHarness h;

    REQUIRE(h.device->negotiate_keys().ok());
    CHECK(h.device->enable().ok());

    const size_t before = h.far_end.received_encrypted.size();
    REQUIRE(h.device->negotiate_keys().ok());
    CHECK(h.device->enable().ok());

    const std::vector<bool> since(h.far_end.received_encrypted.begin() + static_cast<std::ptrdiff_t>(before),
                                  h.far_end.received_encrypted.end());
    CHECK_EQ(since, (std::vector<bool>{false, false, false, true}));
    CHECK(h.device->is_encrypted());
}

TEST(a_failed_exchange_leaves_no_session_behind) {
    EncryptedHarness h;
    h.simulator.drop_next_replies = 1;  // the generator never gets an answer

    CHECK(!h.device->negotiate_keys().ok());
    CHECK(!h.device->is_encrypted());
}

TEST(a_device_that_refuses_the_exchange_is_reported_with_its_code) {
    EncryptedHarness h;
    h.simulator.handler = [](const V& command) -> V { return command[0] == 0x4C ? V{0xF4} : V{kOk}; };

    auto key = h.device->negotiate_keys();
    CHECK_EQ(key.status().error, Error::Refused);
    CHECK_EQ(key.status().response, 0xF4);
    CHECK(!h.device->is_encrypted());
}

TEST(supplied_exchange_parameters_are_used_as_given) {
    EncryptedHarness h;
    EncryptionOptions options = h.bus.options().encryption;
    options.parameters = KeyExchangeParameters::create(982451653ULL, 1287821ULL).value();

    REQUIRE(h.device->negotiate_keys(options).ok());

    CHECK_EQ(h.far_end.received_commands[0], (V{code(Command::SetGenerator), 0xC5, 0x05, 0x8F, 0x3A, 0, 0, 0, 0}));
    CHECK_EQ(h.far_end.received_commands[1], (V{code(Command::SetModulus), 0x8D, 0xA6, 0x13, 0, 0, 0, 0, 0}));
}

TEST(a_reply_too_short_to_hold_the_devices_half_is_reported) {
    EncryptedHarness h;
    h.simulator.handler = [](const V& command) -> V {
        return command[0] == 0x4C ? V{kOk, 1, 2, 3} : V{kOk};
    };

    CHECK_EQ(h.device->negotiate_keys().status().error, Error::PacketFormat);
    CHECK(!h.device->is_encrypted());
}

// A retry must repeat the encrypted bytes, counter and all, or the device reads it as a new packet
// out of sequence.
TEST(a_retried_encrypted_command_repeats_the_same_bytes) {
    sstest::FakeClock clock;
    sstest::DeviceSimulator simulator(clock);
    simulator.replay_repeats = true;
    DeviceOptions retrying = EncryptedHarness::small_primes();
    retrying.link.max_retries = 2;
    retrying.link.response_timeout_ms = 200;
    Bus bus(simulator, retrying, clock);
    EncryptedDevice far_end(simulator);

    REQUIRE(bus.device(0)->negotiate_keys().ok());

    const size_t before = simulator.received_commands.size();
    simulator.drop_next_replies = 1;
    CHECK(bus.device(0)->enable().ok());

    REQUIRE(simulator.received_commands.size() == before + 2);
    CHECK_EQ(simulator.received_commands[before], simulator.received_commands[before + 1]);
    CHECK(simulator.received_commands[before][0] == 0x7E);
}

// The case that matters on a real wire: the device heard the command and acted on it, but the
// reply was corrupted, so the host asks again and the device answers from its cache.
TEST(a_corrupted_encrypted_reply_is_retried_and_answered_from_the_devices_cache) {
    sstest::FakeClock clock;
    sstest::DeviceSimulator simulator(clock);
    simulator.replay_repeats = true;
    DeviceOptions options = EncryptedHarness::small_primes();
    options.link.max_retries = 2;
    options.link.response_timeout_ms = 200;
    Bus bus(simulator, options, clock);
    EncryptedDevice far_end(simulator);

    REQUIRE(bus.device(0)->negotiate_keys().ok());
    const size_t acted_on = far_end.received_commands.size();
    simulator.corrupt_next_replies = 1;

    CHECK(bus.device(0)->enable().ok());
    CHECK_EQ(far_end.received_commands.size(), acted_on + 1);  // acted on once, answered twice
    CHECK(bus.device(0)->enable().ok());                       // and the counters are still in step
}

// A plain reply on an encrypted link could be forged by anyone on the wire; only KEY_NOT_SET,
// which an unkeyed device must answer in clear, is let through.
TEST(a_plain_reply_on_an_encrypted_link_is_refused_except_key_not_set) {
    EncryptedHarness h;
    REQUIRE(h.device->negotiate_keys().ok());

    h.simulator.handler = [](const V&) { return V{kOk, 0xEE, 0x03}; };
    auto forged = h.device->send(Command::Poll);
    CHECK_EQ(forged.status().error, Error::Encryption);

    h.simulator.handler = [](const V&) { return V{kKeyNotSet}; };
    auto honest = h.device->send(Command::Enable);
    REQUIRE(honest.ok());
    CHECK_EQ(honest->code, kKeyNotSet);
}

TEST(an_encrypted_reply_under_another_key_is_not_retried) {
    sstest::FakeClock clock;
    sstest::DeviceSimulator simulator(clock);
    DeviceOptions options = EncryptedHarness::small_primes();
    options.link.max_retries = 2;  // so a retry would show
    options.link.response_timeout_ms = 200;
    Bus bus(simulator, options, clock);
    EncryptedDevice far_end(simulator);
    REQUIRE(bus.device(0)->negotiate_keys().ok());

    FixedRandom random(3);
    simulator.handler = [&](const V&) {
        const EncryptionKey other{1, 2};
        return *envelope::wrap(V{kOk}, Aes128(other.to_array()), 1, CountByteOrder::LittleEndian, random);
    };

    const size_t before = simulator.received_commands.size();
    CHECK_EQ(bus.device(0)->enable().error, Error::Encryption);
    CHECK_EQ(simulator.received_commands.size(), before + 1);
}

TEST(a_session_belongs_to_one_address_and_leaves_others_in_clear) {
    sstest::FakeClock clock;
    sstest::DeviceSimulator simulator(clock, 0);
    DeviceOptions options = EncryptedHarness::small_primes();
    options.link.max_retries = 0;
    options.link.response_timeout_ms = 200;
    Bus bus(simulator, options, clock);
    EncryptedDevice far_end(simulator);

    REQUIRE(bus.device(0)->negotiate_keys().ok());
    CHECK(bus.device(0)->is_encrypted());
    CHECK(!bus.device(16)->is_encrypted());
}

TEST(a_session_key_can_be_read_back_from_the_link_and_is_forgotten_on_stop) {
    EncryptedHarness h;
    auto key = h.device->negotiate_keys();
    REQUIRE(key.ok());
    CHECK(h.bus.link().encryption_key(0) == std::optional<EncryptionKey>(*key));
    h.device->stop_encrypting();
    CHECK(!h.bus.link().encryption_key(0).has_value());
}

// Exchange numbers that cannot hide a secret must be refused before anything is sent, not crash.
TEST(unusable_exchange_parameters_are_refused_before_anything_is_sent) {
    EncryptedHarness h;
    for (auto bad : {KeyExchangeParameters{7, 3}, KeyExchangeParameters{7, 0}, KeyExchangeParameters{9, 11},
                     KeyExchangeParameters{982451653ULL, 1287821ULL * 2}}) {
        EncryptionOptions options = h.bus.options().encryption;
        options.parameters = bad;
        CHECK_EQ(h.device->negotiate_keys(options).status().error, Error::InvalidArgument);
    }
    CHECK(h.far_end.received_commands.empty());
}

TEST(a_bad_prime_width_does_not_cost_a_working_session) {
    EncryptedHarness h;
    REQUIRE(h.device->negotiate_keys().ok());

    EncryptionOptions options = h.bus.options().encryption;
    options.prime_bits = 70;
    CHECK_EQ(h.device->negotiate_keys(options).status().error, Error::InvalidArgument);
    CHECK(h.device->is_encrypted());
    CHECK(h.device->enable().ok());
}

TEST(a_devices_half_of_the_exchange_that_anyone_could_guess_is_refused) {
    for (uint64_t guessable : {0ULL, 1ULL, 0xFFFFFFFFFFFFFFFFULL}) {
        EncryptedHarness h;
        h.simulator.handler = [guessable](const V& command) -> V {
            if (command[0] != 0x4C) return {kOk};
            V reply{kOk};
            for (size_t i = 0; i < 8; ++i) reply.push_back(static_cast<uint8_t>(guessable >> (i * 8)));
            return reply;
        };
        CHECK_EQ(h.device->negotiate_keys().status().error, Error::PacketFormat);
        CHECK(!h.device->is_encrypted());
    }
}
