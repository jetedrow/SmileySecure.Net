// SmileySecure — a portable C++ library for the Smiley Secure Protocol (SSP/eSSP).
// SPDX-License-Identifier: LGPL-3.0-or-later
#include "smileysecure/key_exchange.hpp"

namespace smileysecure {

namespace {

uint64_t random_u64(RandomSource& random) {
    uint8_t buffer[8];
    random.fill(buffer, sizeof buffer);
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i) value |= static_cast<uint64_t>(buffer[i]) << (i * 8);
    return value;
}

}  // namespace

namespace primes {
namespace {

// Testing against these bases decides primality outright for every 64-bit number.
constexpr uint8_t kWitnesses[] = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37};

// a * b mod m by double-and-add.  A microcontroller has no 128-bit integer to widen into, and
// adding a value below m to another below m can still wrap a 64-bit number when m is large, so
// each addition is arranged never to overflow rather than assumed not to.
uint64_t mod_mul(uint64_t a, uint64_t b, uint64_t m) noexcept {
    a %= m;
    uint64_t result = 0;
    while (b != 0) {
        if ((b & 1) != 0) result = result >= m - a ? result - (m - a) : result + a;
        a = a >= m - a ? a - (m - a) : a + a;
        b >>= 1;
    }
    return result;
}

}  // namespace

uint64_t mod_pow(uint64_t base, uint64_t exponent, uint64_t modulus) noexcept {
    if (modulus <= 1) return 0;

    uint64_t result = 1;
    base %= modulus;
    while (exponent != 0) {
        if ((exponent & 1) != 0) result = mod_mul(result, base, modulus);
        base = mod_mul(base, base, modulus);
        exponent >>= 1;
    }
    return result;
}

bool is_prime(uint64_t candidate) noexcept {
    if (candidate < 2) return false;

    for (const uint8_t witness : kWitnesses) {
        if (candidate == witness) return true;
        if (candidate % witness == 0) return false;
    }

    uint64_t d = candidate - 1;
    unsigned r = 0;
    while ((d & 1) == 0) {
        d >>= 1;
        ++r;
    }

    for (const uint8_t witness : kWitnesses) {
        uint64_t x = mod_pow(witness, d, candidate);
        if (x == 1 || x == candidate - 1) continue;

        bool composite = true;
        for (unsigned i = 0; i + 1 < r; ++i) {
            x = mod_mul(x, x, candidate);
            if (x == candidate - 1) {
                composite = false;
                break;
            }
        }
        if (composite) return false;
    }

    return true;
}

Result<uint64_t> random_prime(unsigned bits, RandomSource& random) {
    if (bits < 2 || bits > 64) return Status::failure(Error::InvalidArgument, "a prime is 2 to 64 bits wide");

    // Every number of this width is in [low, 2 * low).
    const uint64_t low = uint64_t{1} << (bits - 1);

    for (unsigned attempt = 0; attempt < 100000; ++attempt) {
        // An even number is never the one.  Masking rather than taking a modulus keeps this valid
        // at 64 bits, where 2 * low does not fit.
        uint64_t candidate = low | (random_u64(random) & (low - 1));
        candidate |= 1;
        if (is_prime(candidate)) return candidate;
    }

    return Status::failure(Error::InvalidState, "no prime of that width turned up");
}

}  // namespace primes

Result<KeyExchangeParameters> KeyExchangeParameters::create(uint64_t generator, uint64_t modulus) {
    // Below five there is no secret to pick that is neither one nor the generator itself.
    if (modulus < 5) return Status::failure(Error::InvalidArgument, "the modulus must be a prime of at least 5");
    if (generator <= modulus) {
        return Status::failure(Error::InvalidArgument, "eSSP requires the generator to be larger than the modulus");
    }
    if (!primes::is_prime(modulus)) return Status::failure(Error::InvalidArgument, "the modulus is not prime");
    if (!primes::is_prime(generator)) return Status::failure(Error::InvalidArgument, "the generator is not prime");

    return KeyExchangeParameters{generator, modulus};
}

Result<KeyExchangeParameters> KeyExchangeParameters::generate(unsigned bits, RandomSource& random) {
    if (bits < 16 || bits > 62) {
        return Status::failure(Error::InvalidArgument, "the exchange primes are between 16 and 62 bits wide");
    }

    uint64_t first = 0;
    uint64_t second = 0;
    do {
        Result<uint64_t> a = primes::random_prime(bits, random);
        if (!a) return a.status();
        Result<uint64_t> b = primes::random_prime(bits, random);
        if (!b) return b.status();
        first = *a;
        second = *b;
    } while (first == second);

    // The larger one has to be the generator, so which is which is decided here rather than by
    // which was drawn first.
    return first > second ? KeyExchangeParameters{first, second} : KeyExchangeParameters{second, first};
}

KeyExchange::KeyExchange(const KeyExchangeParameters& parameters, uint64_t secret) noexcept
    : parameters_(parameters),
      secret_(secret),
      host_intermediate_(primes::mod_pow(parameters.generator, secret, parameters.modulus)) {}

KeyExchange::~KeyExchange() {
    volatile uint64_t* secret = &secret_;
    *secret = 0;
}

KeyExchange KeyExchange::create(const KeyExchangeParameters& parameters, RandomSource& random) {
    // In [2, modulus - 2]: anything below two makes the intermediate the generator itself or one,
    // which would hand the key to anyone watching.  The modulus is at least five, so the span is
    // never empty.
    const uint64_t span = parameters.modulus >= 5 ? parameters.modulus - 3 : 1;
    const uint64_t value = random_u64(random);
    return KeyExchange(parameters, (value % span) + 2);
}

KeyExchange KeyExchange::for_testing(const KeyExchangeParameters& parameters, uint64_t secret) {
    return KeyExchange(parameters, secret);
}

uint64_t KeyExchange::create_shared_secret(uint64_t device_intermediate) const noexcept {
    return primes::mod_pow(device_intermediate, secret_, parameters_.modulus);
}

}  // namespace smileysecure
