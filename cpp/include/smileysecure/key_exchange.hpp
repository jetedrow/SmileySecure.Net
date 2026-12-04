// SmileySecure — a portable C++ library for the Smiley Secure Protocol (SSP/eSSP).
// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>

#include "smileysecure/error.hpp"
#include "smileysecure/random.hpp"

namespace smileysecure {

/// Arithmetic on 64-bit numbers, for the key exchange.
namespace primes {

/// Whether `candidate` is prime.  Exact for every 64-bit number: Miller-Rabin tested against the
/// first twelve primes decides primality outright below 3.3e24, so nothing here is probabilistic.
bool is_prime(uint64_t candidate) noexcept;

/// A random prime of exactly `bits` bits, 2 to 64.
/// @return InvalidArgument if `bits` is out of range, InvalidState if none turned up.
Result<uint64_t> random_prime(unsigned bits, RandomSource& random);

/// `base` raised to `exponent`, modulo `modulus`, without a result ever overflowing 64 bits.
uint64_t mod_pow(uint64_t base, uint64_t exponent, uint64_t modulus) noexcept;

}  // namespace primes

/// The two public numbers of the exchange: the generator and the modulus.
///
/// eSSP is Diffie-Hellman over 64-bit primes, which is far too small to withstand an attacker
/// with a computer — it keeps out a casual wire tap, not a determined one.  Unusually, it also
/// wants the generator to be the larger of the two primes, and a device refuses a pair that
/// breaks the rule.
struct KeyExchangeParameters {
    uint64_t generator = 0;
    uint64_t modulus = 0;

    /// Checks that both numbers are prime and that the generator is larger than the modulus,
    /// which is what a device checks before agreeing to them.
    /// @return InvalidArgument if either rule is broken.
    static Result<KeyExchangeParameters> create(uint64_t generator, uint64_t modulus);

    /// Two fresh random primes of `bits` bits, larger as the generator.  `bits` is 16 to 62:
    /// smaller is not worth encrypting, and larger risks overflowing a device's 64-bit
    /// arithmetic.
    static Result<KeyExchangeParameters> generate(unsigned bits, RandomSource& random);

    bool operator==(const KeyExchangeParameters& other) const noexcept {
        return generator == other.generator && modulus == other.modulus;
    }
    bool operator!=(const KeyExchangeParameters& other) const noexcept { return !(*this == other); }
};

/// The host's half of one key exchange.  Make one per negotiation; it holds a secret that must
/// not be used twice.
class KeyExchange {
public:
    /// Picks a random secret.
    static KeyExchange create(const KeyExchangeParameters& parameters, RandomSource& random);

    /// Uses a chosen secret.  For tests: a predictable secret defeats the point.
    static KeyExchange for_testing(const KeyExchangeParameters& parameters, uint64_t secret);

    const KeyExchangeParameters& parameters() const noexcept { return parameters_; }

    /// Overwrites the secret.
    ~KeyExchange();
    KeyExchange(const KeyExchange&) = default;
    KeyExchange& operator=(const KeyExchange&) = default;

    /// What the host sends the device: the generator raised to the secret, modulo the modulus.
    uint64_t host_intermediate() const noexcept { return host_intermediate_; }

    /// The agreed number, from the device's own intermediate value.  Both ends arrive at it
    /// without it ever crossing the wire.
    uint64_t create_shared_secret(uint64_t device_intermediate) const noexcept;

private:
    KeyExchange(const KeyExchangeParameters& parameters, uint64_t secret) noexcept;

    KeyExchangeParameters parameters_;
    uint64_t secret_;
    uint64_t host_intermediate_;
};

}  // namespace smileysecure
