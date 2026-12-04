// SmileySecure — a portable C++ library for the Smiley Secure Protocol (SSP/eSSP).
// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>

namespace smileysecure {

/// Where the encrypted layer gets its random numbers: the key exchange's secret and primes, and
/// the padding of every encrypted block.
///
/// The default draws from `std::random_device`, which is the platform's own source on a desktop
/// (and which aborts, under -fno-exceptions, on a platform that has none).
/// On a microcontroller, supply one backed by the hardware generator (`esp_fill_random()` on an
/// ESP32) and put it in `EncryptionOptions::random`: the library cannot know which of those is
/// real, and the strength of the whole key exchange rests on it.
class RandomSource {
public:
    virtual ~RandomSource() = default;

    /// Fills `size` bytes starting at `out` with unpredictable values.
    virtual void fill(uint8_t* out, size_t size) = 0;

    /// The default source.  Safe to call from more than one task.
    static RandomSource& system();
};

}  // namespace smileysecure
