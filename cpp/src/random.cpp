// SmileySecure — a portable C++ library for the Smiley Secure Protocol (SSP/eSSP).
// SPDX-License-Identifier: LGPL-3.0-or-later
#include "smileysecure/random.hpp"

#include <mutex>
#include <random>

namespace smileysecure {
namespace {

class SystemRandom final : public RandomSource {
public:
    void fill(uint8_t* out, size_t size) override {
        std::lock_guard<std::mutex> lock(gate_);
        // random_device yields 32 bits a call, so take all of them.
        size_t i = 0;
        while (i < size) {
            uint32_t word = device_();
            for (int byte = 0; byte < 4 && i < size; ++byte, ++i, word >>= 8) out[i] = static_cast<uint8_t>(word & 0xFF);
        }
    }

private:
    std::mutex gate_;
    std::random_device device_;
};

}  // namespace

RandomSource& RandomSource::system() {
    static SystemRandom source;
    return source;
}

}  // namespace smileysecure
