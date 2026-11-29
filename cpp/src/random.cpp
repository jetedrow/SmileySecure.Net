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
        for (size_t i = 0; i < size; ++i) out[i] = static_cast<uint8_t>(device_() & 0xFF);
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
