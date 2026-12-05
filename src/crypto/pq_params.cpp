#include "pq_backend.hpp"
#include <stdexcept>
#include <string>

namespace aegis::crypto::pq {

namespace {

// fips 203, table 3
constexpr kem_params kem_table[] = {
    {"ML-KEM-512", 800, 1632, 768, 32},
    {"ML-KEM-768", 1184, 2400, 1088, 32},
    {"ML-KEM-1024", 1568, 3168, 1568, 32},
};

// fips 204, table 2
constexpr sig_params sig_table[] = {
    {"ML-DSA-44", 1312, 2560, 2420},
    {"ML-DSA-65", 1952, 4032, 3309},
    {"ML-DSA-87", 2592, 4896, 4627},
};

} // namespace

const kem_params& kem_params_for(std::string_view alg) {
    for (const auto& p : kem_table) {
        if (p.name == alg) return p;
    }
    throw std::invalid_argument("unknown kem algorithm: " + std::string(alg));
}

const sig_params& sig_params_for(std::string_view alg) {
    for (const auto& p : sig_table) {
        if (p.name == alg) return p;
    }
    throw std::invalid_argument("unknown signature algorithm: " + std::string(alg));
}

} // namespace aegis::crypto::pq
