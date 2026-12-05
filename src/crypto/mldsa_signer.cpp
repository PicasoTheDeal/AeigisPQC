#include "aegis/crypto_interface.hpp"
#include "aegis/suite.hpp"
#include "pq_backend.hpp"
#include <stdexcept>
#include <string>

namespace aegis::crypto {

// ml-dsa (fips 204) signer for the suite's parameter set (44 / 65 / 87)
class mldsa_signer : public isignature_engine {
private:
    const suite_params& suite_;
    const pq::sig_params& params_;

public:
    explicit mldsa_signer(const suite_params& suite)
        : suite_(suite), params_(pq::sig_params_for(suite.sig_alg)) {}

    [[nodiscard]] size_t public_key_size() const noexcept override { return params_.public_key; }
    [[nodiscard]] size_t secret_key_size() const noexcept override { return params_.secret_key; }
    [[nodiscard]] size_t max_signature_size() const noexcept override { return params_.signature; }

    [[nodiscard]] key_pair generate_keypair() override {
        key_pair pair;
        pq::sig_active::sig_keypair(suite_.sig_alg, pair.public_key, pair.secret_key);
        return pair;
    }

    [[nodiscard]] std::vector<uint8_t> sign(std::span<const uint8_t> message, std::span<const uint8_t> secret_key) override {
        // a short key must never reach the backend
        if (secret_key.size() != params_.secret_key) throw std::invalid_argument("invalid ml-dsa secret key size");
        return pq::sig_active::sig_sign(suite_.sig_alg, message, secret_key);
    }

    [[nodiscard]] bool verify(std::span<const uint8_t> message, std::span<const uint8_t> signature, std::span<const uint8_t> public_key) override {
        // wrong sized keys or signatures are just invalid, never read past them
        if (public_key.size() != params_.public_key || signature.size() != params_.signature) return false;
        return pq::sig_active::sig_verify(suite_.sig_alg, message, signature, public_key);
    }
};

std::unique_ptr<isignature_engine> create_mldsa_signer(const suite_params& suite) {
    return std::make_unique<mldsa_signer>(suite);
}

} // namespace aegis::crypto
