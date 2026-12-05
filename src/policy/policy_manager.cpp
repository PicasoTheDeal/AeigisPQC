#include "aegis/policy_manager.hpp"
#include "aegis/fips.hpp"
#include <stdexcept>
#include <string>

namespace aegis::crypto {
std::unique_ptr<ikem_engine> create_hybrid_kem(const suite_params& suite);
std::unique_ptr<isignature_engine> create_mldsa_signer(const suite_params& suite);
}

namespace aegis::policy {

namespace {

// fips build: only fips suites, only through the fips provider
void enforce_fips_policy(const suite_params& s) {
    if (!fips_build()) return;
    if (s.family != suite_family::fips) {
        throw std::logic_error("fips build: suite " + std::string(s.name) +
                               " uses X25519/X448, which is not FIPS approved for key agreement");
    }
    fips::enable();
}

// fail loudly if the backend lacks the algorithms this level needs (e.g. openssl older than 3.5)
const suite_params& require_available(security_level level, suite_family family) {
    const auto& s = suite_for(level, family);
    enforce_fips_policy(s);
    if (!suite_available(s)) {
        throw std::runtime_error("suite " + std::string(s.name) + " is not available in the " +
                                 std::string(backend_name()) + " backend");
    }
    return s;
}

} // namespace

crypto_agility_engine::crypto_agility_engine(security_level level, suite_family family) noexcept
    : current_level_(level), family_(family) {}

std::unique_ptr<crypto::ikem_engine> crypto_agility_engine::create_kem_engine() const {
    return crypto::create_hybrid_kem(require_available(current_level_, family_));
}

std::unique_ptr<crypto::isignature_engine> crypto_agility_engine::create_signature_engine() const {
    return crypto::create_mldsa_signer(require_available(current_level_, family_));
}

const suite_params& crypto_agility_engine::suite() const {
    return suite_for(current_level_, family_);
}

void crypto_agility_engine::set_security_level(security_level level) noexcept {
    current_level_ = level;
}

security_level crypto_agility_engine::get_security_level() const noexcept {
    return current_level_;
}

suite_family crypto_agility_engine::get_suite_family() const noexcept {
    return family_;
}

} // namespace aegis::policy
