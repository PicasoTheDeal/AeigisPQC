#pragma once
#include "crypto_interface.hpp"
#include "suite.hpp"
#include <memory>

namespace aegis::policy {

class crypto_agility_engine {
private:
    security_level current_level_;
    suite_family family_;

public:
    explicit crypto_agility_engine(security_level level = security_level::nist_level_3,
                                   suite_family family = default_suite_family()) noexcept;

    // every level maps to its own suite, nothing silently falls back to level 3.
    // in a fips build: standard (x25519 / x448) suites are refused and the openssl
    // fips provider is switched on before the first engine is created
    [[nodiscard]] std::unique_ptr<crypto::ikem_engine> create_kem_engine() const;
    [[nodiscard]] std::unique_ptr<crypto::isignature_engine> create_signature_engine() const;
    [[nodiscard]] const suite_params& suite() const;

    void set_security_level(security_level level) noexcept;
    [[nodiscard]] security_level get_security_level() const noexcept;
    [[nodiscard]] suite_family get_suite_family() const noexcept;
};

} // namespace aegis::policy
