#include "aegis/fips.hpp"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <mutex>
#include <stdexcept>

namespace aegis::fips {

namespace {

std::once_flag enable_once;
std::string enable_error;

void do_enable() noexcept {
    // already configured by openssl.cnf (fips enabled distro / container)?
    if (!OSSL_PROVIDER_available(nullptr, "fips")) {
        // needs the provider module + its fipsmodule.cnf (module mac, self test results)
        if (!OSSL_PROVIDER_load(nullptr, "fips")) {
            ERR_clear_error();
            enable_error =
                "openssl fips provider could not be loaded. build openssl with enable-fips "
                "(or install your distro's fips provider), run `openssl fipsinstall -out fipsmodule.cnf "
                "-module <modules dir>/fips.so`, and point OPENSSL_CONF at an openssl.cnf that includes it";
            return;
        }
    }
    // base provider gives encoders/decoders without adding non-fips algorithms
    if (!OSSL_PROVIDER_available(nullptr, "base")) (void)OSSL_PROVIDER_load(nullptr, "base");

    if (EVP_default_properties_enable_fips(nullptr, 1) != 1) {
        ERR_clear_error();
        enable_error = "could not set fips=yes as the default property query";
    }
}

} // namespace

bool provider_active() noexcept {
    return OSSL_PROVIDER_available(nullptr, "fips") == 1 && EVP_default_properties_is_fips_enabled(nullptr) == 1;
}

void enable() {
    std::call_once(enable_once, do_enable);
    if (!enable_error.empty()) throw std::runtime_error(enable_error);
    if (!provider_active()) throw std::runtime_error("openssl fips provider is not active");
}

std::string status() {
    if (!provider_active()) return "fips provider not active";
    std::string out = "fips provider active";
    OSSL_PROVIDER* prov = OSSL_PROVIDER_load(nullptr, "fips"); // bumps refcount, already loaded
    if (prov) {
        const char* version = nullptr;
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_VERSION, const_cast<char**>(&version), 0),
            OSSL_PARAM_construct_end()
        };
        if (OSSL_PROVIDER_get_params(prov, params) == 1 && version) out += std::string(" (") + version + ")";
        OSSL_PROVIDER_unload(prov);
    }
    ERR_clear_error();
    return out;
}

} // namespace aegis::fips
