#include "aegis/crypto_interface.hpp"
#include "aegis/common.hpp"
#include "aegis/kdf.hpp"
#include "aegis/suite.hpp"
#include "pq_backend.hpp"
#include <algorithm>
#include <stdexcept>
#include <string>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>

namespace aegis::crypto {

// hybrid kem: classical ecdh (x25519 / x448 / p-256 / p-384) + ml-kem, combined x-wing style.
//   public key  = classical_pub || mlkem_pub
//   secret key  = classical_priv || mlkem_priv
//   ciphertext  = classical_eph_pub || mlkem_ct
//   shared key  = hkdf(ss_mlkem || ss_classical || classical_eph_pub || classical_peer_pub, label)
class hybrid_kem : public ikem_engine {
private:
    const suite_params& suite_;
    size_t kem_pub_len_ = 0;
    size_t kem_priv_len_ = 0;
    size_t kem_ct_len_ = 0;
    size_t kem_ss_len_ = 0;
    std::string combiner_label_;

    [[nodiscard]] bool is_ec() const noexcept { return suite_.classical_nid == EVP_PKEY_EC; }

    // --- nist curves (p-256 / p-384): sp 800-56a ecdh ---

    // import a peer point with full public key validation (on curve, right order, not infinity)
    [[nodiscard]] evp_pkey_ptr ec_import_public(std::span<const uint8_t> point) const {
        if (point.size() != suite_.classical_pub_len || point[0] != 0x04) {
            throw std::invalid_argument("invalid ec public key encoding (uncompressed point expected)");
        }
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>(suite_.classical_group), 0),
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, const_cast<uint8_t*>(point.data()), point.size()),
            OSSL_PARAM_construct_end()
        };
        evp_pkey_ctx_ptr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
        EVP_PKEY* raw = nullptr;
        if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) <= 0 || EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
            ERR_clear_error();
            throw security_error("invalid ec public key: point rejected");
        }
        evp_pkey_ptr pkey(raw);

        evp_pkey_ctx_ptr check(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr));
        if (!check || EVP_PKEY_public_check(check.get()) != 1) {
            ERR_clear_error();
            throw security_error("invalid ec public key: failed full public key validation");
        }
        return pkey;
    }

    // rebuild our own keypair from the internal blob (scalar || point)
    [[nodiscard]] evp_pkey_ptr ec_import_keypair(std::span<const uint8_t> blob) const {
        auto scalar = blob.first(suite_.classical_scalar_len);
        auto point = blob.subspan(suite_.classical_scalar_len, suite_.classical_pub_len);

        std::unique_ptr<BIGNUM, raii_deleter<BIGNUM, BN_clear_free>> d(BN_secure_new());
        std::unique_ptr<OSSL_PARAM_BLD, raii_deleter<OSSL_PARAM_BLD, OSSL_PARAM_BLD_free>> bld(OSSL_PARAM_BLD_new());
        if (!d || !bld || !BN_bin2bn(scalar.data(), static_cast<int>(scalar.size()), d.get()) ||
            !OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, suite_.classical_group, 0) ||
            !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY, d.get()) ||
            !OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size())) {
            throw std::runtime_error("ec key import setup failed");
        }
        OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld.get());
        if (!params) throw std::runtime_error("ec key import setup failed");

        evp_pkey_ctx_ptr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
        EVP_PKEY* raw = nullptr;
        const bool ok = ctx && EVP_PKEY_fromdata_init(ctx.get()) > 0 && EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_KEYPAIR, params) > 0;
        OSSL_PARAM_free(params); // the scalar sits in the secure segment (BN_secure_new) and is cleansed
        if (!ok) {
            ERR_clear_error();
            throw std::invalid_argument("invalid ec private key");
        }
        return evp_pkey_ptr(raw);
    }

    void ec_keygen(std::vector<uint8_t>& pub, secure_vector& priv) const {
        evp_pkey_ptr pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", suite_.classical_group));
        if (!pkey) {
            ERR_clear_error();
            throw std::runtime_error("ec keygen failed");
        }

        pub.assign(suite_.classical_pub_len, 0);
        size_t pub_len = 0;
        if (EVP_PKEY_get_octet_string_param(pkey.get(), OSSL_PKEY_PARAM_PUB_KEY, pub.data(), pub.size(), &pub_len) != 1 ||
            pub_len != suite_.classical_pub_len || pub[0] != 0x04) {
            throw std::runtime_error("ec public key export failed");
        }

        BIGNUM* raw_d = nullptr;
        if (EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_PRIV_KEY, &raw_d) != 1) {
            throw std::runtime_error("ec private key export failed");
        }
        std::unique_ptr<BIGNUM, raii_deleter<BIGNUM, BN_clear_free>> d(raw_d);

        priv.assign(suite_.classical_priv_len, 0);
        if (BN_bn2binpad(d.get(), priv.data(), static_cast<int>(suite_.classical_scalar_len)) != static_cast<int>(suite_.classical_scalar_len)) {
            wipe(priv);
            throw std::runtime_error("ec private key export failed");
        }
        std::copy(pub.begin(), pub.end(), priv.begin() + static_cast<std::ptrdiff_t>(suite_.classical_scalar_len));
    }

    // --- shared entry points (x25519 / x448 / p-256 / p-384) ---

    // generate a classical keypair and export raw bytes
    void classical_keygen(std::vector<uint8_t>& pub, secure_vector& priv) const {
        if (is_ec()) return ec_keygen(pub, priv);

        evp_pkey_ctx_ptr pctx(EVP_PKEY_CTX_new_id(suite_.classical_nid, nullptr));
        if (!pctx || EVP_PKEY_keygen_init(pctx.get()) <= 0) {
            throw std::runtime_error("classical keygen init failed");
        }

        EVP_PKEY* raw_pkey = nullptr;
        if (EVP_PKEY_keygen(pctx.get(), &raw_pkey) <= 0) {
            throw std::runtime_error("classical keygen failed");
        }
        evp_pkey_ptr pkey(raw_pkey);

        size_t pub_len = suite_.classical_pub_len;
        size_t priv_len = suite_.classical_priv_len;
        pub.assign(pub_len, 0);
        priv.assign(priv_len, 0);

        if (EVP_PKEY_get_raw_public_key(pkey.get(), pub.data(), &pub_len) != 1 || pub_len != suite_.classical_pub_len ||
            EVP_PKEY_get_raw_private_key(pkey.get(), priv.data(), &priv_len) != 1 || priv_len != suite_.classical_priv_len) {
            throw std::runtime_error("classical key export failed");
        }
    }

    // our classical public key from the private blob (needed by the combiner)
    [[nodiscard]] std::vector<uint8_t> classical_public_from_private(std::span<const uint8_t> priv) const {
        if (is_ec()) {
            auto point = priv.subspan(suite_.classical_scalar_len, suite_.classical_pub_len);
            return {point.begin(), point.end()};
        }

        evp_pkey_ptr pkey(EVP_PKEY_new_raw_private_key(suite_.classical_nid, nullptr, priv.data(), priv.size()));
        if (!pkey) throw std::invalid_argument("invalid classical private key");

        std::vector<uint8_t> pub(suite_.classical_pub_len);
        size_t pub_len = pub.size();
        if (EVP_PKEY_get_raw_public_key(pkey.get(), pub.data(), &pub_len) != 1 || pub_len != pub.size()) {
            throw std::runtime_error("classical public key recovery failed");
        }
        return pub;
    }

    // ecdh with every return value checked. x25519 / x448: openssl refuses low order points
    // (all-zero shared secret). p-256 / p-384: full public key validation before derive.
    [[nodiscard]] secure_vector classical_derive(std::span<const uint8_t> my_priv, std::span<const uint8_t> peer_pub) const {
        evp_pkey_ptr peer_pkey;
        evp_pkey_ptr my_pkey;
        if (is_ec()) {
            peer_pkey = ec_import_public(peer_pub);
            my_pkey = ec_import_keypair(my_priv);
        } else {
            peer_pkey.reset(EVP_PKEY_new_raw_public_key(suite_.classical_nid, nullptr, peer_pub.data(), peer_pub.size()));
            my_pkey.reset(EVP_PKEY_new_raw_private_key(suite_.classical_nid, nullptr, my_priv.data(), my_priv.size()));
            if (!peer_pkey || !my_pkey) throw std::invalid_argument("invalid classical key material");
        }

        evp_pkey_ctx_ptr derive_ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, my_pkey.get(), nullptr));
        if (!derive_ctx || EVP_PKEY_derive_init(derive_ctx.get()) <= 0 ||
            EVP_PKEY_derive_set_peer(derive_ctx.get(), peer_pkey.get()) <= 0) {
            ERR_clear_error();
            throw security_error("ecdh setup failed: peer key rejected");
        }

        size_t secret_len = 0;
        if (EVP_PKEY_derive(derive_ctx.get(), nullptr, &secret_len) <= 0 || secret_len == 0) {
            throw std::runtime_error("ecdh length query failed");
        }
        secure_vector secret(secret_len);
        if (EVP_PKEY_derive(derive_ctx.get(), secret.data(), &secret_len) <= 0 || secret_len != secret.size()) {
            ERR_clear_error();
            throw security_error("ecdh derivation failed: peer sent a low order or invalid point");
        }

        // belt and braces: never feed an all-zero classical secret into the combiner
        uint8_t acc = 0;
        for (auto b : secret) acc |= b;
        if (acc == 0) throw security_error("ecdh produced an all-zero shared secret");

        return secret;
    }

    // x-wing style combiner: binds both secrets plus the classical public values,
    // so the hybrid stays secure if either the classical curve or ml-kem is broken
    [[nodiscard]] secure_vector combine(std::span<const uint8_t> ss_pq, std::span<const uint8_t> ss_classical,
                                        std::span<const uint8_t> classical_eph_pub,
                                        std::span<const uint8_t> classical_peer_pub) const {
        secure_vector ikm;
        ikm.reserve(ss_pq.size() + ss_classical.size() + classical_eph_pub.size() + classical_peer_pub.size());
        ikm.insert(ikm.end(), ss_pq.begin(), ss_pq.end());
        ikm.insert(ikm.end(), ss_classical.begin(), ss_classical.end());
        ikm.insert(ikm.end(), classical_eph_pub.begin(), classical_eph_pub.end());
        ikm.insert(ikm.end(), classical_peer_pub.begin(), classical_peer_pub.end());

        return hkdf(suite_.md(), {}, ikm, label_bytes(combiner_label_), 32);
    }

public:
    explicit hybrid_kem(const suite_params& suite) : suite_(suite) {
        const auto& p = pq::kem_params_for(suite_.kem_alg);
        kem_pub_len_ = p.public_key;
        kem_priv_len_ = p.secret_key;
        kem_ct_len_ = p.ciphertext;
        kem_ss_len_ = p.shared_secret;
        combiner_label_ = "aegispqc/v1 hybrid kem " + std::string(suite_.name);
    }

    [[nodiscard]] size_t public_key_size() const noexcept override { return suite_.classical_pub_len + kem_pub_len_; }
    [[nodiscard]] size_t secret_key_size() const noexcept override { return suite_.classical_priv_len + kem_priv_len_; }
    [[nodiscard]] size_t ciphertext_size() const noexcept override { return suite_.classical_pub_len + kem_ct_len_; }

    [[nodiscard]] key_pair generate_keypair() override {
        key_pair pair;

        // generate classical keypair
        std::vector<uint8_t> x_pub;
        secure_vector x_priv;
        classical_keygen(x_pub, x_priv);

        // generate ml-kem keypair
        std::vector<uint8_t> pq_pub;
        secure_vector pq_priv;
        pq::kem_active::kem_keypair(suite_.kem_alg, pq_pub, pq_priv);

        pair.public_key.reserve(public_key_size());
        pair.public_key.insert(pair.public_key.end(), x_pub.begin(), x_pub.end());
        pair.public_key.insert(pair.public_key.end(), pq_pub.begin(), pq_pub.end());

        pair.secret_key.reserve(secret_key_size());
        pair.secret_key.insert(pair.secret_key.end(), x_priv.begin(), x_priv.end());
        pair.secret_key.insert(pair.secret_key.end(), pq_priv.begin(), pq_priv.end());

        return pair;
    }

    [[nodiscard]] encapsulated_secret encapsulate(std::span<const uint8_t> peer_pubkey) override {
        if (peer_pubkey.size() != public_key_size()) {
            throw std::invalid_argument("invalid public key size");
        }

        // slice public keys with zero copy spans
        auto peer_x_pub = peer_pubkey.subspan(0, suite_.classical_pub_len);
        auto peer_pq_pub = peer_pubkey.subspan(suite_.classical_pub_len, kem_pub_len_);

        // ephemeral classical keypair only (no wasted ml-kem keygen)
        std::vector<uint8_t> eph_pub;
        secure_vector eph_priv;
        classical_keygen(eph_pub, eph_priv);

        // perform ecdh exchange
        auto x_shared_secret = classical_derive(eph_priv, peer_x_pub);

        // perform ml-kem encapsulation
        std::vector<uint8_t> pq_ct;
        secure_vector pq_shared_secret;
        pq::kem_active::kem_encaps(suite_.kem_alg, peer_pq_pub, pq_ct, pq_shared_secret);

        // combine ciphertexts and derive session key
        encapsulated_secret enc_out;
        enc_out.ciphertext.reserve(ciphertext_size());
        enc_out.ciphertext.insert(enc_out.ciphertext.end(), eph_pub.begin(), eph_pub.end());
        enc_out.ciphertext.insert(enc_out.ciphertext.end(), pq_ct.begin(), pq_ct.end());

        enc_out.shared_secret = combine(pq_shared_secret, x_shared_secret, eph_pub, peer_x_pub);
        return enc_out;
    }

    [[nodiscard]] secure_vector decapsulate(std::span<const uint8_t> ciphertext, std::span<const uint8_t> secret_key) override {
        // validate lengths before anything touches the buffers (network input)
        if (ciphertext.size() != ciphertext_size()) {
            throw std::invalid_argument("invalid ciphertext size");
        }
        if (secret_key.size() != secret_key_size()) {
            throw std::invalid_argument("invalid secret key size");
        }

        auto eph_x_pub = ciphertext.subspan(0, suite_.classical_pub_len);
        auto pq_ct = ciphertext.subspan(suite_.classical_pub_len, kem_ct_len_);

        auto x_priv = secret_key.subspan(0, suite_.classical_priv_len);
        auto pq_priv = secret_key.subspan(suite_.classical_priv_len, kem_priv_len_);

        // ecdh decapsulation
        auto x_shared_secret = classical_derive(x_priv, eph_x_pub);
        auto my_x_pub = classical_public_from_private(x_priv);

        // ml-kem decapsulation (implicit rejection: a bad ct yields a random secret,
        // which then fails key confirmation in the handshake)
        secure_vector pq_shared_secret;
        pq::kem_active::kem_decaps(suite_.kem_alg, pq_ct, pq_priv, pq_shared_secret);

        return combine(pq_shared_secret, x_shared_secret, eph_x_pub, my_x_pub);
    }
};

std::unique_ptr<ikem_engine> create_hybrid_kem(const suite_params& suite) {
    return std::make_unique<hybrid_kem>(suite);
}

} // namespace aegis::crypto
