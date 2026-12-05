#pragma once
#include <vector>
#include <cstdint>
#include <cstddef>
#include <memory>
#include <span>
#include <limits>
#include <new>
#include <stdexcept>
#include <openssl/evp.h>
#include <openssl/crypto.h>

namespace aegis {

// Custom allocator that sanitizes memory with OPENSSL_cleanse upon deallocation
template <typename T>
struct secure_allocator {
    using value_type = T;

    secure_allocator() noexcept = default;
    template <typename U>
    constexpr secure_allocator(const secure_allocator<U>&) noexcept {}

    [[nodiscard]] T* allocate(std::size_t n) {
        if (n > std::numeric_limits<std::size_t>::max() / sizeof(T)) {
            throw std::bad_array_new_length();
        }
        return static_cast<T*>(::operator new(n * sizeof(T)));
    }

    void deallocate(T* p, std::size_t n) noexcept {
        if (p) {
            OPENSSL_cleanse(p, n * sizeof(T));
            ::operator delete(p);
        }
    }

    bool operator==(const secure_allocator&) const noexcept { return true; }
    bool operator!=(const secure_allocator&) const noexcept { return false; }
};

using secure_vector = std::vector<uint8_t, secure_allocator<uint8_t>>;

// wipe a secure_vector right now instead of waiting for its destructor
inline void wipe(secure_vector& v) noexcept {
    if (!v.empty()) OPENSSL_cleanse(v.data(), v.size());
    v.clear();
}

enum class security_level {
    nist_level_1,
    nist_level_3,
    nist_level_5
};

struct key_pair {
    std::vector<uint8_t> public_key;
    secure_vector secret_key; // Automatically zeroized on destruction
};

struct encapsulated_secret {
    std::vector<uint8_t> ciphertext;
    secure_vector shared_secret; // Automatically zeroized on destruction
};

// thrown when authentication fails: bad signature, unpinned peer, finished mismatch,
// aead tag mismatch, replayed record. always fatal for the session (fail closed)
class security_error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// classical + post-quantum key sizes (bytes)
constexpr size_t x25519_pub_len = 32;
constexpr size_t x25519_priv_len = 32;
constexpr size_t x448_pub_len = 56;
constexpr size_t x448_priv_len = 56;
constexpr size_t p256_pub_len = 65;    // uncompressed point 0x04 || x || y
constexpr size_t p256_scalar_len = 32;
constexpr size_t p384_pub_len = 97;
constexpr size_t p384_scalar_len = 48;
constexpr size_t mlkem512_pub_len = 800;
constexpr size_t mlkem768_pub_len = 1184;
constexpr size_t mlkem768_priv_len = 2400;
constexpr size_t mlkem1024_pub_len = 1568;

template <typename T, void (*FreeFunc)(T*)>
struct raii_deleter {
    void operator()(T* ptr) const {
        if (ptr) FreeFunc(ptr);
    }
};

using evp_pkey_ctx_ptr = std::unique_ptr<EVP_PKEY_CTX, raii_deleter<EVP_PKEY_CTX, EVP_PKEY_CTX_free>>;
using evp_pkey_ptr = std::unique_ptr<EVP_PKEY, raii_deleter<EVP_PKEY, EVP_PKEY_free>>;
using evp_md_ctx_ptr = std::unique_ptr<EVP_MD_CTX, raii_deleter<EVP_MD_CTX, EVP_MD_CTX_free>>;

} // namespace aegis
