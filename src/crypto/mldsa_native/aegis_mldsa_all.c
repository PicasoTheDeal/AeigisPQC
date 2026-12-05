/*
 * builds ml-dsa-44, ml-dsa-65 and ml-dsa-87 from the vendored mldsa-native
 * monolithic source, shared code (fips202, ntt, ...) compiled only once.
 */
#include <openssl/rand.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>

/* rng hook declared in aegis_mldsa_config.h */
int aegis_mldsa_randombytes(uint8_t *out, size_t outlen);
int aegis_mldsa_randombytes(uint8_t *out, size_t outlen)
{
    if (outlen > (size_t)INT_MAX) return -1;
    return RAND_bytes(out, (int)outlen) == 1 ? 0 : -1;
}

/* level-independent code goes in with the first level */
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED 1
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.c"
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED
#undef MLD_CONFIG_PARAMETER_SET

/* later levels reuse it */
#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.c"
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#undef MLD_CONFIG_PARAMETER_SET

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
