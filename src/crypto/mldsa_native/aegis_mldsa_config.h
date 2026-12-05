/*
 * AegisPQC configuration for the vendored mldsa-native (third_party/mldsa-native).
 * Selected with -DMLD_CONFIG_FILE="aegis_mldsa_config.h".
 */
#ifndef AEGIS_MLDSA_CONFIG_H
#define AEGIS_MLDSA_CONFIG_H

/* all three parameter sets (44 / 65 / 87) in one library, symbols aegis_mldsa44_* etc. */
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_NAMESPACE_PREFIX aegis_mldsa

/* everything lives in one compilation unit, keep internals out of the symbol table */
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

/* native backends (avx2 on x86_64, neon on aarch64), switched on by cmake */
#if defined(AEGIS_MLDSA_NATIVE_BACKEND)
#define MLD_CONFIG_USE_NATIVE_BACKEND_ARITH
#define MLD_CONFIG_ARITH_BACKEND_FILE "native/meta.h"
#define MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202
#define MLD_CONFIG_FIPS202_BACKEND_FILE "fips202/native/auto.h"
#endif

/* randomness for keygen and hedged signing comes from openssl's csprng */
#define MLD_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "src/sys.h"
int aegis_mldsa_randombytes(uint8_t *out, size_t outlen); /* 0 on success */
static MLD_INLINE int mld_randombytes(uint8_t *ptr, size_t len)
{
    return aegis_mldsa_randombytes(ptr, len);
}
#endif /* !__ASSEMBLER__ */

#if defined(MLD_CONFIG_MULTILEVEL_BUILD)
#define MLD_DEFAULT_NAMESPACE_PREFIX PQCP_MLDSA_NATIVE_MLDSA
#endif

#endif /* AEGIS_MLDSA_CONFIG_H */
