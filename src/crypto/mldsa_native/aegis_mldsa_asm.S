/*
 * native assembly (avx2 / neon) for the vendored mldsa-native. level independent,
 * so it is assembled once together with the shared code.
 */
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED 1
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native_asm.S"
