# Vendored: mldsa-native

  + Upstream: https://github.com/pq-code-package/mldsa-native (PQ Code Package, Linux Foundation)
  + Release: `v2.1.0` (commit `c9999d77599a9f0f0281ad745ad59a83f177b22c`, 2026-11-26)
  + Files: `mldsa/` source tree copied unmodified (`mldsa_native.c`, `mldsa_native.h`, `mldsa_native_asm.S`, `src/`)
  + License: Apache-2.0 OR ISC OR MIT (see `LICENSE`)

AegisPQC does not modify these files. Configuration lives in `src/crypto/mldsa_native/aegis_mldsa_config.h`
and the three parameter sets are compiled by `src/crypto/mldsa_native/aegis_mldsa_all.c`.

To update: replace this folder with the `mldsa/` tree of a newer tag, update the line above,
rebuild and run `./build/aegis_tests "[interop]"`.
