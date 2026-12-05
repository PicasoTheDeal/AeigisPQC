cmake_minimum_required(VERSION 3.20)
project(aegispqc VERSION 0.4.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# --- Build Options ---
option(AEGIS_BUILD_DEMO        "Build the aegis_demo executable"            ON)
option(AEGIS_BUILD_TESTS       "Build the Catch2 unit tests"                ON)
option(AEGIS_BUILD_BENCHMARKS  "Build the aegis_bench executable"           ON)
option(AEGIS_BUILD_FUZZERS     "Build libFuzzer targets (requires clang)"   OFF)
option(AEGIS_ENABLE_SANITIZERS "Build everything with ASan + UBSan"         OFF)

if(AEGIS_ENABLE_SANITIZERS)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address,undefined)
endif()

# fuzz builds instrument the library too, otherwise libFuzzer is flying blind
if(AEGIS_BUILD_FUZZERS)
    add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address,undefined)
endif()

# --- Build Profile (which library does what) ---
#
#   performance (default) : ML-KEM, ECDH, AES, HKDF from OpenSSL 3.5+, ML-DSA from the vendored,
#                           formally verified mldsa-native (AVX2 / NEON). fast, production grade.
#   openssl               : everything from OpenSSL 3.5+ (slower ML-DSA signing)
#   fips                  : everything from the OpenSSL FIPS provider, P-256 / P-384 suites only,
#                           mldsa-native not compiled in. for FIPS 140-3 deployments.
#   liboqs                : ML-KEM / ML-DSA from liboqs (research and prototyping only)
set(AEGIS_PROFILE "performance" CACHE STRING "Build profile: performance, openssl, fips or liboqs")
set_property(CACHE AEGIS_PROFILE PROPERTY STRINGS performance openssl fips liboqs)
option(AEGIS_ENABLE_LIBOQS "Also compile the liboqs backend (cross-backend interop tests)" OFF)
option(AEGIS_MLDSA_NATIVE_ASM "Use mldsa-native's AVX2 (x86_64) / NEON (aarch64) assembly when the host supports it" ON)

set(AEGIS_USE_LIBOQS ${AEGIS_ENABLE_LIBOQS})
set(AEGIS_USE_MLDSA_NATIVE OFF)
set(AEGIS_MIN_OPENSSL 3.5) # first release with ML-KEM / ML-DSA

if(AEGIS_PROFILE STREQUAL "performance")
    set(AEGIS_USE_MLDSA_NATIVE ON)
elseif(AEGIS_PROFILE STREQUAL "openssl" OR AEGIS_PROFILE STREQUAL "fips")
    # nothing extra
elseif(AEGIS_PROFILE STREQUAL "liboqs")
    set(AEGIS_USE_LIBOQS ON)
    set(AEGIS_MIN_OPENSSL 3.0)
else()
    message(FATAL_ERROR "AEGIS_PROFILE must be performance, openssl, fips or liboqs (got '${AEGIS_PROFILE}')")
endif()

if(AEGIS_PROFILE STREQUAL "fips" AND AEGIS_ENABLE_LIBOQS)
    message(FATAL_ERROR "AEGIS_PROFILE=fips cannot be combined with AEGIS_ENABLE_LIBOQS")
endif()

# --- Dependencies ---
find_package(OpenSSL ${AEGIS_MIN_OPENSSL} REQUIRED)

if(AEGIS_USE_LIBOQS)
    # prefer liboqs' own cmake package (OQS::oqs), fall back to a plain library search
    find_package(liboqs CONFIG QUIET)
    if(TARGET OQS::oqs)
        set(AEGIS_OQS_TARGET OQS::oqs)
    else()
        find_library(OQS_LIB oqs REQUIRED)
        find_path(OQS_INCLUDE_DIR oqs/oqs.h REQUIRED)
        add_library(aegis_oqs UNKNOWN IMPORTED)
        set_target_properties(aegis_oqs PROPERTIES
            IMPORTED_LOCATION "${OQS_LIB}"
            INTERFACE_INCLUDE_DIRECTORIES "${OQS_INCLUDE_DIR}"
        )
        # installed consumers just link -loqs
        set(AEGIS_OQS_TARGET $<BUILD_INTERFACE:aegis_oqs> $<INSTALL_INTERFACE:oqs>)
    endif()
endif()

# --- Vendored mldsa-native (third_party/mldsa-native, unmodified upstream v2.1.0) ---
if(AEGIS_USE_MLDSA_NATIVE)
    enable_language(C)
    enable_language(ASM)
    set(CMAKE_C_STANDARD 99)
    include(CheckCCompilerFlag)

    add_library(aegis_mldsa_native OBJECT src/crypto/mldsa_native/aegis_mldsa_all.c)
    target_include_directories(aegis_mldsa_native PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/mldsa-native
        ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/mldsa_native
    )
    target_compile_definitions(aegis_mldsa_native PRIVATE MLD_CONFIG_FILE="aegis_mldsa_config.h")
    target_link_libraries(aegis_mldsa_native PRIVATE OpenSSL::Crypto) # rng: RAND_bytes
    set_target_properties(aegis_mldsa_native PROPERTIES POSITION_INDEPENDENT_CODE ON)

    # native backend: compile-time selection, the binary then needs a cpu with these features
    set(AEGIS_MLDSA_ASM_MODE "portable C")
    if(AEGIS_MLDSA_NATIVE_ASM)
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64")
            check_c_compiler_flag("-mavx2 -mbmi2 -mpopcnt" AEGIS_CC_HAS_AVX2)
            set(AEGIS_HOST_HAS_AVX2 ON)
            if(EXISTS "/proc/cpuinfo")
                file(READ "/proc/cpuinfo" AEGIS_CPUINFO)
                if(NOT AEGIS_CPUINFO MATCHES " avx2" OR NOT AEGIS_CPUINFO MATCHES " bmi2")
                    set(AEGIS_HOST_HAS_AVX2 OFF)
                endif()
            endif()
            if(AEGIS_CC_HAS_AVX2 AND AEGIS_HOST_HAS_AVX2)
                set(AEGIS_MLDSA_ASM_MODE "AVX2")
                set(AEGIS_MLDSA_ARCH_FLAGS -mavx2 -mbmi2 -mpopcnt)
            endif()
        elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64")
            set(AEGIS_MLDSA_ASM_MODE "NEON")
        endif()
    endif()

    if(NOT AEGIS_MLDSA_ASM_MODE STREQUAL "portable C")
        target_sources(aegis_mldsa_native PRIVATE src/crypto/mldsa_native/aegis_mldsa_asm.S)
        target_compile_definitions(aegis_mldsa_native PRIVATE AEGIS_MLDSA_NATIVE_BACKEND)
        target_compile_options(aegis_mldsa_native PRIVATE ${AEGIS_MLDSA_ARCH_FLAGS})
    endif()
endif()

message(STATUS "AegisPQC profile: ${AEGIS_PROFILE} | OpenSSL ${OPENSSL_VERSION} | mldsa-native: ${AEGIS_USE_MLDSA_NATIVE} (${AEGIS_MLDSA_ASM_MODE}) | liboqs: ${AEGIS_USE_LIBOQS}")

# --- Core Library ---
add_library(aegispqc_core
    src/crypto/hybrid_kem.cpp
    src/crypto/mldsa_signer.cpp
    src/crypto/aead.cpp
    src/crypto/kdf.cpp
    src/crypto/pq_params.cpp
    src/crypto/backend_openssl.cpp
    src/policy/suite.cpp
    src/policy/policy_manager.cpp
    src/policy/fips.cpp
    src/session/trust_store.cpp
    src/session/aegis_session.cpp
    src/net/frame.cpp
    src/c_api.cpp
)
add_library(AegisPQC::core ALIAS aegispqc_core)

target_include_directories(aegispqc_core PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

target_link_libraries(aegispqc_core PUBLIC OpenSSL::Crypto)

if(AEGIS_USE_LIBOQS)
    target_sources(aegispqc_core PRIVATE src/crypto/backend_liboqs.cpp)
    target_compile_definitions(aegispqc_core PRIVATE AEGIS_HAVE_LIBOQS)
    target_link_libraries(aegispqc_core PUBLIC ${AEGIS_OQS_TARGET})
endif()
if(AEGIS_USE_MLDSA_NATIVE)
    # objects go straight into libaegispqc_core, nothing extra to install or link
    target_sources(aegispqc_core PRIVATE src/crypto/backend_mldsa_native.cpp $<TARGET_OBJECTS:aegis_mldsa_native>)
    target_compile_definitions(aegispqc_core PRIVATE AEGIS_HAVE_MLDSA_NATIVE)
endif()

# which backend does what
if(AEGIS_PROFILE STREQUAL "performance")
    target_compile_definitions(aegispqc_core PRIVATE AEGIS_SIG_BACKEND_MLDSA_NATIVE)
elseif(AEGIS_PROFILE STREQUAL "fips")
    target_compile_definitions(aegispqc_core PRIVATE AEGIS_FIPS_BUILD)
elseif(AEGIS_PROFILE STREQUAL "liboqs")
    target_compile_definitions(aegispqc_core PRIVATE AEGIS_KEM_BACKEND_LIBOQS AEGIS_SIG_BACKEND_LIBOQS)
endif()

# warnings + basic hardening for our own code only
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(aegispqc_core PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion -fstack-protector-strong)
endif()
set_target_properties(aegispqc_core PROPERTIES POSITION_INDEPENDENT_CODE ON EXPORT_NAME core)

# --- Demo Executable ---
if(AEGIS_BUILD_DEMO)
    add_executable(aegis_demo src/main.cpp)
    target_link_libraries(aegis_demo PRIVATE aegispqc_core)
endif()

# --- Unit Tests Setup ---
if(AEGIS_BUILD_TESTS)
    enable_testing()

    include(FetchContent)
    find_package(Catch2 3 QUIET)

    if(NOT Catch2_FOUND)
        FetchContent_Declare(
            Catch2
            GIT_REPOSITORY https://github.com/catchorg/Catch2.git
            GIT_TAG        v3.5.2
        )
        FetchContent_MakeAvailable(Catch2)
    endif()

    add_executable(aegis_tests
        tests/test_crypto.cpp
        tests/test_session.cpp
        tests/test_secure_memory.cpp
        tests/test_aead.cpp
        tests/test_frame.cpp
        tests/test_c_api.cpp
        tests/test_attack_regressions.cpp
    )

    target_link_libraries(aegis_tests PRIVATE aegispqc_core Catch2::Catch2WithMain)

    # backend interop: the same fips 203/204 bytes must work across every compiled backend
    target_sources(aegis_tests PRIVATE tests/test_backend_interop.cpp)
    target_include_directories(aegis_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(AEGIS_USE_LIBOQS)
        target_compile_definitions(aegis_tests PRIVATE AEGIS_HAVE_LIBOQS)
    endif()
    if(AEGIS_USE_MLDSA_NATIVE)
        target_compile_definitions(aegis_tests PRIVATE AEGIS_HAVE_MLDSA_NATIVE)
    endif()

    include(CTest)
    include(Catch)
    catch_discover_tests(aegis_tests)
endif()

# --- Benchmark Executable ---
if(AEGIS_BUILD_BENCHMARKS)
    add_executable(aegis_bench benchmarks/bench_crypto.cpp)
    target_link_libraries(aegis_bench PRIVATE aegispqc_core)
endif()

# --- Fuzz Targets (clang -fsanitize=fuzzer) ---
if(AEGIS_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "AEGIS_BUILD_FUZZERS needs clang (libFuzzer)")
    endif()
    add_executable(aegis_fuzz_handshake fuzz/fuzz_handshake.cpp)
    target_link_options(aegis_fuzz_handshake PRIVATE -fsanitize=fuzzer)
    target_link_libraries(aegis_fuzz_handshake PRIVATE aegispqc_core)
endif()

# --- Install & Packaging (find_package(AegisPQC) + pkg-config) ---
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS aegispqc_core
    EXPORT AegisPQCTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(DIRECTORY include/aegis DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(EXPORT AegisPQCTargets
    FILE AegisPQCTargets.cmake
    NAMESPACE AegisPQC::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/AegisPQC
)

configure_package_config_file(
    cmake/AegisPQCConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/AegisPQCConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/AegisPQC
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/AegisPQCConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMinorVersion
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/AegisPQCConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/AegisPQCConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/AegisPQC
)

if(AEGIS_USE_LIBOQS)
    set(AEGIS_PC_REQUIRES "libcrypto >= ${AEGIS_MIN_OPENSSL}, liboqs")
else()
    set(AEGIS_PC_REQUIRES "libcrypto >= ${AEGIS_MIN_OPENSSL}")
endif()
configure_file(aegispqc.pc.in ${CMAKE_CURRENT_BINARY_DIR}/aegispqc.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/aegispqc.pc DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
