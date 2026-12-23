cmake_minimum_required(VERSION 3.16)

project(ratchet-usb
        VERSION 0.5.0
        DESCRIPTION "Encrypted seed vault for over-the-top messaging"
        LANGUAGES CXX)

if(APPLE)
  message(FATAL_ERROR "Ratchet-USB supports Linux only.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(RATCHET_BUILD_TESTS "Build the unit tests" ON)
option(RATCHET_HARDENED "Enable hardening flags" ON)
option(RATCHET_BUILD_FUZZERS "Build the libFuzzer targets (clang only)" OFF)

find_program(CARGO_EXECUTABLE cargo REQUIRED)
find_package(Threads REQUIRED)
file(GLOB_RECURSE RATCHET_SPQR_RUST_SOURCES CONFIGURE_DEPENDS
     "${CMAKE_CURRENT_SOURCE_DIR}/rust/spqr_bridge/src/*.rs"
     "${CMAKE_CURRENT_SOURCE_DIR}/third_party/spqr/src/*.rs"
     "${CMAKE_CURRENT_SOURCE_DIR}/third_party/spqr/src/*.proto")
set(RATCHET_SPQR_ARCHIVE
    "${CMAKE_CURRENT_BINARY_DIR}/cargo/release/libratchet_spqr_bridge.a")
add_custom_command(
  OUTPUT "${RATCHET_SPQR_ARCHIVE}"
  COMMAND ${CMAKE_COMMAND} -E env
          "CARGO_TARGET_DIR=${CMAKE_CURRENT_BINARY_DIR}/cargo"
          ${CARGO_EXECUTABLE} build
          --manifest-path "${CMAKE_CURRENT_SOURCE_DIR}/rust/spqr_bridge/Cargo.toml"
          --release --locked
  DEPENDS ${RATCHET_SPQR_RUST_SOURCES}
          "${CMAKE_CURRENT_SOURCE_DIR}/rust/spqr_bridge/Cargo.toml"
          "${CMAKE_CURRENT_SOURCE_DIR}/rust/spqr_bridge/Cargo.lock"
          "${CMAKE_CURRENT_SOURCE_DIR}/third_party/spqr/Cargo.toml"
          "${CMAKE_CURRENT_SOURCE_DIR}/third_party/spqr/build.rs"
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
  VERBATIM)
add_custom_target(ratchet_spqr_build DEPENDS "${RATCHET_SPQR_ARCHIVE}")
add_library(ratchet_spqr STATIC IMPORTED GLOBAL)
set_target_properties(ratchet_spqr PROPERTIES
                      IMPORTED_LOCATION "${RATCHET_SPQR_ARCHIVE}")
add_dependencies(ratchet_spqr ratchet_spqr_build)

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)

# Shared by ratchet_core and the harnesses, so the library the fuzzer explores
# and the harness driving it agree on their sanitizer runtimes -- mixing them
# links but misreports.
set(RATCHET_FUZZ_FLAGS
    -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g)

# --- libsodium -------------------------------------------------------------
# The classical crypto dependency. pkg-config first, then a manual search so the
# build also works against a libsodium installed by hand on the USB toolchain.
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(SODIUM QUIET IMPORTED_TARGET libsodium)
  pkg_check_modules(LIBSECRET QUIET IMPORTED_TARGET libsecret-1)
endif()

if(TARGET PkgConfig::SODIUM)
  add_library(sodium::sodium ALIAS PkgConfig::SODIUM)
else()
  find_path(SODIUM_INCLUDE_DIR sodium.h)
  find_library(SODIUM_LIBRARY NAMES sodium libsodium)
  if(NOT SODIUM_INCLUDE_DIR OR NOT SODIUM_LIBRARY)
    message(FATAL_ERROR
            "libsodium not found. Install libsodium-dev / libsodium, or point "
            "CMAKE_PREFIX_PATH at your libsodium installation.")
  endif()
  add_library(sodium::sodium UNKNOWN IMPORTED)
  set_target_properties(sodium::sodium PROPERTIES
                        IMPORTED_LOCATION "${SODIUM_LIBRARY}"
                        INTERFACE_INCLUDE_DIRECTORIES "${SODIUM_INCLUDE_DIR}")
endif()

# crypto_kdf_hkdf_sha256_* landed in libsodium 1.0.19. On older releases the
# project compiles its own RFC 5869 HKDF on top of crypto_auth_hmacsha256; the
# two are byte-compatible and both are checked against the RFC test vectors.
include(CheckCXXSourceCompiles)
include(CMakePushCheckState)
cmake_push_check_state()
if(TARGET PkgConfig::SODIUM)
  set(CMAKE_REQUIRED_INCLUDES ${SODIUM_INCLUDE_DIRS})
  set(CMAKE_REQUIRED_LIBRARIES ${SODIUM_LIBRARIES})
  set(CMAKE_REQUIRED_LINK_OPTIONS ${SODIUM_LDFLAGS})
else()
  set(CMAKE_REQUIRED_INCLUDES ${SODIUM_INCLUDE_DIR})
  set(CMAKE_REQUIRED_LIBRARIES ${SODIUM_LIBRARY})
endif()
# A feature check must answer "does this symbol exist", and nothing else. It
# inherits CMAKE_CXX_FLAGS, so without this a warning-as-error build turns any
# diagnostic in the snippet below into "feature absent" -- and the failure is
# silent: the build simply uses the bundled HKDF and prints a status line. That
# is exactly what -Werror plus the nonnull arguments this snippet used to pass
# did. Suppressing -Werror for the check keeps a future warning from quietly
# reconfiguring the crypto.
if(NOT MSVC)
  set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS} -Wno-error")
endif()
check_cxx_source_compiles("
#include <sodium.h>
int main() {
  unsigned char prk[crypto_kdf_hkdf_sha256_KEYBYTES];
  unsigned char ikm[32] = {0};
  unsigned char okm[32];
  crypto_kdf_hkdf_sha256_extract(prk, ikm, sizeof ikm, ikm, sizeof ikm);
  return crypto_kdf_hkdf_sha256_expand(okm, sizeof okm, \"\", 0, prk);
}
" RATCHET_HAVE_SODIUM_HKDF)
cmake_pop_check_state()

# --- library ---------------------------------------------------------------
add_library(ratchet_core
            src/secure.cpp
            src/gui_format.cpp
            src/bip39.cpp
            src/bip39_wordlist.cpp
            src/passphrase.cpp
            src/kdf.cpp
            src/x25519.cpp
            src/pq.cpp
            src/identity.cpp
            src/prekey.cpp
            src/wire.cpp
            src/store.cpp
            src/message.cpp
            src/x3dh.cpp
            src/ratchet.cpp
            src/triple_ratchet.cpp
            src/spqr.cpp
            src/session.cpp
            src/group.cpp
            src/rollback.cpp
            src/vault.cpp
            src/terminal.cpp
            src/media.cpp
            src/file.cpp
            src/ephemeral.cpp
            src/clipboard.cpp
            src/cli.cpp
            src/app.cpp
            src/command_io.cpp
            src/commands.cpp
            src/screen.cpp
            src/i18n.cpp
            src/ui_model.cpp
            src/ui.cpp)

target_include_directories(ratchet_core PUBLIC
                           $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_link_libraries(ratchet_core PUBLIC sodium::sodium OpenSSL::Crypto
                      ratchet_spqr Threads::Threads ${CMAKE_DL_LIBS})
if(UNIX)
  target_link_libraries(ratchet_core PUBLIC m)
endif()
if(TARGET PkgConfig::LIBSECRET)
  target_link_libraries(ratchet_core PRIVATE PkgConfig::LIBSECRET)
  target_compile_definitions(ratchet_core PRIVATE RATCHET_HAVE_LIBSECRET)
else()
  message(WARNING "libsecret-1 not found: host rollback anchors are unavailable; USB-only mode will be reported")
endif()

if(RATCHET_HAVE_SODIUM_HKDF)
  target_compile_definitions(ratchet_core PUBLIC RATCHET_HAVE_SODIUM_HKDF)
else()
  message(STATUS
          "libsodium has no crypto_kdf_hkdf_sha256_*; using the built-in "
          "RFC 5869 HKDF-SHA256 (libsodium >= 1.0.19 is recommended)")
endif()

if(RATCHET_HARDENED AND NOT MSVC)
  target_compile_options(ratchet_core PRIVATE
                         -Wall -Wextra -Wpedantic -Wshadow -Wconversion
                         -fstack-protector-strong)
  # Bounds-checked forms of the libc calls the compiler can prove the size of.
  # This says nothing about core dumps, whatever an earlier version of this
  # comment claimed -- keeping secrets out of a dump is a run-time matter, and
  # it is harden_process() in src/secure.cpp that does it.
  target_compile_definitions(ratchet_core PRIVATE
    $<$<CONFIG:Release>:_FORTIFY_SOURCE=3>)
  target_compile_options(ratchet_core PRIVATE -fPIE)
  if(NOT WIN32)
    target_link_options(ratchet_core INTERFACE -Wl,-z,relro,-z,now)
  endif()
endif()

# Instrument the library itself, not just the harness: libFuzzer steers by
# coverage, and coverage it cannot see is code it will not explore.
if(RATCHET_BUILD_FUZZERS)
  target_compile_options(ratchet_core PUBLIC
                         -fsanitize=fuzzer-no-link,address,undefined
                         -fno-omit-frame-pointer -g)
  target_link_options(ratchet_core PUBLIC -fsanitize=address,undefined)
endif()

# --- executable ------------------------------------------------------------
add_executable(ratchet-usb src/main.cpp)
target_link_libraries(ratchet-usb PRIVATE ratchet_core)
if(RATCHET_HARDENED AND NOT MSVC)
  target_compile_options(ratchet-usb PRIVATE -Wall -Wextra -Wpedantic
                         -fstack-protector-strong -fPIE)
  if(NOT WIN32)
    target_link_options(ratchet-usb PRIVATE -pie -Wl,-z,relro,-z,now)
  endif()
endif()

# --- desktop GUI -----------------------------------------------------------
# A Qt6 Widgets front-end that drives the ratchet-usb binary as a child process.
# It does not link ratchet_core; when Qt6 is absent the subdirectory warns and
# skips the target, so the CLI build and its tests are unaffected.
option(RATCHET_BUILD_GUI "Build the Qt6 desktop GUI" ON)
if(RATCHET_BUILD_GUI)
  add_subdirectory(gui)
endif()

# --- tests -----------------------------------------------------------------
if(RATCHET_BUILD_TESTS)
  enable_testing()
  add_subdirectory(test)
endif()

if(RATCHET_BUILD_FUZZERS)
  add_subdirectory(test/fuzz)
endif()

# Measurement harnesses, off by default: they are not tests and nothing in CI
# depends on their output. bench/spqr_heal.cpp measures how many messages a
# conversation needs before SPQR and the classical ratchet recover from a
# state compromise.
option(RATCHET_BUILD_BENCH "Build the measurement harnesses in bench/" OFF)
if(RATCHET_BUILD_BENCH)
  add_executable(spqr_heal bench/spqr_heal.cpp)
  target_link_libraries(spqr_heal PRIVATE ratchet_core)
  target_compile_options(spqr_heal PRIVATE -Wall -Wextra -Wpedantic)
endif()

install(TARGETS ratchet-usb RUNTIME DESTINATION bin)
