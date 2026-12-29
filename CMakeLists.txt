cmake_minimum_required(VERSION 3.21)
project(pond VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# GCC 12 and older build some of pondd's coroutines wrong once optimising: the heap is damaged and pondd dies of it, on a join,
# a voice channel, wherever it happens to (docs/design.md, "Coroutines"). A debug build is right, so the tests can use one;
# anything faster needs GCC 13 or later, or Clang.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 13
   AND NOT (CMAKE_BUILD_TYPE STREQUAL "" OR CMAKE_BUILD_TYPE STREQUAL "Debug") AND NOT POND_ALLOW_OLD_GCC)
  message(FATAL_ERROR "GCC ${CMAKE_CXX_COMPILER_VERSION} builds pondd's coroutines wrong when optimising (docs/design.md, \"Coroutines\"). "
                      "Use GCC 13 or later (Debian 13, Ubuntu 24.04), or Clang; or a Debug build. "
                      "-DPOND_ALLOW_OLD_GCC=ON builds it anyway.")
endif()

# Homebrew: the system OpenSSL is LibreSSL, and MariaDB's client lives under its own prefix. Use Homebrew's default OpenSSL
# (3 or later): its headers are the ones in /opt/homebrew/include, which other libraries' include paths also bring in, so any
# other version would be compiled against one OpenSSL's headers and linked with another's library.
if(APPLE AND EXISTS /opt/homebrew)
  if(NOT OPENSSL_ROOT_DIR AND EXISTS /opt/homebrew/opt/openssl)
    set(OPENSSL_ROOT_DIR /opt/homebrew/opt/openssl)
  endif()
  list(APPEND CMAKE_PREFIX_PATH /opt/homebrew /opt/homebrew/opt/mariadb)
  set(ENV{MYSQL_DIR} /opt/homebrew/opt/mariadb)
endif()

# Drogon (HTTP, TLS, the MariaDB and Redis clients), built from source at a fixed release: distribution packages often leave
# out MariaDB or Redis. It needs MariaDB's C client, hiredis, jsoncpp and OpenSSL 3 (scripts/build.sh says how to get them).
include(FetchContent)
set(BUILD_CTL OFF CACHE BOOL "" FORCE)
set(BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(BUILD_BROTLI OFF CACHE BOOL "" FORCE)
set(BUILD_YAML_CONFIG OFF CACHE BOOL "" FORCE)
set(BUILD_ORM ON CACHE BOOL "" FORCE)
set(BUILD_REDIS ON CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(CMAKE_DISABLE_FIND_PACKAGE_pg TRUE)
set(CMAKE_DISABLE_FIND_PACKAGE_SQLite3 TRUE)
# patches/: Drogon leaves a connection open after a 204 even when the request asked for it to close, so a client that reads
# to the end waits for the idle timeout.
set(DROGON_PATCH ${CMAKE_CURRENT_SOURCE_DIR}/patches/drogon-close-after-no-content.patch)
FetchContent_Declare(drogon
  GIT_REPOSITORY https://github.com/drogonframework/drogon.git
  GIT_TAG v1.9.14
  GIT_SHALLOW TRUE
  GIT_SUBMODULES trantor
  PATCH_COMMAND sh -c "git apply --reverse --check ${DROGON_PATCH} 2>/dev/null || git apply ${DROGON_PATCH}")
FetchContent_MakeAvailable(drogon)
# Trantor builds with -Werror, and OpenSSL 4 deprecates calls it still makes
target_compile_options(trantor PRIVATE -Wno-error=deprecated-declarations)
if(NOT USE_MYSQL)
  message(FATAL_ERROR "Drogon was built without MariaDB: install MariaDB's C client (brew install mariadb / apt install libmariadb-dev)")
endif()

find_package(yaml-cpp REQUIRED)
if(NOT TARGET yaml-cpp::yaml-cpp AND TARGET yaml-cpp)   # before 0.8 (Debian 12) its target had no namespace
  add_library(yaml-cpp::yaml-cpp ALIAS yaml-cpp)
endif()
find_package(OpenSSL 3 REQUIRED)
# MariaDB's client, also used on its own for the lock an upgrade holds (src/db.cpp)
find_path(MARIADB_INCLUDE mysql.h PATH_SUFFIXES mariadb mysql REQUIRED)

# libpuddle-proto: the protocol's bytes (ids, chains, signatures, receipts, sealing), shared with Puddle and Levee. A git
# submodule: `git submodule update --init` after cloning.
if(NOT EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/third_party/protocol/lib/CMakeLists.txt)
  message(FATAL_ERROR "third_party/protocol is missing: run git submodule update --init")
endif()
add_subdirectory(third_party/protocol/lib EXCLUDE_FROM_ALL)

# Voice channels (docs/voice.md) need libdatachannel: the system's when it has one (Arch, Homebrew), otherwise built from
# source at a fixed release (Debian has no package). Without it Pond builds with no voice: `features` doesn't say `voice`.
option(POND_VOICE "Voice channels, with libdatachannel" ON)
set(POND_DATACHANNEL "")
if(POND_VOICE)
  find_package(LibDataChannel QUIET)
  if(LibDataChannel_FOUND)
    set(POND_DATACHANNEL LibDataChannel::LibDataChannel)
  else()
    set(NO_WEBSOCKET ON CACHE BOOL "" FORCE)
    set(NO_EXAMPLES ON CACHE BOOL "" FORCE)
    set(NO_TESTS ON CACHE BOOL "" FORCE)
    set(LIBSRTP_TEST_APPS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(libdatachannel
      GIT_REPOSITORY https://github.com/paullouisageneau/libdatachannel.git
      GIT_TAG v0.24.5
      GIT_SHALLOW TRUE
      GIT_SUBMODULES deps/libjuice deps/libsrtp deps/usrsctp deps/plog deps/json)
    FetchContent_MakeAvailable(libdatachannel)
    set(POND_DATACHANNEL LibDataChannel::LibDataChannelStatic)
  endif()
  message(STATUS "voice: with libdatachannel (${POND_DATACHANNEL})")
else()
  message(STATUS "voice: none (POND_VOICE off)")
endif()

add_library(pond_lib STATIC
  src/config.cpp
  src/crash.cpp
  src/db.cpp
  src/encoding.cpp
  src/files.cpp
  src/pictures.cpp
  src/dms.cpp
  src/identity.cpp
  src/json.cpp
  src/key.cpp
  src/locked.cpp
  src/seal.cpp
  src/ratelimit.cpp
  src/shared.cpp
  src/roles.cpp
  src/joining.cpp
  src/channel_roles.cpp
    src/pages.cpp
    src/access.cpp
    src/shop.cpp
    src/applications.cpp
  src/pond.cpp
  src/messages.cpp
  src/reqsig.cpp
  src/routes.cpp
  src/text.cpp
  src/tls.cpp
  src/voice.cpp
  src/voiceserver.cpp)
target_include_directories(pond_lib PUBLIC src)
target_include_directories(pond_lib PRIVATE ${MARIADB_INCLUDE})
if(POND_DATACHANNEL)
  # the forwarder itself, shared with Lagoon
  set(PUDDLE_SFU_DATACHANNEL ${POND_DATACHANNEL})
  add_subdirectory(third_party/protocol/voice EXCLUDE_FROM_ALL)
  target_link_libraries(pond_lib PUBLIC puddle_sfu)
endif()
target_link_libraries(pond_lib PUBLIC drogon yaml-cpp::yaml-cpp puddle_proto OpenSSL::Crypto ${POND_DATACHANNEL})
if(POND_DATACHANNEL)
  target_compile_definitions(pond_lib PUBLIC POND_HAVE_VOICE=1)
endif()
target_compile_options(pond_lib PRIVATE -Wall -Wextra)

add_executable(pondd src/pondd.cpp)
target_link_libraries(pondd PRIVATE pond_lib)
# names in the crash backtrace (src/crash.h), also in the stripped image: strip keeps the dynamic symbols
target_link_options(pondd PRIVATE -rdynamic)
add_executable(pondctl src/pondctl.cpp src/qr.cpp)
target_link_libraries(pondctl PRIVATE pond_lib)

# join and invite links are printed as QR codes too, where libqrencode is found
find_library(QRENCODE_LIBRARY qrencode)
find_path(QRENCODE_INCLUDE qrencode.h)
if(QRENCODE_LIBRARY AND QRENCODE_INCLUDE)
  target_compile_definitions(pondctl PRIVATE HAVE_QRENCODE)
  target_include_directories(pondctl PRIVATE ${QRENCODE_INCLUDE})
  target_link_libraries(pondctl PRIVATE ${QRENCODE_LIBRARY})
endif()
install(TARGETS pondd pondctl RUNTIME DESTINATION bin)

# --- tests: each starts a throwaway MariaDB and a real pondd (tests/harness.h) ----------
# e2e also needs a built Puddle (puddled) to join the Pond with. It is a separate program, found at PUDDLED, and the test is
# skipped without one.
set(PUDDLED ${CMAKE_CURRENT_SOURCE_DIR}/../puddle/build/puddled CACHE FILEPATH "A built puddled, for the e2e test")
enable_testing()
# protocol checks Pond against the Puddle Protocol's test vectors, from the submodule third_party/protocol (or
# POND_PROTOCOL_DIR).
foreach(t config identity protocol pond e2e voice scale)
  add_executable(${t}_test tests/${t}_test.cpp)
  target_link_libraries(${t}_test PRIVATE pond_lib OpenSSL::SSL)
  target_compile_options(${t}_test PRIVATE -Wall -Wextra)
  target_compile_definitions(${t}_test PRIVATE POND_BIN_DIR="${CMAKE_CURRENT_BINARY_DIR}" PUDDLED="${PUDDLED}"
                                               POND_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
  add_test(NAME ${t} COMMAND ${t}_test)
  set_tests_properties(${t} PROPERTIES TIMEOUT 420 SKIP_RETURN_CODE 77)
endforeach()
add_dependencies(pond_test pondd pondctl)
add_dependencies(e2e_test pondd pondctl)
add_dependencies(scale_test pondd pondctl)
add_dependencies(voice_test pondd pondctl) # voice is skipped (77) when built without voice
