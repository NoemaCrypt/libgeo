cmake_minimum_required(VERSION 3.15)
project(libgeo VERSION 0.3.1 LANGUAGES C CXX)

set(LIBGEO_SOVERSION 1)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

set(GEOCOIN_MACOS_ARM64 OFF)
if(CMAKE_SYSTEM_NAME STREQUAL "Darwin" AND
    (CMAKE_OSX_ARCHITECTURES STREQUAL "arm64" OR
     (NOT CMAKE_OSX_ARCHITECTURES AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm64|aarch64)$")))
    set(GEOCOIN_MACOS_ARM64 ON)
    add_compile_definitions(GEOCOIN_MACOS_ARM64=1)
endif()

option(LIBGEO_BUILD_SHARED "Build shared libgeo" ON)
option(LIBGEO_BUILD_STATIC "Build static libgeo" OFF)
option(LIBGEO_BUILD_TESTS "Build libgeo unit tests" OFF)
option(LIBGEO_BUILD_FUZZERS "Build libFuzzer targets (requires Clang)" OFF)
option(LIBGEO_HARDEN_BUILD "Enable compiler and linker hardening flags for libgeo" ON)
if(NOT LIBGEO_BUILD_SHARED AND NOT LIBGEO_BUILD_STATIC)
    message(FATAL_ERROR "Enable LIBGEO_BUILD_SHARED or LIBGEO_BUILD_STATIC")
endif()

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

if(WIN32)
    set(THREADS_PREFER_PTHREAD_FLAG OFF)
    add_compile_definitions(
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _WIN32_WINNT=0x0A00
        WINVER=0x0A00
        _CRT_SECURE_NO_WARNINGS
        _CRT_NONSTDC_NO_WARNINGS
    )
    if(MSVC OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        if(VCPKG_TARGET_TRIPLET MATCHES "static")
            set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        else()
            set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL")
        endif()
    endif()
endif()

if(LIBGEO_HARDEN_BUILD)
    if(UNIX AND NOT APPLE AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        add_compile_options(
            $<$<COMPILE_LANGUAGE:C>:-fstack-protector-strong>
            $<$<COMPILE_LANGUAGE:CXX>:-fstack-protector-strong>
        )
        add_compile_definitions(
            $<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>,$<CONFIG:MinSizeRel>>:_FORTIFY_SOURCE=2>
        )
        add_link_options(
            -Wl,-z,relro
            -Wl,-z,now
            -Wl,-z,noexecstack
        )
    elseif(APPLE AND CMAKE_CXX_COMPILER_ID MATCHES "AppleClang|Clang")
        add_compile_options(
            $<$<COMPILE_LANGUAGE:C>:-fstack-protector-strong>
            $<$<COMPILE_LANGUAGE:CXX>:-fstack-protector-strong>
        )
    elseif(MSVC)
        add_compile_options(
            $<$<COMPILE_LANGUAGE:C>:/GS>
            $<$<COMPILE_LANGUAGE:CXX>:/GS>
            $<$<AND:$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>,$<CONFIG:MinSizeRel>>,$<COMPILE_LANGUAGE:C>>:/guard:cf>
            $<$<AND:$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>,$<CONFIG:MinSizeRel>>,$<COMPILE_LANGUAGE:CXX>>:/guard:cf>
        )
        add_link_options(/DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA)
    endif()
endif()

# === Dependencies (no RocksDB, no Boost, no Qt) ===
find_package(OpenSSL REQUIRED)
if(GEOCOIN_MACOS_ARM64)
    get_target_property(_geocoin_openssl_include OpenSSL::Crypto
                        INTERFACE_INCLUDE_DIRECTORIES)
    if(_geocoin_openssl_include MATCHES "GStreamer")
        get_filename_component(_geocoin_openssl_lib_dir
                               "${OPENSSL_CRYPTO_LIBRARY}" DIRECTORY)
        get_filename_component(_geocoin_openssl_prefix
                               "${_geocoin_openssl_lib_dir}" DIRECTORY)
        set(_geocoin_openssl_include "${_geocoin_openssl_prefix}/include")
    endif()
    if(EXISTS "${_geocoin_openssl_include}/openssl/core_names.h")
        set_target_properties(OpenSSL::Crypto OpenSSL::SSL PROPERTIES
            INTERFACE_INCLUDE_DIRECTORIES "${_geocoin_openssl_include}")
        set(OPENSSL_INCLUDE_DIR "${_geocoin_openssl_include}"
            CACHE PATH "OpenSSL headers matching the linked OpenSSL@3 dylib"
            FORCE)
    endif()
endif()

find_package(Threads REQUIRED)
include(cmake/GeographicLib.cmake)

set(GEOCOIN_OPTIONAL_MATH_LIBS "")
if(NOT WIN32)
    list(APPEND GEOCOIN_OPTIONAL_MATH_LIBS m)
endif()

# Pinned liboqs 0.15.0 (Falcon-512 & ML-KEM-768)
set(LIBOQS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/liboqs")
if(NOT EXISTS "${LIBOQS_DIR}/CMakeLists.txt")
    message(FATAL_ERROR "liboqs not found in ${LIBOQS_DIR}. "
                        "Initialize with: git submodule update --init --recursive")
endif()

file(READ "${LIBOQS_DIR}/CMakeLists.txt" LIBOQS_CMAKE_CONTENT)
string(REGEX MATCH "set\\(OQS_VERSION_MAJOR[ \t]+([0-9]+)\\)" _OQS_MAJOR_MATCH "${LIBOQS_CMAKE_CONTENT}")
set(LIBOQS_VERSION_MAJOR "${CMAKE_MATCH_1}")
string(REGEX MATCH "set\\(OQS_VERSION_MINOR[ \t]+([0-9]+)\\)" _OQS_MINOR_MATCH "${LIBOQS_CMAKE_CONTENT}")
set(LIBOQS_VERSION_MINOR "${CMAKE_MATCH_1}")
string(REGEX MATCH "set\\(OQS_VERSION_PATCH[ \t]+([0-9]+)\\)" _OQS_PATCH_MATCH "${LIBOQS_CMAKE_CONTENT}")
set(LIBOQS_VERSION_PATCH "${CMAKE_MATCH_1}")

if(NOT LIBOQS_VERSION_MAJOR STREQUAL "0" OR
   NOT LIBOQS_VERSION_MINOR STREQUAL "15" OR
   NOT LIBOQS_VERSION_PATCH STREQUAL "0")
    message(FATAL_ERROR "Unsupported liboqs version in ${LIBOQS_DIR}. "
                        "Required: 0.15.0, found: ${LIBOQS_VERSION_MAJOR}.${LIBOQS_VERSION_MINOR}.${LIBOQS_VERSION_PATCH}")
endif()

set(OQS_BUILD_ONLY_LIB ON CACHE BOOL "" FORCE)
set(OQS_MINIMAL_BUILD "KEM_ml_kem_768;SIG_falcon_512" CACHE STRING "" FORCE)
if(CMAKE_SYSTEM_NAME MATCHES "Linux|Darwin" AND
   CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64")
    set(OQS_ENABLE_KEM_ml_kem_768_x86_64 ON CACHE BOOL "" FORCE)
elseif(WIN32)
    set(OQS_ENABLE_KEM_ml_kem_768_x86_64 OFF CACHE BOOL "" FORCE)
endif()
add_subdirectory(liboqs EXCLUDE_FROM_ALL)

# === Vendored minimal GeoCoin core/crypto/multisig ===
set(GEOCOIN_VENDOR_DIR "${CMAKE_CURRENT_SOURCE_DIR}/vendor/geocoin")

add_library(geocoin_cpu STATIC
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/node/cpu_capacity.cpp
)
target_include_directories(geocoin_cpu
    PUBLIC ${GEOCOIN_VENDOR_DIR}/include
    PRIVATE ${GEOCOIN_VENDOR_DIR}/src
)
target_link_libraries(geocoin_cpu PUBLIC Threads::Threads)
target_compile_features(geocoin_cpu PUBLIC cxx_std_20)

add_library(geocoin_crypto STATIC
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/geo_area.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/signatures.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/oqs_init.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/falcon512.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/ml_kem768.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/addresses.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/challenge_response.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/encryption.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/ioke_sha256.c
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/ioke_ripemd160.c
)
if((CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i[3-6]86") AND
   (CMAKE_C_COMPILER_ID MATCHES "GNU|Clang"))
    target_sources(geocoin_crypto PRIVATE
        ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/ioke_sha256_x86_sha_ni.c)
    set_source_files_properties(
        ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/ioke_sha256_x86_sha_ni.c
        PROPERTIES COMPILE_OPTIONS "-msha;-mssse3;-msse4.1"
    )
    target_compile_definitions(geocoin_crypto PRIVATE IOKE_SHA256_HAVE_X86_SHA_NI=1)
endif()
if(GEOCOIN_MACOS_ARM64)
    target_sources(geocoin_crypto PRIVATE
        ${GEOCOIN_VENDOR_DIR}/src/geocoin/crypto/ioke_sha256_arm64_sha2.c)
endif()
target_include_directories(geocoin_crypto
    PUBLIC ${GEOCOIN_VENDOR_DIR}/include
    PRIVATE
        ${GEOCOIN_VENDOR_DIR}/src
        ${CMAKE_CURRENT_BINARY_DIR}/liboqs/include
        ${CMAKE_CURRENT_SOURCE_DIR}/liboqs/src
        ${CMAKE_CURRENT_SOURCE_DIR}/liboqs/src/common/pqclean_shims
)
target_compile_features(geocoin_crypto PUBLIC cxx_std_20)
target_link_libraries(geocoin_crypto
    PUBLIC
        OpenSSL::SSL
        OpenSSL::Crypto
        falcon_512_clean
        common
        ${GEOCOIN_OPTIONAL_MATH_LIBS}
)
set(LIBGEO_OQS_OBJECTS falcon_512_clean common)
if(TARGET falcon_512_avx2)
    list(APPEND LIBGEO_OQS_OBJECTS falcon_512_avx2)
    target_link_libraries(geocoin_crypto PUBLIC falcon_512_avx2)
    target_compile_definitions(geocoin_crypto PRIVATE GEOCOIN_FALCON512_AVX2=1)
endif()
foreach(_oqs_obj
        ml_kem_768_ref
        ml_kem_768_x86_64
        ml_kem_768_aarch64
        xkcp_low_keccakp_1600_plain64
        xkcp_low_keccakp_1600times4_serial
        xkcp_low_keccakp_1600_avx2
        xkcp_low_keccakp_1600times4_avx2
        sha3_avx512vl_low)
    if(TARGET ${_oqs_obj})
        target_sources(geocoin_crypto PRIVATE $<TARGET_OBJECTS:${_oqs_obj}>)
        list(APPEND LIBGEO_OQS_OBJECTS ${_oqs_obj})
    endif()
endforeach()

add_library(geocoin_core STATIC
    src/geojson_codec.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/transaction.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/transaction_ser.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/transaction_fields.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/transaction_sign.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/transaction_coinbase.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/transaction_card.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/transaction_sidechain.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/transaction_nft.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/transaction_foundation.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/transaction_multisig.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/transaction_cadastral.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/block.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/merkle.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/core/genesis.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/nft/nft_types.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/nft/geodesy.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/nft/geometry_index.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/nft/geometry_codec.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/nft/nft_validator.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/utils/logger.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/utils/metrics.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/utils/logging.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/utils/config.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/utils/activation_manifest.cpp
)
target_include_directories(geocoin_core
    PUBLIC ${GEOCOIN_VENDOR_DIR}/include
    PRIVATE ${GEOCOIN_VENDOR_DIR}/src
)
target_compile_features(geocoin_core PUBLIC cxx_std_20)
target_link_libraries(geocoin_core
    PUBLIC geocoin_crypto geocoin_cpu
    PRIVATE GeographicLib::GeographicLib
)
geocoin_strict_geodesy(geocoin_core)

add_library(geocoin_multisig STATIC
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/wallet/multisig.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/wallet/angle_store.cpp
    ${GEOCOIN_VENDOR_DIR}/src/geocoin/wallet/multisig_verifier.cpp
)
target_include_directories(geocoin_multisig
    PUBLIC ${GEOCOIN_VENDOR_DIR}/include
    PRIVATE ${GEOCOIN_VENDOR_DIR}/src
)
target_compile_features(geocoin_multisig PUBLIC cxx_std_20)
target_link_libraries(geocoin_multisig PUBLIC geocoin_core geocoin_crypto)

# === Public libgeo SDK targets ===
set(LIBGEO_PUBLIC_HEADERS
    include/libgeo/libgeo.h
)
set(LIBGEO_SOURCES
    src/libgeo.cpp
)

if(LIBGEO_BUILD_SHARED)
    add_library(geo SHARED ${LIBGEO_SOURCES} ${LIBGEO_PUBLIC_HEADERS})
    add_library(libgeo::geo ALIAS geo)
    target_compile_definitions(geo PRIVATE LIBGEO_EXPORTS)
    target_include_directories(geo
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
        PRIVATE
            ${GEOCOIN_VENDOR_DIR}/include
            ${GEOCOIN_VENDOR_DIR}/src
    )
    target_link_libraries(geo PRIVATE geocoin_core geocoin_crypto geocoin_multisig OpenSSL::Crypto)
    set_target_properties(geo PROPERTIES
        OUTPUT_NAME "geo"
        VERSION "${PROJECT_VERSION}"
        SOVERSION "${LIBGEO_SOVERSION}"
        C_VISIBILITY_PRESET hidden
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
    )
    if(UNIX AND NOT APPLE)
        set(_libgeo_version_script "${CMAKE_CURRENT_SOURCE_DIR}/cmake/libgeo.map")
        target_link_options(geo PRIVATE
            "-Wl,--version-script=${_libgeo_version_script}"
            "-Wl,--exclude-libs,ALL"
        )
        set_property(TARGET geo APPEND PROPERTY LINK_DEPENDS "${_libgeo_version_script}")
    elseif(APPLE)
        set(_libgeo_export_list "${CMAKE_CURRENT_SOURCE_DIR}/cmake/libgeo.exp")
        target_link_options(geo PRIVATE
            "-Wl,-exported_symbols_list,${_libgeo_export_list}"
        )
        set_property(TARGET geo APPEND PROPERTY LINK_DEPENDS "${_libgeo_export_list}")
        set_target_properties(geo PROPERTIES
            MACOSX_RPATH ON
            INSTALL_NAME_DIR "@rpath"
        )
    elseif(WIN32)
        set_target_properties(geo PROPERTIES PREFIX "" IMPORT_PREFIX "" IMPORT_SUFFIX ".lib")
    endif()
endif()

if(LIBGEO_BUILD_STATIC)
    add_library(geo_static STATIC ${LIBGEO_SOURCES} ${LIBGEO_PUBLIC_HEADERS})
    add_library(libgeo::geo_static ALIAS geo_static)
    target_compile_definitions(geo_static PUBLIC LIBGEO_STATIC)
    target_include_directories(geo_static
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
        PRIVATE
            ${GEOCOIN_VENDOR_DIR}/include
            ${GEOCOIN_VENDOR_DIR}/src
    )
    # A static archive does not include the archives it links against. Use the
    # compiled objects directly so the installed .a also works outside this build.
    foreach(_target geocoin_core geocoin_cpu geocoin_crypto geocoin_multisig
                    geocoin_geographiclib ${LIBGEO_OQS_OBJECTS})
        target_sources(geo_static PRIVATE $<TARGET_OBJECTS:${_target}>)
    endforeach()
    target_link_libraries(geo_static PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads ${GEOCOIN_OPTIONAL_MATH_LIBS})
    # Consumers may enable only C and use a C linker driver.
    foreach(_runtime stdc++ c++ c++_shared c++_static)
        if(_runtime IN_LIST CMAKE_CXX_IMPLICIT_LINK_LIBRARIES)
            target_link_libraries(geo_static PRIVATE ${_runtime})
            set(LIBGEO_PC_CXX_RUNTIME "-l${_runtime}")
            break()
        endif()
    endforeach()
    set_target_properties(geo_static PROPERTIES
        C_VISIBILITY_PRESET hidden
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
    )
    if(WIN32)
        set_target_properties(geo_static PROPERTIES OUTPUT_NAME "geo_static")
    else()
        set_target_properties(geo_static PROPERTIES OUTPUT_NAME "geo")
    endif()
endif()

if(LIBGEO_BUILD_TESTS)
    enable_testing()
    foreach(_test test_libgeo test_vectors test_geometry test_geocoin)
        add_executable(${_test} tests/${_test}.cpp)
        if(TARGET geo)
            target_link_libraries(${_test} PRIVATE geo)
        else()
            target_link_libraries(${_test} PRIVATE geo_static)
        endif()
        add_test(NAME ${_test} COMMAND ${_test})
    endforeach()
    target_include_directories(test_libgeo PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_include_directories(test_vectors PRIVATE ${GEOCOIN_VENDOR_DIR}/include)
    target_include_directories(test_geometry PRIVATE ${GEOCOIN_VENDOR_DIR}/include)
    target_include_directories(test_geocoin PRIVATE ${GEOCOIN_VENDOR_DIR}/include)
    if(TARGET geo)
        # The C++ codec builds the fixtures, while the shared SDK exposes only C.
        target_link_libraries(test_geocoin PRIVATE geocoin_core)
    endif()
    target_compile_definitions(test_vectors PRIVATE
        LIBGEO_VECTORS_PATH="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/libgeo_vectors.json"
    )
endif()

if(LIBGEO_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "LIBGEO_BUILD_FUZZERS requires Clang with libFuzzer support")
    endif()
    foreach(_fuzz_name fuzz_tx_deserialize fuzz_address_and_sig fuzz_geometry_json)
        add_executable(${_fuzz_name} fuzz/${_fuzz_name}.cpp)
        target_compile_options(${_fuzz_name} PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
        target_link_options(${_fuzz_name} PRIVATE -fsanitize=fuzzer,address,undefined)
        if(TARGET geo)
            target_link_libraries(${_fuzz_name} PRIVATE geo)
        elseif(TARGET geo_static)
            target_link_libraries(${_fuzz_name} PRIVATE geo_static)
        else()
            message(FATAL_ERROR "LIBGEO_BUILD_FUZZERS requires LIBGEO_BUILD_SHARED or LIBGEO_BUILD_STATIC")
        endif()
    endforeach()
endif()

install(FILES ${LIBGEO_PUBLIC_HEADERS} DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/libgeo")

if(TARGET geo)
    install(TARGETS geo
        EXPORT libgeoTargets
        LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    )
    install(EXPORT libgeoTargets
        FILE libgeoTargets.cmake
        NAMESPACE libgeo::
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/libgeo"
    )
endif()

if(TARGET geo_static)
    install(TARGETS geo_static
        EXPORT libgeoStaticTargets
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    )
    install(EXPORT libgeoStaticTargets
        NAMESPACE libgeo::
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/libgeo"
    )
endif()

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/libgeoConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/libgeoConfig.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/libgeo"
)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/libgeoConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}"
    COMPATIBILITY SameMajorVersion
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/libgeoConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/libgeoConfigVersion.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/libgeo"
)

if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
    set(LIBGEO_PC_PREFIX_REL "")
    set(LIBGEO_PC_LIBDIR "${CMAKE_INSTALL_LIBDIR}")
else()
    file(RELATIVE_PATH LIBGEO_PC_PREFIX_REL
        "${CMAKE_CURRENT_BINARY_DIR}/${CMAKE_INSTALL_LIBDIR}/pkgconfig"
        "${CMAKE_CURRENT_BINARY_DIR}")
    string(REGEX REPLACE "/$" "" LIBGEO_PC_PREFIX_REL "${LIBGEO_PC_PREFIX_REL}")
    set(LIBGEO_PC_LIBDIR "\${exec_prefix}/${CMAKE_INSTALL_LIBDIR}")
endif()

if(IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
    set(LIBGEO_PC_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}")
else()
    set(LIBGEO_PC_INCLUDEDIR "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
endif()

set(LIBGEO_PC_LIBRARY geo)
set(LIBGEO_PC_CFLAGS "")
set(LIBGEO_PC_PRIVATE "")
if(TARGET geo_static)
    set(LIBGEO_PC_PRIVATE "Libs.private: -lssl -lcrypto")
    if(LIBGEO_PC_CXX_RUNTIME)
        string(APPEND LIBGEO_PC_PRIVATE " ${LIBGEO_PC_CXX_RUNTIME}")
    endif()
    if(UNIX)
        string(APPEND LIBGEO_PC_PRIVATE " -lm -pthread")
    endif()
    if(NOT TARGET geo)
        set(LIBGEO_PC_CFLAGS " -DLIBGEO_STATIC")
        if(WIN32)
            set(LIBGEO_PC_LIBRARY geo_static)
        endif()
    endif()
endif()

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/libgeo.pc.in"
    "${CMAKE_CURRENT_BINARY_DIR}/libgeo.pc"
    @ONLY
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/libgeo.pc"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
)
