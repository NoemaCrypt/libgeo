cmake_minimum_required(VERSION 3.16)
project(libgeo_android_jni LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT TARGET geo)
    set(LIBGEO_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../.. ${CMAKE_CURRENT_BINARY_DIR}/libgeo)
endif()

add_library(geo_jni SHARED src/main/cpp/libgeo_jni.cpp)
set_target_properties(geo_jni PROPERTIES
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN YES
)

if(ANDROID)
    # Android NDK provides <jni.h> in the sysroot without FindJNI.
    target_link_libraries(geo_jni PRIVATE geo)
else()
    # This bridge only uses JNI. Headless JDKs do not ship the AWT headers.
    if(CMAKE_VERSION VERSION_LESS 3.24)
        find_package(JNI REQUIRED)
    else()
        find_package(JNI REQUIRED COMPONENTS JVM)
    endif()
    target_include_directories(geo_jni PRIVATE ${JNI_INCLUDE_DIRS})
    target_link_libraries(geo_jni PRIVATE geo)
endif()

target_include_directories(geo_jni PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../include)

if(CMAKE_SYSTEM_NAME MATCHES "Linux|Android")
    target_compile_options(geo_jni PRIVATE
        -Wall -Wextra -Wpedantic
        -fstack-protector-strong
        $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=2>
    )
    target_link_options(geo_jni PRIVATE
        -Wl,-z,relro
        -Wl,-z,now
        -Wl,-z,noexecstack
    )
endif()
