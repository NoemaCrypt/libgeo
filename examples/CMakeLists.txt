cmake_minimum_required(VERSION 3.15)
project(libgeo_examples LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(libgeo 0.3.0 REQUIRED)

add_executable(quickstart_wallet quickstart_wallet.c)
target_link_libraries(quickstart_wallet PRIVATE libgeo::geo)

add_executable(nft_and_geometry nft_and_geometry.c)
target_link_libraries(nft_and_geometry PRIVATE libgeo::geo)
