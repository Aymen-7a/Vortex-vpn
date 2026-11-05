cmake_minimum_required(VERSION 3.22.1)
project("vortex_shield" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(
    vortex_shield
    SHARED
    vortex_shield_jni.cpp
)

target_include_directories(vortex_shield PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(
    vortex_shield
    PRIVATE
    -O2
    -fvisibility=hidden
    -Wall
    -Wextra
    -Wno-unused-parameter
)
