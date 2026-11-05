cmake_minimum_required(VERSION 3.22.1)
project("vortex_shield")

add_library(
    vortex_shield
    SHARED
    vortex_shield_jni.cpp
)

target_compile_options(vortex_shield PRIVATE -O2 -fvisibility=hidden)
