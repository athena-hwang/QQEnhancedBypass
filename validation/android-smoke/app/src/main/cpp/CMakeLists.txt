cmake_minimum_required(VERSION 3.22.1)
project(ownedprobe LANGUAGES CXX)
add_library(ownedprobe SHARED probe.cpp)
target_compile_features(ownedprobe PRIVATE cxx_std_17)
