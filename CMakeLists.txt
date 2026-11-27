cmake_minimum_required(VERSION 3.20)

project(twilight LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(TW_BUILD_TESTS "Build TWILIGHT native tests" ON)

if(TW_BUILD_TESTS)
    enable_testing()
endif()

add_subdirectory(native/twilight_native)

