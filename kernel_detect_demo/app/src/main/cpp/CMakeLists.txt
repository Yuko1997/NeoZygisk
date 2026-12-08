cmake_minimum_required(VERSION 3.22.1)
project(kerneldetect CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(kerneldetect SHARED
    jni_bridge.cpp
    detector.cpp
    probes.cpp
    parsers.cpp
    rules.cpp
    model.cpp
    json_writer.cpp
)

target_include_directories(kerneldetect PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

target_compile_options(kerneldetect PRIVATE
    -Wall
    -Wextra
    -Wno-unused-parameter
    -fno-exceptions
    -fno-rtti
)

find_library(log-lib log)
target_link_libraries(kerneldetect ${log-lib})
