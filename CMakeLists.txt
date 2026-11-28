cmake_minimum_required(VERSION 3.10)
project(PreEvasion LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)

add_executable(pre_evasion pre_evasion.cpp)

target_link_libraries(pre_evasion PRIVATE
    ole32
    oleaut32
    wbemuuid
    advapi32
    psapi
)
