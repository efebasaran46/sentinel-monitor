cmake_minimum_required(VERSION 3.20)

project(supheli_cpp_agent LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "The C++ agent requires the Windows SDK.")
endif()

add_executable(cpp-agent
    src/alert_server.cpp
    src/http_client.cpp
    src/main.cpp
    src/network_trace.cpp
    src/process_collector.cpp
)
target_include_directories(cpp-agent PRIVATE include)
target_compile_features(cpp-agent PRIVATE cxx_std_17)
target_compile_definitions(cpp-agent PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(cpp-agent PRIVATE
    advapi32
    iphlpapi
    psapi
    winhttp
    ws2_32
)
if(MINGW)
    target_link_options(cpp-agent PRIVATE -static -static-libgcc -static-libstdc++)
endif()