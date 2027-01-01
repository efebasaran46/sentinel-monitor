cmake_minimum_required(VERSION 3.20)

project(supheli_cpp_agent LANGUAGES CXX RC)

if(NOT WIN32)
    message(FATAL_ERROR "The C++ agent requires the Windows SDK.")
endif()

add_executable(cpp-agent
    src/agent_config.cpp
    src/alert_server.cpp
    src/cpu_temperature.cpp
    src/etw_utils.cpp
    src/file_inspection.cpp
    src/honeypot_shield.cpp
    src/http_client.cpp
    src/json.cpp
    src/main.cpp
    src/network_shield.cpp
    src/network_trace.cpp
    src/notifications.cpp
    src/process_collector.cpp
    src/process_control.cpp
    src/process_guard.cpp
    src/system_disk_io.cpp
    resource.rc
)
target_include_directories(cpp-agent PRIVATE include)
set_source_files_properties(resource.rc PROPERTIES
    INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/..")
set_property(SOURCE resource.rc APPEND PROPERTY OBJECT_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/../assets/sentinel.ico")
target_compile_features(cpp-agent PRIVATE cxx_std_17)
target_compile_definitions(cpp-agent PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _WIN32_WINNT=0x0A00
    WINVER=0x0A00
)
target_link_libraries(cpp-agent PRIVATE
    advapi32
    bcrypt
    crypt32
    fwpuclnt
    iphlpapi
    ole32
    pdh
    psapi
    rpcrt4
    shell32
    tdh
    wbemuuid
    winhttp
    wintrust
    ws2_32
)
if(MINGW)
    target_link_options(cpp-agent PRIVATE -static -static-libgcc -static-libstdc++)
endif()
