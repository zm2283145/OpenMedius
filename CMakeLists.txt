cmake_minimum_required(VERSION 3.20)
if(WIN32 AND NOT CMAKE_TRY_COMPILE_CONFIGURATION)
    set(CMAKE_TRY_COMPILE_CONFIGURATION Release)
endif()
project(OpenMedius VERSION 0.1.0 LANGUAGES CXX)

if(MSVC)
    string(REGEX REPLACE "(^| )/Zi($| )" "\\1/Z7\\2" CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG}")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(BUILD_TESTING "Build the OpenMedius unit and integration test suite" ON)
option(OPENMEDIUS_POSTGRES "Enable PostgreSQL player data storage (requires libpq)" OFF)

set(OPENMEDIUS_ONLINE_SOURCES
    src/port/online/online_hash.cpp
    src/port/online/online_protocol.cpp
    src/port/online/online_accounts.cpp
    src/port/online/online_server.cpp
    src/port/online/online_tcp.cpp
    src/port/online/online_rt.cpp
    src/port/online/online_rt_crypto.cpp
    src/port/online/online_dns.cpp
    src/port/online/online_client.cpp
    src/port/online/online_lobby.cpp
    src/port/online/online_mod_report.cpp
    src/port/online/online_stats.cpp
    src/port/online/online_files.cpp
    src/port/online/online_relay.cpp
    src/port/online/online_upnp.cpp
    src/port/online/online_portmap.cpp
    src/port/online/online_social.cpp
    src/port/online/online_sfco_svo.cpp
    src/port/online/online_postgres.cpp
    src/port/online/online_web_admin.cpp
    src/port/online/online_web_admin_page.cpp
    src/port/online/online_web_players.cpp
    src/port/online/online_web_players_page.cpp
)

add_library(omega_online STATIC ${OPENMEDIUS_ONLINE_SOURCES})
target_include_directories(omega_online PUBLIC src/port/online src/games)

set(UMBRELLANET_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../UmbrellaNet" CACHE PATH "Path to UmbrellaNet checkout")
if(EXISTS "${UMBRELLANET_DIR}/CMakeLists.txt")
    set(UMBRELLANET_BUILD_STANDALONE OFF CACHE BOOL "" FORCE)
    set(UMBRELLANET_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    add_subdirectory("${UMBRELLANET_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/umbrellanet")
    target_link_libraries(omega_online PUBLIC umbrellanet)
    target_compile_definitions(omega_online PUBLIC OPENMEDIUS_UMBRELLANET=1)
endif()

if(OPENMEDIUS_POSTGRES)
    find_package(PostgreSQL REQUIRED)
    target_compile_definitions(omega_online PRIVATE OPENMEDIUS_POSTGRES=1)
    target_link_libraries(omega_online PRIVATE PostgreSQL::PostgreSQL)
endif()

if(WIN32)
    target_link_libraries(omega_online PUBLIC ws2_32 iphlpapi)
    target_compile_definitions(omega_online PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(omega_online PUBLIC Threads::Threads)
endif()

if(MSVC)
    target_compile_options(omega_online PRIVATE /W4 /permissive- /EHsc)
else()
    target_compile_options(omega_online PRIVATE -Wall -Wextra)
endif()

# Primary server executable (keeps `omega_server` binary name for systemd/deployment compatibility)
add_executable(omega_server
    src/port/app/omega_server_main.cpp
    src/port/app/omega_server_load.cpp
)
target_link_libraries(omega_server PRIVATE omega_online)
if(MSVC)
    target_compile_options(omega_server PRIVATE /W4 /permissive- /EHsc)
else()
    target_compile_options(omega_server PRIVATE -Wall -Wextra)
endif()

# Also provide `openmedius` executable target
add_executable(openmedius
    src/port/app/omega_server_main.cpp
    src/port/app/omega_server_load.cpp
)
target_link_libraries(openmedius PRIVATE omega_online)
if(MSVC)
    target_compile_options(openmedius PRIVATE /W4 /permissive- /EHsc)
else()
    target_compile_options(openmedius PRIVATE -Wall -Wextra)
endif()

install(TARGETS omega_server openmedius RUNTIME DESTINATION bin)
install(PROGRAMS tools/deploy/render_discord_card.py DESTINATION bin)

if(BUILD_TESTING)
    enable_testing()
    add_executable(openmedius_tests
        tests/test_main.cpp
        tests/online_server_tests.cpp
        tests/online_player_auth_tests.cpp
        tests/online_web_players_tests.cpp
        tests/online_web_admin_tests.cpp
    )
    target_compile_definitions(openmedius_tests PRIVATE OMEGA_SERVER_STANDALONE=1)
    target_link_libraries(openmedius_tests PRIVATE omega_online)
    if(MSVC)
        target_compile_options(openmedius_tests PRIVATE /W4 /permissive- /EHsc /bigobj)
    else()
        target_compile_options(openmedius_tests PRIVATE -Wall -Wextra)
    endif()
    add_dependencies(openmedius_tests omega_server)
    add_test(NAME openmedius_tests COMMAND openmedius_tests)
    add_test(NAME openmedius_web_export
        COMMAND ${CMAKE_COMMAND} -DSERVER=$<TARGET_FILE:omega_server> -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/web_export.cmake)
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME openmedius_original_routing
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/original_routing_test.py $<TARGET_FILE:omega_server>)
        add_test(NAME openmedius_shared_medius
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/shared_medius_test.py $<TARGET_FILE:omega_server>)
        add_test(NAME openmedius_modular_workers
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/modular_workers_test.py $<TARGET_FILE:omega_server>)
    endif()
endif()
