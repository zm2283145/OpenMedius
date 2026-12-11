string(RANDOM LENGTH 12 ALPHABET 0123456789abcdef suffix)
set(root "${CMAKE_CURRENT_BINARY_DIR}/web-export-${suffix}")

foreach(site IN ITEMS player admin)
    set(dir "${root}/${site}")
    execute_process(COMMAND "${SERVER}" export-web "${site}" "${dir}"
        RESULT_VARIABLE result OUTPUT_QUIET ERROR_VARIABLE error)
    if(NOT result STREQUAL "0")
        message(FATAL_ERROR "${site} export failed: ${error}")
    endif()
    file(READ "${dir}/index.html" html)
    file(READ "${dir}/site.js" script)
    file(READ "${dir}/site.css" css)
    if(NOT html MATCHES "href=\"/site\\.css\"" OR NOT html MATCHES "src=\"/site\\.js\""
        OR html MATCHES "<style|nonce=" OR NOT css MATCHES ":root" OR NOT script MATCHES "/api/session")
        message(FATAL_ERROR "${site} export must link static assets and use the same-origin API")
    endif()
    if((site STREQUAL "admin" AND NOT script MATCHES "/api/status")
        OR (site STREQUAL "player" AND NOT script MATCHES "/api/activity"))
        message(FATAL_ERROR "${site} export contains the wrong web application")
    endif()
endforeach()

execute_process(COMMAND "${SERVER}" export-web admin "${root}/player"
    RESULT_VARIABLE result OUTPUT_QUIET ERROR_VARIABLE error)
if(result STREQUAL "0" OR NOT error MATCHES "output directory must be empty")
    message(FATAL_ERROR "export must not overwrite an existing site")
endif()
file(REMOVE_RECURSE "${root}")
