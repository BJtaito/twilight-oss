add_library(twilight_native SHARED
    src/twilight_native.c
    src/twilight_pe.c
)

target_compile_definitions(twilight_native PRIVATE TWILIGHT_NATIVE_BUILD)
target_include_directories(twilight_native
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(MSVC)
    target_compile_options(twilight_native PRIVATE /W4 /WX)
else()
    target_compile_options(twilight_native PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_link_libraries(twilight_native PRIVATE m)
endif()

set_target_properties(twilight_native PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
)

foreach(CONFIG Debug Release RelWithDebInfo MinSizeRel)
    string(TOUPPER ${CONFIG} CONFIG_UPPER)
    set_target_properties(twilight_native PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY_${CONFIG_UPPER} ${CMAKE_BINARY_DIR}/bin
        LIBRARY_OUTPUT_DIRECTORY_${CONFIG_UPPER} ${CMAKE_BINARY_DIR}/bin
        ARCHIVE_OUTPUT_DIRECTORY_${CONFIG_UPPER} ${CMAKE_BINARY_DIR}/lib
    )
endforeach()

if(TW_BUILD_TESTS)
    add_executable(twilight_native_test tests/test_native.c)
    target_link_libraries(twilight_native_test PRIVATE twilight_native)
    set_target_properties(twilight_native_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    )
    foreach(CONFIG Debug Release RelWithDebInfo MinSizeRel)
        string(TOUPPER ${CONFIG} CONFIG_UPPER)
        set_target_properties(twilight_native_test PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY_${CONFIG_UPPER} ${CMAKE_BINARY_DIR}/bin
        )
    endforeach()
    add_test(NAME twilight_native_test COMMAND twilight_native_test)
endif()
