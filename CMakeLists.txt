cmake_minimum_required(VERSION 3.22)
project(csreborn_launcher_cpp LANGUAGES CXX RC)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(WEBVIEW2_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/webview2/build/native/include")
set(WEBVIEW2_STATIC_LIB "${CMAKE_CURRENT_SOURCE_DIR}/third_party/webview2/build/native/x64/WebView2LoaderStatic.lib")

add_executable(csreborn-launcher WIN32
    src/main.cpp
    src/assets.cpp
    src/config.cpp
    src/game.cpp
    src/game_installer.cpp
    src/hwid.cpp
    src/protocol.cpp
    src/updater.cpp
    src/cloud_sync.cpp
    src/verifier.cpp
    src/workshop_sync.cpp
    src/backend_tunnel.cpp
    src/tls_transport.cpp
    src/popup_menu.cpp
    src/webview_host.cpp
    res/assets.rc
)

target_include_directories(csreborn-launcher PRIVATE
    src
    third_party
    "${WEBVIEW2_INCLUDE}"
)

target_compile_definitions(csreborn-launcher PRIVATE
    UNICODE
    _UNICODE
    NOMINMAX
    WIN32_LEAN_AND_MEAN
)

file(GLOB LAUNCHER_UI_FILES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/ui/*")
set_source_files_properties(res/assets.rc PROPERTIES
    OBJECT_DEPENDS "${LAUNCHER_UI_FILES};${CMAKE_CURRENT_SOURCE_DIR}/assets/manifest.tsv;${CMAKE_CURRENT_SOURCE_DIR}/res/app.ico;${CMAKE_CURRENT_SOURCE_DIR}/res/app.manifest"
)

if (MSVC)
    target_compile_options(csreborn-launcher PRIVATE /utf-8 /W3 /EHsc /guard:cf /sdl)
    target_link_options(csreborn-launcher PRIVATE /MANIFEST:NO /guard:cf /DEPENDENTLOADFLAG:0x800)
    set_property(TARGET csreborn-launcher PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

target_link_libraries(csreborn-launcher PRIVATE
    "${WEBVIEW2_STATIC_LIB}"
    user32
    gdi32
    dwmapi
    shell32
    shlwapi
    ole32
    oleaut32
    uuid
    advapi32
    bcrypt
    comctl32
    version
    winhttp
    ws2_32
    secur32
)

# Unit tests binary for config + launch options + protocol + ECDSA updater + Steam Cloud CFG + verifier + workshop sync
add_executable(csreborn-launcher-tests
    src/tests.cpp
    src/config.cpp
    src/game.cpp
    src/game_installer.cpp
    src/hwid.cpp
    src/protocol.cpp
    src/updater.cpp
    src/cloud_sync.cpp
    src/verifier.cpp
    src/workshop_sync.cpp
)
target_include_directories(csreborn-launcher-tests PRIVATE src third_party)
target_compile_definitions(csreborn-launcher-tests PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
if (MSVC)
    target_compile_options(csreborn-launcher-tests PRIVATE /utf-8 /W3 /EHsc /guard:cf /sdl)
    target_link_options(csreborn-launcher-tests PRIVATE /guard:cf /DEPENDENTLOADFLAG:0x800)
    set_property(TARGET csreborn-launcher-tests PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()
target_link_libraries(csreborn-launcher-tests PRIVATE shell32 ole32 advapi32 bcrypt winhttp)

# Native Win32 + GDI+ Online Installer (RebornClientSetup.exe, zero WebView2 dependency)
add_executable(RebornClientSetup WIN32
    installer/installer_main.cpp
    installer/installer.rc
    src/config.cpp
    src/game.cpp
    src/updater.cpp
)
set_source_files_properties(installer/installer.rc PROPERTIES
    OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/res/app.ico;${CMAKE_CURRENT_SOURCE_DIR}/res/app.manifest;${CMAKE_CURRENT_SOURCE_DIR}/installer/reborn_wordmark.png"
)
target_include_directories(RebornClientSetup PRIVATE src third_party)
target_compile_definitions(RebornClientSetup PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
if (MSVC)
    target_compile_options(RebornClientSetup PRIVATE /utf-8 /W3 /EHsc /guard:cf /sdl)
    target_link_options(RebornClientSetup PRIVATE /MANIFEST:NO /guard:cf /DEPENDENTLOADFLAG:0x800)
    set_property(TARGET RebornClientSetup PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()
target_link_libraries(RebornClientSetup PRIVATE
    user32
    gdi32
    gdiplus
    dwmapi
    shell32
    shlwapi
    ole32
    oleaut32
    uuid
    advapi32
    bcrypt
    winhttp
)
