cmake_minimum_required(VERSION 3.20)
project(MiniLanVPN LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)

set(OPENSSL_ROOT_DIR "C:/Program Files/OpenSSL-Win64")
find_package(OpenSSL REQUIRED)

# Yerel ImGui dizini (arsivden ic ice klasor ciktiysa otomatik algilar)
set(IMGUI_DIR "C:/imgui-1.93.1")
if(EXISTS "${IMGUI_DIR}/imgui-1.93.1/imgui.cpp")
    set(IMGUI_DIR "${IMGUI_DIR}/imgui-1.93.1")
endif()

include(FetchContent)

set(NO_MEDIA ON CACHE BOOL "" FORCE)
set(NO_WEBSOCKET ON CACHE BOOL "" FORCE)
set(NO_EXAMPLES ON CACHE BOOL "" FORCE)
set(NO_TESTS ON CACHE BOOL "" FORCE)

FetchContent_Declare(
    libdatachannel
    GIT_REPOSITORY https://github.com/paullouisageneau/libdatachannel.git
    GIT_TAG v0.22.6
)
FetchContent_MakeAvailable(libdatachannel)

add_executable(MiniLanVPN WIN32
    src/main.cpp
    ${IMGUI_DIR}/imgui.cpp
    ${IMGUI_DIR}/imgui_draw.cpp
    ${IMGUI_DIR}/imgui_tables.cpp
    ${IMGUI_DIR}/imgui_widgets.cpp
    ${IMGUI_DIR}/backends/imgui_impl_win32.cpp
    ${IMGUI_DIR}/backends/imgui_impl_dx11.cpp
)

target_include_directories(MiniLanVPN PRIVATE
    include
    ${IMGUI_DIR}
    ${IMGUI_DIR}/backends
)

target_link_libraries(MiniLanVPN PRIVATE
    LibDataChannel::LibDataChannelStatic
    OpenSSL::SSL
    OpenSSL::Crypto
    d3d11
    dxgi
    ws2_32
    iphlpapi
    cabinet
    crypt32
)

# Cift tiklandiginda otomatik Yonetici Izni (UAC) ister
if(MSVC)
    target_link_options(MiniLanVPN PRIVATE "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'")
endif()

# OpenSSL DLL dosyalarini derleme klasorune (.exe yanina) otomatik kopyala
file(GLOB OPENSSL_DLLS "C:/Program Files/OpenSSL-Win64/bin/lib*-3-x64.dll")
if(OPENSSL_DLLS)
    add_custom_command(TARGET MiniLanVPN POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different ${OPENSSL_DLLS} $<TARGET_FILE_DIR:MiniLanVPN>
    )
endif()

# wintun.dll dosyasini derleme klasorune (.exe yanina) otomatik kopyala
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/bin/wintun.dll")
    add_custom_command(TARGET MiniLanVPN POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_CURRENT_SOURCE_DIR}/bin/wintun.dll"
            $<TARGET_FILE_DIR:MiniLanVPN>
    )
endif()