# ==============================================================================
# CMakeLists.txt  —  Project root
# ==============================================================================
# Project  : Lightweight DID/VC Stack for ESP32-WROOM-32E
# Toolchain: ESP-IDF v5.5.4
# Target   : ESP32-WROOM-32E
# Host OS  : Windows 10 (64-bit)
# Workflow : ESP-IDF Command Prompt 
#
# HOW THIS FILE IS USED
# ──────────────────────
# Never call cmake directly. Always use idf.py, which sets up the Xtensa cross-compiler, CMake toolchain, and Python environment for you.
#
# All idf.py commands must be run inside the ESP-IDF Command Prompt, which
# is launched from the Windows Start Menu:
#   Start → "ESP-IDF v5.5.4 CMD"         (Command Prompt )
#   Start → "ESP-IDF v5.5.4 PowerShell"  (PowerShell  — same env)
#
# COMMON COMMANDS (always run from the project root folder)
# ──────────────────────────────────────────────────────────
#   idf.py set-target esp32              Set the target chip (run once)
#   idf.py add-dependency "espressif/coap^4.3.4"  Install libcoap (run once)
#   idf.py menuconfig                    Open Kconfig menu (ncurses)
#   idf.py build                         Compile the project
#   idf.py -p COM3 flash                 Flash to the ESP32 (change COM3)
#   idf.py -p COM3 monitor               Open serial monitor (115200 baud)
#   idf.py -p COM3 flash monitor         Flash then immediately monitor
#   idf.py fullclean                     Delete build/ and rebuild next time
#   idf.py size-components               Show flash/SRAM per component
#
# PROJECT STRUCTURE
# ──────────────────
#   CMakeLists.txt          ← this file (project root)
#   main/
#     CMakeLists.txt        ← registers main application component
#     main.c                ← app_main() entry point
#   components/
#     did_vc_esp32/
#       CMakeLists.txt      ← registers the DID/VC library component
#       include/did_vc.h    ← public API (the only header to include)
#       src/*.c             ← library source files
#       ascon/              ← Ascon reference C (downloaded separately)
#   sdkconfig.defaults      ← pre-configured Kconfig values (commit this)
#   sdkconfig               ← generated on first build (do NOT commit)
#   build/                  ← build artefacts (do NOT commit)
#
# ==============================================================================

cmake_minimum_required(VERSION 3.16)

# include() loads the ESP-IDF toolchain file and all idf_component_register()
# macros. This line requires IDF_PATH to be set in the environment, which the
# ESP-IDF Command Prompt does automatically at launch.
include($ENV{IDF_PATH}/tools/cmake/project.cmake)

project(did_vc_demo)
