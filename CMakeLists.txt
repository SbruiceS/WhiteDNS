cmake_minimum_required(VERSION 3.16)

project(WhiteDNS VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(CheckCXXCompilerFlag)
include(CheckCXXSourceCompiles)

option(WHITEDNS_ENABLE_NETWORK_TESTS "Enable live DNS smoke tests against public domains" OFF)
option(WHITEDNS_HARDENING "Enable compiler and linker hardening flags" ON)
option(WHITEDNS_WARNINGS "Enable strict compiler warnings" ON)
option(WHITEDNS_WERROR "Treat compiler warnings as errors" OFF)
option(WHITEDNS_ENABLE_SANITIZERS "Enable ASan + UBSan sanitizers" OFF)
option(WHITEDNS_ENABLE_FUZZING "Build libFuzzer harnesses (requires Clang)" OFF)
option(WHITEDNS_USE_SYSTEM_JSONCPP "Prefer system jsoncpp headers ahead of bundled include/json/json.h" OFF)

if(DEFINED ENV{SOURCE_DATE_EPOCH} AND NOT "$ENV{SOURCE_DATE_EPOCH}" STREQUAL "")
  message(STATUS "WhiteDNS: SOURCE_DATE_EPOCH=$ENV{SOURCE_DATE_EPOCH} detected for reproducible build.")
endif()

# Probe compiler/linker hardening flags safely across GCC, Clang, AppleClang, and MSVC.
set(_whitedns_has_san_or_fuzz FALSE)
if(WHITEDNS_ENABLE_SANITIZERS OR WHITEDNS_ENABLE_FUZZING)
  set(_whitedns_has_san_or_fuzz TRUE)
endif()

if(NOT MSVC)
  if(WHITEDNS_HARDENING)
    check_cxx_compiler_flag("-fstack-protector-strong" WHITEDNS_HAS_STACK_PROTECTOR_STRONG)
    check_cxx_compiler_flag("-fPIE" WHITEDNS_HAS_FPIE)
    check_cxx_compiler_flag("-ffile-prefix-map=${CMAKE_SOURCE_DIR}=." WHITEDNS_HAS_FFILE_PREFIX_MAP)

    # Probe _FORTIFY_SOURCE=3 at -O2; fall back to 2 on older toolchains/SDKs.
    set(_whitedns_fortify_level 2)
    set(_saved_required_flags "${CMAKE_REQUIRED_FLAGS}")
    set(CMAKE_REQUIRED_FLAGS "-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -Werror")
    check_cxx_source_compiles("#include <cstdio>\nint main(){return 0;}\n" WHITEDNS_HAS_FORTIFY_SOURCE_3)
    set(CMAKE_REQUIRED_FLAGS "${_saved_required_flags}")
    if(WHITEDNS_HAS_FORTIFY_SOURCE_3)
      set(_whitedns_fortify_level 3)
    endif()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
      check_cxx_compiler_flag("-fstack-clash-protection" WHITEDNS_HAS_STACK_CLASH_PROTECTION)
      if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|i[3-6]86)$")
        check_cxx_compiler_flag("-fcf-protection=full" WHITEDNS_HAS_FCF_PROTECTION)
      endif()

      set(_saved_required_link_options "${CMAKE_REQUIRED_LINK_OPTIONS}")
      set(CMAKE_REQUIRED_LINK_OPTIONS "-pie")
      check_cxx_source_compiles("int main(){return 0;}\n" WHITEDNS_HAS_LINK_PIE)
      set(CMAKE_REQUIRED_LINK_OPTIONS "-Wl,-z,relro,-z,now")
      check_cxx_source_compiles("int main(){return 0;}\n" WHITEDNS_HAS_LINK_RELRO_NOW)
      set(CMAKE_REQUIRED_LINK_OPTIONS "-Wl,-z,noexecstack")
      check_cxx_source_compiles("int main(){return 0;}\n" WHITEDNS_HAS_LINK_NOEXECSTACK)
      set(CMAKE_REQUIRED_LINK_OPTIONS "${_saved_required_link_options}")
    endif()
  endif()
endif()

function(whitedns_apply_security_flags target)
  get_target_property(_target_type ${target} TYPE)

  if(MSVC)
    target_compile_definitions(${target} PRIVATE NOMINMAX _CRT_SECURE_NO_WARNINGS)
    if(WHITEDNS_WARNINGS)
      target_compile_options(${target} PRIVATE /W4)
      if(WHITEDNS_WERROR)
        target_compile_options(${target} PRIVATE /WX)
      endif()
    endif()

    if(WHITEDNS_HARDENING)
      target_compile_options(${target} PRIVATE /GS /sdl)
      if(NOT _whitedns_has_san_or_fuzz)
        target_compile_options(${target} PRIVATE /guard:cf)
      endif()
      if(_target_type STREQUAL "EXECUTABLE")
        target_link_options(${target} PRIVATE /DYNAMICBASE /NXCOMPAT)
        if(NOT _whitedns_has_san_or_fuzz)
          target_link_options(${target} PRIVATE /guard:cf)
        endif()
        if(CMAKE_SIZEOF_VOID_P EQUAL 8 AND
           (CMAKE_CXX_COMPILER_ARCHITECTURE_ID MATCHES "^(x64|AMD64|x86_64)$" OR
            CMAKE_SYSTEM_PROCESSOR MATCHES "^(x64|AMD64|x86_64)$"))
          target_link_options(${target} PRIVATE /CETCOMPAT)
        endif()
      endif()
    endif()

    if(WHITEDNS_ENABLE_SANITIZERS)
      target_compile_options(${target} PRIVATE /fsanitize=address)
      target_link_options(${target} PRIVATE /fsanitize=address)
    endif()
  else()
    if(WHITEDNS_WARNINGS)
      target_compile_options(${target} PRIVATE -Wall -Wextra -Wformat=2 -Wformat-security)
      if(WHITEDNS_WERROR)
        target_compile_options(${target} PRIVATE -Werror)
      endif()
    endif()

    if(WHITEDNS_HARDENING)
      target_compile_options(${target} PRIVATE -Wformat -Wformat-security)
      if(WHITEDNS_HAS_STACK_PROTECTOR_STRONG)
        target_compile_options(${target} PRIVATE -fstack-protector-strong)
      endif()
      if(WHITEDNS_HAS_FFILE_PREFIX_MAP)
        target_compile_options(${target} PRIVATE "-ffile-prefix-map=${CMAKE_SOURCE_DIR}=.")
      endif()
      if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        if(WHITEDNS_HAS_STACK_CLASH_PROTECTION)
          target_compile_options(${target} PRIVATE -fstack-clash-protection)
        endif()
        if(WHITEDNS_HAS_FCF_PROTECTION)
          target_compile_options(${target} PRIVATE -fcf-protection=full)
        endif()
      endif()

      # Guard _FORTIFY_SOURCE to optimized configs and non-sanitizer builds.
      if(NOT _whitedns_has_san_or_fuzz)
        target_compile_options(${target} PRIVATE
          "$<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>,$<CONFIG:MinSizeRel>>:-U_FORTIFY_SOURCE>"
          "$<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>,$<CONFIG:MinSizeRel>>:-D_FORTIFY_SOURCE=${_whitedns_fortify_level}>"
        )
      endif()

      if(_target_type STREQUAL "EXECUTABLE")
        if(WHITEDNS_HAS_FPIE)
          target_compile_options(${target} PRIVATE -fPIE)
        endif()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT _whitedns_has_san_or_fuzz)
          if(WHITEDNS_HAS_LINK_PIE)
            target_link_options(${target} PRIVATE -pie)
          endif()
          if(WHITEDNS_HAS_LINK_RELRO_NOW)
            target_link_options(${target} PRIVATE -Wl,-z,relro,-z,now)
          endif()
          if(WHITEDNS_HAS_LINK_NOEXECSTACK)
            target_link_options(${target} PRIVATE -Wl,-z,noexecstack)
          endif()
        endif()
      elseif(_target_type STREQUAL "STATIC_LIBRARY")
        set_target_properties(${target} PROPERTIES POSITION_INDEPENDENT_CODE ON)
      endif()
    endif()

    if(WHITEDNS_ENABLE_SANITIZERS)
      target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
      target_link_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    endif()
  endif()
endfunction()

add_executable(whitedns
  src/main.cpp
  src/DnsClient.cpp
  src/Analyzer.cpp
  src/PortScanner.cpp
  src/SubdomainScanner.cpp
  src/SubdomainDsl.cpp
  src/HttpScanner.cpp
  src/FrameworkAudit.cpp
  src/Dnssec.cpp
  src/core/Wire.cpp
  src/core/Transport.cpp
  src/core/ResolverEngine.cpp
  src/core/DohClient.cpp
  src/core/Odoh.cpp
  src/core/OdohFilter.cpp
  src/core/OdohPolicy.cpp
  src/core/OdohLeakModels.cpp
  src/core/ResolverIntel.cpp
  src/core/DnssecPath.cpp
  src/core/PoisonClassifier.cpp
  src/core/ThreatEngine.cpp
  src/core/FaultReport.cpp
  src/core/VendorControls.cpp
  src/core/Intelligence.cpp
  src/core/ProtocolEngine.cpp
  src/core/TrafficPack.cpp
  src/core/DeepPack.cpp
  src/core/ThreatFeeds.cpp
  src/core/ScaleIntel.cpp
  src/core/DnsMath.cpp
  src/core/ChainTools.cpp
  src/core/Enrich.cpp
  src/core/StatDetect.cpp
  src/core/PoisonProof.cpp
  src/core/AxfrStream.cpp
  src/core/FilterEngine.cpp
  src/core/CliDraw.cpp
  src/core/ProTools.cpp
  src/core/QueryControl.cpp
  src/core/Monitor.cpp
  src/core/GraphIntel.cpp
  src/core/Topology.cpp
  src/core/StateMachine.cpp
  src/core/Store.cpp
  src/core/AgCode.cpp
  src/core/SiemExport.cpp
  src/core/DnsKnowledgeGraph.cpp
  src/core/TunnelingGuard.cpp
  src/core/AutomationEngine.cpp
  src/core/CryptoHardening.cpp
  src/core/LiveRuntime.cpp
  src/core/PassiveIngest.cpp
  src/core/ThreatIntelSync.cpp
  src/core/AdvancedGraphTda.cpp
  src/core/FabricMath.cpp
  src/core/TwinChecks.cpp
  src/core/RouteGuard.cpp
  src/core/DnsOracle.cpp
  src/core/ChaosGate.cpp
  src/core/SketchPack.cpp
  src/core/ChangeDetect.cpp
  src/core/TransportMetrics.cpp
  src/core/NetCalculus.cpp
  src/core/SpectralGraph.cpp
  src/core/StabilityCtrl.cpp
  src/core/PolicyVerify.cpp
  src/core/BanditProbe.cpp
  src/core/BayesDefense.cpp
  src/core/TemporalTda.cpp
  src/core/LabBridge.cpp
)

target_include_directories(whitedns PRIVATE include)

option(WHITEDNS_RELEASE "Require OpenSSL for a release build" OFF)
find_package(OpenSSL 3.0 QUIET)
if(NOT OpenSSL_FOUND)
  if(CMAKE_BUILD_TYPE STREQUAL "Release" OR WHITEDNS_RELEASE)
    find_package(OpenSSL REQUIRED)
  else()
    find_package(OpenSSL QUIET)
  endif()
  if(OpenSSL_FOUND)
    message(WARNING "WhiteDNS: OpenSSL ${OPENSSL_VERSION} found (< 3.0). ODoH EVP_PKEY/HPKE APIs require OpenSSL 3.0+.")
  endif()
endif()
if(OpenSSL_FOUND)
  message(STATUS "WhiteDNS: OpenSSL ${OPENSSL_VERSION} linked for DNSSEC and ODoH.")
  target_link_libraries(whitedns PRIVATE OpenSSL::SSL OpenSSL::Crypto)
  target_compile_definitions(whitedns PRIVATE WHITEDNS_HAVE_OPENSSL)
else()
  message(WARNING "WhiteDNS: OpenSSL not found. Debug build continues. A Release build requires it. Install libssl-dev, openssl-dev, or openssl-devel and reconfigure.")
endif()

option(WHITEDNS_FTXUI "Build interactive dashboard with FTXUI" OFF)
if(WHITEDNS_FTXUI)
  if(NOT EXISTS "${CMAKE_SOURCE_DIR}/third_party/FTXUI/CMakeLists.txt")
    message(FATAL_ERROR
      "WHITEDNS_FTXUI is ON, but third_party/FTXUI/CMakeLists.txt was not found. "
      "Vendor FTXUI into third_party/FTXUI or reconfigure with -DWHITEDNS_FTXUI=OFF.")
  endif()
  add_subdirectory(third_party/FTXUI)
  target_link_libraries(whitedns PRIVATE ftxui::screen ftxui::dom ftxui::component)
  target_compile_definitions(whitedns PRIVATE WHITEDNS_HAVE_FTXUI)
  message(STATUS "WhiteDNS: FTXUI linked for dashboard.")
endif()

# jsoncpp: vcpkg CONFIG first, then pkg-config with link dirs, then find_library.
# Note: bundled include/json/json.h is used by default because src/Analyzer.cpp and
# src/main.cpp currently call the non-standard Json::Value::asArray() extension.
# Set -DWHITEDNS_USE_SYSTEM_JSONCPP=ON to force system jsoncpp headers BEFORE include/.
set(JSONCPP_FOUND FALSE)
set(_whitedns_jsoncpp_target "")
find_package(jsoncpp CONFIG QUIET)
if(jsoncpp_FOUND)
  set(JSONCPP_FOUND TRUE)
  if(TARGET jsoncpp_lib)
    set(_whitedns_jsoncpp_target jsoncpp_lib)
  elseif(TARGET JsonCpp::JsonCpp)
    set(_whitedns_jsoncpp_target JsonCpp::JsonCpp)
  else()
    set(_whitedns_jsoncpp_target jsoncpp)
  endif()
  if(WHITEDNS_USE_SYSTEM_JSONCPP)
    get_target_property(_jsoncpp_inc ${_whitedns_jsoncpp_target} INTERFACE_INCLUDE_DIRECTORIES)
    if(_jsoncpp_inc)
      target_include_directories(whitedns BEFORE PRIVATE ${_jsoncpp_inc})
    endif()
  endif()
  target_link_libraries(whitedns PRIVATE ${_whitedns_jsoncpp_target})
  message(STATUS "WhiteDNS: jsoncpp via CMake CONFIG.")
endif()
if(NOT JSONCPP_FOUND)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(JSONCPP jsoncpp)
  endif()
  if(JSONCPP_FOUND)
    if(WHITEDNS_USE_SYSTEM_JSONCPP)
      target_include_directories(whitedns BEFORE PRIVATE ${JSONCPP_INCLUDE_DIRS})
    else()
      target_include_directories(whitedns PRIVATE ${JSONCPP_INCLUDE_DIRS})
    endif()
    if(JSONCPP_LIBRARY_DIRS)
      target_link_directories(whitedns PRIVATE ${JSONCPP_LIBRARY_DIRS})
    endif()
    target_link_libraries(whitedns PRIVATE ${JSONCPP_LIBRARIES})
    message(STATUS "WhiteDNS: jsoncpp via pkg-config.")
  endif()
endif()
if(NOT JSONCPP_FOUND)
  find_path(JSONCPP_INCLUDE_DIR json/json.h PATH_SUFFIXES jsoncpp)
  find_library(JSONCPP_LIBRARY NAMES jsoncpp)
  if(JSONCPP_INCLUDE_DIR AND JSONCPP_LIBRARY)
    set(JSONCPP_FOUND TRUE)
    if(WHITEDNS_USE_SYSTEM_JSONCPP)
      target_include_directories(whitedns BEFORE PRIVATE ${JSONCPP_INCLUDE_DIR})
    else()
      target_include_directories(whitedns PRIVATE ${JSONCPP_INCLUDE_DIR})
    endif()
    target_link_libraries(whitedns PRIVATE ${JSONCPP_LIBRARY})
    message(STATUS "WhiteDNS: jsoncpp via find_library.")
  endif()
endif()
if(NOT JSONCPP_FOUND)
  message(FATAL_ERROR "jsoncpp not found. Install libjsoncpp-dev, jsoncpp-devel, or vcpkg jsoncpp.")
endif()
if(WHITEDNS_USE_SYSTEM_JSONCPP)
  message(STATUS "WhiteDNS: WHITEDNS_USE_SYSTEM_JSONCPP=ON (system jsoncpp headers placed BEFORE include/).")
else()
  message(STATUS "WhiteDNS: using bounds-hardened bundled include/json/json.h (set -DWHITEDNS_USE_SYSTEM_JSONCPP=ON after migrating .asArray() callers).")
endif()

add_library(whitedns_core STATIC
  src/core/Wire.cpp
  src/core/Transport.cpp
  src/core/ResolverEngine.cpp
  src/core/DohClient.cpp
  src/core/Odoh.cpp
  src/core/OdohFilter.cpp
  src/core/OdohPolicy.cpp
  src/core/OdohLeakModels.cpp
  src/core/DnsMath.cpp
  src/core/GraphIntel.cpp
  src/core/Topology.cpp
  src/core/AgCode.cpp
  src/core/SiemExport.cpp
  src/core/DnsKnowledgeGraph.cpp
  src/core/TunnelingGuard.cpp
  src/core/AutomationEngine.cpp
  src/core/CryptoHardening.cpp
  src/core/LiveRuntime.cpp
  src/core/PassiveIngest.cpp
  src/core/ThreatIntelSync.cpp
  src/core/AdvancedGraphTda.cpp
  src/core/FabricMath.cpp
  src/core/TwinChecks.cpp
  src/core/RouteGuard.cpp
  src/core/DnsOracle.cpp
  src/core/ChaosGate.cpp
  src/core/SketchPack.cpp
  src/core/ChangeDetect.cpp
  src/core/TransportMetrics.cpp
  src/core/NetCalculus.cpp
  src/core/SpectralGraph.cpp
  src/core/StabilityCtrl.cpp
  src/core/PolicyVerify.cpp
  src/core/BanditProbe.cpp
  src/core/BayesDefense.cpp
  src/core/TemporalTda.cpp
  src/core/LabBridge.cpp
  src/DnsClient.cpp
)
target_include_directories(whitedns_core PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>
)
if(OpenSSL_FOUND)
  target_link_libraries(whitedns_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)
  target_compile_definitions(whitedns_core PUBLIC WHITEDNS_HAVE_OPENSSL)
endif()
if(WIN32)
  target_link_libraries(whitedns_core PUBLIC ws2_32)
endif()

whitedns_apply_security_flags(whitedns_core)
whitedns_apply_security_flags(whitedns)

add_executable(whitedns_test_wire tests/test_wire.cpp src/core/Wire.cpp src/DnsClient.cpp)
target_include_directories(whitedns_test_wire PRIVATE include)

add_executable(whitedns_test_graph tests/test_graph_topology.cpp src/core/GraphIntel.cpp src/core/Topology.cpp src/core/DnsMath.cpp src/core/AgCode.cpp)
target_include_directories(whitedns_test_graph PRIVATE include)

add_executable(whitedns_test_dns_math tests/test_dns_math.cpp src/core/DnsMath.cpp)
target_include_directories(whitedns_test_dns_math PRIVATE include)

add_executable(whitedns_test_research
  tests/test_research_suite.cpp
  src/core/SiemExport.cpp
  src/FrameworkAudit.cpp
  src/DnsClient.cpp
  src/Analyzer.cpp
  src/Dnssec.cpp
  src/core/DohClient.cpp
  src/core/Wire.cpp
  src/core/Transport.cpp
)
target_include_directories(whitedns_test_research PRIVATE include)
if(OpenSSL_FOUND)
  target_link_libraries(whitedns_test_research PRIVATE OpenSSL::SSL OpenSSL::Crypto)
  target_compile_definitions(whitedns_test_research PRIVATE WHITEDNS_HAVE_OPENSSL)
endif()
if(WIN32)
  target_link_libraries(whitedns_test_research PRIVATE ws2_32 winhttp)
endif()

add_executable(whitedns_test_odoh tests/test_odoh.cpp src/core/Odoh.cpp src/core/Wire.cpp src/DnsClient.cpp)
target_include_directories(whitedns_test_odoh PRIVATE include)
if(OpenSSL_FOUND)
  target_link_libraries(whitedns_test_odoh PRIVATE OpenSSL::SSL OpenSSL::Crypto)
  target_compile_definitions(whitedns_test_odoh PRIVATE WHITEDNS_HAVE_OPENSSL)
endif()

add_executable(whitedns_test_knowledge_graph tests/test_knowledge_graph.cpp)
target_link_libraries(whitedns_test_knowledge_graph PRIVATE whitedns_core)

add_executable(whitedns_test_tunneling_guard tests/test_tunneling_guard.cpp)
target_link_libraries(whitedns_test_tunneling_guard PRIVATE whitedns_core)

add_executable(whitedns_test_automation_engine tests/test_automation_engine.cpp)
target_link_libraries(whitedns_test_automation_engine PRIVATE whitedns_core)

add_executable(whitedns_test_crypto_hardening tests/test_crypto_hardening.cpp)
target_link_libraries(whitedns_test_crypto_hardening PRIVATE whitedns_core)

add_executable(whitedns_test_live_runtime tests/test_live_runtime.cpp)
target_link_libraries(whitedns_test_live_runtime PRIVATE whitedns_core)

add_executable(whitedns_test_passive_ingest tests/test_passive_ingest.cpp)
target_link_libraries(whitedns_test_passive_ingest PRIVATE whitedns_core)

add_executable(whitedns_test_threat_intel_sync tests/test_threat_intel_sync.cpp)
target_link_libraries(whitedns_test_threat_intel_sync PRIVATE whitedns_core)

add_executable(whitedns_test_advanced_graph_tda tests/test_advanced_graph_tda.cpp)
target_link_libraries(whitedns_test_advanced_graph_tda PRIVATE whitedns_core)

add_executable(whitedns_test_fabric_math tests/test_fabric_math.cpp)
target_link_libraries(whitedns_test_fabric_math PRIVATE whitedns_core)

add_executable(whitedns_test_twin_checks tests/test_twin_checks.cpp)
target_link_libraries(whitedns_test_twin_checks PRIVATE whitedns_core)

add_executable(whitedns_test_route_guard tests/test_route_guard.cpp)
target_link_libraries(whitedns_test_route_guard PRIVATE whitedns_core)

add_executable(whitedns_test_dns_oracle tests/test_dns_oracle.cpp)
target_link_libraries(whitedns_test_dns_oracle PRIVATE whitedns_core)

add_executable(whitedns_test_chaos_gate tests/test_chaos_gate.cpp)
target_link_libraries(whitedns_test_chaos_gate PRIVATE whitedns_core)

add_executable(whitedns_test_sketch_pack tests/test_sketch_pack.cpp)
target_link_libraries(whitedns_test_sketch_pack PRIVATE whitedns_core)

add_executable(whitedns_test_change_detect tests/test_change_detect.cpp)
target_link_libraries(whitedns_test_change_detect PRIVATE whitedns_core)

add_executable(whitedns_test_transport_metrics tests/test_transport_metrics.cpp)
target_link_libraries(whitedns_test_transport_metrics PRIVATE whitedns_core)

add_executable(whitedns_test_net_calculus tests/test_net_calculus.cpp)
target_link_libraries(whitedns_test_net_calculus PRIVATE whitedns_core)

add_executable(whitedns_test_spectral_graph tests/test_spectral_graph.cpp)
target_link_libraries(whitedns_test_spectral_graph PRIVATE whitedns_core)

add_executable(whitedns_test_stability_ctrl tests/test_stability_ctrl.cpp)
target_link_libraries(whitedns_test_stability_ctrl PRIVATE whitedns_core)

add_executable(whitedns_test_policy_verify tests/test_policy_verify.cpp)
target_link_libraries(whitedns_test_policy_verify PRIVATE whitedns_core)

add_executable(whitedns_test_bandit_probe tests/test_bandit_probe.cpp)
target_link_libraries(whitedns_test_bandit_probe PRIVATE whitedns_core)

add_executable(whitedns_test_bayes_defense tests/test_bayes_defense.cpp)
target_link_libraries(whitedns_test_bayes_defense PRIVATE whitedns_core)

add_executable(whitedns_test_temporal_tda tests/test_temporal_tda.cpp)
target_link_libraries(whitedns_test_temporal_tda PRIVATE whitedns_core)

add_executable(whitedns_test_security_hardening
  tests/test_security_hardening.cpp
  src/FrameworkAudit.cpp
  src/Analyzer.cpp
  src/core/Enrich.cpp
  src/Dnssec.cpp
)
target_link_libraries(whitedns_test_security_hardening PRIVATE whitedns_core)
if(WIN32)
  target_link_libraries(whitedns_test_security_hardening PRIVATE ws2_32 winhttp)
endif()

foreach(_test_target IN ITEMS
  whitedns_test_wire
  whitedns_test_graph
  whitedns_test_dns_math
  whitedns_test_research
  whitedns_test_odoh
  whitedns_test_knowledge_graph
  whitedns_test_tunneling_guard
  whitedns_test_automation_engine
  whitedns_test_crypto_hardening
  whitedns_test_live_runtime
  whitedns_test_passive_ingest
  whitedns_test_threat_intel_sync
  whitedns_test_advanced_graph_tda
  whitedns_test_fabric_math
  whitedns_test_twin_checks
  whitedns_test_route_guard
  whitedns_test_dns_oracle
  whitedns_test_chaos_gate
  whitedns_test_sketch_pack
  whitedns_test_change_detect
  whitedns_test_transport_metrics
  whitedns_test_net_calculus
  whitedns_test_spectral_graph
  whitedns_test_stability_ctrl
  whitedns_test_policy_verify
  whitedns_test_bandit_probe
  whitedns_test_bayes_defense
  whitedns_test_temporal_tda
  whitedns_test_security_hardening
)
  whitedns_apply_security_flags(${_test_target})
endforeach()

if(WIN32)
  target_link_libraries(whitedns PRIVATE ws2_32 winhttp)
  target_link_libraries(whitedns_test_wire PRIVATE ws2_32)
  target_link_libraries(whitedns_test_odoh PRIVATE ws2_32)
endif()

if(WHITEDNS_ENABLE_FUZZING)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "WHITEDNS_ENABLE_FUZZING requires Clang (libFuzzer). Reconfigure with -DCMAKE_CXX_COMPILER=clang++.")
  endif()
  add_subdirectory(fuzz)
endif()

install(TARGETS whitedns whitedns_core
  RUNTIME DESTINATION bin
  ARCHIVE DESTINATION lib
  LIBRARY DESTINATION lib
)
install(DIRECTORY include/whitedns DESTINATION include)

include(CTest)
if(BUILD_TESTING)
  add_test(NAME whitedns_help COMMAND whitedns -h)
  add_test(NAME whitedns_wire COMMAND whitedns_test_wire)
  add_test(NAME whitedns_graph COMMAND whitedns_test_graph)
  add_test(NAME whitedns_dns_math COMMAND whitedns_test_dns_math)
  add_test(NAME whitedns_research COMMAND whitedns_test_research)
  add_test(NAME whitedns_odoh COMMAND whitedns_test_odoh)
  add_test(NAME whitedns_knowledge_graph COMMAND whitedns_test_knowledge_graph)
  add_test(NAME whitedns_tunneling_guard COMMAND whitedns_test_tunneling_guard)
  add_test(NAME whitedns_automation_engine COMMAND whitedns_test_automation_engine)
  add_test(NAME whitedns_crypto_hardening COMMAND whitedns_test_crypto_hardening)
  add_test(NAME whitedns_live_runtime COMMAND whitedns_test_live_runtime)
  add_test(NAME whitedns_passive_ingest COMMAND whitedns_test_passive_ingest)
  add_test(NAME whitedns_threat_intel_sync COMMAND whitedns_test_threat_intel_sync)
  add_test(NAME whitedns_advanced_graph_tda COMMAND whitedns_test_advanced_graph_tda)
  add_test(NAME whitedns_fabric_math COMMAND whitedns_test_fabric_math)
  add_test(NAME whitedns_twin_checks COMMAND whitedns_test_twin_checks)
  add_test(NAME whitedns_route_guard COMMAND whitedns_test_route_guard)
  add_test(NAME whitedns_dns_oracle COMMAND whitedns_test_dns_oracle)
  add_test(NAME whitedns_chaos_gate COMMAND whitedns_test_chaos_gate)
  add_test(NAME whitedns_sketch_pack COMMAND whitedns_test_sketch_pack)
  add_test(NAME whitedns_change_detect COMMAND whitedns_test_change_detect)
  add_test(NAME whitedns_transport_metrics COMMAND whitedns_test_transport_metrics)
  add_test(NAME whitedns_net_calculus COMMAND whitedns_test_net_calculus)
  add_test(NAME whitedns_spectral_graph COMMAND whitedns_test_spectral_graph)
  add_test(NAME whitedns_stability_ctrl COMMAND whitedns_test_stability_ctrl)
  add_test(NAME whitedns_policy_verify COMMAND whitedns_test_policy_verify)
  add_test(NAME whitedns_bandit_probe COMMAND whitedns_test_bandit_probe)
  add_test(NAME whitedns_bayes_defense COMMAND whitedns_test_bayes_defense)
  add_test(NAME whitedns_temporal_tda COMMAND whitedns_test_temporal_tda)
  add_test(NAME whitedns_security_hardening COMMAND whitedns_test_security_hardening)

  if(WHITEDNS_ENABLE_NETWORK_TESTS)
    foreach(domain IN ITEMS google.com facebook.com microsoft.com)
      add_test(
        NAME "whitedns_live_${domain}"
        COMMAND whitedns -j -r -n -w -x -t A,AAAA,NS,MX,TXT ${domain}
      )
    endforeach()
  endif()
endif()
