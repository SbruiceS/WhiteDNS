cmake_minimum_required(VERSION 3.16)

project(WhiteDNS VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(WHITEDNS_ENABLE_NETWORK_TESTS "Enable live DNS smoke tests against public domains" OFF)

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
)

target_include_directories(whitedns PRIVATE include)

option(WHITEDNS_RELEASE "Require OpenSSL for a release build" OFF)
if(CMAKE_BUILD_TYPE STREQUAL "Release" OR WHITEDNS_RELEASE)
  find_package(OpenSSL REQUIRED)
else()
  find_package(OpenSSL)
endif()
if(OpenSSL_FOUND)
  message(STATUS "WhiteDNS: OpenSSL ${OPENSSL_VERSION} linked for DNSSEC and ODoH.")
  target_link_libraries(whitedns PRIVATE OpenSSL::SSL OpenSSL::Crypto)
  target_compile_definitions(whitedns PRIVATE WHITEDNS_HAVE_OPENSSL)
else()
  message(WARNING "WhiteDNS: OpenSSL not found. Debug build continues. A Release build requires it. Install libssl-dev, openssl-dev, or openssl-devel and reconfigure.")
endif()

option(WHITEDNS_FTXUI "Build interactive dashboard with FTXUI" OFF)
if(WHITEDNS_FTXUI AND EXISTS "${CMAKE_SOURCE_DIR}/third_party/FTXUI/CMakeLists.txt")
  add_subdirectory(third_party/FTXUI)
  target_link_libraries(whitedns PRIVATE ftxui::screen ftxui::dom ftxui::component)
  target_compile_definitions(whitedns PRIVATE WHITEDNS_HAVE_FTXUI)
  message(STATUS "WhiteDNS: FTXUI linked for dashboard.")
endif()

# jsoncpp: vcpkg CONFIG first, then pkg-config with link dirs, then find_library.
set(JSONCPP_FOUND FALSE)
find_package(jsoncpp CONFIG QUIET)
if(jsoncpp_FOUND)
  set(JSONCPP_FOUND TRUE)
  if(TARGET jsoncpp_lib)
    target_link_libraries(whitedns PRIVATE jsoncpp_lib)
  elseif(TARGET JsonCpp::JsonCpp)
    target_link_libraries(whitedns PRIVATE JsonCpp::JsonCpp)
  else()
    target_link_libraries(whitedns PRIVATE jsoncpp)
  endif()
  message(STATUS "WhiteDNS: jsoncpp via CMake CONFIG.")
endif()
if(NOT JSONCPP_FOUND)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(JSONCPP jsoncpp)
  endif()
  if(JSONCPP_FOUND)
    target_include_directories(whitedns PRIVATE ${JSONCPP_INCLUDE_DIRS})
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
    target_include_directories(whitedns PRIVATE ${JSONCPP_INCLUDE_DIR})
    target_link_libraries(whitedns PRIVATE ${JSONCPP_LIBRARY})
    message(STATUS "WhiteDNS: jsoncpp via find_library.")
  endif()
endif()
if(NOT JSONCPP_FOUND)
  message(FATAL_ERROR "jsoncpp not found. Install libjsoncpp-dev, jsoncpp-devel, or vcpkg jsoncpp.")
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

if(WIN32)
  target_link_libraries(whitedns PRIVATE ws2_32 winhttp)
  target_link_libraries(whitedns_test_wire PRIVATE ws2_32)
  target_link_libraries(whitedns_test_odoh PRIVATE ws2_32)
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

  if(WHITEDNS_ENABLE_NETWORK_TESTS)
    foreach(domain IN ITEMS google.com facebook.com microsoft.com)
      add_test(
        NAME "whitedns_live_${domain}"
        COMMAND whitedns -j -r -n -w -x -t A,AAAA,NS,MX,TXT ${domain}
      )
    endforeach()
  endif()
endif()
