# libFuzzer harnesses for WhiteDNS parsers.
# Enable with:
#   cmake -S . -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DWHITEDNS_ENABLE_FUZZING=ON
# For coverage instrumentation inside whitedns_core as well, pass:
#   -DWHITEDNS_ENABLE_SANITIZERS=ON -DCMAKE_CXX_FLAGS="-fsanitize=fuzzer-no-link"

set(WHITEDNS_FUZZ_FLAGS -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)

function(whitedns_add_fuzz_target name)
  add_executable(${name} ${ARGN})
  target_link_libraries(${name} PRIVATE whitedns_core)
  target_compile_options(${name} PRIVATE ${WHITEDNS_FUZZ_FLAGS})
  target_link_options(${name} PRIVATE ${WHITEDNS_FUZZ_FLAGS})
  target_compile_definitions(${name} PRIVATE WHITEDNS_FUZZING)
  whitedns_apply_security_flags(${name})
endfunction()

whitedns_add_fuzz_target(fuzz_wire fuzz_wire.cpp)
whitedns_add_fuzz_target(fuzz_doh_json fuzz_doh_json.cpp)
whitedns_add_fuzz_target(fuzz_passive_ingest fuzz_passive_ingest.cpp)
whitedns_add_fuzz_target(fuzz_threat_intel fuzz_threat_intel.cpp)
whitedns_add_fuzz_target(fuzz_pcap fuzz_pcap.cpp ${CMAKE_SOURCE_DIR}/src/core/Enrich.cpp)
