#include "whitedns/core/Enrich.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <streambuf>
#include <string>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace {

class NullBuf final : public std::streambuf {
protected:
    int overflow(int c) override { return c; }
    std::streamsize xsputn(const char*, std::streamsize n) override { return n; }
};

class ScopedCoutSilence {
public:
    ScopedCoutSilence() : old_buf_(std::cout.rdbuf(&null_buf_)) {}
    ~ScopedCoutSilence() { std::cout.rdbuf(old_buf_); }
    ScopedCoutSilence(const ScopedCoutSilence&) = delete;
    ScopedCoutSilence& operator=(const ScopedCoutSilence&) = delete;

private:
    NullBuf null_buf_;
    std::streambuf* old_buf_;
};

std::string fuzz_pcap_path() {
    static const std::string path = [] {
        std::error_code ec;
        auto dir = std::filesystem::temp_directory_path(ec);
        if (ec) {
            dir = ".";
        }
#ifdef _WIN32
        const unsigned long pid = static_cast<unsigned long>(_getpid());
#else
        const unsigned long pid = static_cast<unsigned long>(getpid());
#endif
        return (dir / ("whitedns_fuzz_" + std::to_string(pid) + ".pcap")).string();
    }();
    return path;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size > (1u << 20)) {
        return 0;
    }

    const std::string path = fuzz_pcap_path();
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out) {
            return 0;
        }
        if (size > 0) {
            out.write(reinterpret_cast<const char*>(data),
                      static_cast<std::streamsize>(size));
        }
    }

    {
        ScopedCoutSilence silence;
        whitedns::core::print_pcap(path);
    }

    return 0;
}
