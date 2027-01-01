#include "whitedns/core/PathSafe.h"
#include "whitedns/core/Store.h"

#include <cstdlib>
#include <fstream>
#include <sstream>
#include <filesystem>

namespace whitedns {
namespace core {

namespace fs = std::filesystem;

static std::string store_dir() {
    const char* h = std::getenv("HOME");
    std::string base = h ? h : ".";
    return base + "/.whitedns/store";
}

static std::string safe_key(const std::string& key) {
    if (key.empty() || key == "." || key == "..") return "empty";
    std::string safe = safe_filename(key);
    return safe == "unknown" && key != "unknown" ? "empty" : safe;
}

bool store_put(const std::string& key, const std::string& value) {
    fs::path dir = store_dir();
    if (!ensure_private_dir(dir)) return false;
    fs::path target = dir / safe_key(key);
    if (!is_path_within(dir, target)) return false;
    return atomic_write_private(target, value);
}

std::string store_get(const std::string& key) {
    fs::path dir = store_dir();
    fs::path target = dir / safe_key(key);
    if (!is_path_within(dir, target)) return {};
    std::ifstream in(target);
    if (!in) return {};
    std::stringstream buf;
    buf << in.rdbuf();
    return buf.str();
}

bool store_has(const std::string& key) {
    fs::path dir = store_dir();
    fs::path target = dir / safe_key(key);
    if (!is_path_within(dir, target)) return false;
    std::ifstream in(target);
    return static_cast<bool>(in);
}

void scheduler_pause(const std::string& name) { store_put("sched." + name, "paused"); }
void scheduler_resume(const std::string& name) { store_put("sched." + name, "running"); }
bool scheduler_is_paused(const std::string& name) { return store_get("sched." + name) == "paused"; }

bool webhook_post(const std::string& payload) {
    // No shell. Persist redacted payload only. External delivery is out of process.
    const char* url = std::getenv("WHITEDNS_WEBHOOK");
    if (!url || !*url) return false;
    fs::path dir = store_dir();
    if (!ensure_private_dir(dir)) return false;
    fs::path tmp = dir / "webhook.body";
    if (!is_path_within(dir, tmp)) return false;
    const std::string redacted = redact_secrets_strict(payload);
    atomic_write_private(tmp, redacted);
    // Intentionally do not invoke curl/system: avoids OS command injection (CodeQL).
    (void)url;
    return false;
}

} // namespace core
} // namespace whitedns
