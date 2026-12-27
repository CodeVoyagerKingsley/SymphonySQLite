// Fuzz harness: .sym sidecar parser / sym_db_open_with_config
// Nightly-only libFuzzer target (BUILD_FUZZERS=ON, Linux Clang + ASan).
#include "SymphonySQLite.h"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>

namespace fs = std::filesystem;

namespace {

struct SidecarFuzzEnv {
    fs::path dir;
    fs::path dbPath;
    std::string symPath;
    bool ready = false;

    SidecarFuzzEnv() {
        std::error_code ec;
        dir = fs::temp_directory_path(ec) / "symphonysqlite_fuzz_sidecar";
        if (ec) return;
        fs::remove_all(dir, ec);
        fs::create_directories(dir, ec);
        if (ec) return;
        dbPath = dir / "fuzz.db";
        symPath = dbPath.string() + ".sym";

        const char *password = "fuzz-password";
        SymEncryptConfig cfg = {};
        cfg.mode = SYM_MODE_WHOLE_DB;
        cfg.master_key = password;
        cfg.master_key_len = static_cast<int>(std::strlen(password));
        cfg.kdf_iterations = 1;

        SymphonyDB *db = nullptr;
        SymphonyError err = sym_db_create_with_config(dbPath.string().c_str(), &cfg, 4, &db);
        if (db) sym_db_close(db);
        ready = (err == SYM_OK) && fs::exists(symPath);
    }
};

SidecarFuzzEnv &env() {
    static SidecarFuzzEnv instance;
    return instance;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 65536) return 0;
    SidecarFuzzEnv &e = env();
    if (!e.ready) return 0;

    {
        std::ofstream out(e.symPath, std::ios::binary | std::ios::trunc);
        if (!out) return 0;
        out.write(reinterpret_cast<const char *>(data), static_cast<std::streamsize>(size));
        if (!out) return 0;
    }

    const char *password = "fuzz-password";
    SymEncryptConfig cfg = {};
    cfg.mode = SYM_MODE_WHOLE_DB;
    cfg.master_key = password;
    cfg.master_key_len = static_cast<int>(std::strlen(password));
    cfg.kdf_iterations = 1;

    SymphonyDB *db = nullptr;
    SymphonyError err = sym_db_open_with_config(e.dbPath.string().c_str(), &cfg, &db);
    if (db) sym_db_close(db);
    (void) err;
    return 0;
}
