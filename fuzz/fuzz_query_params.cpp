// Fuzz harness: parameter binding / query_params / exec_params / LIKE escape
// Nightly-only libFuzzer target (BUILD_FUZZERS=ON, Linux Clang + ASan).
#include "SymphonySQLite.h"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <system_error>

namespace fs = std::filesystem;

namespace {

SymphonyDB *g_db = nullptr;
std::once_flag g_dbOnce;

int fuzzRowCallback(void *, int, const char **, const char **) {
    return 0;
}

SymphonyDB *openFuzzDb() {
    std::call_once(g_dbOnce, [] {
        std::error_code ec;
        fs::path dir = fs::temp_directory_path(ec) / "symphonysqlite_fuzz_query";
        if (ec) return;
        fs::create_directories(dir, ec);
        fs::path dbPath = dir / "fuzz_query.db";
        fs::remove(dbPath, ec);
        fs::remove(dbPath.string() + "-wal", ec);
        fs::remove(dbPath.string() + "-shm", ec);

        const char *key = "0123456789abcdef0123456789abcdef";
        if (sym_db_open(dbPath.string().c_str(), key, 32, &g_db) != SYM_OK || !g_db) {
            g_db = nullptr;
            return;
        }
        sym_db_exec(g_db,
                    "CREATE TABLE IF NOT EXISTS fuzz_items "
                    "(id INTEGER PRIMARY KEY, name TEXT, blob_col BLOB)");
        sym_db_exec(g_db, "DELETE FROM fuzz_items");
        const char *seed[] = {"alpha", "beta", "gamma"};
        for (const char *s : seed) {
            sym_db_exec_params(g_db, "INSERT INTO fuzz_items(name) VALUES(?)", &s, 1);
        }
    });
    return g_db;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    SymphonyDB *db = openFuzzDb();
    if (!db) return 0;
    if (size > 1024) size = 1024;

    std::string text(reinterpret_cast<const char *>(data), size);
    const char *params[] = {text.c_str()};

    sym_db_query_params(db,
                        "SELECT id, name FROM fuzz_items WHERE name = ?",
                        params, 1, fuzzRowCallback, nullptr, nullptr, nullptr, 0);
    sym_db_exec_params(db, "UPDATE fuzz_items SET name = ? WHERE id = 1", params, 1);

    SymParam sp = {};
    sp.type = SYM_PARAM_TEXT;
    sp.data = params[0];
    sp.len = static_cast<int>(size);
    sym_db_exec_typed_params(db, "SELECT id FROM fuzz_items WHERE name = ?", &sp, 1);

    char escape = size > 0 ? static_cast<char>(data[0]) : '\\';
    char *escaped = sym_sql_escape_like(text.c_str(), escape);
    if (escaped) sym_free_string(escaped);
    return 0;
}
