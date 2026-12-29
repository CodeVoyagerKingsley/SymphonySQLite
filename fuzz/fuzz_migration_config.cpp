// Fuzz harness: SymMigrationConfig validation / sym_db_migrate_encryption /
// sym_db_recover_migration boundary handling.
// Nightly-only libFuzzer target (BUILD_FUZZERS=ON, Linux Clang + ASan).
#include "SymphonySQLite.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <system_error>
#include <vector>

namespace fs = std::filesystem;

namespace {

struct MigrationFuzzEnv {
    fs::path dir;
    fs::path sourceDb;
    fs::path missingDb;
    bool ready = false;

    MigrationFuzzEnv() {
        std::error_code ec;
        dir = fs::temp_directory_path(ec) / "symphonysqlite_fuzz_migration";
        if (ec)
            return;
        fs::remove_all(dir, ec);
        fs::create_directories(dir, ec);
        if (ec)
            return;
        sourceDb = dir / "source.db";
        missingDb = dir / "missing.db";

        SymphonyDB *db = nullptr;
        bool ok = (sym_db_create_unencrypted(sourceDb.string().c_str(), &db) == SYM_OK && db);
        if (db) {
            ok = ok && sym_db_exec(db, "CREATE TABLE items (id INTEGER PRIMARY KEY, secret TEXT)") == SYM_OK &&
                 sym_db_exec(db, "INSERT INTO items VALUES (1, 'fuzz-migration')") == SYM_OK;
            sym_db_close(db);
        }
        ready = ok && fs::exists(sourceDb);
    }
};

MigrationFuzzEnv &env() {
    static MigrationFuzzEnv instance;
    return instance;
}

uint16_t getU16(const uint8_t *data, size_t size, size_t off) {
    if (off + 2 > size)
        return 0;
    return static_cast<uint16_t>(data[off] | (static_cast<uint16_t>(data[off + 1]) << 8));
}

uint32_t getU32(const uint8_t *data, size_t size, size_t off) {
    if (off + 4 > size)
        return 0;
    return static_cast<uint32_t>(data[off]) | (static_cast<uint32_t>(data[off + 1]) << 8) |
           (static_cast<uint32_t>(data[off + 2]) << 16) | (static_cast<uint32_t>(data[off + 3]) << 24);
}

std::string boundedString(const uint8_t *data, size_t size, size_t off, size_t maxLen) {
    if (off >= size)
        return {};
    size_t len = std::min({static_cast<size_t>(data[off]), size - off - 1, maxLen});
    return std::string(reinterpret_cast<const char *>(data + off + 1), len);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 16384)
        return 0;
    MigrationFuzzEnv &e = env();
    if (!e.ready)
        return 0;

    const size_t n = size;
    std::string fuzzPath = boundedString(data, n, 0, 256);
    std::string fuzzTable = boundedString(data, n, 1, 64);
    std::string fuzzColumn = boundedString(data, n, 2, 64);
    std::string fuzzPassword = boundedString(data, n, 3, 256);
    SymColCryptoConfig colCfg = {};
    colCfg.table = fuzzTable.empty() ? "items" : fuzzTable.c_str();
    colCfg.column = fuzzColumn.empty() ? "secret" : fuzzColumn.c_str();
    colCfg.keyMode = static_cast<int>(getU16(data, n, 4) % 5);
    colCfg.aesKey = "0123456789abcdef0123456789abcdef";
    colCfg.aesKeyLen = 32;
    colCfg.mode = static_cast<int>(getU16(data, n, 6) % 5);
    colCfg.encodeType = static_cast<int>(getU16(data, n, 8) % 3);
    colCfg.keyVersion = static_cast<int>(getU16(data, n, 10));
    colCfg.pbkdf2Iterations = 1;
    colCfg.password = fuzzPassword.empty() ? nullptr : fuzzPassword.c_str();

    SymEncryptConfig encCfg = {};
    encCfg.mode = static_cast<SymEncryptMode>(getU16(data, n, 12) % 5);
    encCfg.master_key = "0123456789abcdef0123456789abcdef";
    encCfg.master_key_len = 32;

    SymMigrationConfig cfg = {};
    cfg.struct_size = (getU16(data, n, 14) % 3 == 0) ? 0u : static_cast<uint32_t>(sizeof(cfg));
    cfg.version = (getU16(data, n, 16) % 3 == 0) ? 0u : static_cast<uint32_t>(SYM_MIGRATION_VERSION);
    if (getU16(data, n, 18) % 4 == 0) {
        cfg.version = getU32(data, n, 20);
    }

    bool useMissingPath = (getU16(data, n, 24) % 3 == 0);
    const std::string sourcePath = e.sourceDb.string();
    const std::string composedPath = (getU16(data, n, 26) % 2 == 0 ? sourcePath : e.dir.string()) + "/" + fuzzPath;
    cfg.db_path = useMissingPath ? composedPath.c_str() : sourcePath.c_str();
    if (getU16(data, n, 28) % 5 == 0) {
        cfg.db_path = fuzzPath.c_str();
    }

    cfg.source_config = (getU16(data, n, 30) % 2 == 0) ? &encCfg : nullptr;
    cfg.source_key_mode = static_cast<int>(getU16(data, n, 32) % 9) - 2;
    cfg.source_columns = (getU16(data, n, 34) % 3 == 0) ? &colCfg : nullptr;
    if (cfg.source_columns) {
        // Array has one element; never let the fuzzer claim a larger count than
        // the pointer actually holds (caller contract), while null-pointer +
        // huge count still exercises the library's validation path.
        cfg.source_column_count = (getU16(data, n, 36) % 4 == 0) ? 1u : 0u;
    } else {
        cfg.source_column_count = static_cast<size_t>(getU32(data, n, 40));
    }
    auto choosePasswordLen = [&](size_t off, bool allowInvalidNullLen) -> int {
        if (fuzzPassword.empty()) {
            if (allowInvalidNullLen && (getU16(data, n, off) % 3 == 0)) {
                return (getU16(data, n, off) % 2 == 0) ? -1 : static_cast<int>(getU32(data, n, off + 2));
            }
            return 0;
        }
        // Never claim a length larger than the backing string, even when fuzzing.
        if (getU16(data, n, off) % 4 == 0)
            return 0;
        return 1 + static_cast<int>(getU16(data, n, off + 2) % fuzzPassword.size());
    };
    cfg.source_column_password = fuzzPassword.empty() ? nullptr : fuzzPassword.c_str();
    cfg.source_column_password_len = choosePasswordLen(50, true);

    int targetModeRaw = static_cast<int>(getU16(data, n, 56) % 7) - 1;
    std::memcpy(&cfg.target_mode, &targetModeRaw, sizeof(targetModeRaw));
    cfg.target_config = (getU16(data, n, 58) % 2 == 0) ? &encCfg : nullptr;
    cfg.target_key_mode = static_cast<int>(getU16(data, n, 60) % 8) - 2;
    cfg.target_columns = (getU16(data, n, 62) % 3 == 0) ? &colCfg : nullptr;
    if (cfg.target_columns) {
        cfg.target_column_count = (getU16(data, n, 64) % 4 == 0) ? 1u : 0u;
    } else {
        cfg.target_column_count = static_cast<size_t>(getU32(data, n, 68));
    }
    cfg.target_column_password = fuzzPassword.empty() ? nullptr : fuzzPassword.c_str();
    cfg.target_column_password_len = choosePasswordLen(72, true);
    cfg.target_kdf_iterations = static_cast<int>(getU32(data, n, 78));
    cfg.options = getU32(data, n, 82);

    // Avoid expensive PBKDF2 loops driven directly by fuzzer bytes.
    if (cfg.target_kdf_iterations > 100000)
        cfg.target_kdf_iterations = 100000;

    (void)sym_db_migrate_encryption(&cfg);
    (void)sym_db_recover_migration(e.sourceDb.string().c_str());
    (void)sym_db_inspect_encryption(e.sourceDb.string().c_str(), nullptr);
    // Keep long fuzz runs from accumulating KEEP_BACKUP/temp artifacts.
    const std::string base = e.sourceDb.string();
    for (const char *suffix : {"", ".key", ".sym", "-wal", "-shm", "-journal"}) {
        for (const char *mid : {".sym-migrate.tmp", ".sym-migrate.bak"}) {
            std::error_code ec;
            fs::remove(base + mid + suffix, ec);
        }
    }
    for (const char *extra : {".sym-migrate.journal", ".sym-migrate.lock"}) {
        std::error_code ec;
        fs::remove(base + extra, ec);
    }
    return 0;
}
