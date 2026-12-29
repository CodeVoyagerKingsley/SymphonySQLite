// Fuzz harness: .sym sidecar v1/v2/v3 parser and sym_db_open_with_config
// Nightly-only libFuzzer target (BUILD_FUZZERS=ON, Linux Clang + ASan).
#include "SymphonySQLite.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

namespace fs = std::filesystem;

namespace {

struct SidecarFuzzEnv {
    fs::path dir;
    fs::path encDbPath;
    fs::path plainDbPath;
    std::string encSymPath;
    std::string plainSymPath;
    std::string longPassword;
    bool ready = false;

    SidecarFuzzEnv() {
        std::error_code ec;
        dir = fs::temp_directory_path(ec) / "symphonysqlite_fuzz_sidecar";
        if (ec)
            return;
        fs::remove_all(dir, ec);
        fs::create_directories(dir, ec);
        if (ec)
            return;
        encDbPath = dir / "fuzz_enc.db";
        plainDbPath = dir / "fuzz_plain.db";
        encSymPath = encDbPath.string() + ".sym";
        plainSymPath = plainDbPath.string() + ".sym";
        longPassword.assign(4096, 'P');

        const char *password = "fuzz-password";
        SymEncryptConfig cfg = {};
        cfg.mode = SYM_MODE_WHOLE_DB;
        cfg.master_key = password;
        cfg.master_key_len = static_cast<int>(std::strlen(password));
        cfg.kdf_iterations = 1;

        SymphonyDB *db = nullptr;
        bool okEnc = false;
        if (sym_db_create_with_config(encDbPath.string().c_str(), &cfg, 4, &db) == SYM_OK && db) {
            okEnc = true;
            sym_db_close(db);
        }
        db = nullptr;
        bool okPlain = (sym_db_create_unencrypted(plainDbPath.string().c_str(), &db) == SYM_OK && db);
        if (db)
            sym_db_close(db);
        ready = okEnc && okPlain && fs::exists(encSymPath) && fs::exists(plainSymPath);
    }
};

SidecarFuzzEnv &env() {
    static SidecarFuzzEnv instance;
    return instance;
}

uint16_t getU16(const std::vector<uint8_t> &buf, size_t off) {
    return static_cast<uint16_t>(buf[off] | (static_cast<uint16_t>(buf[off + 1]) << 8));
}

uint32_t getU32(const std::vector<uint8_t> &buf, size_t off) {
    return static_cast<uint32_t>(buf[off]) | (static_cast<uint32_t>(buf[off + 1]) << 8) |
           (static_cast<uint32_t>(buf[off + 2]) << 16) | (static_cast<uint32_t>(buf[off + 3]) << 24);
}

void putU32(std::vector<uint8_t> &buf, size_t off, uint32_t v) {
    buf[off] = static_cast<uint8_t>(v & 0xFFu);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

// Keep parser coverage focused on memory safety: clamp sidecar-controlled PBKDF2
// iteration counts so random structured inputs do not spend minutes in KDF calls.
void clampKdfIterations(std::vector<uint8_t> &buf) {
    if (buf.size() < 10 || std::memcmp(buf.data(), "SYMSYM01", 8) != 0)
        return;
    const uint16_t version = getU16(buf, 8);
    constexpr uint32_t kMaxFuzzIterations = 10000;
    if (version == 2 && buf.size() >= 52) {
        size_t mcLen = getU16(buf, 50);
        if (mcLen <= buf.size() - 52 && 52 + mcLen + 4 <= buf.size()) {
            size_t off = 52 + mcLen;
            uint32_t iters = getU32(buf, off);
            if (iters > kMaxFuzzIterations)
                putU32(buf, off, kMaxFuzzIterations);
        }
    } else if (version == 3 && buf.size() >= 34) {
        uint32_t iters = getU32(buf, 30);
        if (iters > kMaxFuzzIterations)
            putU32(buf, 30, kMaxFuzzIterations);
    }
}

void writeBytes(const std::string &path, const std::vector<uint8_t> &data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out)
        return;
    out.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 65536)
        return 0;
    SidecarFuzzEnv &e = env();
    if (!e.ready)
        return 0;

    std::vector<uint8_t> sidecar(data, data + size);
    clampKdfIterations(sidecar);
    writeBytes(e.encSymPath, sidecar);
    writeBytes(e.plainSymPath, sidecar);

    static const int passwordLens[] = {0, 1, 15, 64, 4096};
    int passwordLen = passwordLens[data[0] % (sizeof(passwordLens) / sizeof(passwordLens[0]))];
    const char *password = e.longPassword.c_str();

    SymEncryptionInfo info = {};
    info.struct_size = static_cast<uint32_t>(sizeof(info));
    sym_db_inspect_encryption(e.encDbPath.string().c_str(), &info);
    info.struct_size = static_cast<uint32_t>(sizeof(info));
    sym_db_inspect_encryption(e.plainDbPath.string().c_str(), &info);

    SymEncryptConfig cfg = {};
    cfg.mode = SYM_MODE_WHOLE_DB;
    cfg.master_key = password;
    cfg.master_key_len = passwordLen;
    cfg.kdf_iterations = 1;

    SymphonyDB *db = nullptr;
    sym_db_open_with_config(e.encDbPath.string().c_str(), &cfg, &db);
    if (db)
        sym_db_close(db);
    db = nullptr;
    sym_db_open_with_config(e.plainDbPath.string().c_str(), &cfg, &db);
    if (db)
        sym_db_close(db);
    db = nullptr;
    sym_db_open_unencrypted(e.plainDbPath.string().c_str(), &db);
    if (db)
        sym_db_close(db);

    unsigned char rootKey[32] = {0};
    sym_db_get_column_root_key(e.plainDbPath.string().c_str(), password, passwordLen, rootKey, sizeof(rootKey));
    return 0;
}
