//
// SymphonySQLite 内部 RAII 原语（plans/26）
// 仅内部 C++ 使用；不进入公共头/导出 ABI。
//

#ifndef SYMPHONYSQLITE_RAII_H
#define SYMPHONYSQLITE_RAII_H

#include <cstdlib>
#include <memory>
#include <utility>

#include <openssl/bio.h>
#include <openssl/evp.h>

#include "SymphonySQLite.h"

extern "C" {
#include "sqlite3mc_amalgamation.h"
}

namespace sym {

// 作用域退出守卫：析构时执行清理函数，release() 取消执行。
template <typename F> class ScopeExit {
  public:
    explicit ScopeExit(F fn) : fn_(std::move(fn)), active_(true) {}
    ScopeExit(ScopeExit &&other) noexcept : fn_(std::move(other.fn_)), active_(other.active_) {
        other.active_ = false;
    }
    ScopeExit(const ScopeExit &) = delete;
    ScopeExit &operator=(const ScopeExit &) = delete;
    ScopeExit &operator=(ScopeExit &&) = delete;

    ~ScopeExit() {
        if (active_)
            fn_();
    }

    void release() noexcept {
        active_ = false;
    }

  private:
    F fn_;
    bool active_;
};

template <typename F> ScopeExit<F> makeScopeExit(F fn) {
    return ScopeExit<F>(std::move(fn));
}

// SQLite 句柄/语句 RAII。
struct SqliteDbCloser {
    void operator()(sqlite3 *h) const noexcept {
        if (h)
            sqlite3_close_v2(h);
    }
};

struct SqliteStmtCloser {
    void operator()(sqlite3_stmt *stmt) const noexcept {
        if (stmt)
            sqlite3_finalize(stmt);
    }
};

using SqliteDbPtr = std::unique_ptr<sqlite3, SqliteDbCloser>;
using SqliteStmtPtr = std::unique_ptr<sqlite3_stmt, SqliteStmtCloser>;

struct SymDbCloser {
    void operator()(SymphonyDB *db) const noexcept {
        if (db)
            sym_db_close(db);
    }
};

using SymDbPtr = std::unique_ptr<SymphonyDB, SymDbCloser>;

// malloc/free 缓冲区（C ABI 返回串或内部临时缓冲）。
struct MallocDeleter {
    template <typename T> void operator()(T *p) const noexcept {
        if (p)
            std::free(p); // RAII-EXEMPT: pairs with C ABI malloc buffers
    }
};

template <typename T> using MallocPtr = std::unique_ptr<T, MallocDeleter>;

// OpenSSL 对象 RAII（使用独立 deleter 适配返回 int 的 BIO_free 等函数）。
struct EvpPkeyDeleter {
    void operator()(EVP_PKEY *p) const noexcept {
        if (p)
            EVP_PKEY_free(p);
    }
};

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX *p) const noexcept {
        if (p)
            EVP_PKEY_CTX_free(p);
    }
};

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX *p) const noexcept {
        if (p)
            EVP_MD_CTX_free(p);
    }
};

struct EvpCipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX *p) const noexcept {
        if (p)
            EVP_CIPHER_CTX_free(p);
    }
};

struct BioDeleter {
    void operator()(BIO *p) const noexcept {
        if (p)
            BIO_free(p);
    }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;
using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;
using BioPtr = std::unique_ptr<BIO, BioDeleter>;

} // namespace sym

#endif // SYMPHONYSQLITE_RAII_H
