#include "SymphonySQLiteProxy.h"
#include "ConsoleLog.h"
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QThread>
#include <QTimer>
#include <cstring>

#ifdef _WIN32
#define DLL_NAME "SymphonySQLite.dll"
#elif __APPLE__
#define DLL_NAME "libSymphonySQLite.dylib"
#else
#define DLL_NAME "libSymphonySQLite.so"
#endif

static QString findDll() {
    QStringList paths;
    paths << QDir::currentPath();
    if (QCoreApplication::instance())
        paths << QCoreApplication::applicationDirPath();
    for (const auto& p : paths) {
        QString full = QDir(p).filePath(DLL_NAME);
        if (QFileInfo::exists(full)) return full;
    }
    return {};
}

static bool isPathSafe(const QString& path) {
    if (path.contains("..")) return false;
    if (path.contains("~")) return false;
#ifdef _WIN32
    if (path.contains(":")) return false;
#else
    if (path.startsWith("/")) return false;
#endif
    return true;
}

SymphonySQLiteProxy::SymphonySQLiteProxy(QObject* parent) : QObject(parent) {
    ConsoleLog::info("SymphonySQLiteProxy", "Initializing...");
    if (loadDll()) {
        ConsoleLog::success("SymphonySQLiteProxy", "DLL loaded successfully");
    }
}

SymphonySQLiteProxy::~SymphonySQLiteProxy() {
    ConsoleLog::info("SymphonySQLiteProxy", "Destroying...");
    closeDatabase();
    unloadDll();
    ConsoleLog::info("SymphonySQLiteProxy", "Destroyed");
}

bool SymphonySQLiteProxy::loadDll() {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_dllLoaded) return true;

    QString path = findDll();
    if (path.isEmpty()) {
        ConsoleLog::error("SymphonySQLiteProxy", "DLL not found");
        emit error("DLL not found");
        return false;
    }

#ifdef _WIN32
    m_dllHandle = LoadLibraryW(path.toStdWString().c_str());
    if (!m_dllHandle) {
        ConsoleLog::error("SymphonySQLiteProxy", QString("LoadLibrary failed: %1").arg(GetLastError()));
        emit error("LoadLibrary failed");
        return false;
    }
#else
    m_dllHandle = dlopen(path.toUtf8(), RTLD_LAZY);
    if (!m_dllHandle) {
        ConsoleLog::error("SymphonySQLiteProxy", QString("dlopen failed: %1").arg(dlerror()));
        emit error("dlopen failed");
        return false;
    }
#endif

    int loadedCount = 0;
#ifdef _WIN32
#define LOAD(member, name) \
    member = reinterpret_cast<decltype(member)>(GetProcAddress(m_dllHandle, name)); \
        if (member) loadedCount++;
#else
#define LOAD(member, name) \
    member = reinterpret_cast<decltype(member)>(dlsym(m_dllHandle, name)); \
        if (member) loadedCount++;
#endif

    LOAD(m_createBuiltin, "sym_db_create_builtin");
    LOAD(m_openBuiltin, "sym_db_open_builtin");
    LOAD(m_openWithKey, "sym_db_open_builtin_with_key");
    LOAD(m_openEncrypted, "sym_db_open_encrypted");
    LOAD(m_close, "sym_db_close");
    LOAD(m_exec, "sym_db_exec");
    LOAD(m_query, "sym_db_query");
    LOAD(m_asyncStart, "sym_async_start");
    LOAD(m_asyncStop, "sym_async_stop");
    LOAD(m_asyncSubmit, "sym_async_submit");
    LOAD(m_asyncPending, "sym_async_pending");
    LOAD(m_asyncQuery, "sym_async_query");
    LOAD(m_asyncQueryBatch, "sym_async_query_batch");
    LOAD(m_bufferStart, "sym_buffer_start");
    LOAD(m_bufferWrite, "sym_buffer_write");
    LOAD(m_bufferFlush, "sym_buffer_flush");
    LOAD(m_bufferStop, "sym_buffer_stop");
    LOAD(m_bufferPending, "sym_buffer_pending");
    LOAD(m_rsaGenerate, "sym_rsa_generate_keypair");
    LOAD(m_rsaHas, "sym_rsa_has_keypair");
    LOAD(m_rsaExport, "sym_rsa_export_public_key");
    LOAD(m_freeString, "sym_free_string");
    LOAD(m_setSchema, "sym_db_set_schema");
    LOAD(m_schemaVersion, "sym_db_get_schema_version");
    LOAD(m_lastError, "sym_db_last_error");
    LOAD(m_hasSimd, "sym_has_simd");
    LOAD(m_queryProgress, "sym_query_progress");
    LOAD(m_queryRowCount, "sym_query_row_count");
    LOAD(m_queryColCount, "sym_query_col_count");
    LOAD(m_queryGet, "sym_query_get");
    LOAD(m_queryColName, "sym_query_col_name");
    LOAD(m_queryFree, "sym_query_free");
    LOAD(m_createWithPEM, "sym_db_create_with_pem");
    LOAD(m_openWithPEM, "sym_db_open_with_pem");
    LOAD(m_version, "sym_version");

#undef LOAD

    m_dllLoaded = true;
    ConsoleLog::success("SymphonySQLiteProxy", QString("DLL loaded, %1 functions").arg(loadedCount));
    return true;
}

void SymphonySQLiteProxy::unloadDll() {
    if (m_dllHandle) {
#ifdef _WIN32
        FreeLibrary(m_dllHandle);
#else
        dlclose(m_dllHandle);
#endif
        m_dllHandle = nullptr;
        ConsoleLog::info("SymphonySQLiteProxy", "DLL unloaded");
    }
    m_dllLoaded = false;
}

QString SymphonySQLiteProxy::dbPath() const { return m_dbPath; }
void SymphonySQLiteProxy::setDbPath(const QString& path) {
    if (m_dbPath != path) { m_dbPath = path; emit dbPathChanged(path); }
}
bool SymphonySQLiteProxy::isOpened() const { return m_opened; }
int SymphonySQLiteProxy::pendingWrites() const {
    return m_asyncPending ? m_asyncPending(m_dbHandle) : 0;
}
int SymphonySQLiteProxy::pendingBuffers() const {
    return m_bufferPending ? m_bufferPending(m_dbHandle) : 0;
}

bool SymphonySQLiteProxy::createDatabase(const QString& path) {
    if (!isPathSafe(path)) { ConsoleLog::error("SymphonySQLiteProxy", "Path traversal blocked"); emit error("Invalid path"); return false; }
    ConsoleLog::info("SymphonySQLiteProxy", QString("Creating: %1").arg(path));
    if (!m_createBuiltin) { ConsoleLog::error("SymphonySQLiteProxy", "sym_db_create_builtin not loaded"); return false; }
    int rc = m_createBuiltin(path.toUtf8().constData(), &m_dbHandle);
    if (rc == 0) { m_dbPath = path; m_opened = true; ConsoleLog::success("SymphonySQLiteProxy", "Database created"); emit openedChanged(true); }
    else { ConsoleLog::error("SymphonySQLiteProxy", QString("Create failed: %1").arg(rc)); }
    return rc == 0;
}

bool SymphonySQLiteProxy::openDatabase(const QString& path) {
    if (!isPathSafe(path)) { ConsoleLog::error("SymphonySQLiteProxy", "Path traversal blocked"); emit error("Invalid path"); return false; }
    ConsoleLog::info("SymphonySQLiteProxy", QString("Opening: %1").arg(path));
    if (!m_openBuiltin) return false;
    int rc = m_openBuiltin(path.toUtf8().constData(), &m_dbHandle);
    if (rc == 0) { m_dbPath = path; m_opened = true; ConsoleLog::success("SymphonySQLiteProxy", "Database opened"); emit openedChanged(true); }
    else { ConsoleLog::error("SymphonySQLiteProxy", "Open failed"); }
    return rc == 0;
}

bool SymphonySQLiteProxy::openWithKey(const QString& path, const QString& privateKeyPEM) {
    if (!isPathSafe(path)) { ConsoleLog::error("SymphonySQLiteProxy", "Path traversal blocked"); emit error("Invalid path"); return false; }
    ConsoleLog::info("SymphonySQLiteProxy", QString("Opening with key: %1").arg(path));
    if (!m_openWithKey) return false;
    int rc = m_openWithKey(path.toUtf8().constData(), privateKeyPEM.toUtf8().constData(), &m_dbHandle);
    if (rc == 0) { m_dbPath = path; m_opened = true; ConsoleLog::success("SymphonySQLiteProxy", "Opened with external key"); emit openedChanged(true); }
    return rc == 0;
}
bool SymphonySQLiteProxy::createWithPEM(const QString& path,
                                        const QString& publicKeyPEM,
                                        const QString& privateKeyPEM) {
    if (!isPathSafe(path)) { ConsoleLog::error("SymphonySQLiteProxy", "Path traversal blocked"); emit error("Invalid path"); return false; }
    ConsoleLog::info("SymphonySQLiteProxy", QString("Creating with PEM: %1").arg(path));

    typedef int (*PFN_sym_db_create_with_pem)(const char*, const char*, const char*, void**);
    auto fn = (PFN_sym_db_create_with_pem)GetProcAddress(m_dllHandle, "sym_db_create_with_pem");
    if (!fn) { ConsoleLog::error("SymphonySQLiteProxy", "sym_db_create_with_pem not found"); return false; }

    int rc = fn(path.toUtf8().constData(),
                publicKeyPEM.toUtf8().constData(),
                privateKeyPEM.toUtf8().constData(),
                &m_dbHandle);
    if (rc == 0) { m_dbPath = path; m_opened = true; ConsoleLog::success("SymphonySQLiteProxy", "Database created with PEM"); emit openedChanged(true); }
    else { ConsoleLog::error("SymphonySQLiteProxy", QString("Create with PEM failed: %1").arg(rc)); }
    return rc == 0;
}

bool SymphonySQLiteProxy::openWithPEM(const QString& path,
                                      const QString& privateKeyPEM) {
    if (!isPathSafe(path)) { ConsoleLog::error("SymphonySQLiteProxy", "Path traversal blocked"); emit error("Invalid path"); return false; }
    ConsoleLog::info("SymphonySQLiteProxy", QString("Opening with PEM: %1").arg(path));

    typedef int (*PFN_sym_db_open_with_pem)(const char*, const char*, void**);
    auto fn = (PFN_sym_db_open_with_pem)GetProcAddress(m_dllHandle, "sym_db_open_with_pem");
    if (!fn) { ConsoleLog::error("SymphonySQLiteProxy", "sym_db_open_with_pem not found"); return false; }

    int rc = fn(path.toUtf8().constData(),
                privateKeyPEM.toUtf8().constData(),
                &m_dbHandle);
    if (rc == 0) { m_dbPath = path; m_opened = true; ConsoleLog::success("SymphonySQLiteProxy", "Database opened with PEM"); emit openedChanged(true); }
    else { ConsoleLog::error("SymphonySQLiteProxy", "Open with PEM failed"); }
    return rc == 0;
}
void SymphonySQLiteProxy::closeDatabase() {
    ConsoleLog::info("SymphonySQLiteProxy", "Closing database");
    if (m_dbHandle && m_close) { m_close(m_dbHandle); m_dbHandle = nullptr; }
    m_opened = false; emit openedChanged(false);
}

bool SymphonySQLiteProxy::exec(const QString& sql) {
    if (!m_exec) return false;
    return m_exec(m_dbHandle, sql.toUtf8().constData()) == 0;
}

bool SymphonySQLiteProxy::execAsync(const QString& sql) {
    return m_asyncSubmit != nullptr;
}

bool SymphonySQLiteProxy::execBuffer(const QString& sql) {
    return m_bufferWrite && m_bufferWrite(m_dbHandle, sql.toUtf8().constData()) == 0;
}

bool SymphonySQLiteProxy::execParams(const QString& sql, const QStringList& params) {
    if (!m_dbHandle) { ConsoleLog::error("SymphonySQLiteProxy", "Database not opened"); return false; }

    typedef int (*PFN_sym_db_exec_params)(void*, const char*, const char**, int);
    auto execParamsFn = (PFN_sym_db_exec_params)GetProcAddress(m_dllHandle, "sym_db_exec_params");
    if (!execParamsFn) { ConsoleLog::error("SymphonySQLiteProxy", "sym_db_exec_params not found"); return false; }

    QVector<QByteArray> utf8Params;
    QVector<const char*> ptrs;
    for (const QString& p : params) {
        utf8Params.append(p.toUtf8());
        ptrs.append(utf8Params.last().constData());
    }

    return execParamsFn(m_dbHandle, sql.toUtf8().constData(), ptrs.data(), params.size()) == 0;
}

QVariantList SymphonySQLiteProxy::query(const QString& sql) {
    QVariantList rows;
    if (!m_query) return rows;
    struct Ctx { QVariantList* rows; };
    Ctx ctx{&rows};
    auto cb = [](void* data, int cols, const char** values, const char** names) -> int {
        auto* c = (Ctx*)data;
        QVariantMap row;
        for (int i = 0; i < cols; i++) row[names[i]] = values[i] ? QString::fromUtf8(values[i]) : QString();
        c->rows->append(row);
        return 0;
    };
    m_query(m_dbHandle, sql.toUtf8().constData(), (void*)cb, &ctx, nullptr, nullptr, 0);
    ConsoleLog::info("SymphonySQLiteProxy", QString("Query returned %1 rows").arg(rows.size()));
    return rows;
}

void SymphonySQLiteProxy::queryAsync(const QString& sql) {
    if (!m_asyncQuery) return;
    m_asyncQuery(m_dbHandle, sql.toUtf8().constData(), nullptr, nullptr, nullptr, nullptr, 100);
}

bool SymphonySQLiteProxy::startAsync() { return m_asyncStart && m_asyncStart(m_dbHandle) == 0; }
bool SymphonySQLiteProxy::stopAsync() { return m_asyncStop && m_asyncStop(m_dbHandle) == 0; }
bool SymphonySQLiteProxy::startBuffer(int maxSize) { return m_bufferStart && m_bufferStart(m_dbHandle, maxSize) == 0; }
bool SymphonySQLiteProxy::flushBuffer() { return m_bufferFlush && m_bufferFlush(m_dbHandle) == 0; }
bool SymphonySQLiteProxy::stopBuffer() { return m_bufferStop && m_bufferStop(m_dbHandle) == 0; }

QVariantMap SymphonySQLiteProxy::queryProgress() {
    QVariantMap m;
    if (!m_queryProgress) return m;
    int cur, total, finished, err;
    m_queryProgress(m_dbHandle, &cur, &total, &finished, &err);
    m["currentRow"] = cur; m["totalRows"] = total; m["finished"] = finished; m["errorCode"] = err;
    return m;
}

bool SymphonySQLiteProxy::generateKeyPair(const QString& dir, const QString& password) {
    return m_rsaGenerate && m_rsaGenerate(dir.toUtf8().constData(), password.isEmpty() ? nullptr : password.toUtf8().constData()) == 0;
}

bool SymphonySQLiteProxy::hasKeyPair(const QString& dir) { return m_rsaHas && m_rsaHas(dir.toUtf8().constData()) == 1; }

QString SymphonySQLiteProxy::exportPublicKey(const QString& dir) {
    if (!m_rsaExport) return {};
    char* s = m_rsaExport(dir.toUtf8().constData());
    QString r = QString::fromUtf8(s);
    if (m_freeString) m_freeString(s);
    return r;
}

void SymphonySQLiteProxy::setSchema(const QString& sql) { if (m_setSchema) m_setSchema(sql.toUtf8().constData()); }

int SymphonySQLiteProxy::schemaVersion() { return m_schemaVersion ? m_schemaVersion(m_dbHandle) : -1; }

QString SymphonySQLiteProxy::lastError() {
    if (!m_lastError || !m_dbHandle) return {};
    QString err = QString::fromUtf8(m_lastError(m_dbHandle));
    if (!m_dbPath.isEmpty()) err.replace(m_dbPath, "[db]");
    return err;
}

bool SymphonySQLiteProxy::hasSIMD() { return m_hasSimd && m_hasSimd() == 1; }

QString SymphonySQLiteProxy::version() {
    if (m_version) return QString::fromUtf8(m_version());
    return "unknown";
}
