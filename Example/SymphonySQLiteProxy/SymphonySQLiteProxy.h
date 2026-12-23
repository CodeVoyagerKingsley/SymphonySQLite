#ifndef SYMPHONYSQLITEPROXY_H
#define SYMPHONYSQLITEPROXY_H

#include <QObject>
#include <QString>
#include <QVariant>
#include <QVariantList>
#include <QVariantMap>
#include <mutex>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

class SymphonySQLiteProxy : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString dbPath READ dbPath WRITE setDbPath NOTIFY dbPathChanged)
    Q_PROPERTY(bool opened READ isOpened NOTIFY openedChanged)
    Q_PROPERTY(int pendingWrites READ pendingWrites NOTIFY pendingWritesChanged)
    Q_PROPERTY(int pendingBuffers READ pendingBuffers NOTIFY pendingBuffersChanged)

public:
    explicit SymphonySQLiteProxy(QObject* parent = nullptr);
    ~SymphonySQLiteProxy();

    QString dbPath() const;
    void setDbPath(const QString& path);
    bool isOpened() const;
    int pendingWrites() const;
    int pendingBuffers() const;

    // 生命周期
    Q_INVOKABLE bool createDatabase(const QString& path);
    Q_INVOKABLE bool openDatabase(const QString& path);
    Q_INVOKABLE bool openWithKey(const QString& path, const QString& privateKeyPEM);
    Q_INVOKABLE bool createWithPEM(const QString& path,
                                   const QString& publicKeyPEM,
                                   const QString& privateKeyPEM);
    Q_INVOKABLE bool openWithPEM(const QString& path,
                                 const QString& privateKeyPEM);
    Q_INVOKABLE void closeDatabase();

    // 写入
    Q_INVOKABLE bool exec(const QString& sql);
    Q_INVOKABLE bool execParams(const QString& sql, const QStringList& params);
    Q_INVOKABLE bool execAsync(const QString& sql);
    Q_INVOKABLE bool execBuffer(const QString& sql);

    // 查询
    Q_INVOKABLE QVariantList query(const QString& sql);
    Q_INVOKABLE void queryAsync(const QString& sql);

    // 异步控制
    Q_INVOKABLE bool startAsync();
    Q_INVOKABLE bool stopAsync();
    Q_INVOKABLE bool startBuffer(int maxSize = 64);
    Q_INVOKABLE bool flushBuffer();
    Q_INVOKABLE bool stopBuffer();

    // 进度
    Q_INVOKABLE QVariantMap queryProgress();

    // RSA
    Q_INVOKABLE bool generateKeyPair(const QString& dir, const QString& password = "");
    Q_INVOKABLE bool hasKeyPair(const QString& dir);
    Q_INVOKABLE QString exportPublicKey(const QString& dir);

    // Schema
    Q_INVOKABLE void setSchema(const QString& sql);
    Q_INVOKABLE int schemaVersion();

    // 工具
    Q_INVOKABLE QString lastError();
    Q_INVOKABLE bool hasSIMD();
    Q_INVOKABLE QString version();

signals:
    void dbPathChanged(const QString& path);
    void openedChanged(bool opened);
    void pendingWritesChanged(int count);
    void pendingBuffersChanged(int count);
    void queryCompleted(const QVariantList& rows);
    void progressChanged(int current, int total, int finished);
    void error(const QString& message);

private:
    // DLL 加载
    bool loadDll();
    void unloadDll();

#ifdef _WIN32
    HMODULE m_dllHandle = nullptr;
#else
    void* m_dllHandle = nullptr;
#endif
    void* m_dbHandle = nullptr;

    // 函数指针
    typedef int (*PFN_sym_db_create_builtin)(const char*, void**);
    typedef int (*PFN_sym_db_open_builtin)(const char*, void**);
    typedef int (*PFN_sym_db_open_builtin_with_key)(const char*, const char*, void**);
    typedef int (*PFN_sym_db_create_with_pem)(const char*, const char*, const char*, void**);
    typedef int (*PFN_sym_db_open_with_pem)(const char*, const char*, void**);
    typedef int (*PFN_sym_db_open_encrypted)(const char*, const char*, const char*, void**);
    typedef int (*PFN_sym_db_close)(void*);
    typedef int (*PFN_sym_db_exec)(void*, const char*);
    typedef int (*PFN_sym_db_query)(void*, const char*, void*, void*, void*, void*, int);
    typedef int (*PFN_sym_async_start)(void*);
    typedef int (*PFN_sym_async_stop)(void*);
    typedef int (*PFN_sym_async_submit)(void*, void*, void*);
    typedef int (*PFN_sym_async_pending)(void*);
    typedef int (*PFN_sym_async_query)(void*, const char*, void*, void*, void*, void*, int);
    typedef int (*PFN_sym_async_query_batch)(void*, const char*, void**, void*);
    typedef int (*PFN_sym_buffer_start)(void*, int);
    typedef int (*PFN_sym_buffer_write)(void*, const char*);
    typedef int (*PFN_sym_buffer_flush)(void*);
    typedef int (*PFN_sym_buffer_stop)(void*);
    typedef int (*PFN_sym_buffer_pending)(void*);
    typedef int (*PFN_sym_rsa_generate_keypair)(const char*, const char*);
    typedef int (*PFN_sym_rsa_has_keypair)(const char*);
    typedef char* (*PFN_sym_rsa_export_public_key)(const char*);
    typedef void (*PFN_sym_free_string)(char*);
    typedef void (*PFN_sym_db_set_schema)(const char*);
    typedef int (*PFN_sym_db_get_schema_version)(void*);
    typedef const char* (*PFN_sym_db_last_error)(void*);
    typedef int (*PFN_sym_has_simd)();
    typedef void (*PFN_sym_query_progress)(void*, int*, int*, int*, int*);
    typedef int (*PFN_sym_query_row_count)(void*);
    typedef int (*PFN_sym_query_col_count)(void*);
    typedef const char* (*PFN_sym_query_get)(void*, int, int);
    typedef const char* (*PFN_sym_query_col_name)(void*, int);
    typedef void (*PFN_sym_query_free)(void*);
    typedef const char* (*PFN_sym_version)();

    PFN_sym_db_create_builtin m_createBuiltin = nullptr;
    PFN_sym_db_open_builtin m_openBuiltin = nullptr;
    PFN_sym_db_open_builtin_with_key m_openWithKey = nullptr;
    PFN_sym_db_create_with_pem m_createWithPEM = nullptr;
    PFN_sym_db_open_with_pem m_openWithPEM = nullptr;
    PFN_sym_db_open_encrypted m_openEncrypted = nullptr;
    PFN_sym_db_close m_close = nullptr;
    PFN_sym_db_exec m_exec = nullptr;
    PFN_sym_db_query m_query = nullptr;
    PFN_sym_async_start m_asyncStart = nullptr;
    PFN_sym_async_stop m_asyncStop = nullptr;
    PFN_sym_async_submit m_asyncSubmit = nullptr;
    PFN_sym_async_pending m_asyncPending = nullptr;
    PFN_sym_async_query m_asyncQuery = nullptr;
    PFN_sym_async_query_batch m_asyncQueryBatch = nullptr;
    PFN_sym_buffer_start m_bufferStart = nullptr;
    PFN_sym_buffer_write m_bufferWrite = nullptr;
    PFN_sym_buffer_flush m_bufferFlush = nullptr;
    PFN_sym_buffer_stop m_bufferStop = nullptr;
    PFN_sym_buffer_pending m_bufferPending = nullptr;
    PFN_sym_rsa_generate_keypair m_rsaGenerate = nullptr;
    PFN_sym_rsa_has_keypair m_rsaHas = nullptr;
    PFN_sym_rsa_export_public_key m_rsaExport = nullptr;
    PFN_sym_free_string m_freeString = nullptr;
    PFN_sym_db_set_schema m_setSchema = nullptr;
    PFN_sym_db_get_schema_version m_schemaVersion = nullptr;
    PFN_sym_db_last_error m_lastError = nullptr;
    PFN_sym_has_simd m_hasSimd = nullptr;
    PFN_sym_query_progress m_queryProgress = nullptr;
    PFN_sym_query_row_count m_queryRowCount = nullptr;
    PFN_sym_query_col_count m_queryColCount = nullptr;
    PFN_sym_query_get m_queryGet = nullptr;
    PFN_sym_query_col_name m_queryColName = nullptr;
    PFN_sym_query_free m_queryFree = nullptr;
    PFN_sym_version m_version = nullptr;

    bool m_dllLoaded = false;
    bool m_opened = false;
    QString m_dbPath;
    std::mutex m_mutex;
};

#endif // SYMPHONYSQLITEPROXY_H
