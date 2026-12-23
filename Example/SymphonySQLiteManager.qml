// SymphonySQLiteManager.qml - SymphonySQLiteProxy 的 QML 包装器
import QtQuick
import QtQml

pragma Singleton

import SymphonySQLite 1.0
import ConsoleLogCpp 1.0

QtObject {
    id: manager

    // 默认实例
    property SymphonySQLite defaultInstance: SymphonySQLite {
        id: defaultDb
        onOpenedChanged: (opened) => manager.dbOpenedChanged(opened)
        onQueryCompleted: (rows) => manager.queryFinished(rows)
        onProgressChanged: (current, total, finished) => manager.progressUpdated(current, total, finished)
        onError: (message) => manager.operationError(message)
        onPendingWritesChanged: (count) => manager.pendingWritesUpdated(count)
        onPendingBuffersChanged: (count) => manager.pendingBuffersUpdated(count)
    }

    // ========================================
    // 信号
    // ========================================
    signal dbOpenedChanged(bool opened)
    signal queryFinished(var rows)
    signal progressUpdated(int current, int total, int finished)
    signal operationError(string message)
    signal pendingWritesUpdated(int count)
    signal pendingBuffersUpdated(int count)

    // ========================================
    // 状态属性
    // ========================================
    property bool isOpened: defaultDb.opened
    property int pendingWrites: defaultDb.pendingWrites
    property int pendingBuffers: defaultDb.pendingBuffers
    property string lastError: ""

    // ========================================
    // 生命周期
    // ========================================
    function openDatabase(path) {
        return defaultDb.openDatabase(path)
    }

    function createDatabase(path) {
        return defaultDb.createDatabase(path)
    }

    function openWithKey(path, privateKeyPEM) {
        return defaultDb.openWithKey(path, privateKeyPEM)
    }

    function createWithPEM(path, publicKeyPEM, privateKeyPEM) {
        return defaultDb.createWithPEM(path, publicKeyPEM, privateKeyPEM)
    }

    function openWithPEM(path, privateKeyPEM) {
        return defaultDb.openWithPEM(path, privateKeyPEM)
    }

    function closeDatabase() {
        defaultDb.closeDatabase()
    }

    // ========================================
    // 写入
    // ========================================
    function exec(sql) {
        return defaultDb.exec(sql)
    }

    function execParams(sql, params) {
        return defaultDb.execParams(sql, params)
    }

    function execAsync(sql) {
        return defaultDb.execAsync(sql)
    }

    function execBuffer(sql) {
        return defaultDb.execBuffer(sql)
    }

    // ========================================
    // 查询
    // ========================================
    function query(sql) {
        return defaultDb.query(sql)
    }

    function queryAsync(sql) {
        defaultDb.queryAsync(sql)
    }

    // ========================================
    // 异步控制
    // ========================================
    function startAsync() {
        return defaultDb.startAsync()
    }

    function stopAsync() {
        return defaultDb.stopAsync()
    }

    function startBuffer(maxSize) {
        return defaultDb.startBuffer(maxSize || 64)
    }

    function flushBuffer() {
        return defaultDb.flushBuffer()
    }

    function stopBuffer() {
        return defaultDb.stopBuffer()
    }

    // ========================================
    // 进度
    // ========================================
    function queryProgress() {
        return defaultDb.queryProgress()
    }

    // ========================================
    // RSA 密钥管理
    // ========================================
    function generateKeyPair(dir, password) {
        return defaultDb.generateKeyPair(dir, password || "")
    }

    function hasKeyPair(dir) {
        return defaultDb.hasKeyPair(dir)
    }

    function exportPublicKey(dir) {
        return defaultDb.exportPublicKey(dir)
    }

    // ========================================
    // Schema
    // ========================================
    function setSchema(sql) {
        defaultDb.setSchema(sql)
    }

    function schemaVersion() {
        return defaultDb.schemaVersion()
    }

    // ========================================
    // 工具
    // ========================================
    function getLastError() {
        lastError = defaultDb.lastError()
        return lastError
    }

    function hasSIMD() {
        return defaultDb.hasSIMD()
    }

    function version() {
        return defaultDb.version()
    }

    // ========================================
    // 生命周期
    // ========================================
    Component.onCompleted: {
        ConsoleLog.setLog(0, "SymphonySQLiteManager", qsTr(`SymphonySQLite.dll初始化完成，版本号：${version()}`))
        // createDatabase("test.db")
    }
}
