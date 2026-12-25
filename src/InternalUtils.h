//
// Created by Kingsley on 2026/6/17.
//

//
// SymphonySQLite SIMD 加速工具 - 内部头文件
//

#ifndef SYMPHONYSQLITE_INTERNALUTILS_H
#define SYMPHONYSQLITE_INTERNALUTILS_H

#include <cstddef>
#include <cstdint>

// 与 CMake option SYMPHONY_ENABLE_SIMD（编译宏 SYMPHONY_USE_SIMD）双重对齐，
// 避免 MSVC 下仅凭 _MSC_VER 恒真启用 AVX2 指令导致非法指令风险
#if defined(SYMPHONY_USE_SIMD) && (defined(__SSE4_2__) || defined(__AVX2__) || defined(_MSC_VER))
    #define SYM_HAS_SIMD 1
    #include <immintrin.h>
    #include <nmmintrin.h>
#else
    #define SYM_HAS_SIMD 0
#endif

namespace InternalUtils {

    // 在 JSON 字符串中快速查找键名
    // 返回值的指针，或 nullptr
    const char* jsonFindKey(const char* json, const char* key);

    // SIMD 加速内存复制（大数据块）
    void fastMemcpy(void* dest, const void* src, size_t count);

    // SIMD 加速 Hex 编码
    // 输出 buffer 至少需要 count * 2 + 1 字节
    void fastHexEncode(const uint8_t* data, size_t count, char* output);

} // namespace InternalUtils

#endif // SYMPHONYSQLITE_INTERNALUTILS_H