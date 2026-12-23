//
// Created by Kingsley on 2026/5/10.
//
//
// SymphonySQLite SIMD 加速工具 - 实现
//

#include "InternalUtils.h"

#include <cstring>
#include <algorithm>

namespace InternalUtils {

// ============================================================
// JSON 键查找
// ============================================================

const char* jsonFindKey(const char* json, const char* key) {
    if (!json || !key) return nullptr;

    // 构造查找模式: "key"
    size_t keyLen = strlen(key);
    // 使用标准字符串搜索，SIMD 加速由编译器优化
    const char* pos = json;

    while (*pos) {
        // 跳过空白
        while (*pos == ' ' || *pos == '\t' || *pos == '\n' || *pos == '\r') pos++;

        // 找引号开始
        if (*pos != '"') { pos++; continue; }
        pos++;

        // 比较键名
        if (strncmp(pos, key, keyLen) == 0 && pos[keyLen] == '"') {
            // 找到键，跳到冒号后的值
            const char* colon = strchr(pos + keyLen, ':');
            if (colon) return colon + 1;
        }

        // 跳到下一个逗号或大括号
        const char* next = strchr(pos, ',');
        if (!next) next = strchr(pos, '}');
        if (!next) break;
        pos = next + 1;
    }

    return nullptr;
}

// ============================================================
// SIMD 加速内存复制
// ============================================================

void fastMemcpy(void* dest, const void* src, size_t count) {
#if SYM_HAS_SIMD
    uint8_t* d = static_cast<uint8_t*>(dest);
    const uint8_t* s = static_cast<const uint8_t*>(src);

    // AVX2: 一次复制 32 字节
    while (count >= 32) {
        __m256i chunk = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(s));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(d), chunk);
        s += 32;
        d += 32;
        count -= 32;
    }

    // SSE4.2: 一次复制 16 字节
    while (count >= 16) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(d), chunk);
        s += 16;
        d += 16;
        count -= 16;
    }
#else
    uint8_t* d = static_cast<uint8_t*>(dest);
    const uint8_t* s = static_cast<const uint8_t*>(src);
#endif

    // 剩余字节
    for (size_t i = 0; i < count; i++) {
        d[i] = s[i];
    }
}

// ============================================================
// SIMD 加速 Hex 编码
// ============================================================

static const char HEX_TABLE[] = "0123456789abcdef";

void fastHexEncode(const uint8_t* data, size_t count, char* output) {
#if SYM_HAS_SIMD
    // 预加载 Hex 查找表到 SSE 寄存器
    const __m128i hexTable = _mm_loadu_si128(reinterpret_cast<const __m128i*>(HEX_TABLE));

    size_t i = 0;
    // 一次处理 16 字节，输出 32 字符
    for (; i + 16 <= count; i += 16) {
        __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + i));

        // 分离低 4 位和高 4 位
        __m128i lo = _mm_and_si128(chunk, _mm_set1_epi8(0x0F));
        __m128i hi = _mm_and_si128(_mm_srli_epi16(chunk, 4), _mm_set1_epi8(0x0F));

        // 查表转换
        lo = _mm_shuffle_epi8(hexTable, lo);
        hi = _mm_shuffle_epi8(hexTable, hi);

        // 交叉存储（高在前，低在后）
        __m128i result = _mm_unpacklo_epi8(hi, lo);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(output + i * 2), result);

        result = _mm_unpackhi_epi8(hi, lo);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(output + i * 2 + 16), result);
    }

    // 剩余字节用标量处理
    for (; i < count; i++) {
        output[i * 2]     = HEX_TABLE[data[i] >> 4];
        output[i * 2 + 1] = HEX_TABLE[data[i] & 0x0F];
    }
#else
    for (size_t i = 0; i < count; i++) {
        output[i * 2]     = HEX_TABLE[data[i] >> 4];
        output[i * 2 + 1] = HEX_TABLE[data[i] & 0x0F];
    }
#endif
    output[count * 2] = '\0';
}

} // namespace InternalUtils