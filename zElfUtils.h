#ifndef OVERT_ZELF_UTILS_H
#define OVERT_ZELF_UTILS_H

/**
 * @file zElfUtils.h
 * @brief ELF 操作公共工具函数与常量。
 *
 * 集中定义各模块共用的对齐、区间判断、动态标签常量等基础设施，
 * 消除跨文件重复并保证行为一致性。
 */

#include "elf.h"

#include <cstdint>
#include <limits>
#include <string>
#include <unordered_map>
#include <vector>

// 前置声明，避免引入 zElf.h 造成循环依赖。
class zElf;
class zProgramTableElement;
class zSectionTableElement;

// ============================================================================
// 常量：内核 elf.h 中未定义的动态标签
// ============================================================================

constexpr Elf64_Sxword DT_INIT_ARRAY_TAG       = 25;
constexpr Elf64_Sxword DT_FINI_ARRAY_TAG       = 26;
constexpr Elf64_Sxword DT_INIT_ARRAYSZ_TAG     = 27;
constexpr Elf64_Sxword DT_FINI_ARRAYSZ_TAG     = 28;
constexpr Elf64_Sxword DT_PREINIT_ARRAY_TAG    = 32;
constexpr Elf64_Sxword DT_PREINIT_ARRAYSZ_TAG  = 33;
constexpr Elf64_Sxword DT_RELRSZ_TAG           = 35;
constexpr Elf64_Sxword DT_RELR_TAG             = 36;
constexpr Elf64_Sxword DT_RELRENT_TAG          = 37;
constexpr Elf64_Sxword DT_ANDROID_REL_TAG      = 0x6000000f;
constexpr Elf64_Sxword DT_ANDROID_RELSZ_TAG    = 0x60000010;
constexpr Elf64_Sxword DT_ANDROID_RELA_TAG     = 0x60000011;
constexpr Elf64_Sxword DT_ANDROID_RELASZ_TAG   = 0x60000012;

// ============================================================================
// 纯工具函数（inline，无外部类型依赖）
// ============================================================================

// 通用向上对齐工具。
inline uint64_t align_up_u64(uint64_t value, uint64_t align) {
    // Step 1: 对齐值为 0 时直接返回原值。
    if (align == 0) {
        return value;
    }
    // Step 2: 计算向上对齐后的结果。
    return ((value + align - 1) / align) * align;
}

// 通用向上对齐工具（Elf64_Off 版本）。
inline Elf64_Off align_up_off(Elf64_Off value, Elf64_Off align) {
    // Step 1: 对齐值为 0 时直接返回原值。
    if (align == 0) {
        return value;
    }
    // Step 2: 计算向上对齐后的结果。
    return ((value + align - 1) / align) * align;
}

// 安全加法：检测 uint64 溢出。
inline bool add_u64_checked(uint64_t a, uint64_t b, uint64_t* out) {
    // Step 1: 校验输出指针。
    if (!out) {
        return false;
    }
    // Step 2: 检查溢出并输出结果。
    if (std::numeric_limits<uint64_t>::max() - a < b) {
        return false;
    }
    *out = a + b;
    return true;
}

// 判断两个区间是否重叠。
inline bool ranges_overlap_u64(uint64_t a_begin, uint64_t a_size,
                               uint64_t b_begin, uint64_t b_size) {
    // Step 1: 任一 size 为 0 时视为不重叠。
    if (a_size == 0 || b_size == 0) {
        return false;
    }
    // Step 2: 检查区间端点溢出，避免无效比较。
    if (a_begin > std::numeric_limits<uint64_t>::max() - a_size) {
        return false;
    }
    if (b_begin > std::numeric_limits<uint64_t>::max() - b_size) {
        return false;
    }
    // Step 3: 计算端点并判断重叠关系。
    uint64_t a_end = a_begin + a_size;
    uint64_t b_end = b_begin + b_size;
    return a_begin < b_end && b_begin < a_end;
}

// 判断地址区间是否完全落在给定基址区间内。
inline bool contains_addr_range_u64(uint64_t base, uint64_t size,
                                    uint64_t addr, uint64_t addr_size) {
    // Step 1: size 为 0 时不可能包含。
    if (size == 0) {
        return false;
    }
    // Step 2: 计算 base 区间结束位置并做溢出检查。
    uint64_t end = 0;
    if (!add_u64_checked(base, size, &end)) {
        return false;
    }
    // Step 3: addr_size 为 0 时按点判断。
    if (addr_size == 0) {
        return addr >= base && addr <= end;
    }
    // Step 4: 计算 addr 区间结束并判断是否完全包含。
    uint64_t addr_end = 0;
    if (!add_u64_checked(addr, addr_size, &addr_end)) {
        return false;
    }
    return addr >= base && addr_end <= end;
}

// 判断是否为 2 的幂。
inline bool is_power_of_two_u64(uint64_t value) {
    // Step 1: 利用位运算判断 2 的幂。
    return value != 0 && (value & (value - 1)) == 0;
}

// 判断是否为保留/特殊节索引。
inline bool is_special_shndx(uint16_t shndx) {
    // Step 1: 检查是否为未定义/绝对/公共索引。
    if (shndx == SHN_UNDEF || shndx == SHN_ABS || shndx == SHN_COMMON) {
        return true;
    }
    // Step 2: 检查是否处于保留索引区间。
    return shndx >= SHN_LORESERVE && shndx <= SHN_HIRESERVE;
}

// 小端读取 32 位整数。
inline bool read_u32_le_bytes(const std::vector<uint8_t>& bytes,
                              size_t off, uint32_t* out) {
    // Step 1: 校验输出指针与范围。
    if (!out || off + 4 > bytes.size()) {
        return false;
    }
    // Step 2: 按小端顺序拼接 32 位数。
    *out = (uint32_t)bytes[off] |
           ((uint32_t)bytes[off + 1] << 8) |
           ((uint32_t)bytes[off + 2] << 16) |
           ((uint32_t)bytes[off + 3] << 24);
    return true;
}

// 小端写入 32 位整数。
inline bool write_u32_le_bytes(std::vector<uint8_t>* bytes,
                               size_t off, uint32_t value) {
    // Step 1: 校验指针与范围。
    if (!bytes || off + 4 > bytes->size()) {
        return false;
    }
    // Step 2: 按小端顺序写入 32 位数。
    (*bytes)[off] = (uint8_t)(value & 0xff);
    (*bytes)[off + 1] = (uint8_t)((value >> 8) & 0xff);
    (*bytes)[off + 2] = (uint8_t)((value >> 16) & 0xff);
    (*bytes)[off + 3] = (uint8_t)((value >> 24) & 0xff);
    return true;
}

// ============================================================================
// 需要完整类型定义的函数（声明于此，实现在 zElfUtils.cpp）
// ============================================================================

// 根据 PT_LOAD 的 p_align 推断运行时页大小。
uint64_t infer_runtime_page_size_from_phdrs(
        const std::vector<zProgramTableElement>& phs);

// 判断 LOAD 段的权限标志是否匹配 section 标志。
bool load_segment_matches_section_flags(
        const zProgramTableElement& ph,
        const zSectionTableElement& section);

// 判断动态标签是否表示"地址指针字段"。
bool is_dynamic_pointer_tag(Elf64_Sxword tag);

// 收集动态标签到 map（优先 SHT_DYNAMIC，必要时回退 PT_DYNAMIC）。
bool collect_dynamic_tags(
        const zElf& elf,
        std::unordered_map<int64_t, uint64_t>* tags,
        std::string* error);

// 从 PT_DYNAMIC 段读取动态条目。
bool read_dynamic_entries_from_phdr(
        const zElf& elf,
        std::vector<Elf64_Dyn>* out_entries,
        Elf64_Off* out_off,
        Elf64_Xword* out_size,
        bool* out_has_pt_dynamic,
        std::string* error);

#endif // OVERT_ZELF_UTILS_H
