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
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

// 前置声明，避免引入重型头文件。
class zElf;
class zProgramTableElement;
class zSectionTableElement;
class zElfSectionHeaderTable;

// ============================================================================
// 公共数据结构（从 zElf.h 迁入，供多模块共享）
// ============================================================================

/**
 * @brief Section 身份标识（稳定键）
 *
 * 用于在"新增/删除 section"情况下保持布局规则稳定。
 */
struct zSectionIdentity {
    bool valid = false;
    bool has_name = false;
    std::string name;
    Elf64_Word type = SHT_NULL;
    Elf64_Xword flags = 0;
    Elf64_Off offset = 0;
    Elf64_Xword size = 0;
    Elf64_Xword addralign = 0;
    uint32_t ordinal = 0;
};

/**
 * @brief Section -> PT_LOAD 映射规则
 */
struct zSectionLoadRule {
    zSectionIdentity id;
    int load_index = -1;
    Elf64_Xword load_flags = 0;
    Elf64_Off load_offset = 0;
    Elf64_Xword load_filesz = 0;
};

// ============================================================================
// 统一错误类型
// ============================================================================

/**
 * @brief ELF 操作统一错误类型。
 *
 * 为各模块提供结构化的错误码与消息，替代裸 bool 返回值。
 */
struct ElfError {
    enum Code {
        OK = 0,
        INVALID_ARGUMENT,
        INVALID_FORMAT,
        OUT_OF_RANGE,
        OVERFLOW,
        SECTION_NOT_FOUND,
        SEGMENT_NOT_FOUND,
        RECONSTRUCTION_FAILED,
        IO_ERROR,
        INTERNAL_ERROR,
    };
    Code code = OK;
    std::string message;

/**
 * @brief 判断是否为 OK 状态。
 * 无入参。
 * @return code 为 OK 返回 true，否则返回 false。
 */
    bool ok() const { return code == OK; }
/**
 * @brief bool 转换，等价于 ok()。
 * 无入参。
 * @return code 为 OK 返回 true，否则返回 false。
 */
    explicit operator bool() const { return code == OK; }

/**
 * @brief 构造一个成功状态的错误对象。
 * 无入参。
 * @return 返回 code=OK 的 ElfError。
 */
    static ElfError success() { return {OK, {}}; }
/**
 * @brief 构造指定错误码与消息的错误对象。
 * @param c 错误码。
 * @param msg 错误描述消息。
 * @return 返回构造后的 ElfError。
 */
    static ElfError make(Code c, const std::string& msg) { return {c, msg}; }
};

// ============================================================================
// Section 排序比较器（多模块共享）
// ============================================================================

/**
 * @brief Section 按 offset/addr 排序的比较器。
 *
 * 用于 build_section_ordinals / build_section_identity_cache / buildLayoutRulesFromCurrent 等。
 */
struct SectionIndexOffsetLess {
    const std::vector<std::unique_ptr<zSectionTableElement>>* elements = nullptr;

    bool operator()(size_t a, size_t b) const;
};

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
// 纯工具函数（inline）
// ============================================================================

// 判断节是否占有文件空间（排除 NULL/NOBITS/空节）。
bool is_file_backed_section(const zSectionTableElement* sec);

// 安全加法：检测 uint64 溢出。
/**
 * @brief 安全加法：检测 uint64 溢出。
 * @param a 加数 A。
 * @param b 加数 B。
 * @param out [输出] 计算结果。
 * @return 未溢出返回 true，否则返回 false。
 */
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

// 安全乘法：检测 uint64 溢出。
/**
 * @brief 安全乘法：检测 uint64 溢出。
 * @param a 乘数 A。
 * @param b 乘数 B。
 * @param out [输出] 计算结果。
 * @return 未溢出返回 true，否则返回 false。
 */
inline bool mul_u64_checked(uint64_t a, uint64_t b, uint64_t* out) {
    if (!out) {
        return false;
    }
    if (a != 0 && b > std::numeric_limits<uint64_t>::max() / a) {
        return false;
    }
    *out = a * b;
    return true;
}

// 通用向上对齐工具（带溢出保护）。
/**
 * @brief 计算向上对齐后的值（uint64 版）。
 * @param value 原始值。
 * @param align 对齐粒度（0 表示不对齐）。
 * @return 返回对齐后的值，溢出时返回 UINT64_MAX。
 */
inline uint64_t align_up_u64(uint64_t value, uint64_t align) {
    // Step 1: 对齐值为 0 时直接返回原值。
    if (align == 0) {
        return value;
    }
    // Step 2: 计算余数，若已对齐则返回原值。
    const uint64_t remainder = value % align;
    if (remainder == 0) {
        return value;
    }
    // Step 3: 计算需要补齐的增量，并检查溢出。
    const uint64_t add = align - remainder;
    uint64_t out = 0;
    if (!add_u64_checked(value, add, &out)) {
        return std::numeric_limits<uint64_t>::max();
    }
    return out;
}

// 通用向上对齐工具（Elf64_Off 版本，带溢出保护）。
/**
 * @brief 计算向上对齐后的值（Elf64_Off 版）。
 * @param value 原始值。
 * @param align 对齐粒度（0 表示不对齐）。
 * @return 返回对齐后的值，溢出时返回最大值。
 */
inline Elf64_Off align_up_off(Elf64_Off value, Elf64_Off align) {
    // Step 1: 对齐值为 0 时直接返回原值。
    if (align == 0) {
        return value;
    }
    // Step 2: 计算余数，若已对齐则返回原值。
    const uint64_t remainder = (uint64_t)value % (uint64_t)align;
    if (remainder == 0) {
        return value;
    }
    // Step 3: 计算需要补齐的增量，并检查溢出。
    const uint64_t add = (uint64_t)align - remainder;
    uint64_t out = 0;
    if (!add_u64_checked((uint64_t)value, add, &out)) {
        return (Elf64_Off)std::numeric_limits<uint64_t>::max();
    }
    return (Elf64_Off)out;
}

// 判断两个区间是否重叠。
/**
 * @brief 判断两个区间是否重叠。
 * @param a_begin 区间 A 起点。
 * @param a_size 区间 A 大小（字节）。
 * @param b_begin 区间 B 起点。
 * @param b_size 区间 B 大小（字节）。
 * @return 重叠返回 true，否则返回 false。
 */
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
/**
 * @brief 判断地址区间是否完全落在给定基址区间内。
 * @param base 基址起点。
 * @param size 基址区间大小（字节）。
 * @param addr 目标区间起点。
 * @param addr_size 目标区间大小（字节）。
 * @return 完全包含返回 true，否则返回 false。
 */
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
/**
 * @brief 判断是否为 2 的幂。
 * @param value 待判断的数值。
 * @return 是 2 的幂返回 true，否则返回 false。
 */
inline bool is_power_of_two_u64(uint64_t value) {
    // Step 1: 利用位运算判断 2 的幂。
    return value != 0 && (value & (value - 1)) == 0;
}

// 判断是否为保留/特殊节索引。
/**
 * @brief 判断是否为保留/特殊节索引。
 * @param shndx 节索引值。
 * @return 是特殊索引返回 true，否则返回 false。
 */
inline bool is_special_shndx(uint16_t shndx) {
    // Step 1: 检查是否为未定义/绝对/公共索引。
    if (shndx == SHN_UNDEF || shndx == SHN_ABS || shndx == SHN_COMMON) {
        return true;
    }
    // Step 2: 检查是否处于保留索引区间。
    return shndx >= SHN_LORESERVE && shndx <= SHN_HIRESERVE;
}

// 小端读取 32 位整数。
/**
 * @brief 从字节数组读取小端 32 位整数。
 * @param bytes 字节数组。
 * @param off 起始偏移。
 * @param out [输出] 读取结果。
 * @return 成功返回 true，失败返回 false。
 */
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
/**
 * @brief 向字节数组写入小端 32 位整数。
 * @param bytes 字节数组。
 * @param off 起始偏移。
 * @param value 要写入的值。
 * @return 成功返回 true，失败返回 false。
 */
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

// ============================================================================
// Section 身份与排序共享函数（声明于此，实现在 zElfUtils.cpp）
// ============================================================================

// 组合 name/type/flags 形成分组 key（用于 ordinal 计算）。
std::string build_identity_group_key(const zSectionTableElement* sec);

// 组装 section 的稳定身份标识。
zSectionIdentity build_section_identity(const zSectionTableElement* sec, uint32_t ordinal);

// 为 section 表中的所有节计算 ordinal（同 name/type/flags 组内递增）。
void build_section_ordinals(const zElfSectionHeaderTable& sh_table,
                            std::vector<uint32_t>* out_ordinals);

// 为 section 表中的所有节生成完整身份缓存。
void build_section_identity_cache(const zElfSectionHeaderTable& sh_table,
                                  std::vector<zSectionIdentity>* out_ids);

#endif // OVERT_ZELF_UTILS_H
