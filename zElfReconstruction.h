/**
 * @file zElfReconstruction.h
 * @brief ELF 重构流程的内部结构与辅助定义
 */
#ifndef OVERT_ZELF_RECONSTRUCTION_H
#define OVERT_ZELF_RECONSTRUCTION_H

#include "zElf.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

/**
 * @brief 文件中已存在的数据块范围（用于冲突检测与布局）
 */
struct BlobRange {
    uint64_t offset = 0;
    uint64_t size = 0;
};

/**
 * @brief Section 快照（用于 old->new 映射与诊断）
 */
struct SectionSnapshot {
    size_t index = 0;
    Elf64_Addr addr = 0;
    Elf64_Xword size = 0;
};

/**
 * @brief 可执行节快照（用于代码段重定位与一致性校验）
 */
struct ExecSectionSnapshot {
    size_t index = 0;
    std::string name;
    Elf64_Addr old_addr = 0;
    std::vector<uint8_t> payload;
};

/**
 * @brief 重构过程的临时上下文（跨步骤共享状态）
 */
struct ReconstructionContext {
    Elf64_Off ehdr_size = 0;
    Elf64_Off page_size = 0;
    Elf64_Off file_align = 0x10;
    Elf64_Off old_phoff = 0;
    uint64_t old_pht_size_bytes = 0;
    uint64_t pht_size_bytes = 0;
    Elf64_Off next_file_off = 0;
    Elf64_Off first_section_off = 0;
    bool has_layout_rules = false;
    std::vector<zSectionIdentity> layout_order;
    std::vector<zSectionLoadRule> layout_load_rules;
    std::vector<zSectionIdentity> current_identities;
    std::vector<BlobRange> blob_ranges;
    std::vector<SectionSnapshot> old_sections;
    std::vector<ExecSectionSnapshot> exec_sections;
    std::vector<zProgramTableElement> old_phdrs;
    std::vector<std::vector<size_t>> phdr_sections;
    std::vector<bool> phdr_has_header;
    bool old_sections_ready = false;
};

/**
 * @brief Section 旧顺序对比器（用于稳定排序）
 */
struct SectionIndexOffsetLess {
    const std::vector<std::unique_ptr<zSectionTableElement>>* elements = nullptr;

    bool operator()(size_t a, size_t b) const {
        // Step 1: 边界保护。
        if (!elements || a >= elements->size() || b >= elements->size()) {
            return a < b;
        }
        const auto* sa = (*elements)[a].get();
        const auto* sb = (*elements)[b].get();
        // Step 2: 主键按 offset（若为 0 则回退 addr）。
        const uint64_t ao = sa && sa->offset ? sa->offset : (sa ? (uint64_t)sa->addr : 0);
        const uint64_t bo = sb && sb->offset ? sb->offset : (sb ? (uint64_t)sb->addr : 0);
        if (ao != bo) {
            return ao < bo;
        }
        // Step 3: 次键按名称保证稳定性。
        const Elf64_Word an = sa ? sa->name : 0;
        const Elf64_Word bn = sb ? sb->name : 0;
        return an < bn;
    }
};

/**
 * @brief 以 offset+size 为键的块索引（用于 alias 合并）
 */
struct BlockKey {
    Elf64_Off offset = 0;
    Elf64_Xword size = 0;
};

/**
 * @brief BlockKey 哈希
 */
struct BlockKeyHash {
    size_t operator()(const BlockKey& key) const {
        // Step 1: 简单混合 offset/size 的 hash。
        const uint64_t a = (uint64_t)key.offset;
        const uint64_t b = (uint64_t)key.size;
        return (size_t)(a ^ (b + 0x9e3779b97f4a7c15ULL + (a << 6) + (a >> 2)));
    }
};

/**
 * @brief BlockKey 相等比较
 */
struct BlockKeyEq {
    bool operator()(const BlockKey& a, const BlockKey& b) const {
        // Step 1: offset/size 全量比较。
        return a.offset == b.offset && a.size == b.size;
    }
};

#endif // OVERT_ZELF_RECONSTRUCTION_H
