/**
 * @file zElfReconstructionLayout.cpp
 * @brief ELF 重构布局相关实现
 *
 * 本文件实现完整的 ELF 文件重构功能，包括：
 * 1. Program Header Table (PHT) 和 Section Header Table (SHT) 的重新布局
 * 2. Section 到 LOAD 段的映射和地址分配
 * 3. 关键约束的维护：offset/vaddr 模运算同余
 * 4. NOBITS 节（.bss）的特殊处理
 * 5. Pending blobs（注入数据）的空间分配
 *
 * 重要约束（Android linker 要求）：
 * - PT_LOAD 段: p_offset % PAGE_SIZE == p_vaddr % PAGE_SIZE
 *
 * @version 2.0 (2026-02-10) - 修复了 offset/vaddr 同余、NOBITS offset 和冲突检测问题
 */
#include "zElfReconstruction.h"
#include "zElfUtils.h"
#include "zLog.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <string>
#include <unordered_map>

// 跨模块调用的函数声明（实现位于其他重构模块）
bool rebuild_dynamic_table_after_layout(const ReconstructionContext* ctx,
                                        zElfSectionHeaderTable& sh_table);
bool rebuild_phdr_section_mapping_after_layout(ReconstructionContext* ctx,
                                               const zElfSectionHeaderTable& sh_table,
                                               const std::vector<zProgramTableElement>& phs);
bool set_phdrs_after_layout(const ReconstructionContext* ctx,
                            zElfSectionHeaderTable& sh_table,
                            std::vector<zProgramTableElement>& phs);
bool read_section_bytes(const zSectionTableElement* sec,
                        const std::vector<uint8_t>& file_image,
                        std::vector<uint8_t>* out);
bool apply_basic_relocations_after_layout(const zElf& elf,
                                          const ReconstructionContext* ctx,
                                          zElfSectionHeaderTable& sh_table,
                                          const zElfHeader& header);

namespace {

// 前置声明：old->new 地址映射（实现位于后文）。
bool map_old_addr_to_new(const ReconstructionContext* ctx,
                         const zElfSectionHeaderTable& sh_table,
                         uint64_t old_addr,
                         uint64_t* out_new,
                         size_t* out_sec_idx);

// 检查 LOAD 段扩展是否与其他 LOAD 段冲突
/**
 * @brief 检查 PT_LOAD 扩展后的文件/内存区间是否与其它 PT_LOAD 冲突。
 * @param all_loads 所有 Program Header 条目。
 * @param expanding_idx 发生扩展的 PT_LOAD 索引。
 * @param new_filesz 扩展后的 filesz。
 * @param new_memsz 扩展后的 memsz。
 * @return 无冲突返回 true，否则返回 false。
 */
bool check_load_expansion_safe(const std::vector<zProgramTableElement>& all_loads,
                               size_t expanding_idx,
                               uint64_t new_filesz,
                               uint64_t new_memsz) {
    const auto& expanding = all_loads[expanding_idx];

    // Step 1: 扫描所有其他 PT_LOAD，逐一验证不会与扩展后的范围冲突。
    for (size_t i = 0; i < all_loads.size(); ++i) {
        if (i == expanding_idx) {
            continue;
        }
        const auto& other = all_loads[i];
        if (other.type != PT_LOAD) {
            continue;
        }

        // Step 2: 检查文件偏移冲突（用于避免文件区间重叠）。
        if (ranges_overlap_u64(expanding.offset, new_filesz,
                               other.offset, other.filesz)) {
            return false;
        }

        // Step 3: 检查虚拟地址冲突（用于避免内存映射重叠）。
        if (ranges_overlap_u64(expanding.vaddr, new_memsz,
                               other.vaddr, other.memsz)) {
            return false;
        }
    }
    // Step 4: 全部检查通过，允许扩展。
    return true;
}

// 仅检查 memsz 增量区间是否与其他 PT_LOAD 冲突（允许旧区间已有重叠）。
/**
 * @brief 仅检查 memsz 增量区间是否与其它 PT_LOAD 冲突。
 * @param all_loads 所有 Program Header 条目。
 * @param expanding_idx 发生扩展的 PT_LOAD 索引。
 * @param old_memsz 旧 memsz。
 * @param new_memsz 新 memsz。
 * @return 无冲突返回 true，否则返回 false。
 */
bool check_load_mem_expansion_safe(const std::vector<zProgramTableElement>& all_loads,
                                   size_t expanding_idx,
                                   uint64_t old_memsz,
                                   uint64_t new_memsz) {
    // Step 1: 无增长或索引非法直接视为安全。
    if (new_memsz <= old_memsz || expanding_idx >= all_loads.size()) {
        return true;
    }
    const auto& expanding = all_loads[expanding_idx];
    // Step 2: 计算新增的内存区间。
    const uint64_t add_begin = (uint64_t)expanding.vaddr + old_memsz;
    const uint64_t add_size = new_memsz - old_memsz;
    // Step 3: 扫描其他 PT_LOAD，检测新增区间重叠。
    for (size_t i = 0; i < all_loads.size(); ++i) {
        if (i == expanding_idx) {
            continue;
        }
        const auto& other = all_loads[i];
        if (other.type != PT_LOAD || other.memsz == 0) {
            continue;
        }
        if (ranges_overlap_u64(add_begin, add_size, other.vaddr, other.memsz)) {
            return false;
        }
    }
    return true;
}

/**
 * @brief 更新 e_phnum 并返回 PHT 字节大小。
 * @param header ELF 头模型（将更新 e_phnum）。
 * @param ph_table Program Header 表模型。
 * @return 返回 PHT 总字节数。
 */
uint64_t rebuild_pht_size(zElfHeader* header,
                          zElfProgramHeaderTable* ph_table) {
    // Step 1: 同步 e_phnum 与当前 Program Header 条目数量（用于写回 Header）。
    if (!header || !ph_table) {
        return 0;
    }
    header->raw.e_phnum = (Elf64_Half)ph_table->elements.size();
    // Step 2: 计算 PHT 总字节数（用于 phoff 合法性和布局判断）。
    return (uint64_t)ph_table->elements.size() * sizeof(Elf64_Phdr);
}

// is_file_backed_section、build_identity_group_key、build_section_identity、
// build_section_identity_cache 已迁移到 zElfUtils.h/cpp。

/**
 * @brief 判断布局规则身份与当前 section 身份是否基础匹配。
 * @param rule 布局规则中的 section 身份。
 * @param cur 当前 section 身份。
 * @return 基础字段匹配返回 true，否则返回 false。
 */
bool base_identity_match(const zSectionIdentity& rule, const zSectionIdentity& cur) {
    // Step 1: 基础字段无效时直接失败。
    if (!rule.valid || !cur.valid) {
        return false;
    }
    // Step 2: name 同时存在时要求 name+type 匹配。
    if (rule.has_name && cur.has_name) {
        return rule.name == cur.name && rule.type == cur.type;
    }
    // Step 3: 无 name 时退化为 type+flags 匹配。
    return rule.type == cur.type && rule.flags == cur.flags;
}

/**
 * @brief 根据文件区间重叠关系绑定数据块与 Program Header。
 * @param block 数据块。
 * @param phs Program Header 列表。
 * @return 无返回值。
 */
void bind_block_to_phdrs(zDataBlock* block, const std::vector<zProgramTableElement>& phs) {
    // Step 1: 清理旧绑定。
    if (!block) {
        return;
    }
    block->bound_phdrs.clear();

    // Step 2: 逐个 Program Header 判断文件区间重叠并绑定。
    for (size_t idx = 0; idx < phs.size(); ++idx) {
        const auto& ph = phs[idx];
        if (ph.type == PT_NULL || ph.filesz == 0) {
            continue;
        }
        if (ranges_overlap_u64((uint64_t)block->offset, (uint64_t)block->size,
                               (uint64_t)ph.offset, (uint64_t)ph.filesz)) {
            block->bindProgramHeader(idx);
        }
    }
}

/**
 * @brief 将 payload 从源数据块搬运到目标数据块（目标为空时）。
 * @param from 源数据块。
 * @param to 目标数据块。
 * @return 无返回值。
 */
void carry_block_payload(const std::shared_ptr<zDataBlock>& from,
                         const std::shared_ptr<zDataBlock>& to) {
    if (!from || !to) {
        return;
    }
    if (!from->has_payload || to->has_payload) {
        return;
    }
    to->payload = from->payload;
    if (to->size > 0 && to->payload.size() != to->size) {
        to->payload.resize((size_t)to->size, 0);
    }
    to->has_payload = true;
    to->size = to->payload.size();
}

/**
 * @brief 按顺序为数据块重新分配文件偏移。
 * @param blocks 数据块列表。
 * @param start_off 起始文件偏移。
 * @param file_align 文件布局对齐粒度。
 * @param out_end [输出] 最终游标位置。
 * @return 成功返回 true，失败返回 false。
 */
bool rebuild_file_offsets_by_blocks(const std::vector<std::shared_ptr<zDataBlock>>& blocks,
                                    Elf64_Off start_off,
                                    Elf64_Off file_align,
                                    Elf64_Off* out_end) {
    // Step 1: 校验输出指针。
    if (!out_end) {
        return false;
    }
    Elf64_Off cursor = start_off;

    // Step 2: 顺序布局 block，固定区间不移动。
    for (const auto& block : blocks) {
        if (!block || block->size == 0) {
            continue;
        }
        if (block->fixed) {
            const Elf64_Off block_end = block->offset + (Elf64_Off)block->size;
            // Step 2.1: 若固定块已在游标之前且无重叠，则允许跳过。
            if (cursor > block->offset) {
                if (cursor < block_end) {
                    LOGE("固定块冲突：cursor=0x%llx block_off=0x%llx block_end=0x%llx size=0x%llx",
                         (unsigned long long)cursor,
                         (unsigned long long)block->offset,
                         (unsigned long long)block_end,
                         (unsigned long long)block->size);
                    return false;
                }
                continue;
            }
            // Step 2.2: 固定块在游标之后或重合，推进游标到块末尾。
            cursor = std::max<Elf64_Off>(cursor, block_end);
            continue;
        }
        const Elf64_Off align = std::max<Elf64_Off>(
                1, std::max<Elf64_Off>((Elf64_Off)block->addralign, file_align));
        cursor = align_up_off(cursor, align);
        block->offset = cursor;
        cursor = block->offset + (Elf64_Off)block->size;
    }

    // Step 3: 返回布局末尾游标。
    *out_end = cursor;
    return true;
}

/**
 * @brief 计算 section 身份匹配得分（越大越接近）。
 * @param rule 布局规则中的 section 身份。
 * @param cur 当前 section 身份。
 * @return 匹配返回非负得分，不匹配返回 -1。
 */
int score_identity_match(const zSectionIdentity& rule, const zSectionIdentity& cur) {
    // Step 1: 基础不匹配时返回 -1。
    if (!base_identity_match(rule, cur)) {
        return -1;
    }
    // Step 2: 计算匹配分数（越大越接近）。
    int score = 0;
    if (rule.has_name && cur.has_name && rule.name == cur.name) {
        score += 100;
    }
    if (!rule.has_name && !cur.has_name) {
        score += 30;
    }
    if (rule.type == cur.type) {
        score += 80;
    }
    if (rule.flags == cur.flags) {
        score += 40;
    }
    if (rule.ordinal == cur.ordinal) {
        score += 20;
    }
    if (rule.size == cur.size) {
        score += 10;
    }
    if (rule.addralign == cur.addralign) {
        score += 5;
    }
    if (rule.offset == cur.offset) {
        score += 3;
    }
    return score;
}

/**
 * @brief 根据布局规则为 section 选择 PT_LOAD 索引。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param cur_id 当前 section 身份。
 * @param sec 目标 section。
 * @param phs Program Header 列表。
 * @return 找到返回段索引，未找到返回 -1。
 */
int select_load_index_by_rules(const ReconstructionContext* ctx,
                               const zSectionIdentity& cur_id,
                               const zSectionTableElement& sec,
                               const std::vector<zProgramTableElement>& phs) {
    // Step 1: 校验规则与输入。
    if (!ctx) {
        return -1;
    }
    const auto& rules = ctx->layout_load_rules;
    if (rules.empty()) {
        return -1;
    }

    // Step 2: 从规则中找最佳匹配项。
    const zSectionLoadRule* best = nullptr;
    int best_score = -1;
    for (const auto& rule : rules) {
        const int score = score_identity_match(rule.id, cur_id);
        if (score > best_score) {
            best_score = score;
            best = &rule;
        }
    }
    if (!best) {
        return -1;
    }

    // Step 3: 优先使用规则记录的 load_index。
    if (best->load_index >= 0 && (size_t)best->load_index < phs.size()) {
        const auto& ph = phs[(size_t)best->load_index];
        if (ph.type == PT_LOAD && load_segment_matches_section_flags(ph, sec)) {
            return best->load_index;
        }
    }

    // Step 4: 回退为“flags 匹配 + offset 最近”的 PT_LOAD。
    int fallback_idx = -1;
    uint64_t best_delta = std::numeric_limits<uint64_t>::max();
    for (size_t idx = 0; idx < phs.size(); ++idx) {
        const auto& ph = phs[idx];
        if (ph.type != PT_LOAD) {
            continue;
        }
        if (!load_segment_matches_section_flags(ph, sec)) {
            continue;
        }
        const uint64_t delta = (ph.offset > best->load_offset)
                               ? (ph.offset - best->load_offset)
                               : (best->load_offset - ph.offset);
        if (delta < best_delta) {
            best_delta = delta;
            fallback_idx = (int)idx;
        }
    }
    return fallback_idx;
}

/**
 * @brief 基于规则顺序构建 section 文件布局顺序。
 * @param rule_order 规则中的 section 身份顺序。
 * @param sh_table Section Header 表模型。
 * @param current_ids 当前 section 身份缓存（可为空/不同步）。
 * @param out_order [输出] 排序后的 section 索引列表。
 * @param out_rule_match [输出] 规则索引到 section 索引的映射。
 * @return 无返回值。
 */
void build_layout_order_from_rules(const std::vector<zSectionIdentity>& rule_order,
                                   const zElfSectionHeaderTable& sh_table,
                                   const std::vector<zSectionIdentity>& current_ids,
                                   std::vector<size_t>* out_order,
                                   std::vector<size_t>* out_rule_match) {
    // Step 1: 初始化输出并准备 used 标记。
    if (!out_order) {
        return;
    }
    out_order->clear();
    if (out_rule_match) {
        out_rule_match->assign(rule_order.size(), std::numeric_limits<size_t>::max());
    }
    std::vector<bool> used(sh_table.elements.size(), false);

    // Step 2: 准备当前 identity 列表（尺寸不匹配则重新计算）。
    const std::vector<zSectionIdentity>* ids = &current_ids;
    std::vector<zSectionIdentity> ids_local;
    if (ids->size() != sh_table.elements.size()) {
        build_section_identity_cache(sh_table, &ids_local);
        ids = &ids_local;
    }

    // Step 3: 先按规则顺序匹配 identity，找到最佳对应 section。
    for (size_t rule_idx = 0; rule_idx < rule_order.size(); ++rule_idx) {
        const auto& rule = rule_order[rule_idx];
        size_t best_idx = sh_table.elements.size();
        int best_score = -1;
        for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
            if (used[idx]) {
                continue;
            }
            const auto* sec = sh_table.elements[idx].get();
            if (!is_file_backed_section(sec)) {
                continue;
            }
            const int score = score_identity_match(rule, (*ids)[idx]);
            if (score > best_score) {
                best_score = score;
                best_idx = idx;
            }
        }
        // Step 3.1: 若未命中 identity，回退用 offset+size 精确匹配。
        if (best_idx >= sh_table.elements.size() || best_score < 0) {
            for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
                if (used[idx]) {
                    continue;
                }
                const auto* sec = sh_table.elements[idx].get();
                if (!is_file_backed_section(sec)) {
                    continue;
                }
                if (sec->offset == rule.offset && sec->size == rule.size) {
                    best_idx = idx;
                    best_score = 0;
                    break;
                }
            }
        }
        if (best_idx < sh_table.elements.size() && best_score >= 0) {
            out_order->push_back(best_idx);
            used[best_idx] = true;
            if (out_rule_match) {
                (*out_rule_match)[rule_idx] = best_idx;
            }
        }
    }

    // Step 4: 收集新增/未覆盖的文件节索引。
    std::vector<size_t> remaining;
    remaining.reserve(sh_table.elements.size());
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        if (used[idx]) {
            continue;
        }
        const auto* sec = sh_table.elements[idx].get();
        if (!is_file_backed_section(sec)) {
            continue;
        }
        remaining.push_back(idx);
    }

    // Step 5: 对新增索引按 offset 排序后追加。
    SectionIndexOffsetLess less;
    less.elements = &sh_table.elements;
    std::sort(remaining.begin(), remaining.end(), less);
    out_order->insert(out_order->end(), remaining.begin(), remaining.end());
}

/**
 * @brief 为指定 section 选择合适的 PT_LOAD 索引。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param sec_idx section 索引。
 * @param sec 目标 section。
 * @param phs Program Header 列表。
 * @return 找到返回段索引，未找到返回 -1。
 */
int select_load_index_for_section(const ReconstructionContext* ctx,
                                  size_t sec_idx,
                                  const zSectionTableElement& sec,
                                  const std::vector<zProgramTableElement>& phs) {
    // Step 1: 优先使用规则映射结果。
    if (ctx && sec_idx < ctx->current_identities.size()) {
        const int mapped = select_load_index_by_rules(ctx, ctx->current_identities[sec_idx], sec, phs);
        if (mapped >= 0 && (size_t)mapped < phs.size()) {
            return mapped;
        }
    }
    // Step 2: 优先按文件偏移/虚拟地址落点匹配 PT_LOAD。
    if (sec.type != SHT_NOBITS && sec.size > 0) {
        for (size_t idx = 0; idx < phs.size(); ++idx) {
            const auto& ph = phs[idx];
            if (ph.type != PT_LOAD) {
                continue;
            }
            if (!load_segment_matches_section_flags(ph, sec)) {
                continue;
            }
            if (ph.filesz == 0) {
                continue;
            }
            if (sec.offset >= ph.offset &&
                sec.offset < ph.offset + ph.filesz) {
                return (int)idx;
            }
        }
    }
    if (sec.addr != 0) {
        for (size_t idx = 0; idx < phs.size(); ++idx) {
            const auto& ph = phs[idx];
            if (ph.type != PT_LOAD) {
                continue;
            }
            if (!load_segment_matches_section_flags(ph, sec)) {
                continue;
            }
            if (ph.memsz == 0) {
                continue;
            }
            if (sec.addr >= ph.vaddr &&
                sec.addr < ph.vaddr + ph.memsz) {
                return (int)idx;
            }
        }
    }
    // Step 3: 回退按 flags 寻找第一个匹配 PT_LOAD。
    for (size_t idx = 0; idx < phs.size(); ++idx) {
        const auto& ph = phs[idx];
        if (ph.type != PT_LOAD) {
            continue;
        }
        if (!load_segment_matches_section_flags(ph, sec)) {
            continue;
        }
        return (int)idx;
    }
    // Step 4: 未找到合适段。
    return -1;
}

/**
 * @brief 映射ALLOC节到LOAD。
 * @param section 目标 Section 对象。
 * @param sec_idx Section 索引。
 * @param phs Program Header 列表。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @return 成功返回 true，失败返回 false。
 */
bool map_alloc_section_to_load(zSectionTableElement& section,
                               size_t sec_idx,
                               std::vector<zProgramTableElement>& phs,
                               const ReconstructionContext* ctx) {
    // Step 1: 选择目标 PT_LOAD。
    const int load_idx = select_load_index_for_section(ctx, sec_idx, section, phs);
    if (load_idx < 0 || (size_t)load_idx >= phs.size()) {
        return false;
    }
    auto& ph = phs[(size_t)load_idx];
    if (ph.type != PT_LOAD || !load_segment_matches_section_flags(ph, section)) {
        return false;
    }
    if (section.offset < ph.offset) {
        return false;
    }

    // Step 2: 计算 addr 与扩展需求。
    section.addr = (Elf64_Addr)(ph.vaddr + (section.offset - ph.offset));
    const uint64_t section_file_end = (uint64_t)section.offset + section.size;
    const uint64_t section_mem_end = (uint64_t)section.addr + section.size;
    uint64_t new_filesz = ph.filesz;
    uint64_t new_memsz = ph.memsz;
    if (section_file_end > ph.offset + ph.filesz) {
        new_filesz = (Elf64_Xword)(section_file_end - ph.offset);
    }
    if (section_mem_end > ph.vaddr + ph.memsz) {
        new_memsz = (Elf64_Xword)(section_mem_end - ph.vaddr);
    }

    // Step 3: 检查扩展是否安全。
    if ((new_filesz != ph.filesz || new_memsz != ph.memsz) &&
        !check_load_expansion_safe(phs, (size_t)load_idx, new_filesz, new_memsz)) {
        return false;
    }

    // Step 4: 应用扩展。
    ph.filesz = new_filesz;
    ph.memsz = new_memsz;
    return true;
}

/**
 * @brief 映射nobits节到LOAD。
 * @param section 目标 Section 对象。
 * @param sec_idx Section 索引。
 * @param phs Program Header 列表。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @return 成功返回 true，失败返回 false。
 */
bool map_nobits_section_to_load(zSectionTableElement& section,
                                size_t sec_idx,
                                std::vector<zProgramTableElement>& phs,
                                const ReconstructionContext* ctx) {
    // Step 1: 选择目标 PT_LOAD。
    const int load_idx = select_load_index_for_section(ctx, sec_idx, section, phs);
    if (load_idx < 0 || (size_t)load_idx >= phs.size()) {
        return false;
    }
    auto& ph = phs[(size_t)load_idx];
    if (ph.type != PT_LOAD || !load_segment_matches_section_flags(ph, section)) {
        return false;
    }

    // Step 2: 若 addr 未设置，则放在段末尾对齐处。
    if (section.addr == 0) {
        const uint64_t aligned_addr = align_up_u64(ph.vaddr + ph.memsz,
                                                   std::max<uint64_t>(1, section.addralign));
        section.addr = (Elf64_Addr)aligned_addr;
    }

    // Step 3: NOBITS 必须在 filesz 之后。
    if (section.addr < ph.vaddr + ph.filesz) {
        const uint64_t aligned_addr = align_up_u64(ph.vaddr + ph.memsz,
                                                   std::max<uint64_t>(1, section.addralign));
        section.addr = (Elf64_Addr)aligned_addr;
    }

    // Step 4: 扩展 memsz（需冲突检测），并同步 offset 映射关系。
    const uint64_t section_mem_end = (uint64_t)section.addr + section.size;
    uint64_t new_memsz = ph.memsz;
    if (section_mem_end > ph.vaddr + ph.memsz) {
        new_memsz = (Elf64_Xword)(section_mem_end - ph.vaddr);
    }
    if (new_memsz != ph.memsz) {
        if (!check_load_mem_expansion_safe(phs, (size_t)load_idx, ph.memsz, new_memsz)) {
            return false;
        }
        ph.memsz = (Elf64_Xword)new_memsz;
    }
    if (ph.memsz < ph.filesz) {
        ph.memsz = ph.filesz;
    }
    // LLD 行为：NOBITS 的文件偏移不参与文件大小推进，
    // 仅保持“位于该 PT_LOAD 的文件末尾”。
    // 若该段没有文件数据，则保持段起始偏移。
    section.offset = (Elf64_Off)(ph.offset + ph.filesz);
    return true;
}

/**
 * @brief 按元数据规则尝试布局 section（严格复现原始布局）。
 * @param sh_table Section Header 表模型。
 * @param phs Program Header 列表。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @return 布局成功返回 true，失败返回 false。
 */
bool try_layout_sections_by_metadata(zElfSectionHeaderTable& sh_table,
                                     std::vector<zProgramTableElement>& phs,
                                     ReconstructionContext* ctx) {
    // 算法意图：
    // 1) 严格复现原始布局规则（顺序/固定 offset/对齐），优先保证“无变更时字节级一致”。
    // 2) 将 section 统一抽象为 data block，并通过 offset+size 进行 alias 合并，避免重复写入。
    // 3) 若规则冲突或尺寸变化，则有策略地降级为可移动块，并在失败时回滚到旧布局。
    // Step 1: 校验规则与上下文。
    if (!ctx || !ctx->has_layout_rules) {
        return false;
    }

    // Step 2: 生成当前 section identity 缓存（用于稳定匹配）。
    ctx->current_identities.clear();
    build_section_identity_cache(sh_table, &ctx->current_identities);

    // Step 3: 构建最终布局顺序（规则顺序 + 新增节）。
    std::vector<size_t> order;
    std::vector<size_t> rule_match;
    build_layout_order_from_rules(ctx->layout_order, sh_table, ctx->current_identities, &order, &rule_match);
    if (order.empty()) {
        LOGE("元数据布局失败：section_order 为空");
        return false;
    }

    // Step 4: 记录旧 data block（用于复用 payload）并清理绑定关系。
    std::vector<std::shared_ptr<zDataBlock>> old_blocks(sh_table.elements.size());
    std::unordered_map<zDataBlock*, bool> cleared_blocks;
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        auto& sec_ptr = sh_table.elements[idx];
        if (!sec_ptr) {
            continue;
        }
        old_blocks[idx] = sec_ptr->data_block;
        if (sec_ptr->data_block && !cleared_blocks[sec_ptr->data_block.get()]) {
            cleared_blocks[sec_ptr->data_block.get()] = true;
            sec_ptr->data_block->bound_sections.clear();
            sec_ptr->data_block->bound_phdrs.clear();
        }
    }

    // Step 5: 备份 section/segment 关键字段，用于回滚。
    std::vector<Elf64_Off> old_offsets(sh_table.elements.size(), 0);
    std::vector<Elf64_Addr> old_addrs(sh_table.elements.size(), 0);
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        const auto* sec = sh_table.elements[idx].get();
        if (!sec) {
            continue;
        }
        old_offsets[idx] = sec->offset;
        old_addrs[idx] = sec->addr;
    }
    std::vector<Elf64_Xword> old_filesz(phs.size(), 0);
    std::vector<Elf64_Xword> old_memsz(phs.size(), 0);
    for (size_t idx = 0; idx < phs.size(); ++idx) {
        old_filesz[idx] = phs[idx].filesz;
        old_memsz[idx] = phs[idx].memsz;
    }
    const Elf64_Off old_next_file_off = ctx->next_file_off;

    // Step 6: 计算布局起点（至少不早于 PHT 末尾与原始首节）。
    Elf64_Off start_off = ctx->next_file_off;
    if (ctx->first_section_off > 0) {
        start_off = std::max(start_off, ctx->first_section_off);
    }

    // Step 6.1: 构建 ELF header + PHT 固定块（参与布局与冲突检测）。
    std::shared_ptr<zDataBlock> header_block;
    uint64_t header_end = (uint64_t)ctx->ehdr_size;
    if (ctx->pht_size_bytes > 0 && ctx->old_phoff > 0) {
        if (ctx->old_phoff > std::numeric_limits<uint64_t>::max() - ctx->pht_size_bytes) {
            return false;
        }
        const uint64_t pht_end = (uint64_t)ctx->old_phoff + ctx->pht_size_bytes;
        if (pht_end > header_end) {
            header_end = pht_end;
        }
    }
    if (header_end > 0) {
        header_block = std::make_shared<zDataBlock>();
        header_block->fixed = true;
        header_block->offset = 0;
        header_block->size = (Elf64_Xword)header_end;
        header_block->addralign = 1;
    }

    // Step 7: 根据规则构建 data block（alias 共享），并重算 block offset。
    std::unordered_map<BlockKey, std::shared_ptr<zDataBlock>, BlockKeyHash, BlockKeyEq> fixed_blocks;
    std::vector<bool> bound_sections(sh_table.elements.size(), false);
    std::vector<std::shared_ptr<zDataBlock>> ordered_blocks;
    std::vector<std::shared_ptr<zDataBlock>> all_blocks;
    std::unordered_map<zDataBlock*, bool> all_block_seen;

    auto push_block = [&](const std::shared_ptr<zDataBlock>& block) {
        if (!block) {
            return;
        }
        if (all_block_seen[block.get()]) {
            return;
        }
        all_block_seen[block.get()] = true;
        all_blocks.push_back(block);
    };

    if (header_block && header_block->size > 0) {
        push_block(header_block);
    }

    // Step 7.1: 先按规则匹配绑定固定区间。
    uint64_t expanded_guard_end = 0;
    bool force_movable_after = false;
    uint64_t force_movable_after_off = 0;
    for (size_t rule_idx = 0; rule_idx < rule_match.size(); ++rule_idx) {
        const size_t sec_idx = rule_match[rule_idx];
        if (sec_idx >= sh_table.elements.size()) {
            continue;
        }
        auto* sec = sh_table.get(sec_idx);
        if (!is_file_backed_section(sec)) {
            continue;
        }
        const auto& rule = ctx->layout_order[rule_idx];
        std::shared_ptr<zDataBlock> old_block = old_blocks[sec_idx];
        std::shared_ptr<zDataBlock> block = old_block;
        // Step 7.1.1: 若固定偏移落入 header_block，则降级为可移动块。
        bool force_movable = false;
        if (header_block && header_block->size > 0 &&
            rule.offset < (Elf64_Off)header_block->size) {
            force_movable = true;
            LOGW("固定规则与 header_block 冲突，降级为可移动块：sec=%s rule_off=0x%llx header_end=0x%llx",
                 sec->resolved_name.empty() ? "<unnamed>" : sec->resolved_name.c_str(),
                 (unsigned long long)rule.offset,
                 (unsigned long long)header_block->size);
            if (!force_movable_after) {
                force_movable_after = true;
                force_movable_after_off = (uint64_t)header_block->size;
                LOGW("触发 header_block 后续固定规则降级：start_off=0x%llx",
                     (unsigned long long)force_movable_after_off);
            } else if ((uint64_t)header_block->size < force_movable_after_off) {
                force_movable_after_off = (uint64_t)header_block->size;
            }
        }
        // Step 7.1.2: 若落入“扩容区间”，降级为可移动块。
        if (!force_movable && expanded_guard_end > 0 &&
            (uint64_t)rule.offset < expanded_guard_end) {
            force_movable = true;
            LOGW("固定规则落入扩容区间，降级为可移动块：sec=%s rule_off=0x%llx guard_end=0x%llx",
                 sec->resolved_name.empty() ? "<unnamed>" : sec->resolved_name.c_str(),
                 (unsigned long long)rule.offset,
                 (unsigned long long)expanded_guard_end);
        }
        // Step 7.1.3: 若已触发“后续可移动”标记，统一降级。
        if (!force_movable && force_movable_after &&
            (uint64_t)rule.offset >= force_movable_after_off) {
            force_movable = true;
            LOGW("固定规则在扩容后区间内，降级为可移动块：sec=%s rule_off=0x%llx",
                 sec->resolved_name.empty() ? "<unnamed>" : sec->resolved_name.c_str(),
                 (unsigned long long)rule.offset);
        }
        if (rule.size == sec->size && rule.offset > 0 && !force_movable) {
            const BlockKey key{rule.offset, rule.size};
            auto it = fixed_blocks.find(key);
            if (it == fixed_blocks.end()) {
                if (!block) {
                    block = std::make_shared<zDataBlock>();
                }
                block->fixed = true;
                block->offset = rule.offset;
                block->size = rule.size;
                fixed_blocks.emplace(key, block);
                push_block(block);
            } else {
                block = it->second;
            }
        } else {
            if (rule.offset == 0) {
                LOGW("规则 offset=0，降级为可移动块：sec=%s size=0x%llx",
                     sec->resolved_name.empty() ? "<unnamed>" : sec->resolved_name.c_str(),
                     (unsigned long long)sec->size);
            } else if (rule.size != sec->size) {
                LOGW("规则 size 不匹配，降级为可移动块：sec=%s rule_size=0x%llx sec_size=0x%llx",
                     sec->resolved_name.empty() ? "<unnamed>" : sec->resolved_name.c_str(),
                     (unsigned long long)rule.size,
                     (unsigned long long)sec->size);
                uint64_t guard_end = 0;
                if (!add_u64_checked((uint64_t)rule.offset, (uint64_t)sec->size, &guard_end)) {
                    guard_end = std::numeric_limits<uint64_t>::max();
                }
                if (guard_end > expanded_guard_end) {
                    expanded_guard_end = guard_end;
                }
                if (!force_movable_after) {
                    force_movable_after = true;
                    force_movable_after_off = (uint64_t)rule.offset;
                    LOGW("触发后续固定规则降级：start_off=0x%llx",
                         (unsigned long long)force_movable_after_off);
                }
            }
            if (!block) {
                block = std::make_shared<zDataBlock>();
            }
            block->fixed = false;
            block->offset = sec->offset;
            block->size = sec->size;
            push_block(block);
        }
        if (old_block && block && old_block.get() != block.get()) {
            carry_block_payload(old_block, block);
        }
        if (block && block->has_payload && block->payload.size() != block->size) {
            block->payload.resize((size_t)block->size, 0);
            block->has_payload = true;
        }
        block->addralign = std::max<Elf64_Xword>(block->addralign, sec->addralign);
        sec->bindDataBlock(block, sec_idx);
        bound_sections[sec_idx] = true;
    }

    // Step 7.2: 未匹配的文件节新建 block（新增或 size 变化）。
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        if (bound_sections[idx]) {
            continue;
        }
        auto* sec = sh_table.get(idx);
        if (!is_file_backed_section(sec)) {
            continue;
        }
        std::shared_ptr<zDataBlock> block = old_blocks[idx];
        if (!block) {
            block = std::make_shared<zDataBlock>();
        }
        block->fixed = false;
        block->offset = sec->offset;
        block->size = sec->size;
        if (block->has_payload && block->payload.size() != block->size) {
            block->payload.resize((size_t)block->size, 0);
            block->has_payload = true;
        }
        block->addralign = std::max<Elf64_Xword>(block->addralign, sec->addralign);
        sec->bindDataBlock(block, idx);
        push_block(block);
    }

    // Step 7.3: 构建 block 顺序（规则顺序去重 + 追加剩余）。
    std::unordered_map<zDataBlock*, bool> seen_blocks;
    if (header_block && header_block->size > 0) {
        seen_blocks[header_block.get()] = true;
        ordered_blocks.push_back(header_block);
    }
    for (size_t rule_idx = 0; rule_idx < rule_match.size(); ++rule_idx) {
        const size_t sec_idx = rule_match[rule_idx];
        if (sec_idx >= sh_table.elements.size()) {
            continue;
        }
        auto* sec = sh_table.get(sec_idx);
        if (!sec || !sec->data_block) {
            continue;
        }
        if (seen_blocks[sec->data_block.get()]) {
            continue;
        }
        seen_blocks[sec->data_block.get()] = true;
        ordered_blocks.push_back(sec->data_block);
    }
    std::vector<std::shared_ptr<zDataBlock>> remaining_blocks;
    for (const auto& block : all_blocks) {
        if (!block) {
            continue;
        }
        if (seen_blocks[block.get()]) {
            continue;
        }
        seen_blocks[block.get()] = true;
        remaining_blocks.push_back(block);
    }
    std::sort(remaining_blocks.begin(), remaining_blocks.end(),
              [](const std::shared_ptr<zDataBlock>& a, const std::shared_ptr<zDataBlock>& b) {
                  if (!a || !b) {
                      return a.get() < b.get();
                  }
                  if (a->offset != b->offset) {
                      return a->offset < b->offset;
                  }
                  return a->size < b->size;
              });
    ordered_blocks.insert(ordered_blocks.end(), remaining_blocks.begin(), remaining_blocks.end());

    // Step 7.4: 布局 block 并回写 section offset。
    if (!rebuild_file_offsets_by_blocks(ordered_blocks, start_off, ctx->file_align, &ctx->next_file_off)) {
        LOGE("元数据布局失败：block 重排冲突或越界");
        // 回滚并返回失败。
        for (size_t i = 0; i < sh_table.elements.size(); ++i) {
            auto* restore = sh_table.get(i);
            if (!restore) {
                continue;
            }
            restore->offset = old_offsets[i];
            restore->addr = old_addrs[i];
        }
        for (size_t i = 0; i < phs.size(); ++i) {
            phs[i].filesz = old_filesz[i];
            phs[i].memsz = old_memsz[i];
        }
        ctx->next_file_off = old_next_file_off;
        return false;
    }
    for (auto& sec_ptr : sh_table.elements) {
        if (sec_ptr) {
            sec_ptr->syncSectionFromBlock();
        }
    }
    for (const auto& block : all_blocks) {
        if (block) {
            bind_block_to_phdrs(block.get(), phs);
        }
    }

    // Step 8: 映射 ALLOC 节到 PT_LOAD，并扩展段尺寸。
    for (size_t idx : order) {
        auto* sec = sh_table.get(idx);
        if (!sec || sec->type == SHT_NOBITS || sec->size == 0) {
            continue;
        }
        if ((sec->flags & SHF_ALLOC) == 0) {
            sec->addr = 0;
            continue;
        }
        if (!map_alloc_section_to_load(*sec, idx, phs, ctx)) {
            LOGE("元数据布局失败：ALLOC 映射失败 idx=%zu name=%s",
                 idx,
                 sec->resolved_name.empty() ? "<unnamed>" : sec->resolved_name.c_str());
            // 回滚并返回失败。
            for (size_t i = 0; i < sh_table.elements.size(); ++i) {
                auto* restore = sh_table.get(i);
                if (!restore) {
                    continue;
                }
                restore->offset = old_offsets[i];
                restore->addr = old_addrs[i];
            }
            for (size_t i = 0; i < phs.size(); ++i) {
                phs[i].filesz = old_filesz[i];
                phs[i].memsz = old_memsz[i];
            }
            ctx->next_file_off = old_next_file_off;
            return false;
        }
    }

    // Step 9: 映射 NOBITS 节到 PT_LOAD 并修正 offset/addr。
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        auto* sec = sh_table.get(idx);
        if (!sec || sec->type != SHT_NOBITS || sec->size == 0) {
            continue;
        }
        if ((sec->flags & SHF_ALLOC) == 0) {
            sec->offset = 0;
            sec->addr = 0;
            continue;
        }
        if (!map_nobits_section_to_load(*sec, idx, phs, ctx)) {
            LOGE("元数据布局失败：NOBITS 映射失败 idx=%zu name=%s",
                 idx,
                 sec->resolved_name.empty() ? "<unnamed>" : sec->resolved_name.c_str());
            // 回滚并返回失败。
            for (size_t i = 0; i < sh_table.elements.size(); ++i) {
                auto* restore = sh_table.get(i);
                if (!restore) {
                    continue;
                }
                restore->offset = old_offsets[i];
                restore->addr = old_addrs[i];
            }
            for (size_t i = 0; i < phs.size(); ++i) {
                phs[i].filesz = old_filesz[i];
                phs[i].memsz = old_memsz[i];
            }
            ctx->next_file_off = old_next_file_off;
            return false;
        }
    }

    // Step 10: 清理 NULL 节并保存最终顺序。
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        auto* sec = sh_table.get(idx);
        if (!sec) {
            continue;
        }
        if (sec->type == SHT_NULL) {
            sec->offset = 0;
            sec->addr = 0;
        }
    }
    return true;
}



/**
 * @brief 最小化布局兜底方案：尽量少动原始布局。
 * @param sh_table Section Header 表模型。
 * @param phs Program Header 列表。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @return 布局成功返回 true，失败返回 false。
 */
bool try_layout_sections_minimal(zElfSectionHeaderTable& sh_table,
                                 std::vector<zProgramTableElement>& phs,
                                 ReconstructionContext* ctx) {
    // 算法意图：
    // 1) 以“尽量少动原始布局”为目标的兜底方案，只做必要映射与基本一致性修正。
    // 2) 仍保留 data block/alias 语义，确保后续写回以 block 为权威字节来源。
    // 3) 对 ALLOC/NOBITS 按 offset 顺序映射到 PT_LOAD，避免大规模重排。
    // Step 1: 校验上下文。
    if (!ctx) {
        return false;
    }
    // Step 2: 若无 section，直接使用 PT_LOAD/文件末尾作为游标基线。
    if (sh_table.elements.empty()) {
        Elf64_Off max_end = ctx->next_file_off;
        for (const auto& ph : phs) {
            if (ph.filesz == 0) {
                continue;
            }
            const uint64_t end = (uint64_t)ph.offset + ph.filesz;
            if (end > max_end) {
                max_end = (Elf64_Off)end;
            }
        }
        ctx->next_file_off = align_up_off(max_end, ctx->file_align);
        return true;
    }

    // Step 3: 记录旧 data block（用于复用 payload）并清理绑定关系。
    std::vector<std::shared_ptr<zDataBlock>> old_blocks(sh_table.elements.size());
    std::unordered_map<zDataBlock*, bool> cleared_blocks;
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        auto& sec_ptr = sh_table.elements[idx];
        if (!sec_ptr) {
            continue;
        }
        old_blocks[idx] = sec_ptr->data_block;
        if (sec_ptr->data_block && !cleared_blocks[sec_ptr->data_block.get()]) {
            cleared_blocks[sec_ptr->data_block.get()] = true;
            sec_ptr->data_block->bound_sections.clear();
            sec_ptr->data_block->bound_phdrs.clear();
        }
    }

    // Step 4: 构建固定 data block（按 offset+size 聚合，保留 alias）。
    std::unordered_map<BlockKey, std::shared_ptr<zDataBlock>, BlockKeyHash, BlockKeyEq> blocks;
    std::vector<std::shared_ptr<zDataBlock>> all_blocks;
    std::unordered_map<zDataBlock*, bool> all_block_seen;
    auto push_block = [&](const std::shared_ptr<zDataBlock>& block) {
        if (!block) {
            return;
        }
        if (all_block_seen[block.get()]) {
            return;
        }
        all_block_seen[block.get()] = true;
        all_blocks.push_back(block);
    };
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        auto* sec = sh_table.get(idx);
        if (!is_file_backed_section(sec)) {
            continue;
        }
        const BlockKey key{sec->offset, sec->size};
        std::shared_ptr<zDataBlock> block;
        auto it = blocks.find(key);
        if (it == blocks.end()) {
            block = old_blocks[idx] ? old_blocks[idx] : std::make_shared<zDataBlock>();
            block->fixed = true;
            block->offset = sec->offset;
            block->size = sec->size;
            blocks.emplace(key, block);
            push_block(block);
        } else {
            block = it->second;
            if (old_blocks[idx] && old_blocks[idx].get() != block.get()) {
                carry_block_payload(old_blocks[idx], block);
            }
        }
        if (block->has_payload && block->payload.size() != block->size) {
            block->payload.resize((size_t)block->size, 0);
            block->has_payload = true;
        }
        block->addralign = std::max<Elf64_Xword>(block->addralign, sec->addralign);
        sec->bindDataBlock(block, idx);
    }
    for (const auto& block : all_blocks) {
        if (block) {
            bind_block_to_phdrs(block.get(), phs);
        }
    }

    // Step 5: 计算文件末尾游标（基于现有 block/segment）。
    Elf64_Off max_end = ctx->next_file_off;
    for (const auto& block : all_blocks) {
        if (!block || block->size == 0) {
            continue;
        }
        const uint64_t end = (uint64_t)block->offset + block->size;
        if (end > max_end) {
            max_end = (Elf64_Off)end;
        }
    }
    for (const auto& ph : phs) {
        if (ph.filesz == 0) {
            continue;
        }
        const uint64_t end = (uint64_t)ph.offset + ph.filesz;
        if (end > max_end) {
            max_end = (Elf64_Off)end;
        }
    }
    ctx->next_file_off = align_up_off(max_end, ctx->file_align);

    // Step 6: 按 offset 顺序映射 ALLOC/NOBITS 到 PT_LOAD。
    std::vector<size_t> order;
    order.reserve(sh_table.elements.size());
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        order.push_back(idx);
    }
    SectionIndexOffsetLess less;
    less.elements = &sh_table.elements;
    std::sort(order.begin(), order.end(), less);

    for (size_t idx : order) {
        auto* sec = sh_table.get(idx);
        if (!sec || sec->type == SHT_NOBITS || sec->size == 0) {
            continue;
        }
        if ((sec->flags & SHF_ALLOC) == 0) {
            sec->addr = 0;
            continue;
        }
        if (!map_alloc_section_to_load(*sec, idx, phs, ctx)) {
            return false;
        }
    }
    for (size_t idx : order) {
        auto* sec = sh_table.get(idx);
        if (!sec || sec->type != SHT_NOBITS || sec->size == 0) {
            continue;
        }
        if ((sec->flags & SHF_ALLOC) == 0) {
            sec->offset = 0;
            sec->addr = 0;
            continue;
        }
        if (!map_nobits_section_to_load(*sec, idx, phs, ctx)) {
            return false;
        }
    }
    return true;
}

/**
 * @brief 确保 PHT 位于某个 PT_LOAD 覆盖范围内。
 * @param phs Program Header 列表。
 * @param phoff PHT 文件偏移。
 * @param pht_size_bytes PHT 总字节数。
 * @param page_size 运行时页大小。
 * @return 覆盖满足返回 true，否则返回 false。
 */
bool ensure_phdr_in_load(std::vector<zProgramTableElement>& phs,
                         Elf64_Off phoff,
                         uint64_t pht_size_bytes,
                         Elf64_Off page_size) {
    // Step 1: 无 PHT 直接视为满足。
    if (pht_size_bytes == 0) {
        return true;
    }
    // Step 2: 先检查是否已有 PT_LOAD 覆盖 PHT。
    int cover_idx = -1;
    for (size_t idx = 0; idx < phs.size(); ++idx) {
        const auto& ph = phs[idx];
        if (ph.type != PT_LOAD) {
            continue;
        }
        const uint64_t begin = (uint64_t)ph.offset;
        const uint64_t end = begin + (uint64_t)ph.filesz;
        const uint64_t phdr_end = (uint64_t)phoff + pht_size_bytes;
        if (begin <= (uint64_t)phoff && end >= phdr_end) {
            cover_idx = (int)idx;
            break;
        }
    }
    // Step 3: 若未覆盖，选择最接近的可读 PT_LOAD 并尝试扩展。
    if (cover_idx < 0) {
        int best_idx = -1;
        uint64_t best_delta = std::numeric_limits<uint64_t>::max();
        for (size_t idx = 0; idx < phs.size(); ++idx) {
            const auto& ph = phs[idx];
            if (ph.type != PT_LOAD) {
                continue;
            }
            if ((ph.flags & PF_R) == 0) {
                continue;
            }
            if (ph.offset > (Elf64_Off)phoff) {
                continue;
            }
            const uint64_t delta = (uint64_t)phoff - (uint64_t)ph.offset;
            if (delta < best_delta) {
                best_delta = delta;
                best_idx = (int)idx;
            }
        }
        if (best_idx < 0) {
            for (size_t idx = 0; idx < phs.size(); ++idx) {
                const auto& ph = phs[idx];
                if (ph.type != PT_LOAD) {
                    continue;
                }
                if (ph.offset > (Elf64_Off)phoff) {
                    continue;
                }
                const uint64_t delta = (uint64_t)phoff - (uint64_t)ph.offset;
                if (delta < best_delta) {
                    best_delta = delta;
                    best_idx = (int)idx;
                }
            }
        }
        if (best_idx < 0) {
            return false;
        }
        auto& ph = phs[(size_t)best_idx];
        const uint64_t phdr_end = (uint64_t)phoff + pht_size_bytes;
        if (phdr_end < (uint64_t)phoff) {
            return false;
        }
        const uint64_t new_filesz = phdr_end - (uint64_t)ph.offset;
        const uint64_t new_memsz = std::max<uint64_t>(ph.memsz, new_filesz);
        if (!check_load_expansion_safe(phs, (size_t)best_idx, new_filesz, new_memsz)) {
            return false;
        }
        ph.filesz = (Elf64_Xword)new_filesz;
        ph.memsz = (Elf64_Xword)new_memsz;
        if (ph.align == 0) {
            ph.align = page_size;
        }
        cover_idx = best_idx;
        LOGD("扩展 PT_LOAD 以覆盖 PHT：load_idx=%d filesz=0x%llx memsz=0x%llx",
             cover_idx,
             (unsigned long long)ph.filesz,
             (unsigned long long)ph.memsz);
    }
    // Step 4: 同步 PT_PHDR 条目（若存在）。
    int pt_phdr_idx = -1;
    for (size_t idx = 0; idx < phs.size(); ++idx) {
        if (phs[idx].type == PT_PHDR) {
            pt_phdr_idx = (int)idx;
            break;
        }
    }
    if (pt_phdr_idx >= 0) {
        auto& pt_phdr = phs[(size_t)pt_phdr_idx];
        pt_phdr.offset = phoff;
        const auto& cover = phs[(size_t)cover_idx];
        Elf64_Addr mapped_vaddr = 0;
        if (cover.type == PT_LOAD &&
            cover.offset <= phoff &&
            (uint64_t)cover.offset + cover.filesz >= (uint64_t)phoff + pht_size_bytes) {
            mapped_vaddr = (Elf64_Addr)(cover.vaddr + (phoff - cover.offset));
        }
        pt_phdr.vaddr = mapped_vaddr;
        pt_phdr.paddr = pt_phdr.vaddr;
        pt_phdr.filesz = (Elf64_Xword)pht_size_bytes;
        pt_phdr.memsz = pt_phdr.filesz;
        if (pt_phdr.align == 0) {
            pt_phdr.align = page_size;
        }
    }
    return true;
}


/**
 * @brief 映射old地址到new。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param sh_table Section Header 表模型。
 * @param old_addr 地址。
 * @param out_new 输出new。
 * @param out_sec_idx 输出sec_idx。
 * @return 成功返回 true，失败返回 false。
 */
bool map_old_addr_to_new(const ReconstructionContext* ctx,
                         const zElfSectionHeaderTable& sh_table,
                         uint64_t old_addr,
                         uint64_t* out_new,
                         size_t* out_sec_idx) {
    // Step 1: 校验输入。
    if (!ctx || !out_new) {
        return false;
    }
    // Step 2: 在旧 section 快照中查找覆盖 old_addr 的项。
    for (const auto& snap : ctx->old_sections) {
        if (snap.size == 0) {
            continue;
        }
        if (old_addr < snap.addr || old_addr >= snap.addr + snap.size) {
            continue;
        }
        if (snap.index >= sh_table.elements.size()) {
            return false;
        }
        const auto* sec = sh_table.get(snap.index);
        if (!sec || (sec->flags & SHF_ALLOC) == 0) {
            return false;
        }
        const uint64_t delta = old_addr - (uint64_t)snap.addr;
        *out_new = (uint64_t)sec->addr + delta;
        if (out_sec_idx) {
            *out_sec_idx = snap.index;
        }
        return true;
    }
    return false;
}

/**
 * @brief 判断ALLOC节地址是否变化。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param sh_table Section Header 表模型。
 * @param out_idx 输出索引。
 * @return 成功返回 true，失败返回 false。
 */
bool alloc_sections_addr_changed(const ReconstructionContext* ctx,
                                 const zElfSectionHeaderTable& sh_table,
                                 size_t* out_idx) {
    // Step 1: 构建旧 addr/size 映射。
    if (!ctx) {
        return false;
    }
    std::vector<Elf64_Addr> old_addr(sh_table.elements.size(), 0);
    std::vector<Elf64_Xword> old_size(sh_table.elements.size(), 0);
    for (const auto& snap : ctx->old_sections) {
        if (snap.index < old_addr.size()) {
            old_addr[snap.index] = snap.addr;
            old_size[snap.index] = snap.size;
        }
    }
    // Step 2: 检查 ALLOC 节的地址是否发生变化。
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        const auto* sec = sh_table.get(idx);
        if (!sec || sec->size == 0) {
            continue;
        }
        if ((sec->flags & SHF_ALLOC) == 0) {
            continue;
        }
        if (old_size[idx] == 0) {
            continue;
        }
        if ((Elf64_Addr)old_addr[idx] != sec->addr) {
            if (out_idx) {
                *out_idx = idx;
            }
            return true;
        }
    }
    return false;
}

/**
 * @brief 更新symbolvalues之后布局。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param sh_table Section Header 表模型。
 * @return 成功返回 true，失败返回 false。
 */
bool update_symbol_values_after_layout(const ReconstructionContext* ctx,
                                       zElfSectionHeaderTable& sh_table) {
    // Step 1: 准备旧 addr/size 映射。
    if (!ctx) {
        return false;
    }
    std::vector<Elf64_Addr> old_addr(sh_table.elements.size(), 0);
    std::vector<Elf64_Xword> old_size(sh_table.elements.size(), 0);
    for (const auto& snap : ctx->old_sections) {
        if (snap.index < old_addr.size()) {
            old_addr[snap.index] = snap.addr;
            old_size[snap.index] = snap.size;
        }
    }
    // Step 2: 遍历符号表，按 section delta 修正 st_value。
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        auto* sec = sh_table.get(idx);
        auto* sym_sec = dynamic_cast<zSymbolSection*>(sec);
        if (!sym_sec) {
            continue;
        }
        bool section_updated = false;
        for (auto& sym : sym_sec->symbols) {
            const uint32_t shndx = sym.st_shndx;
            if (shndx == SHN_UNDEF || shndx == SHN_ABS || shndx == SHN_COMMON) {
                continue;
            }
            if (shndx >= sh_table.elements.size()) {
                continue;
            }
            const auto* target_sec = sh_table.get(shndx);
            if (!target_sec || (target_sec->flags & SHF_ALLOC) == 0) {
                continue;
            }
            const Elf64_Addr old_base = old_addr[shndx];
            const Elf64_Xword size = old_size[shndx];
            if (size == 0) {
                continue;
            }
            const Elf64_Addr new_base = target_sec->addr;
            if (old_base == new_base) {
                continue;
            }
            if (sym.st_value < old_base || sym.st_value >= old_base + size) {
                continue;
            }
            const Elf64_Addr delta = new_base - old_base;
            sym.st_value += delta;
            section_updated = true;
        }
        if (section_updated) {
            sym_sec->syncHeader();
        }
    }
    return true;
}

/**
 * @brief 有符号扩展辅助。
 * @param value 原始值。
 * @param bits 位宽。
 * @return 扩展后的有符号值。
 */
int64_t sign_extend(uint64_t value, unsigned bits) {
    const uint64_t mask = 1ULL << (bits - 1);
    return (int64_t)((value ^ mask) - mask);
}

/**
 * @brief 读取小端 32-bit 指令。
 * @param bytes 指令字节数组。
 * @param off 偏移。
 * @return 读取到的指令。
 */
uint32_t read_le32(const std::vector<uint8_t>& bytes, size_t off) {
    return (uint32_t)bytes[off] |
           ((uint32_t)bytes[off + 1] << 8) |
           ((uint32_t)bytes[off + 2] << 16) |
           ((uint32_t)bytes[off + 3] << 24);
}

/**
 * @brief 写回小端 32-bit 指令。
 * @param bytes 指令字节数组。
 * @param off 偏移。
 * @param value 指令值。
 */
void write_le32(std::vector<uint8_t>& bytes, size_t off, uint32_t value) {
    bytes[off] = (uint8_t)(value & 0xFF);
    bytes[off + 1] = (uint8_t)((value >> 8) & 0xFF);
    bytes[off + 2] = (uint8_t)((value >> 16) & 0xFF);
    bytes[off + 3] = (uint8_t)((value >> 24) & 0xFF);
}

/**
 * @brief 修正 AArch64 PC 相对指令的目标地址（B/BL/ADR/ADRP）。
 * @param ctx 重构上下文（提供 old->new 映射）。
 * @param sh_table Section Header 表模型。
 * @param error [输出] 错误信息。
 * @return 修复成功返回 true，失败返回 false。
 */
bool patch_aarch64_pc_relative_instructions(const ReconstructionContext* ctx,
                                            zElfSectionHeaderTable& sh_table,
                                            std::string* error) {
    if (!ctx) {
        return true;
    }
    std::vector<Elf64_Addr> old_addr(sh_table.elements.size(), 0);
    std::vector<Elf64_Xword> old_size(sh_table.elements.size(), 0);
    for (const auto& snap : ctx->old_sections) {
        if (snap.index < old_addr.size()) {
            old_addr[snap.index] = snap.addr;
            old_size[snap.index] = snap.size;
        }
    }
    std::unordered_map<size_t, const ExecSectionSnapshot*> exec_map;
    exec_map.reserve(ctx->exec_sections.size());
    for (const auto& exec : ctx->exec_sections) {
        exec_map[exec.index] = &exec;
    }

    size_t patched_count = 0;
    const uint64_t page_mask = ~0xFFFULL;
    auto map_old_page_to_new = [&](uint64_t old_page, uint64_t* out_new_page) -> bool {
        if (!out_new_page) {
            return false;
        }
        for (const auto& snap : ctx->old_sections) {
            if (snap.size == 0 || snap.index >= sh_table.elements.size()) {
                continue;
            }
            const auto* sec = sh_table.get(snap.index);
            if (!sec || (sec->flags & SHF_ALLOC) == 0 || sec->addr == 0) {
                continue;
            }
            const uint64_t start = (uint64_t)snap.addr & page_mask;
            const uint64_t end = ((uint64_t)snap.addr + (uint64_t)snap.size - 1) & page_mask;
            if (old_page < start || old_page > end) {
                continue;
            }
            const uint64_t delta = (uint64_t)sec->addr - (uint64_t)snap.addr;
            if ((delta & 0xFFFULL) != 0) {
                if (error) {
                    *error = "page shift not aligned for ADRP";
                }
                return false;
            }
            *out_new_page = old_page + delta;
            return true;
        }
        return false;
    };

    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        auto* sec = sh_table.get(idx);
        if (!sec || sec->size == 0) {
            continue;
        }
        if ((sec->flags & SHF_EXECINSTR) == 0 || sec->type == SHT_NOBITS || sec->addr == 0) {
            continue;
        }
        const Elf64_Addr old_base = old_addr[idx];
        if (old_base == 0 || old_size[idx] == 0) {
            continue;
        }
        std::vector<uint8_t>* payload = nullptr;
        if (sec->data_block && sec->data_block->has_payload) {
            payload = &sec->data_block->payload;
        } else {
            const auto it = exec_map.find(idx);
            if (it == exec_map.end()) {
                if (error) {
                    *error = "missing exec section payload for branch patch";
                }
                return false;
            }
            sec->setBlockPayload(it->second->payload);
            payload = &sec->data_block->payload;
        }
        if (!payload || payload->size() < 4) {
            continue;
        }
        const uint64_t new_base = sec->addr;
        const size_t limit = payload->size() & ~static_cast<size_t>(3);
        for (size_t off = 0; off + 4 <= limit; off += 4) {
            uint32_t insn = read_le32(*payload, off);
            const uint64_t old_pc = (uint64_t)old_base + off;
            const uint64_t new_pc = new_base + off;
            const uint32_t op = insn >> 26;
            if (op == 0x05 || op == 0x25) { // B / BL
                const uint32_t imm26 = insn & 0x03FFFFFFu;
                const int64_t simm = sign_extend(imm26, 26) << 2;
                const uint64_t old_target = (uint64_t)((int64_t)old_pc + simm);
                uint64_t new_target = 0;
                if (!map_old_addr_to_new(ctx, sh_table, old_target, &new_target, nullptr)) {
                    continue;
                }
                if (new_target == old_target) {
                    continue;
                }
                const int64_t new_imm = (int64_t)new_target - (int64_t)new_pc;
                if ((new_imm & 0x3) != 0) {
                    if (error) {
                        *error = "unaligned branch target after relayout";
                    }
                    return false;
                }
                const int64_t new_imm26 = new_imm >> 2;
                if (new_imm26 < -(1LL << 25) || new_imm26 > ((1LL << 25) - 1)) {
                    if (error) {
                        *error = "branch target out of range after relayout";
                    }
                    return false;
                }
                const uint32_t patched = (insn & 0xFC000000u) |
                                         (uint32_t)(new_imm26 & 0x03FFFFFFu);
                write_le32(*payload, off, patched);
                ++patched_count;
                continue;
            }
            if ((insn & 0x9F000000u) == 0x10000000u || (insn & 0x9F000000u) == 0x90000000u) {
                const bool is_adrp = (insn & 0x80000000u) != 0;
                const uint32_t immlo = (insn >> 29) & 0x3u;
                const uint32_t immhi = (insn >> 5) & 0x7FFFFu;
                const uint32_t imm21 = (immhi << 2) | immlo;
                const int64_t simm = sign_extend(imm21, 21);
                uint64_t old_target = 0;
                if (is_adrp) {
                    old_target = (old_pc & page_mask) + ((uint64_t)simm << 12);
                } else {
                    old_target = (uint64_t)((int64_t)old_pc + simm);
                }
                uint64_t new_target = 0;
                bool mapped = false;
                if (!is_adrp) {
                    mapped = map_old_addr_to_new(ctx, sh_table, old_target, &new_target, nullptr);
                } else {
                    mapped = map_old_page_to_new(old_target, &new_target);
                }
                if (!mapped || new_target == old_target) {
                    continue;
                }
                int64_t new_imm21 = 0;
                if (is_adrp) {
                    const uint64_t new_page = new_target & page_mask;
                    const uint64_t new_pc_page = new_pc & page_mask;
                    new_imm21 = (int64_t)(new_page - new_pc_page) >> 12;
                } else {
                    new_imm21 = (int64_t)new_target - (int64_t)new_pc;
                }
                if (new_imm21 < -(1LL << 20) || new_imm21 > ((1LL << 20) - 1)) {
                    if (error) {
                        *error = "ADR/ADRP target out of range after relayout";
                    }
                    return false;
                }
                const uint32_t new_imm21_u = (uint32_t)(new_imm21 & 0x1FFFFFu);
                const uint32_t new_immlo = new_imm21_u & 0x3u;
                const uint32_t new_immhi = new_imm21_u >> 2;
                const uint32_t patched = (insn & 0x9F00001Fu) |
                                         (new_immlo << 29) |
                                         (new_immhi << 5);
                write_le32(*payload, off, patched);
                ++patched_count;
            }
        }
    }
    if (patched_count > 0) {
        LOGD("AArch64 PC 相对修复完成：count=%zu", patched_count);
    }
    return true;
}

/**
 * @brief 判断重定位类型是否为支持的基础重定位。
 * @param machine 目标机器架构（e_machine）。
 * @param type 重定位类型。
 * @param is_relative [输出] 是否为 RELATIVE 类型。
 * @return 支持返回 true，否则返回 false。
 */
bool is_supported_basic_reloc(uint32_t machine, uint32_t type, bool* is_relative) {
    // Step 1: 初始化输出标记。
    if (is_relative) {
        *is_relative = false;
    }
    // Step 2: AArch64 基础重定位。
    if (machine == EM_AARCH64) {
        if (type == 1027) { // R_AARCH64_RELATIVE
            if (is_relative) {
                *is_relative = true;
            }
            return true;
        }
        return type == 1025 || type == 1026; // R_AARCH64_GLOB_DAT / R_AARCH64_JUMP_SLOT
    }
    // Step 3: x86_64 基础重定位。
    if (machine == EM_X86_64) {
        if (type == 8) { // R_X86_64_RELATIVE
            if (is_relative) {
                *is_relative = true;
            }
            return true;
        }
        return type == 6 || type == 7; // R_X86_64_GLOB_DAT / R_X86_64_JUMP_SLOT
    }
    // Step 4: 其他架构不支持。
    return false;
}

} // namespace
/**
 * @brief 在布局完成后应用基础重定位修复。
 * @param elf ELF 对象（用于读取动态信息）。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param sh_table Section Header 表模型。
 * @param header ELF 头模型（提供机器类型）。
 * @return 修复成功返回 true，失败返回 false。
 */
bool apply_basic_relocations_after_layout(const zElf& elf,
                                          const ReconstructionContext* ctx,
                                          zElfSectionHeaderTable& sh_table,
                                          const zElfHeader& header) {
    // Step 1: 若 ALLOC 地址未变化，则无需处理。
    size_t changed_idx = 0;
    if (!alloc_sections_addr_changed(ctx, sh_table, &changed_idx)) {
        return true;
    }

    // Step 2: 检测是否存在不支持的压缩/打包重定位。
    std::unordered_map<int64_t, uint64_t> dynamic_tags;
    std::string tag_error;
    if (!collect_dynamic_tags(elf, &dynamic_tags, &tag_error)) {
        LOGE("Reconstruction failed: cannot collect dynamic tags for reloc check: %s",
             tag_error.empty() ? "<unknown>" : tag_error.c_str());
        return false;
    }
    const bool has_relr = dynamic_tags.find(DT_RELR_TAG) != dynamic_tags.end() &&
                          dynamic_tags[DT_RELR_TAG] != 0;
    const bool has_android_rel = dynamic_tags.find(DT_ANDROID_REL_TAG) != dynamic_tags.end() &&
                                 dynamic_tags[DT_ANDROID_REL_TAG] != 0;
    const bool has_android_rela = dynamic_tags.find(DT_ANDROID_RELA_TAG) != dynamic_tags.end() &&
                                  dynamic_tags[DT_ANDROID_RELA_TAG] != 0;
    if (has_relr || has_android_rel || has_android_rela) {
        LOGE("Reconstruction failed: address changed but packed relocation exists "
             "(DT_RELR/DT_ANDROID_REL/DT_ANDROID_RELA)");
        return false;
    }

    // Step 3: 仅支持 AArch64 / x86_64 的基础重定位类型。
    const uint32_t machine = header.raw.e_machine;

    // Step 4: 先更新符号值（用于 GLOB_DAT/JUMP_SLOT 的 S + A 计算）。
    if (!update_symbol_values_after_layout(ctx, sh_table)) {
        LOGE("Reconstruction failed: update symbol values after layout");
        return false;
    }

    // Step 5: 遍历 RELA/REL 节，更新 r_offset 与（RELATIVE）addend。
    bool has_reloc = false;
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        auto* sec = sh_table.get(idx);
        if (!sec) {
            continue;
        }
        if (sec->type != SHT_RELA && sec->type != SHT_REL) {
            continue;
        }
        auto* rel_sec = dynamic_cast<zRelocationSection*>(sec);
        if (!rel_sec) {
            continue;
        }
        has_reloc = true;
        if (sec->type == SHT_REL) {
            LOGE("Reconstruction failed: SHT_REL relocation not supported for address fix");
            return false;
        }
        for (auto& rela : rel_sec->relocations) {
            const uint32_t type = (uint32_t)ELF64_R_TYPE(rela.r_info);
            bool is_relative = false;
            if (!is_supported_basic_reloc(machine, type, &is_relative)) {
                LOGE("Reconstruction failed: unsupported reloc type=%u", type);
                return false;
            }
            uint64_t new_off = 0;
            if (map_old_addr_to_new(ctx, sh_table, (uint64_t)rela.r_offset, &new_off, nullptr)) {
                rela.r_offset = (Elf64_Addr)new_off;
            }
            if (is_relative) {
                uint64_t new_addend = 0;
                if (map_old_addr_to_new(ctx, sh_table, (uint64_t)rela.r_addend, &new_addend, nullptr)) {
                    rela.r_addend = (Elf64_Sxword)new_addend;
                }
            }
        }
        rel_sec->syncHeader();
    }
    if (!has_reloc) {
        LOGE("Reconstruction failed: ALLOC address changed but no relocation sections");
        return false;
    }
    if (machine == EM_AARCH64) {
        std::string patch_error;
        if (!patch_aarch64_pc_relative_instructions(ctx, sh_table, &patch_error)) {
            LOGE("Reconstruction failed: patch AArch64 PC-relative: %s",
                 patch_error.empty() ? "<unknown>" : patch_error.c_str());
            return false;
        }
    }
    LOGD("基础重定位修复完成：changed_section=%zu", changed_idx);
    return true;
}

/**
 * @brief 重构 Step 1：校验输入并准备布局所需上下文。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::reconstructionStep1ValidateAndPrepare(ReconstructionContext* ctx) {
    // Step 1: 校验上下文指针，避免空指针访问。
    if (!ctx) {
        LOGE("Reconstruction failed: null context at Step 1");
        return false;
    }

    // Step 1.1: 若允许重排且已有旧快照，提前注入 old_sections（用于后续重定位修复）。
    if (allow_relayout_ && !relayout_old_sections_.empty()) {
        ctx->old_sections.clear();
        ctx->old_sections.reserve(relayout_old_sections_.size());
        for (const auto& snap : relayout_old_sections_) {
            SectionSnapshot out;
            out.index = snap.index;
            out.addr = snap.addr;
            out.size = snap.size;
            ctx->old_sections.push_back(out);
        }
        ctx->old_sections_ready = true;
        LOGD("重排快照已注入：count=%zu", ctx->old_sections.size());
    }

    // Step 2: 动态标签校验，确保 Android REL 与 RELSZ 配对存在。
    std::unordered_map<int64_t, uint64_t> dynamic_tags;
    std::string tag_error;
    if (!collect_dynamic_tags(*this, &dynamic_tags, &tag_error)) {
        LOGE("Reconstruction failed: cannot collect dynamic tags: %s", tag_error.c_str());
        set_reconstruction_error(ctx,
                                 tag_error.empty()
                                 ? "reconstruction failed: cannot collect dynamic tags"
                                 : ("reconstruction failed: cannot collect dynamic tags: " + tag_error));
        return false;
    }
    LOGD("动态标签收集完成：count=%zu", dynamic_tags.size());
    // Step 2.1: 缓存原始动态标签，用于后续插入策略判断。
    ctx->original_dynamic_tags = dynamic_tags;
    const auto android_rel_it = dynamic_tags.find(DT_ANDROID_REL_TAG);
    if (android_rel_it != dynamic_tags.end() && android_rel_it->second != 0) {
        const auto android_relsz_it = dynamic_tags.find(DT_ANDROID_RELSZ_TAG);
        if (android_relsz_it == dynamic_tags.end() || android_relsz_it->second == 0) {
            LOGE("Reconstruction failed: DT_ANDROID_REL exists but DT_ANDROID_RELSZ is missing/zero");
            set_reconstruction_error(ctx,
                                     "reconstruction failed: DT_ANDROID_REL exists but DT_ANDROID_RELSZ is missing/zero");
            return false;
        }
    }

    // Step 3: 推断页大小，用于 LOAD 对齐与 offset/vaddr 同余约束。
    ctx->page_size = (Elf64_Off)infer_runtime_page_size_from_phdrs(ph_table_model_.elements);

    // Step 4: 读取布局规则（若可用），用于复现原始文件对齐与顺序。
    ctx->has_layout_rules = layout_rules_.valid;
    ctx->file_align = layout_rules_.valid && layout_rules_.file_align != 0
                      ? layout_rules_.file_align
                      : 0x10;
    ctx->first_section_off = layout_rules_.valid ? layout_rules_.first_section_off : 0;
    ctx->layout_order = layout_rules_.section_file_order;
    ctx->layout_load_rules = layout_rules_.section_load_rules;

    LOGD("布局参数：PAGE_SIZE=0x%llx FILE_ALIGN=0x%llx RULES=%s FIRST_OFF=0x%llx",
         (unsigned long long)ctx->page_size,
         (unsigned long long)ctx->file_align,
         ctx->has_layout_rules ? "on" : "off",
         (unsigned long long)ctx->first_section_off);

    // Step 5: 修正 ELF Header 的基础字段（长度、表项大小）。
    if (header_model_.raw.e_ehsize != sizeof(Elf64_Ehdr)) {
        header_model_.raw.e_ehsize = sizeof(Elf64_Ehdr);
    }
    if (header_model_.raw.e_phentsize != sizeof(Elf64_Phdr)) {
        header_model_.raw.e_phentsize = sizeof(Elf64_Phdr);
    }
    if (header_model_.raw.e_shentsize != sizeof(Elf64_Shdr)) {
        header_model_.raw.e_shentsize = sizeof(Elf64_Shdr);
    }
    // Step 5.1: 记录 ELF Header 实际大小，用于固定块布局。
    ctx->ehdr_size = header_model_.raw.e_ehsize;

    // Step 6: 记录旧 PHT 位置与大小，用于冲突判断与日志。
    ctx->old_phoff = header_model_.raw.e_phoff;
    ctx->old_pht_size_bytes =
            (uint64_t)header_model_.raw.e_phnum *
            (uint64_t)(header_model_.raw.e_phentsize ? header_model_.raw.e_phentsize : sizeof(Elf64_Phdr));

    // Step 7: 计算当前 PHT 大小并同步 e_phnum（用于后续保持 e_phoff 与合法性检查）。
    ctx->pht_size_bytes = rebuild_pht_size(&header_model_, &ph_table_model_);

    // Step 8: 记录旧 PHDR，并建立 section->phdr 绑定关系（用于统一回填 PHDR）。
    ctx->old_phdrs = ph_table_model_.elements;
    ctx->phdr_sections.assign(ctx->old_phdrs.size(), {});
    ctx->phdr_has_header.assign(ctx->old_phdrs.size(), false);
    for (size_t sidx = 0; sidx < sh_table_model_.elements.size(); ++sidx) {
        const auto* sec = sh_table_model_.elements[sidx].get();
        if (!sec || sec->size == 0) {
            continue;
        }
        for (size_t pidx = 0; pidx < ctx->old_phdrs.size(); ++pidx) {
            const auto& ph = ctx->old_phdrs[pidx];
            if (ph.type == PT_NULL) {
                continue;
            }
            if (sec->type == SHT_NOBITS) {
                if (ph.memsz == 0) {
                    continue;
                }
                if (ranges_overlap_u64((uint64_t)sec->addr, (uint64_t)sec->size,
                                       (uint64_t)ph.vaddr, (uint64_t)ph.memsz)) {
                    ctx->phdr_sections[pidx].push_back(sidx);



                }
            } else {
                if (ph.filesz == 0) {
                    continue;
                }
                if (ranges_overlap_u64((uint64_t)sec->offset, (uint64_t)sec->size,
                                       (uint64_t)ph.offset, (uint64_t)ph.filesz)) {
                    ctx->phdr_sections[pidx].push_back(sidx);
                }
            }
        }
    }
    uint64_t header_end = ctx->ehdr_size;
    if (ctx->pht_size_bytes > 0 && ctx->old_phoff > 0) {
        if (ctx->old_phoff <= std::numeric_limits<uint64_t>::max() - ctx->pht_size_bytes) {
            header_end = std::max<uint64_t>(header_end, ctx->old_phoff + ctx->pht_size_bytes);
        }
    }
    if (header_end > 0) {
        for (size_t pidx = 0; pidx < ctx->old_phdrs.size(); ++pidx) {
            const auto& ph = ctx->old_phdrs[pidx];
            if (ph.type == PT_NULL || ph.type == PT_PHDR) {
                continue;
            }
            if (ph.filesz == 0) {
                continue;
            }
            if (ranges_overlap_u64(0, header_end, (uint64_t)ph.offset, (uint64_t)ph.filesz)) {
                ctx->phdr_has_header[pidx] = true;
            }
        }
    }

    // Step 9: 保存原始 section->phdr 绑定关系，供非 LOAD 段在布局后复用。
    ctx->original_phdr_sections = ctx->phdr_sections;
    ctx->original_phdr_has_header = ctx->phdr_has_header;

    // Step 10: 收集待注入 blob 范围（用于 PHT 位置安全性检查）。
    ctx->blob_ranges.clear();
    ctx->blob_ranges.reserve(pending_blobs_.size());
    for (const auto& blob : pending_blobs_) {
        if (blob.bytes.empty()) {
            continue;
        }
        ctx->blob_ranges.push_back({blob.offset, blob.bytes.size()});
    }
    return true;
}



/**
 * @brief 重构 Step 4：布局 section 并回填段/动态表信息。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::reconstructionStep4LayoutSections(ReconstructionContext* ctx) {
    // Step 1: 校验上下文指针。
    if (!ctx) {
        LOGE("Reconstruction failed: null context at Step 4");
        return false;
    }

    // Step 2: 优先尝试“元数据驱动布局”，确保无变更时完全一致。
    bool layout_ok = try_layout_sections_by_metadata(sh_table_model_, ph_table_model_.elements, ctx);
    if (!layout_ok) {
        // Step 3: 无 layout_rules 或无 SHT 时，走最小化布局降级路径。
        if (!ctx->has_layout_rules || sh_table_model_.elements.empty()) {
            layout_ok = try_layout_sections_minimal(sh_table_model_, ph_table_model_.elements, ctx);
        }
    }
    if (!layout_ok) {
        LOGE("布局失败，终止重构");
        set_reconstruction_error(ctx, "reconstruction failed: layout sections");
        return false;
    }

    // Step 4: 分配待注入 blob 的文件偏移（基于已重算的 next_file_off）。
    for (auto& blob : pending_blobs_) {
        if (blob.bytes.empty()) {
            continue;
        }
        if (blob.offset == 0) {
            blob.offset = ctx->next_file_off;
            ctx->next_file_off = align_up_off(ctx->next_file_off + (Elf64_Off)blob.bytes.size(),
                                              ctx->page_size);
        } else {
            ctx->next_file_off = std::max(ctx->next_file_off,
                                          align_up_off(blob.offset + (Elf64_Off)blob.bytes.size(),
                                                       ctx->page_size));
        }
    }
    // Step 5: 基于当前布局重建 section -> phdr 映射关系。
    if (!rebuild_phdr_section_mapping_after_layout(ctx, sh_table_model_, ph_table_model_.elements)) {
        LOGE("Reconstruction failed: rebuild phdr-section mapping");
        set_reconstruction_error(ctx, "reconstruction failed: rebuild phdr-section mapping");
        return false;
    }
    // Step 6: 在地址稳定后回写完整 dynamic 表（指针/大小类 tag）。
    if (!rebuild_dynamic_table_after_layout(ctx, sh_table_model_)) {
        LOGE("Reconstruction failed: rebuild dynamic table after layout");
        set_reconstruction_error(ctx, "reconstruction failed: rebuild dynamic table after layout");
        return false;
    }
    // Step 7: 统一回填所有 PHDR（first/last section => offset/vaddr/filesz/memsz）。
    if (!set_phdrs_after_layout(ctx, sh_table_model_, ph_table_model_.elements)) {
        LOGE("Reconstruction failed: set phdrs after layout");
        set_reconstruction_error(ctx, "reconstruction failed: set phdrs after layout");
        return false;
    }
    // Step 8: 确保 PHT 被某个 PT_LOAD 覆盖，并同步 PT_PHDR。
    if (!ensure_phdr_in_load(ph_table_model_.elements,
                             header_model_.raw.e_phoff,
                             ctx->pht_size_bytes,
                             ctx->page_size)) {
        LOGE("Reconstruction failed: PHT not mapped by PT_LOAD");
        set_reconstruction_error(ctx, "reconstruction failed: PHT not mapped by PT_LOAD");
        return false;
    }
    // Step 9: 校验 PT_LOAD 的 offset/vaddr 模页大小同余约束。
    if (ctx->page_size > 0) {
        for (size_t pidx = 0; pidx < ph_table_model_.elements.size(); ++pidx) {
            const auto& ph = ph_table_model_.elements[pidx];
            if (ph.type != PT_LOAD) {
                continue;
            }
            if ((ph.offset % ctx->page_size) != (ph.vaddr % ctx->page_size)) {
                LOGE("Reconstruction failed: offset/vaddr congruence broken for "
                     "LOAD[%zu]: offset=0x%llx vaddr=0x%llx page_size=0x%llx",
                     pidx,
                     (unsigned long long)ph.offset,
                     (unsigned long long)ph.vaddr,
                     (unsigned long long)ctx->page_size);
                set_reconstruction_error(ctx, "reconstruction failed: PT_LOAD offset/vaddr congruence broken");
                return false;
            }
        }
    }

    // Step 10: 输出布局完成日志。
    if (ctx->has_layout_rules) {
        LOGD("元数据布局完成：section_order=%zu next_file_off=0x%llx",
             ctx->layout_order.size(),
             (unsigned long long)ctx->next_file_off);
    } else {
        LOGD("最小化布局完成：next_file_off=0x%llx",
             (unsigned long long)ctx->next_file_off);
    }
    return true;
}

/**
 * @brief 重构 Step 5：组装新镜像并写回各表与数据块。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::reconstructionStep5Finalize(ReconstructionContext* ctx) {
    // 算法意图：
    // 1) 以 data block 为唯一字节权威，组装新镜像并保证写回范围完整且一致。
    // 2) 先计算新文件大小与边界，再批量写回 blob/section/PHT/SHT，避免交叉覆盖。
    // 3) 在写回前做严格的尺寸/范围校验，确保输出文件结构可被链接器正确解析。
    // Step 1: 校验上下文指针。
    if (!ctx) {
        LOGE("Reconstruction failed: null context at Step 5");
        return false;
    }

    // Step 2: 计算数据末尾，用于确定 e_shoff 与最终文件尺寸。
    uint64_t data_end = ctx->next_file_off;
    for (const auto& blob : pending_blobs_) {
        data_end = std::max<uint64_t>(data_end, blob.offset + blob.bytes.size());
    }
    for (const auto& section : sh_table_model_.elements) {
        if (section->type == SHT_NOBITS) {
            continue;
        }
        if (section->data_block) {
            data_end = std::max<uint64_t>(data_end,
                                          section->data_block->offset + section->data_block->size);
        } else {
            data_end = std::max<uint64_t>(data_end, section->offset + section->size);
        }
    }
    ctx->next_file_off = (Elf64_Off)data_end;

    // Step 3: SHT 起始仅需 8 字节对齐，保持与原始文件兼容。
    ctx->next_file_off = align_up_off(ctx->next_file_off, 8);
    if (sh_table_model_.elements.empty()) {
        // 无 SHT 场景：保持 e_shoff=0/e_shnum=0。
        header_model_.raw.e_shoff = 0;
        header_model_.raw.e_shnum = 0;
        header_model_.raw.e_shstrndx = SHN_UNDEF;
    } else {
        header_model_.raw.e_shoff = ctx->next_file_off;
        header_model_.raw.e_shnum = (Elf64_Half)sh_table_model_.elements.size();
        if (header_model_.raw.e_shstrndx >= header_model_.raw.e_shnum) {
            header_model_.raw.e_shstrndx = SHN_UNDEF;
        }
    }

    // Step 4: 序列化 PHT/SHT，并计算最终文件大小。
    std::vector<Elf64_Phdr> raw_pht = ph_table_model_.toRaw();

    const uint64_t sht_bytes =
            (uint64_t)header_model_.raw.e_shentsize * (uint64_t)sh_table_model_.elements.size();
    if (header_model_.raw.e_shoff > std::numeric_limits<uint64_t>::max() - sht_bytes) {
        LOGE("Reconstruction failed: SHT size overflow");
        set_reconstruction_error(ctx, "reconstruction failed: SHT size overflow");
        return false;
    }
    const uint64_t sht_end = (uint64_t)header_model_.raw.e_shoff + sht_bytes;
    uint64_t new_size = std::max<uint64_t>(file_image_.size(), sht_end);

    for (const auto& blob : pending_blobs_) {
        new_size = std::max<uint64_t>(new_size, blob.offset + blob.bytes.size());
    }
    for (const auto& section : sh_table_model_.elements) {
        if (section->type == SHT_NOBITS) {
            continue;
        }
        if (section->data_block) {
            new_size = std::max<uint64_t>(new_size,
                                          section->data_block->offset + section->data_block->size);
        } else {
            new_size = std::max<uint64_t>(new_size, section->offset + section->size);
        }
    }
    new_size = std::max<uint64_t>(new_size,
                                  header_model_.raw.e_phoff +
                                  (uint64_t)raw_pht.size() * sizeof(Elf64_Phdr));

    if (new_size > std::numeric_limits<size_t>::max()) {
        LOGE("Reconstruction failed: size overflow");
        set_reconstruction_error(ctx, "reconstruction failed: output size overflow");
        return false;
    }

    // Step 5: 创建新镜像并写回 blob/section/pht/sht/header。
    std::vector<uint8_t> new_image((size_t)new_size, 0);
    std::memcpy(new_image.data(), file_image_.data(), std::min(new_image.size(), file_image_.size()));

    for (const auto& blob : pending_blobs_) {
        if (blob.offset + blob.bytes.size() > new_image.size()) {
            LOGE("Reconstruction failed: blob out of range");
            set_reconstruction_error(ctx, "reconstruction failed: blob out of range");
            return false;
        }
        std::memcpy(new_image.data() + blob.offset, blob.bytes.data(), blob.bytes.size());
    }

    std::unordered_map<zDataBlock*, bool> written_blocks;
    std::vector<zDataBlock*> blocks_to_write;
    std::vector<const zSectionTableElement*> sections_no_block;
    for (const auto& section : sh_table_model_.elements) {
        if (!is_file_backed_section(section.get())) {
            continue;
        }
        if (section->data_block) {
            zDataBlock* block = section->data_block.get();
            if (written_blocks[block]) {
                continue;
            }
            written_blocks[block] = true;
            blocks_to_write.push_back(block);
        } else {
            sections_no_block.push_back(section.get());
        }
    }

    for (const auto* block : blocks_to_write) {
        if (!block || block->size == 0) {
            continue;
        }
        std::vector<uint8_t> bytes;
        if (!block->has_payload) {
            LOGE("Reconstruction failed: block has no payload off=0x%llx size=0x%llx",
                 (unsigned long long)block->offset,
                 (unsigned long long)block->size);
            set_reconstruction_error(ctx, "reconstruction failed: block has no payload");
            return false;
        }
        if (block->payload.size() != block->size) {
            LOGE("Reconstruction failed: block payload size mismatch off=0x%llx payload=0x%llx size=0x%llx",
                 (unsigned long long)block->offset,
                 (unsigned long long)block->payload.size(),
                 (unsigned long long)block->size);
            set_reconstruction_error(ctx, "reconstruction failed: block payload size mismatch");
            return false;
        }
        bytes = block->payload;
        if (block->offset + bytes.size() > new_image.size()) {
            LOGE("Reconstruction failed: block out of range off=0x%llx size=0x%llx",
                 (unsigned long long)block->offset,
                 (unsigned long long)bytes.size());
            set_reconstruction_error(ctx, "reconstruction failed: block out of range");
            return false;
        }
        if (!bytes.empty()) {
            std::memcpy(new_image.data() + block->offset, bytes.data(), bytes.size());
        }
    }

    for (const auto* section : sections_no_block) {
        if (!is_file_backed_section(section)) {
            continue;
        }
        LOGE("Reconstruction failed: section without data block name=%s",
             section->resolved_name.empty() ? "<unnamed>" : section->resolved_name.c_str());
        set_reconstruction_error(ctx, "reconstruction failed: section without data block");
        return false;
    }

    std::memcpy(new_image.data(), &header_model_.raw, sizeof(Elf64_Ehdr));
    if (!raw_pht.empty()) {
        std::memcpy(new_image.data() + header_model_.raw.e_phoff,
                    raw_pht.data(),
                    raw_pht.size() * sizeof(Elf64_Phdr));
    }

    std::vector<Elf64_Shdr> raw_sht = sh_table_model_.toRaw();
    if (!raw_sht.empty()) {
        std::memcpy(new_image.data() + header_model_.raw.e_shoff,
                    raw_sht.data(),
                    raw_sht.size() * sizeof(Elf64_Shdr));
    }

    file_image_.swap(new_image);
    pending_blobs_.clear();
    return true;
}

