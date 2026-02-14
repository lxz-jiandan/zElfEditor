/**
 * @file zElfReconstruction.cpp
 * @brief ELF 文件重构实现 - 核心模块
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

namespace {

// 前置声明：old->new 地址映射（实现位于后文）。
bool map_old_addr_to_new(const ReconstructionContext* ctx,
                         const zElfSectionHeaderTable& sh_table,
                         uint64_t old_addr,
                         uint64_t* out_new,
                         size_t* out_sec_idx);

// 检查 LOAD 段扩展是否与其他 LOAD 段冲突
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
    section.offset = (Elf64_Off)(ph.offset + (section.addr - ph.vaddr));
    return true;
}

bool try_layout_sections_by_metadata(zElfSectionHeaderTable& sh_table,
                                     std::vector<zProgramTableElement>& phs,
                                     ReconstructionContext* ctx) {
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

    // Step 4: 清理旧 data block 绑定，准备重新绑定。
    for (auto& sec_ptr : sh_table.elements) {
        if (!sec_ptr) {
            continue;
        }
        sec_ptr->data_block.reset();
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

    if (header_block && header_block->size > 0) {
        all_blocks.push_back(header_block);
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
        std::shared_ptr<zDataBlock> block;
        // Step 7.1.1: 若固定偏移落入 header_block，则降级为可移动块。
        bool force_movable = false;
        if (header_block && header_block->size > 0 &&
            rule.offset < (Elf64_Off)header_block->size) {
            force_movable = true;
            LOGW("固定规则与 header_block 冲突，降级为可移动块：sec=%s rule_off=0x%llx header_end=0x%llx",
                 sec->resolved_name.empty() ? "<unnamed>" : sec->resolved_name.c_str(),
                 (unsigned long long)rule.offset,
                 (unsigned long long)header_block->size);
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
                block = std::make_shared<zDataBlock>();
                block->fixed = true;
                block->offset = rule.offset;
                block->size = rule.size;
                fixed_blocks.emplace(key, block);
                all_blocks.push_back(block);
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
            block = std::make_shared<zDataBlock>();
            block->fixed = false;
            block->offset = sec->offset;
            block->size = sec->size;
            all_blocks.push_back(block);
        }
        block->addralign = std::max<Elf64_Xword>(block->addralign, sec->addralign);
        sec->bindDataBlock(block, sec_idx);
        if (!sec->payload.empty() && !block->has_payload) {
            block->payload = sec->payload;
            block->has_payload = true;
        }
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
        auto block = std::make_shared<zDataBlock>();
        block->fixed = false;
        block->offset = sec->offset;
        block->size = sec->size;
        block->addralign = std::max<Elf64_Xword>(block->addralign, sec->addralign);
        sec->bindDataBlock(block, idx);
        if (!sec->payload.empty() && !block->has_payload) {
            block->payload = sec->payload;
            block->has_payload = true;
        }
        all_blocks.push_back(block);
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

// SysV ELF hash.
uint32_t elf_hash_name(const char* name) {
    // Step 1: 初始化 hash 累加器（SysV ELF hash 初值为 0）。
    uint32_t h = 0;
    // Step 2: 逐字符更新 hash 值并折叠高位，保持 32 位范围。
    while (name && *name) {
        h = (h << 4) + (uint8_t)(*name++);
        uint32_t g = h & 0xf0000000U;
        if (g) {
            h ^= g >> 24;
        }
        h &= ~g;
    }
    // Step 3: 返回最终 hash，用于 SysV hash table。
    return h;
}

// GNU hash.
uint32_t gnu_hash_name(const char* name) {
    // Step 1: 初始化 hash 种子（GNU hash 初值为 5381）。
    uint32_t h = 5381U;
    // Step 2: 逐字符使用 h = h*33 + c 更新。
    while (name && *name) {
        h = (h << 5) + h + (uint8_t)(*name++);
    }
    // Step 3: 返回最终 hash，用于 .gnu.hash 构建。
    return h;
}

uint32_t read_u32_le(const uint8_t* p) {
    // Step 1: 按小端顺序拼接 4 字节，得到 32 位数。
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

void write_u32_le(uint8_t** out, uint32_t value) {
    // Step 1: 校验输出指针，避免写入空地址。
    if (!out || !*out) {
        return;
    }
    // Step 2: 以小端顺序写入 32 位数。
    std::memcpy(*out, &value, sizeof(uint32_t));
    // Step 3: 推进输出指针，便于连续写入。
    *out += sizeof(uint32_t);
}

bool read_section_bytes(const zSectionTableElement* sec,
                        const std::vector<uint8_t>& file_image,
                        std::vector<uint8_t>* out) {
    // Step 1: 校验输入并清空输出（用于避免残留数据）。
    if (!sec || !out) {
        return false;
    }
    out->clear();
    // Step 2: NOBITS 或空节直接返回空 payload（用于保持语义一致）。
    if (sec->type == SHT_NOBITS || sec->size == 0) {
        return true;
    }
    // Step 3: 若绑定 data block，优先使用 block 数据。
    if (sec->data_block) {
        const auto* block = sec->data_block.get();
        if (block->has_payload) {
            if (block->payload.size() != block->size) {
                return false;
            }
            *out = block->payload;
            return true;
        }
        const uint64_t begin = block->offset;
        const uint64_t end = begin + block->size;
        if (end > file_image.size()) {
            return false;
        }
        out->assign(file_image.begin() + (size_t)begin, file_image.begin() + (size_t)end);
        return true;
    }
    // Step 4: 优先使用已解析的 payload，避免重复从 file_image 拷贝。
    if (!sec->payload.empty()) {
        *out = sec->payload;
        return true;
    }
    // Step 5: 回退到原始 file_image 范围读取（用于未解析 payload 的节）。
    const uint64_t begin = sec->offset;
    const uint64_t end = begin + sec->size;
    if (end > file_image.size()) {
        return false;
    }
    out->assign(file_image.begin() + (size_t)begin, file_image.begin() + (size_t)end);
    return true;
}

bool read_section_bytes_from_file(const zSectionTableElement* sec,
                                  const std::vector<uint8_t>& file_image,
                                  std::vector<uint8_t>* out) {
    // Step 1: 校验输入并清空输出，避免残留数据。
    if (!sec || !out) {
        return false;
    }
    out->clear();
    // Step 2: NOBITS 或空节返回空 payload（用于保持行为一致）。
    if (sec->type == SHT_NOBITS || sec->size == 0) {
        return true;
    }
    // Step 3: 计算区间并验证范围，防止越界读取。
    const uint64_t begin = sec->data_block ? sec->data_block->offset : sec->offset;
    const uint64_t size = sec->data_block ? sec->data_block->size : sec->size;
    const uint64_t end = begin + size;
    if (begin > file_image.size() || end > file_image.size() || end < begin) {
        return false;
    }
    // Step 4: 从原始 file_image 拷贝字节，保证“重建但不改动原始内容”。
    out->assign(file_image.begin() + (size_t)begin, file_image.begin() + (size_t)end);
    return true;
}

bool ensure_section_payload_from_file(zSectionTableElement* sec,
                                      const std::vector<uint8_t>& file_image,
                                      const char* tag) {
    // Step 1: 校验输入指针。
    if (!sec) {
        return false;
    }
    // Step 2: NOBITS 或空节无需恢复 payload。
    if (sec->type == SHT_NOBITS || sec->size == 0) {
        return true;
    }
    // Step 3: 若绑定 data block 且已有 payload，直接复用。
    if (sec->data_block && sec->data_block->has_payload &&
        sec->data_block->payload.size() == sec->data_block->size) {
        sec->payload = sec->data_block->payload;
        return true;
    }
    // Step 4: payload 已存在且大小匹配，直接返回。
    if (!sec->payload.empty() && sec->payload.size() == sec->size) {
        if (sec->data_block) {
            sec->data_block->payload = sec->payload;
            sec->data_block->has_payload = true;
        }
        return true;
    }
    // Step 5: 从文件镜像读取原始字节，恢复 payload。
    std::vector<uint8_t> bytes;
    if (!read_section_bytes_from_file(sec, file_image, &bytes)) {
        LOGE("恢复 section payload 失败：%s", tag ? tag : "<unnamed>");
        return false;
    }
    sec->payload = bytes;
    if (sec->data_block) {
        sec->data_block->payload = bytes;
        sec->data_block->has_payload = true;
        sec->data_block->size = bytes.size();
    }
    LOGD("恢复 section payload：%s size=0x%llx",
         tag ? tag : "<unnamed>",
         (unsigned long long)sec->payload.size());
    return true;
}

bool section_payload_matches_file(const zSectionTableElement* sec,
                                  const std::vector<uint8_t>& file_image,
                                  bool* out_known) {
    // Step 1: 默认标记未知结果。
    if (out_known) {
        *out_known = false;
    }
    // Step 2: 空指针或 NOBITS/空节视为“无变化”。
    if (!sec || sec->type == SHT_NOBITS || sec->size == 0) {
        if (out_known) {
            *out_known = true;
        }
        return true;
    }
    // Step 3: 尝试读取原始字节用于比较。
    std::vector<uint8_t> bytes;
    if (!read_section_bytes_from_file(sec, file_image, &bytes)) {
        LOGW("无法比较 section payload（读取失败）：%s",
             sec->resolved_name.empty() ? "<unnamed>" : sec->resolved_name.c_str());
        return true;  // 保守处理：未知时视为未变化，避免误改写元数据。
    }
    if (out_known) {
        *out_known = true;
    }
    // Step 4: 比较 payload 与原始字节（优先 data block）。
    if (sec->data_block && sec->data_block->has_payload) {
        const auto& payload = sec->data_block->payload;
        if (bytes.size() != payload.size()) {
            return false;
        }
        if (!bytes.empty() && std::memcmp(bytes.data(), payload.data(), bytes.size()) != 0) {
            return false;
        }
        return true;
    }
    if (bytes.size() != sec->payload.size()) {
        return false;
    }
    if (!bytes.empty() && std::memcmp(bytes.data(), sec->payload.data(), bytes.size()) != 0) {
        return false;
    }
    return true;
}

size_t expected_relocation_entry_size(Elf64_Word type) {
    // Step 1: 根据重定位类型返回标准条目大小。
    if (type == SHT_RELA) {
        return sizeof(Elf64_Rela);
    }
    if (type == SHT_REL) {
        return sizeof(Elf64_Rel);
    }
    return 0;
}

size_t calc_relocation_count(const zSectionTableElement* sec);

bool update_relocation_section_metadata(zSectionTableElement* sec,
                                        bool allow_update,
                                        const char* tag,
                                        size_t* out_count) {
    // Step 1: 校验输入与类型。
    if (!sec) {
        return false;
    }
    const size_t expected = expected_relocation_entry_size(sec->type);
    if (expected == 0) {
        return false;
    }

    // Step 2: 计算条目数量（优先使用解析结果，必要时回退 size/expected）。
    size_t count = calc_relocation_count(sec);
    if (count == 0 && expected > 0 && sec->size % expected == 0) {
        count = (size_t)(sec->size / expected);
    }

    // Step 3: 若允许更新且 entsize 不合理，则自动修正。
    if (allow_update &&
        (sec->entsize == 0 || sec->entsize != expected) &&
        sec->size % expected == 0) {
        sec->entsize = expected;
        LOGD("自动修正重定位 entsize：%s entsize=%zu",
             tag ? tag : "<unnamed>",
             expected);
    }

    // Step 4: 输出条目数量。
    if (out_count) {
        *out_count = count;
    }
    LOGD("重定位统计：%s count=%zu entsize=%llu size=0x%llx",
         tag ? tag : "<unnamed>",
         count,
         (unsigned long long)sec->entsize,
         (unsigned long long)sec->size);
    return true;
}

bool rebuild_got_plt_rela_metadata(zElfSectionHeaderTable& sh_table,
                                   const std::vector<uint8_t>& file_image) {
    // Step 1: 定位常见的 GOT/PLT/RELA 相关节。
    const int got_idx = sh_table.findByName(".got");
    const int gotplt_idx = sh_table.findByName(".got.plt");
    const int plt_idx = sh_table.findByName(".plt");
    const int rela_plt_idx = sh_table.findByName(".rela.plt");
    const int rel_plt_idx = sh_table.findByName(".rel.plt");
    const int rela_dyn_idx = sh_table.findByName(".rela.dyn");
    const int rel_dyn_idx = sh_table.findByName(".rel.dyn");

    auto* got_sec = got_idx >= 0 ? sh_table.get((size_t)got_idx) : nullptr;
    auto* gotplt_sec = gotplt_idx >= 0 ? sh_table.get((size_t)gotplt_idx) : nullptr;
    auto* plt_sec = plt_idx >= 0 ? sh_table.get((size_t)plt_idx) : nullptr;
    auto* rela_plt_sec = rela_plt_idx >= 0 ? sh_table.get((size_t)rela_plt_idx) : nullptr;
    auto* rel_plt_sec = rel_plt_idx >= 0 ? sh_table.get((size_t)rel_plt_idx) : nullptr;
    auto* rela_dyn_sec = rela_dyn_idx >= 0 ? sh_table.get((size_t)rela_dyn_idx) : nullptr;
    auto* rel_dyn_sec = rel_dyn_idx >= 0 ? sh_table.get((size_t)rel_dyn_idx) : nullptr;

    // Step 2: 确保 payload 已加载（避免空 payload 导致 size 归零）。
    if (plt_sec && !ensure_section_payload_from_file(plt_sec, file_image, ".plt")) {
        return false;
    }
    if (got_sec && !ensure_section_payload_from_file(got_sec, file_image, ".got")) {
        return false;
    }
    if (gotplt_sec && !ensure_section_payload_from_file(gotplt_sec, file_image, ".got.plt")) {
        return false;
    }
    if (rela_plt_sec && !ensure_section_payload_from_file(rela_plt_sec, file_image, ".rela.plt")) {
        return false;
    }
    if (rel_plt_sec && !ensure_section_payload_from_file(rel_plt_sec, file_image, ".rel.plt")) {
        return false;
    }
    if (rela_dyn_sec && !ensure_section_payload_from_file(rela_dyn_sec, file_image, ".rela.dyn")) {
        return false;
    }
    if (rel_dyn_sec && !ensure_section_payload_from_file(rel_dyn_sec, file_image, ".rel.dyn")) {
        return false;
    }

    // Step 3: 判断 payload 是否有变化（变化时允许修正元数据）。
    bool known = false;
    const bool plt_unchanged = section_payload_matches_file(plt_sec, file_image, &known);
    const bool allow_update_plt = known && !plt_unchanged;

    known = false;
    const bool got_unchanged = section_payload_matches_file(got_sec, file_image, &known);
    const bool allow_update_got = known && !got_unchanged;

    known = false;
    const bool gotplt_unchanged = section_payload_matches_file(gotplt_sec, file_image, &known);
    const bool allow_update_gotplt = known && !gotplt_unchanged;

    known = false;
    const bool rela_plt_unchanged = section_payload_matches_file(rela_plt_sec, file_image, &known);
    const bool allow_update_rela_plt = known && !rela_plt_unchanged;

    known = false;
    const bool rel_plt_unchanged = section_payload_matches_file(rel_plt_sec, file_image, &known);
    const bool allow_update_rel_plt = known && !rel_plt_unchanged;

    known = false;
    const bool rela_dyn_unchanged = section_payload_matches_file(rela_dyn_sec, file_image, &known);
    const bool allow_update_rela_dyn = known && !rela_dyn_unchanged;

    known = false;
    const bool rel_dyn_unchanged = section_payload_matches_file(rel_dyn_sec, file_image, &known);
    const bool allow_update_rel_dyn = known && !rel_dyn_unchanged;

    // Step 4: 自动统计/修正 RELA/REL 元数据。
    size_t rela_plt_count = 0;
    size_t rel_plt_count = 0;
    size_t rela_dyn_count = 0;
    size_t rel_dyn_count = 0;
    update_relocation_section_metadata(rela_plt_sec, allow_update_rela_plt, ".rela.plt", &rela_plt_count);
    update_relocation_section_metadata(rel_plt_sec, allow_update_rel_plt, ".rel.plt", &rel_plt_count);
    update_relocation_section_metadata(rela_dyn_sec, allow_update_rela_dyn, ".rela.dyn", &rela_dyn_count);
    update_relocation_section_metadata(rel_dyn_sec, allow_update_rel_dyn, ".rel.dyn", &rel_dyn_count);

    // Step 5: 计算 PLT 元信息（AArch64 常用 16 字节单元）。
    if (plt_sec && plt_sec->size > 0) {
        const size_t plt_entry_size = plt_sec->entsize != 0
                                      ? (size_t)plt_sec->entsize
                                      : 16;
        size_t plt_reloc_count = rela_plt_count > 0 ? rela_plt_count : rel_plt_count;
        size_t plt0_units = 0;
        if (plt_entry_size > 0 && (plt_sec->payload.size() % plt_entry_size) == 0 &&
            plt_reloc_count > 0) {
            const size_t total_units = plt_sec->payload.size() / plt_entry_size;
            if (total_units > plt_reloc_count) {
                const size_t candidates[] = {1, 2, 3, 4};
                for (size_t cand : candidates) {
                    if (total_units == plt_reloc_count + cand) {
                        plt0_units = cand;
                        break;
                    }
                }
            }
        }

        if (auto* plt = dynamic_cast<zPltSection*>(plt_sec)) {
            plt->setEntrySize(plt_entry_size);
        }
        if (allow_update_plt && plt_sec->entsize == 0 &&
            (plt_sec->payload.size() % plt_entry_size) == 0) {
            plt_sec->entsize = plt_entry_size;
            LOGD("自动修正 PLT entsize：.plt entsize=%zu", plt_entry_size);
        }
        LOGD(".plt 统计：size=0x%llx reloc=%zu plt0_units=%zu entry_size=%zu",
             (unsigned long long)plt_sec->payload.size(),
             plt_reloc_count,
             plt0_units,
             plt_entry_size);
    }

    // Step 6: 计算 GOT/GOT.PLT 条目数量，并自动补全 entsize（仅在 payload 变化时）。
    if (got_sec && got_sec->size > 0) {
        const size_t entry_size = sizeof(Elf64_Addr);
        size_t count = 0;
        if (auto* got = dynamic_cast<zGotSection*>(got_sec)) {
            count = got->entryCount();
        }
        if (count == 0 && got_sec->payload.size() % entry_size == 0) {
            count = got_sec->payload.size() / entry_size;
        }
        if (allow_update_got && got_sec->entsize == 0 &&
            got_sec->payload.size() % entry_size == 0) {
            got_sec->entsize = entry_size;
            LOGD("自动修正 GOT entsize：.got entsize=%zu", entry_size);
        }
        LOGD(".got 统计：count=%zu entry_size=%zu size=0x%llx",
             count,
             entry_size,
             (unsigned long long)got_sec->payload.size());
    }

    if (gotplt_sec && gotplt_sec->size > 0) {
        const size_t entry_size = sizeof(Elf64_Addr);
        size_t count = 0;
        if (auto* got = dynamic_cast<zGotSection*>(gotplt_sec)) {
            count = got->entryCount();
        }
        if (count == 0 && gotplt_sec->payload.size() % entry_size == 0) {
            count = gotplt_sec->payload.size() / entry_size;
        }
        if (allow_update_gotplt && gotplt_sec->entsize == 0 &&
            gotplt_sec->payload.size() % entry_size == 0) {
            gotplt_sec->entsize = entry_size;
            LOGD("自动修正 GOT entsize：.got.plt entsize=%zu", entry_size);
        }
        LOGD(".got.plt 统计：count=%zu entry_size=%zu size=0x%llx",
             count,
             entry_size,
             (unsigned long long)gotplt_sec->payload.size());
    }

    // Step 7: 完成 GOT/PLT/RELA 自动化统计。
    return true;
}

size_t calc_relocation_count(const zSectionTableElement* sec) {
    // Step 1: 空指针直接返回 0。
    if (!sec) {
        return 0;
    }
    // Step 2: 优先使用解析后的重定位数组（若可用则更可靠）。
    const auto* rel = dynamic_cast<const zRelocationSection*>(sec);
    if (rel) {
        const size_t count = rel->relocationCount();
        if (count > 0) {
            return count;
        }
    }
    // Step 3: 回退使用 size/entsize 估算条目数。
    if (sec->entsize == 0) {
        return 0;
    }
    return (size_t)(sec->size / sec->entsize);
}


void build_sysv_hash_tables(const zSymbolSection& dynsym,
                            const zStrTabSection& dynstr,
                            uint32_t nbucket,
                            bool head_insert,
                            std::vector<uint32_t>* buckets,
                            std::vector<uint32_t>* chains) {
    // Step 1: 校验输出指针，避免空指针写入。
    if (!buckets || !chains) {
        return;
    }
    // Step 2: 初始化 buckets/chains，容量与符号数量一致。
    const uint32_t nchain = (uint32_t)dynsym.symbols.size();
    buckets->assign(nbucket, 0);
    chains->assign(nchain, 0);
    // Step 3: 从符号表构建 hash 链表，按 head/tail 策略插入。
    for (uint32_t idx = 1; idx < nchain; ++idx) {
        const auto& sym = dynsym.symbols[idx];
        const char* name = dynstr.getStringAt(sym.st_name);
        if (!name) {
            continue;
        }
        const uint32_t h = elf_hash_name(name);
        const uint32_t b = h % nbucket;
        if ((*buckets)[b] == 0) {
            (*buckets)[b] = idx;
        } else if (head_insert) {
            (*chains)[idx] = (*buckets)[b];
            (*buckets)[b] = idx;
        } else {
            uint32_t cur = (*buckets)[b];
            while ((*chains)[cur] != 0) {
                cur = (*chains)[cur];
            }
            (*chains)[cur] = idx;
        }
    }
}

int select_ro_load_index(const std::vector<zProgramTableElement>& phs) {
    // Step 1: 优先查找只读 PT_LOAD（R 且非 W），避免污染可写段。
    int ro_idx = -1;
    for (size_t idx = 0; idx < phs.size(); ++idx) {
        const auto& ph = phs[idx];
        if (ph.type != PT_LOAD) {
            continue;
        }
        if ((ph.flags & PF_W) == 0 && (ph.flags & PF_R) != 0) {
            ro_idx = (int)idx;
            break;
        }
    }
    // Step 2: 找不到只读段时，回退到第一个 PT_LOAD。
    if (ro_idx < 0) {
        for (size_t idx = 0; idx < phs.size(); ++idx) {
            if (phs[idx].type == PT_LOAD) {
                ro_idx = (int)idx;
                break;
            }
        }
    }
    // Step 3: 返回候选索引（若无 PT_LOAD 则为 -1）。
    return ro_idx;
}

bool try_place_in_load(std::vector<zProgramTableElement>& phs,
                       size_t idx,
                       zSectionTableElement* sec,
                       const std::vector<uint8_t>& payload,
                       Elf64_Word type,
                       Elf64_Xword entsize,
                       Elf64_Word link,
                       Elf64_Off file_align,
                       Elf64_Off* io_cursor) {
    // Step 1: 校验输入参数与目标段索引。
    if (!sec || !io_cursor || idx >= phs.size()) {
        return false;
    }
    auto& ph = phs[idx];
    // Step 2: 计算下一个 PT_LOAD 起点，防止越界到后续段。
    uint64_t next_load_off = std::numeric_limits<uint64_t>::max();
    for (const auto& other : phs) {
        if (other.type != PT_LOAD || other.offset <= ph.offset) {
            continue;
        }
        next_load_off = std::min<uint64_t>(next_load_off, other.offset);
    }

    // Step 3: 选择放置游标，确保至少在当前段 filesz 之后并按 file_align 对齐。
    Elf64_Off cur = *io_cursor;
    if (cur < (Elf64_Off)(ph.offset + ph.filesz)) {
        cur = (Elf64_Off)(ph.offset + ph.filesz);
    }
    cur = align_up_off(cur, file_align);
    // Step 4: 校验不会跨越下一段边界。
    const uint64_t new_end = (uint64_t)cur + payload.size();
    if (next_load_off != std::numeric_limits<uint64_t>::max() && new_end > next_load_off) {
        return false;
    }

    // Step 5: 回填 section 元数据并同步 header，建立 offset/vaddr 映射。
    sec->type = type;
    sec->flags |= SHF_ALLOC;
    sec->payload = payload;
    sec->size = (Elf64_Xword)payload.size();
    sec->addralign = file_align;
    sec->entsize = entsize;
    sec->link = link;
    sec->offset = cur;
    sec->addr = (Elf64_Addr)(ph.vaddr + (sec->offset - ph.offset));
    sec->syncHeader();

    // Step 6: 扩展段 filesz/memsz（如有必要），保持 memsz >= filesz。
    const Elf64_Off sec_end = sec->offset + (Elf64_Off)sec->size;
    if (sec_end > ph.offset + ph.filesz) {
        ph.filesz = (Elf64_Xword)(sec_end - ph.offset);
    }
    if (ph.memsz < ph.filesz) {
        ph.memsz = ph.filesz;
    }
    // Step 7: 推进游标，供后续放置使用。
    *io_cursor = sec_end;
    return true;
}

bool place_section_at_ro_end(std::vector<zProgramTableElement>& phs,
                             zSectionTableElement* sec,
                             const std::vector<uint8_t>& payload,
                             Elf64_Word type,
                             Elf64_Xword entsize,
                             Elf64_Word link,
                             Elf64_Off file_align,
                             Elf64_Off* io_cursor) {
    // Step 1: 优先放入只读 PT_LOAD 段末尾。
    const int ro_idx = select_ro_load_index(phs);
    if (ro_idx >= 0 && try_place_in_load(phs, (size_t)ro_idx, sec, payload, type, entsize, link, file_align, io_cursor)) {
        return true;
    }

    // Step 2: 回退到最后一个 PT_LOAD，尽量避免破坏早期段布局。
    int last_load = -1;
    for (size_t idx = 0; idx < phs.size(); ++idx) {
        if (phs[idx].type == PT_LOAD) {
            last_load = (int)idx;
        }
    }
    if (last_load >= 0) {
        return try_place_in_load(phs, (size_t)last_load, sec, payload, type, entsize, link, file_align, io_cursor);
    }
    // Step 3: 未找到任何 PT_LOAD，返回失败。
    return false;
}

zDynamicSection* find_dynamic_section(zElfSectionHeaderTable& sh_table) {
    // Step 1: 优先按名称查找 .dynamic。
    const int idx = sh_table.findByName(".dynamic");
    if (idx >= 0) {
        return dynamic_cast<zDynamicSection*>(sh_table.get((size_t)idx));
    }
    // Step 2: 回退为遍历 SHT_DYNAMIC。
    for (const auto& sec : sh_table.elements) {
        if (!sec || sec->type != SHT_DYNAMIC) {
            continue;
        }
        return dynamic_cast<zDynamicSection*>(sec.get());
    }
    return nullptr;
}

const zSectionTableElement* find_section_by_name(const zElfSectionHeaderTable& sh_table,
                                                 const char* name) {
    // Step 1: 空名称直接返回。
    if (!name) {
        return nullptr;
    }
    // Step 2: 使用表内索引查找。
    const int idx = sh_table.findByName(name);
    return idx >= 0 ? sh_table.get((size_t)idx) : nullptr;
}

const zSectionTableElement* find_section_by_prefix_type(const zElfSectionHeaderTable& sh_table,
                                                        const char* prefix,
                                                        Elf64_Word type,
                                                        bool require_type) {
    // Step 1: 校验前缀字符串。
    if (!prefix) {
        return nullptr;
    }
    const std::string prefix_str(prefix);
    // Step 2: 线性扫描，按前缀匹配。
    for (const auto& sec : sh_table.elements) {
        if (!sec) {
            continue;
        }
        if (require_type && sec->type != type) {
            continue;
        }
        if (sec->resolved_name.rfind(prefix_str, 0) == 0) {
            return sec.get();
        }
    }
    return nullptr;
}

const zSectionTableElement* find_relocation_dyn_section(const zElfSectionHeaderTable& sh_table,
                                                        Elf64_Word type) {
    // Step 1: 优先查找 .rela.dyn/.rel.dyn。
    const char* primary = (type == SHT_RELA) ? ".rela.dyn" : ".rel.dyn";
    const zSectionTableElement* sec = find_section_by_name(sh_table, primary);
    if (sec && sec->type == type) {
        return sec;
    }
    // Step 2: 回退查找 .rela/.rel。
    const char* fallback = (type == SHT_RELA) ? ".rela" : ".rel";
    sec = find_section_by_name(sh_table, fallback);
    if (sec && sec->type == type) {
        return sec;
    }
    // Step 3: 兜底：任意 SHT_RELA/REL，排除 .rela.plt/.rel.plt 前缀。
    const char* exclude = (type == SHT_RELA) ? ".rela.plt" : ".rel.plt";
    for (const auto& cand : sh_table.elements) {
        if (!cand || cand->type != type) {
            continue;
        }
        if (cand->resolved_name.rfind(exclude, 0) == 0) {
            continue;
        }
        return cand.get();
    }
    return nullptr;
}

const zSectionTableElement* find_relocation_plt_section(const zElfSectionHeaderTable& sh_table,
                                                        Elf64_Word type) {
    // Step 1: 优先匹配 .rela.plt/.rel.plt 前缀（含 .plt.sec 变体）。
    const char* prefix = (type == SHT_RELA) ? ".rela.plt" : ".rel.plt";
    return find_section_by_prefix_type(sh_table, prefix, type, true);
}

bool update_dynamic_entry_if_present(zDynamicSection* dynamic_sec,
                                     Elf64_Sxword tag,
                                     Elf64_Xword value,
                                     bool* io_changed) {
    // Step 1: 校验动态节指针。
    if (!dynamic_sec) {
        return false;
    }
    // Step 2: 遍历条目，命中 tag 则更新并返回。
    for (auto& entry : dynamic_sec->entries) {
        if (entry.d_tag == tag) {
            if ((Elf64_Xword)entry.d_un.d_ptr != value) {
                entry.d_un.d_ptr = value;
                if (io_changed) {
                    *io_changed = true;
                }
            }
            return true;
        }
        if (entry.d_tag == DT_NULL) {
            break;
        }
    }
    return false;
}

bool insert_dynamic_entry_if_missing(zDynamicSection* dynamic_sec,
                                     Elf64_Sxword tag,
                                     Elf64_Xword value,
                                     bool* io_changed) {
    // Step 1: 校验动态节指针。
    if (!dynamic_sec) {
        return false;
    }
    // Step 2: 若已存在该 tag，直接返回 false（不插入）。
    for (const auto& entry : dynamic_sec->entries) {
        if (entry.d_tag == tag) {
            return false;
        }
        if (entry.d_tag == DT_NULL) {
            break;
        }
    }
    // Step 3: 组织新条目，插入 DT_NULL 之前。
    Elf64_Dyn dyn{};
    dyn.d_tag = tag;
    dyn.d_un.d_ptr = value;
    size_t insert_pos = dynamic_sec->entries.size();
    for (size_t idx = 0; idx < dynamic_sec->entries.size(); ++idx) {
        if (dynamic_sec->entries[idx].d_tag == DT_NULL) {
            insert_pos = idx;
            break;
        }
    }
    if (insert_pos >= dynamic_sec->entries.size()) {
        dynamic_sec->entries.push_back(dyn);
        Elf64_Dyn null_dyn{};
        null_dyn.d_tag = DT_NULL;
        null_dyn.d_un.d_ptr = 0;
        dynamic_sec->entries.push_back(null_dyn);
    } else {
        dynamic_sec->entries.insert(
                dynamic_sec->entries.begin() +
                (std::vector<Elf64_Dyn>::difference_type)insert_pos,
                dyn);
    }
    if (io_changed) {
        *io_changed = true;
    }
    return true;
}

bool update_or_insert_dynamic_entry(zDynamicSection* dynamic_sec,
                                    Elf64_Sxword tag,
                                    Elf64_Xword value,
                                    const char* tag_name,
                                    bool allow_insert,
                                    bool* io_changed) {
    // Step 1: 先尝试更新已有条目。
    if (update_dynamic_entry_if_present(dynamic_sec, tag, value, io_changed)) {
        return true;
    }
    // Step 2: 允许插入时尝试新增条目。
    if (allow_insert && insert_dynamic_entry_if_missing(dynamic_sec, tag, value, io_changed)) {
        LOGW("动态表插入 %s", tag_name ? tag_name : "<tag>");
        return true;
    }
    // Step 3: 未更新也未插入，输出跳过日志。
    LOGD("动态表缺少 %s，跳过更新", tag_name ? tag_name : "<tag>");
    return false;
}

size_t find_section_index_by_ptr(const zElfSectionHeaderTable& sh_table,
                                 const zSectionTableElement* sec) {
    // Step 1: 线性扫描找指针匹配索引。
    if (!sec) {
        return sh_table.elements.size();
    }
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        if (sh_table.elements[idx].get() == sec) {
            return idx;
        }
    }
    return sh_table.elements.size();
}

bool has_original_dynamic_tag(const ReconstructionContext* ctx, Elf64_Sxword tag) {
    // Step 1: 校验上下文。
    if (!ctx) {
        return false;
    }
    // Step 2: 仅判断 tag 是否存在（不关心值是否为 0）。
    return ctx->original_dynamic_tags.find(tag) != ctx->original_dynamic_tags.end();
}

bool is_section_in_layout_rules(const ReconstructionContext* ctx,
                                const zSectionIdentity& cur_id) {
    // Step 1: 无规则时按“已存在”处理（避免意外插入）。
    if (!ctx || !ctx->has_layout_rules || ctx->layout_order.empty()) {
        return true;
    }
    // Step 2: 遍历规则，只要基础身份匹配即可视为存在。
    for (const auto& rule : ctx->layout_order) {
        if (base_identity_match(rule, cur_id)) {
            return true;
        }
    }
    return false;
}

bool should_allow_insert_for_section(const ReconstructionContext* ctx,
                                     const zElfSectionHeaderTable& sh_table,
                                     const zSectionTableElement* sec,
                                     Elf64_Sxword tag) {
    // Step 1: 原始动态表存在该 tag 时允许插入（容错补齐）。
    if (has_original_dynamic_tag(ctx, tag)) {
        return true;
    }
    // Step 2: 没有 section 或规则时，默认不插入（保持字节不变）。
    if (!sec || !ctx || !ctx->has_layout_rules || ctx->layout_order.empty()) {
        return false;
    }
    // Step 3: 查找 section 索引，并准备 identity 缓存。
    const size_t idx = find_section_index_by_ptr(sh_table, sec);
    if (idx >= sh_table.elements.size()) {
        return false;
    }
    const std::vector<zSectionIdentity>* ids = &ctx->current_identities;
    std::vector<zSectionIdentity> ids_local;
    if (ids->size() != sh_table.elements.size()) {
        build_section_identity_cache(sh_table, &ids_local);
        ids = &ids_local;
    }
    if (idx >= ids->size()) {
        return false;
    }
    const zSectionIdentity& cur_id = (*ids)[idx];
    if (!cur_id.valid) {
        return false;
    }
    // Step 4: 若规则中已存在该 section，则不插入。
    if (is_section_in_layout_rules(ctx, cur_id)) {
        return false;
    }
    // Step 5: 新增 section，允许插入关联 tag。
    return true;
}

size_t update_dynamic_pointers_by_mapping(const ReconstructionContext* ctx,
                                          const zElfSectionHeaderTable& sh_table,
                                          zDynamicSection* dynamic_sec,
                                          bool* io_changed) {
    // Step 1: 校验上下文与动态节指针。
    if (!ctx || !dynamic_sec) {
        return 0;
    }
    // Step 2: 逐条目更新指针类 tag（old->new 映射）。
    size_t updated = 0;
    for (auto& entry : dynamic_sec->entries) {
        if (entry.d_tag == DT_NULL) {
            break;
        }
        if (!is_dynamic_pointer_tag(entry.d_tag)) {
            continue;
        }
        if (entry.d_un.d_ptr == 0) {
            continue;
        }
        uint64_t new_addr = 0;
        if (map_old_addr_to_new(ctx, sh_table,
                                (uint64_t)entry.d_un.d_ptr,
                                &new_addr, nullptr)) {
            if ((Elf64_Xword)entry.d_un.d_ptr != (Elf64_Xword)new_addr) {
                entry.d_un.d_ptr = (Elf64_Addr)new_addr;
                updated += 1;
                if (io_changed) {
                    *io_changed = true;
                }
            }
        }
    }
    return updated;
}

bool rebuild_dynamic_table_after_layout(const ReconstructionContext* ctx,
                                        zElfSectionHeaderTable& sh_table) {
    // Step 1: 定位 .dynamic 节，缺失则无需更新。
    auto* dynamic_sec = find_dynamic_section(sh_table);
    if (!dynamic_sec) {
        return true;
    }
    if (dynamic_sec->entries.empty() && dynamic_sec->size > 0) {
        // Step 1.1: 尝试用 payload 重新解析动态表。
        if (!dynamic_sec->payload.empty()) {
            dynamic_sec->parseFromBytes(dynamic_sec->payload.data(), dynamic_sec->payload.size());
        }
    }
    if (dynamic_sec->entries.empty() && dynamic_sec->size > 0) {
        LOGE("Reconstruction failed: .dynamic entries parse failed");
        return false;
    }

    // Step 2: 先对指针类 tag 做 old->new 映射更新。
    bool changed = false;
    const size_t mapped = update_dynamic_pointers_by_mapping(ctx, sh_table, dynamic_sec, &changed);
    if (mapped > 0) {
        LOGD("动态表指针映射更新完成：count=%zu", mapped);
    }

    // Step 3: 收集常见节指针，用于回填关键 DT_*。
    const zSectionTableElement* dynstr = find_section_by_name(sh_table, ".dynstr");
    const zSectionTableElement* dynsym = find_section_by_name(sh_table, ".dynsym");
    const zSectionTableElement* hash_sec = find_section_by_name(sh_table, ".hash");
    const zSectionTableElement* gnu_hash_sec = find_section_by_name(sh_table, ".gnu.hash");
    const zSectionTableElement* reladyn = find_relocation_dyn_section(sh_table, SHT_RELA);
    const zSectionTableElement* reldyn = find_relocation_dyn_section(sh_table, SHT_REL);
    const zSectionTableElement* rela_plt = find_relocation_plt_section(sh_table, SHT_RELA);
    const zSectionTableElement* rel_plt = find_relocation_plt_section(sh_table, SHT_REL);
    const zSectionTableElement* gotplt = find_section_by_name(sh_table, ".got.plt");
    const zSectionTableElement* got = find_section_by_name(sh_table, ".got");
    const zSectionTableElement* init_sec = find_section_by_name(sh_table, ".init");
    const zSectionTableElement* fini_sec = find_section_by_name(sh_table, ".fini");
    const zSectionTableElement* init_array = find_section_by_name(sh_table, ".init_array");
    const zSectionTableElement* fini_array = find_section_by_name(sh_table, ".fini_array");
    const zSectionTableElement* preinit_array = find_section_by_name(sh_table, ".preinit_array");
    const zSectionTableElement* versym = find_section_by_name(sh_table, ".gnu.version");
    const zSectionTableElement* verneed = find_section_by_name(sh_table, ".gnu.version_r");
    const zSectionTableElement* verdef = find_section_by_name(sh_table, ".gnu.version_d");
    const zSectionTableElement* relr = find_section_by_name(sh_table, ".relr.dyn");
    if (!relr) {
        relr = find_section_by_name(sh_table, ".relr");
    }
    if (!relr) {
        relr = find_section_by_prefix_type(sh_table, ".relr.", 0, false);
    }

    // Step 4: 回填 hash/strtab/symtab 相关 DT_*。
    if (hash_sec) {
        const bool allow = should_allow_insert_for_section(ctx, sh_table, hash_sec, DT_HASH);
        update_or_insert_dynamic_entry(dynamic_sec, DT_HASH, hash_sec->addr,
                                       "DT_HASH", allow, &changed);
    }
    if (gnu_hash_sec) {
        const bool allow = should_allow_insert_for_section(ctx, sh_table, gnu_hash_sec, DT_GNU_HASH);
        update_or_insert_dynamic_entry(dynamic_sec, DT_GNU_HASH, gnu_hash_sec->addr,
                                       "DT_GNU_HASH", allow, &changed);
    }
    if (dynstr) {
        const bool allow_strtab = should_allow_insert_for_section(ctx, sh_table, dynstr, DT_STRTAB);
        const bool allow_strsz = should_allow_insert_for_section(ctx, sh_table, dynstr, DT_STRSZ);
        update_or_insert_dynamic_entry(dynamic_sec, DT_STRTAB, dynstr->addr,
                                       "DT_STRTAB", allow_strtab, &changed);
        update_or_insert_dynamic_entry(dynamic_sec, DT_STRSZ, dynstr->size,
                                       "DT_STRSZ", allow_strsz, &changed);
    }
    if (dynsym) {
        const bool allow_symtab = should_allow_insert_for_section(ctx, sh_table, dynsym, DT_SYMTAB);
        const bool allow_syment = should_allow_insert_for_section(ctx, sh_table, dynsym, DT_SYMENT);
        update_or_insert_dynamic_entry(dynamic_sec, DT_SYMTAB, dynsym->addr,
                                       "DT_SYMTAB", allow_symtab, &changed);
        const Elf64_Xword sym_ent = dynsym->entsize != 0 ? dynsym->entsize : (Elf64_Xword)sizeof(Elf64_Sym);
        update_or_insert_dynamic_entry(dynamic_sec, DT_SYMENT, sym_ent,
                                       "DT_SYMENT", allow_syment, &changed);
    }

    // Step 5: 回填 RELA/REL 动态重定位信息。
    if (reladyn) {
        const bool allow_rela = should_allow_insert_for_section(ctx, sh_table, reladyn, DT_RELA);
        const bool allow_relasz = should_allow_insert_for_section(ctx, sh_table, reladyn, DT_RELASZ);
        const bool allow_relaent = should_allow_insert_for_section(ctx, sh_table, reladyn, DT_RELAENT);
        update_or_insert_dynamic_entry(dynamic_sec, DT_RELA, reladyn->addr,
                                       "DT_RELA", allow_rela, &changed);
        update_or_insert_dynamic_entry(dynamic_sec, DT_RELASZ, reladyn->size,
                                       "DT_RELASZ", allow_relasz, &changed);
        const Elf64_Xword ent = reladyn->entsize != 0 ? reladyn->entsize : (Elf64_Xword)sizeof(Elf64_Rela);
        update_or_insert_dynamic_entry(dynamic_sec, DT_RELAENT, ent,
                                       "DT_RELAENT", allow_relaent, &changed);
    }
    if (reldyn) {
        const bool allow_rel = should_allow_insert_for_section(ctx, sh_table, reldyn, DT_REL);
        const bool allow_relsz = should_allow_insert_for_section(ctx, sh_table, reldyn, DT_RELSZ);
        const bool allow_relent = should_allow_insert_for_section(ctx, sh_table, reldyn, DT_RELENT);
        update_or_insert_dynamic_entry(dynamic_sec, DT_REL, reldyn->addr,
                                       "DT_REL", allow_rel, &changed);
        update_or_insert_dynamic_entry(dynamic_sec, DT_RELSZ, reldyn->size,
                                       "DT_RELSZ", allow_relsz, &changed);
        const Elf64_Xword ent = reldyn->entsize != 0 ? reldyn->entsize : (Elf64_Xword)sizeof(Elf64_Rel);
        update_or_insert_dynamic_entry(dynamic_sec, DT_RELENT, ent,
                                       "DT_RELENT", allow_relent, &changed);
    }

    // Step 6: 回填 PLT 重定位（DT_JMPREL/DT_PLTRELSZ/DT_PLTREL）。
    const zSectionTableElement* plt_rel = rela_plt ? rela_plt : rel_plt;
    if (plt_rel) {
        const bool allow_jmprel = should_allow_insert_for_section(ctx, sh_table, plt_rel, DT_JMPREL);
        const bool allow_pltrelsz = should_allow_insert_for_section(ctx, sh_table, plt_rel, DT_PLTRELSZ);
        const bool allow_pltrel = should_allow_insert_for_section(ctx, sh_table, plt_rel, DT_PLTREL);
        update_or_insert_dynamic_entry(dynamic_sec, DT_JMPREL, plt_rel->addr,
                                       "DT_JMPREL", allow_jmprel, &changed);
        update_or_insert_dynamic_entry(dynamic_sec, DT_PLTRELSZ, plt_rel->size,
                                       "DT_PLTRELSZ", allow_pltrelsz, &changed);
        const Elf64_Xword plt_rel_type = (plt_rel->type == SHT_RELA) ? DT_RELA : DT_REL;
        update_or_insert_dynamic_entry(dynamic_sec, DT_PLTREL, plt_rel_type,
                                       "DT_PLTREL", allow_pltrel, &changed);
    }

    // Step 7: 回填 PLTGOT 指针（优先 .got.plt，回退 .got）。
    const zSectionTableElement* plt_got = gotplt ? gotplt : got;
    if (plt_got) {
        const bool allow = should_allow_insert_for_section(ctx, sh_table, plt_got, DT_PLTGOT);
        update_or_insert_dynamic_entry(dynamic_sec, DT_PLTGOT, plt_got->addr,
                                       "DT_PLTGOT", allow, &changed);
    }

    // Step 8: 回填 INIT/FINI 与数组类标签。
    if (init_sec) {
        const bool allow = should_allow_insert_for_section(ctx, sh_table, init_sec, DT_INIT);
        update_or_insert_dynamic_entry(dynamic_sec, DT_INIT, init_sec->addr,
                                       "DT_INIT", allow, &changed);
    }
    if (fini_sec) {
        const bool allow = should_allow_insert_for_section(ctx, sh_table, fini_sec, DT_FINI);
        update_or_insert_dynamic_entry(dynamic_sec, DT_FINI, fini_sec->addr,
                                       "DT_FINI", allow, &changed);
    }
    if (init_array) {
        const bool allow_init = should_allow_insert_for_section(ctx, sh_table, init_array, DT_INIT_ARRAY_TAG);
        const bool allow_init_sz = should_allow_insert_for_section(ctx, sh_table, init_array, DT_INIT_ARRAYSZ_TAG);
        update_or_insert_dynamic_entry(dynamic_sec, DT_INIT_ARRAY_TAG, init_array->addr,
                                       "DT_INIT_ARRAY", allow_init, &changed);
        update_or_insert_dynamic_entry(dynamic_sec, DT_INIT_ARRAYSZ_TAG, init_array->size,
                                       "DT_INIT_ARRAYSZ", allow_init_sz, &changed);
    }
    if (fini_array) {
        const bool allow_fini = should_allow_insert_for_section(ctx, sh_table, fini_array, DT_FINI_ARRAY_TAG);
        const bool allow_fini_sz = should_allow_insert_for_section(ctx, sh_table, fini_array, DT_FINI_ARRAYSZ_TAG);
        update_or_insert_dynamic_entry(dynamic_sec, DT_FINI_ARRAY_TAG, fini_array->addr,
                                       "DT_FINI_ARRAY", allow_fini, &changed);
        update_or_insert_dynamic_entry(dynamic_sec, DT_FINI_ARRAYSZ_TAG, fini_array->size,
                                       "DT_FINI_ARRAYSZ", allow_fini_sz, &changed);
    }
    if (preinit_array) {
        const bool allow_preinit = should_allow_insert_for_section(ctx, sh_table, preinit_array, DT_PREINIT_ARRAY_TAG);
        const bool allow_preinit_sz = should_allow_insert_for_section(ctx, sh_table, preinit_array, DT_PREINIT_ARRAYSZ_TAG);
        update_or_insert_dynamic_entry(dynamic_sec, DT_PREINIT_ARRAY_TAG, preinit_array->addr,
                                       "DT_PREINIT_ARRAY", allow_preinit, &changed);
        update_or_insert_dynamic_entry(dynamic_sec, DT_PREINIT_ARRAYSZ_TAG, preinit_array->size,
                                       "DT_PREINIT_ARRAYSZ", allow_preinit_sz, &changed);
    }

    // Step 9: 回填版本节相关指针（不强行重算 NUM）。
    if (versym) {
        const bool allow = should_allow_insert_for_section(ctx, sh_table, versym, DT_VERSYM);
        update_or_insert_dynamic_entry(dynamic_sec, DT_VERSYM, versym->addr,
                                       "DT_VERSYM", allow, &changed);
    }
    if (verneed) {
        const bool allow = should_allow_insert_for_section(ctx, sh_table, verneed, DT_VERNEED);
        update_or_insert_dynamic_entry(dynamic_sec, DT_VERNEED, verneed->addr,
                                       "DT_VERNEED", allow, &changed);
    }
    if (verdef) {
        const bool allow = should_allow_insert_for_section(ctx, sh_table, verdef, DT_VERDEF);
        update_or_insert_dynamic_entry(dynamic_sec, DT_VERDEF, verdef->addr,
                                       "DT_VERDEF", allow, &changed);
    }

    // Step 10: 回填 RELR 指针/大小（仅当节存在）。
    if (relr) {
        const bool allow_relr = should_allow_insert_for_section(ctx, sh_table, relr, DT_RELR_TAG);
        const bool allow_relrsz = should_allow_insert_for_section(ctx, sh_table, relr, DT_RELRSZ_TAG);
        const bool allow_relrent = should_allow_insert_for_section(ctx, sh_table, relr, DT_RELRENT_TAG);
        update_or_insert_dynamic_entry(dynamic_sec, DT_RELR_TAG, relr->addr,
                                       "DT_RELR", allow_relr, &changed);
        update_or_insert_dynamic_entry(dynamic_sec, DT_RELRSZ_TAG, relr->size,
                                       "DT_RELRSZ", allow_relrsz, &changed);
        const Elf64_Xword ent = relr->entsize != 0 ? relr->entsize : 0;
        if (ent != 0) {
            update_or_insert_dynamic_entry(dynamic_sec, DT_RELRENT_TAG, ent,
                                           "DT_RELRENT", allow_relrent, &changed);
        }
    }

    // Step 11: 同步动态表 payload/size。
    if (changed) {
        dynamic_sec->syncHeader();
        LOGD("动态表回填完成：entries=%zu", dynamic_sec->entries.size());
    }
    return true;
}

bool is_phdr_range_mapped(const std::vector<zProgramTableElement>& phs,
                          uint64_t pht_size_bytes,
                          Elf64_Off phoff) {
    // Step 1: PHT 为空时直接视为已映射。
    if (pht_size_bytes == 0) {
        return true;
    }
    // Step 2: 计算 PHT 范围用于比对。
    const uint64_t ph_begin = (uint64_t)phoff;
    const uint64_t ph_end = ph_begin + pht_size_bytes;
    // Step 3: 检查是否被某个 PT_LOAD 文件区间完全覆盖。
    for (const auto& load : phs) {
        if (load.type != PT_LOAD || load.filesz == 0) {
            continue;
        }
        const uint64_t seg_begin = load.offset;
        const uint64_t seg_end = load.offset + load.filesz;
        if (ph_begin >= seg_begin && ph_end <= seg_end) {
            return true;
        }
    }
    // Step 4: 未被任何 LOAD 覆盖，返回失败。
    return false;
}

bool overlap_is_old_phdr(uint64_t begin, uint64_t size, uint64_t old_phoff, uint64_t old_pht_size) {
    // Step 1: 旧 PHT 大小为 0 时无重叠概念。
    if (old_pht_size == 0) {
        return false;
    }
    // Step 2: 计算是否与旧 PHT 范围重叠，用于冲突容忍判断。
    return ranges_overlap_u64(begin, size, old_phoff, old_pht_size);
}

bool is_phdr_range_safe(const std::vector<std::unique_ptr<zSectionTableElement>>& sections,
                        const std::vector<BlobRange>& blobs,
                        uint64_t old_phoff,
                        uint64_t old_pht_size_bytes,
                        uint64_t pht_size_bytes,
                        Elf64_Off phoff) {
    // Step 1: PHT 为空时认为安全，无需冲突检查。
    if (pht_size_bytes == 0) {
        return true;
    }
    // Step 2: 计算 PHT 区间并检查溢出，避免无效范围。
    const uint64_t ph_begin = (uint64_t)phoff;
    if (ph_begin > std::numeric_limits<uint64_t>::max() - pht_size_bytes) {
        return false;
    }
    // Step 3: 检查与现有 section 的重叠（允许与旧 PHT 重叠）。
    for (const auto& section : sections) {
        if (!section || section->type == SHT_NULL || section->type == SHT_NOBITS || section->size == 0) {
            continue;
        }
        const uint64_t sec_begin = section->offset;
        const uint64_t sec_size = section->size;
        if (ranges_overlap_u64(ph_begin, pht_size_bytes, sec_begin, sec_size) &&
            !overlap_is_old_phdr(sec_begin, sec_size, old_phoff, old_pht_size_bytes)) {
            return false;
        }
    }
    // Step 4: 检查与待注入 blob 的重叠（允许与旧 PHT 重叠）。
    for (const auto& blob : blobs) {
        if (blob.size == 0) {
            continue;
        }
        if (ranges_overlap_u64(ph_begin, pht_size_bytes, blob.offset, blob.size) &&
            !overlap_is_old_phdr(blob.offset, blob.size, old_phoff, old_pht_size_bytes)) {
            return false;
        }
    }
    // Step 5: 所有冲突检查通过，返回安全。
    return true;
}

bool try_layout_sections_minimal(zElfSectionHeaderTable& sh_table,
                                 std::vector<zProgramTableElement>& phs,
                                 ReconstructionContext* ctx) {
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

    // Step 3: 清理旧 data block 绑定。
    for (auto& sec_ptr : sh_table.elements) {
        if (sec_ptr) {
            sec_ptr->data_block.reset();
        }
    }

    // Step 4: 构建固定 data block（按 offset+size 聚合，保留 alias）。
    std::unordered_map<BlockKey, std::shared_ptr<zDataBlock>, BlockKeyHash, BlockKeyEq> blocks;
    std::vector<std::shared_ptr<zDataBlock>> all_blocks;
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        auto* sec = sh_table.get(idx);
        if (!is_file_backed_section(sec)) {
            continue;
        }
        const BlockKey key{sec->offset, sec->size};
        std::shared_ptr<zDataBlock> block;
        auto it = blocks.find(key);
        if (it == blocks.end()) {
            block = std::make_shared<zDataBlock>();
            block->fixed = true;
            block->offset = sec->offset;
            block->size = sec->size;
            blocks.emplace(key, block);
            all_blocks.push_back(block);
        } else {
            block = it->second;
        }
        block->addralign = std::max<Elf64_Xword>(block->addralign, sec->addralign);
        sec->bindDataBlock(block, idx);
        if (!sec->payload.empty() && !block->has_payload) {
            block->payload = sec->payload;
            block->has_payload = true;
        }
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

void snapshot_section_sizes(const zElfSectionHeaderTable& sh_table,
                            std::vector<Elf64_Xword>* out_sizes,
                            std::vector<Elf64_Xword>* out_block_sizes) {
    // Step 1: 校验输出指针并初始化容量。
    if (!out_sizes || !out_block_sizes) {
        return;
    }
    out_sizes->assign(sh_table.elements.size(), 0);
    out_block_sizes->assign(sh_table.elements.size(), 0);
    // Step 2: 记录 section 与 data block 的 size。
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        const auto* sec = sh_table.elements[idx].get();
        if (!sec) {
            continue;
        }
        (*out_sizes)[idx] = sec->size;
        if (sec->data_block) {
            (*out_block_sizes)[idx] = sec->data_block->size;
        }
    }
}

void snapshot_section_layout(const zElfSectionHeaderTable& sh_table,
                             std::vector<Elf64_Off>* out_offsets,
                             std::vector<Elf64_Addr>* out_addrs,
                             std::vector<Elf64_Off>* out_block_offsets) {
    // Step 1: 校验输出指针并初始化容量。
    if (!out_offsets || !out_addrs || !out_block_offsets) {
        return;
    }
    out_offsets->assign(sh_table.elements.size(), 0);
    out_addrs->assign(sh_table.elements.size(), 0);
    out_block_offsets->assign(sh_table.elements.size(), 0);

    // Step 2: 记录 section offset/addr 与 data block offset。
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        const auto* sec = sh_table.elements[idx].get();
        if (!sec) {
            continue;
        }
        (*out_offsets)[idx] = sec->offset;
        (*out_addrs)[idx] = sec->addr;
        if (sec->data_block) {
            (*out_block_offsets)[idx] = sec->data_block->offset;
        } else {
            (*out_block_offsets)[idx] = sec->offset;
        }
    }
}

bool section_sizes_changed(const std::vector<Elf64_Xword>& a,
                           const std::vector<Elf64_Xword>& b,
                           const std::vector<Elf64_Xword>& ba,
                           const std::vector<Elf64_Xword>& bb,
                           size_t* out_idx) {
    // Step 1: 尺寸不一致直接视为变化。
    if (a.size() != b.size() || ba.size() != bb.size()) {
        if (out_idx) {
            *out_idx = std::numeric_limits<size_t>::max();
        }
        return true;
    }
    // Step 2: 逐项比较 section 与 data block size。
    for (size_t idx = 0; idx < a.size(); ++idx) {
        if (a[idx] != b[idx] || ba[idx] != bb[idx]) {
            if (out_idx) {
                *out_idx = idx;
            }
            return true;
        }
    }
    return false;
}

bool section_layout_changed(const std::vector<Elf64_Off>& a_off,
                            const std::vector<Elf64_Off>& b_off,
                            const std::vector<Elf64_Addr>& a_addr,
                            const std::vector<Elf64_Addr>& b_addr,
                            const std::vector<Elf64_Off>& ba,
                            const std::vector<Elf64_Off>& bb,
                            size_t* out_idx) {
    // Step 1: 尺寸不一致直接视为变化。
    if (a_off.size() != b_off.size() ||
        a_addr.size() != b_addr.size() ||
        ba.size() != bb.size()) {
        if (out_idx) {
            *out_idx = std::numeric_limits<size_t>::max();
        }
        return true;
    }
    // Step 2: 逐项比较 offset/addr 与 block offset。
    for (size_t idx = 0; idx < a_off.size(); ++idx) {
        if (a_off[idx] != b_off[idx] ||
            a_addr[idx] != b_addr[idx] ||
            ba[idx] != bb[idx]) {
            if (out_idx) {
                *out_idx = idx;
            }
            return true;
        }
    }
    return false;
}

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
    LOGD("基础重定位修复完成：changed_section=%zu", changed_idx);
    return true;
}

bool rebuild_phdr_section_mapping_after_layout(ReconstructionContext* ctx,
                                               const zElfSectionHeaderTable& sh_table,
                                               const std::vector<zProgramTableElement>& phs) {
    // Step 1: 校验上下文并重置映射数组。
    if (!ctx) {
        return false;
    }
    ctx->phdr_sections.assign(phs.size(), {});
    ctx->phdr_has_header.assign(phs.size(), false);

    // Step 2: 计算 header_end，用于后续 header 覆盖判断。
    uint64_t header_end = ctx->ehdr_size;
    if (ctx->pht_size_bytes > 0 && ctx->old_phoff > 0) {
        if (ctx->old_phoff <= std::numeric_limits<uint64_t>::max() - ctx->pht_size_bytes) {
            header_end = std::max<uint64_t>(header_end, ctx->old_phoff + ctx->pht_size_bytes);
        }
    }

    // Step 3: 建立 section -> phdr 绑定。
    // 对 PT_LOAD 使用 overlap 检测（layout 阶段已扩展其 filesz/memsz），
    // 对非 LOAD 段复用原始绑定关系（section 索引不变，仅 offset/addr 变化）。
    for (size_t pidx = 0; pidx < phs.size(); ++pidx) {
        const auto& ph = phs[pidx];
        if (ph.type == PT_NULL) {
            continue;
        }

        if (ph.type == PT_LOAD) {
            // PT_LOAD: layout 阶段已正确扩展范围，用 overlap 检测绑定。
            for (size_t sidx = 0; sidx < sh_table.elements.size(); ++sidx) {
                const auto* sec = sh_table.elements[sidx].get();
                if (!sec || sec->size == 0 || sec->type == SHT_NULL) {
                    continue;
                }
                if (sec->type == SHT_NOBITS) {
                    if (ph.memsz == 0 || sec->addr == 0) {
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
        } else {
            // 非 LOAD 段（PT_GNU_RELRO/PT_INTERP/PT_NOTE/PT_TLS 等）：
            // 其 offset/filesz 在 layout 阶段未被更新，与新 section offset
            // 做 overlap 会失配。复用 step1 保存的原始绑定（section 索引稳定）。
            if (pidx < ctx->original_phdr_sections.size()) {
                for (size_t sidx : ctx->original_phdr_sections[pidx]) {
                    if (sidx >= sh_table.elements.size()) {
                        continue;
                    }
                    const auto* sec = sh_table.elements[sidx].get();
                    if (!sec || sec->size == 0 || sec->type == SHT_NULL) {
                        continue;
                    }
                    ctx->phdr_sections[pidx].push_back(sidx);
                }
            }
        }
    }

    // Step 4: 标记覆盖 header 的 phdr（用于后续 set_phdrs）。
    if (header_end > 0) {
        for (size_t pidx = 0; pidx < phs.size(); ++pidx) {
            const auto& ph = phs[pidx];
            if (ph.type == PT_NULL || ph.type == PT_PHDR) {
                continue;
            }
            if (ph.type == PT_LOAD) {
                // PT_LOAD 使用当前范围检测 header 覆盖。
                if (ph.filesz == 0) {
                    continue;
                }
                if (ranges_overlap_u64(0, header_end,
                                       (uint64_t)ph.offset, (uint64_t)ph.filesz)) {
                    ctx->phdr_has_header[pidx] = true;
                }
            } else {
                // 非 LOAD 段复用原始 header 覆盖标记。
                if (pidx < ctx->original_phdr_has_header.size()) {
                    ctx->phdr_has_header[pidx] = ctx->original_phdr_has_header[pidx];
                }
            }
        }
    }
    return true;
}

bool set_phdrs_after_layout(const ReconstructionContext* ctx,
                            zElfSectionHeaderTable& sh_table,
                            std::vector<zProgramTableElement>& phs) {
    // Step 1: 校验输入与映射关系。
    if (!ctx) {
        return false;
    }
    if (ctx->phdr_sections.size() != phs.size()) {
        return false;
    }

    // Step 2: 查找 .dynamic 节（用于 PT_DYNAMIC 精确回填）。
    const zSectionTableElement* dynamic_sec = nullptr;
    const int dyn_idx = sh_table.findByName(".dynamic");
    if (dyn_idx >= 0) {
        dynamic_sec = sh_table.get((size_t)dyn_idx);
    } else {
        for (const auto& sec : sh_table.elements) {
            if (sec && sec->type == SHT_DYNAMIC) {
                dynamic_sec = sec.get();
                break;
            }
        }
    }

    // Step 3: 计算 header + PHT 覆盖范围（用于需要包含 header 的段）。
    uint64_t header_end = ctx->ehdr_size;
    if (ctx->pht_size_bytes > 0 && ctx->old_phoff > 0) {
        if (ctx->old_phoff <= std::numeric_limits<uint64_t>::max() - ctx->pht_size_bytes) {
            header_end = std::max<uint64_t>(header_end, ctx->old_phoff + ctx->pht_size_bytes);
        }
    }

    // Step 4: 对每个 PHDR 以 first/last section 方式回填 offset/vaddr/filesz/memsz。
    for (size_t pidx = 0; pidx < phs.size(); ++pidx) {
        auto& ph = phs[pidx];
        if (ph.type == PT_NULL || ph.type == PT_PHDR || ph.type == PT_GNU_STACK) {
            continue;
        }
        if (ph.type == PT_DYNAMIC && dynamic_sec && dynamic_sec->size > 0) {
            // Step 4.1: PT_DYNAMIC 直接对齐到 .dynamic。
            ph.offset = dynamic_sec->offset;
            ph.vaddr = dynamic_sec->addr;
            ph.paddr = ph.vaddr;
            ph.filesz = dynamic_sec->size;
            ph.memsz = ph.filesz;
            if (ph.align == 0) {
                ph.align = std::max<Elf64_Xword>(1, dynamic_sec->addralign);
            }
            continue;
        }
        if (ctx->phdr_sections[pidx].empty() &&
            !(header_end > 0 && pidx < ctx->phdr_has_header.size() && ctx->phdr_has_header[pidx])) {
            // Step 4.2: 无绑定 section 时保持原 PHDR 不变（兼容无 SHT 场景）。
            continue;
        }

        bool has_file = false;
        bool has_mem = false;
        uint64_t file_min = std::numeric_limits<uint64_t>::max();
        uint64_t file_max = 0;
        uint64_t mem_min = std::numeric_limits<uint64_t>::max();
        uint64_t mem_max = 0;
        bool base_known = false;
        int64_t base = 0;
        if (ph.vaddr != 0 || ph.offset != 0) {
            base = (int64_t)ph.vaddr - (int64_t)ph.offset;
            base_known = true;
        }

        for (size_t sidx : ctx->phdr_sections[pidx]) {
            auto* sec = sh_table.get(sidx);
            if (!sec || sec->size == 0) {
                continue;
            }
            if (sec->type != SHT_NOBITS) {
                const uint64_t begin = sec->offset;
                const uint64_t end = begin + sec->size;
                file_min = std::min(file_min, begin);
                file_max = std::max(file_max, end);
                has_file = true;
                if (!base_known && sec->addr != 0) {
                    base = (int64_t)sec->addr - (int64_t)sec->offset;
                    base_known = true;
                }
            }
            if (sec->addr != 0) {
                const uint64_t begin = (uint64_t)sec->addr;
                const uint64_t end = begin + sec->size;
                mem_min = std::min(mem_min, begin);
                mem_max = std::max(mem_max, end);
                has_mem = true;
            }
        }

        if (header_end > 0 && pidx < ctx->phdr_has_header.size() && ctx->phdr_has_header[pidx]) {
            file_min = std::min<uint64_t>(file_min, 0);
            file_max = std::max<uint64_t>(file_max, header_end);
            has_file = true;
            if (ph.type == PT_LOAD && base_known) {
                const uint64_t hdr_vaddr = (uint64_t)(base + 0);
                mem_min = std::min<uint64_t>(mem_min, hdr_vaddr);
                mem_max = std::max<uint64_t>(mem_max, hdr_vaddr + header_end);
                has_mem = true;
            }
        }

        if (has_file) {
            ph.offset = (Elf64_Off)file_min;
            ph.filesz = (Elf64_Xword)(file_max - file_min);
        } else {
            ph.filesz = 0;
        }
        if (has_mem) {
            ph.vaddr = (Elf64_Addr)mem_min;
            ph.paddr = ph.vaddr;
            ph.memsz = (Elf64_Xword)(mem_max - mem_min);
        } else {
            ph.memsz = 0;
        }
        if (ph.type == PT_LOAD && ph.memsz < ph.filesz) {
            ph.memsz = ph.filesz;
        }
        if (ph.type == PT_LOAD && ph.align == 0) {
            ph.align = ctx->page_size;
        }
    }
    return true;
}

bool load_section_payload(const zSectionTableElement& section,
                          const std::vector<uint8_t>& file_image,
                          std::vector<uint8_t>* out) {
    // Step 1: 校验输出指针，避免空指针写入。
    if (!out) {
        return false;
    }
    // Step 2: 委托 read_section_bytes 读取内容（优先 payload，回退 file_image）。
    if (!read_section_bytes(&section, file_image, out)) {
        LOGE("Reconstruction failed: section payload out of range name=%s offset=0x%llx size=0x%llx",
             section.resolved_name.c_str(),
             (unsigned long long)section.dataOffset(),
             (unsigned long long)section.dataSize());
        return false;
    }
    // Step 3: 读取成功返回 true。
    return true;
}


bool rebuild_dynamic_hash_tables(zElfSectionHeaderTable& sh_table,
                                 zElfProgramHeaderTable& ph_table,
                                 const std::vector<uint8_t>& file_image,
                                 Elf64_Off file_align) {
    // Step 1: 定位 dynsym/dynstr，确保符号与字符串表可用（用于 hash 计算）。
    const int dynsym_idx = sh_table.findByName(".dynsym");
    if (dynsym_idx < 0) {
        return true;
    }
    const auto* dynsym = dynamic_cast<const zSymbolSection*>(sh_table.get((size_t)dynsym_idx));
    if (!dynsym || dynsym->symbols.empty()) {
        return true;
    }
    if (dynsym->link >= sh_table.elements.size()) {
        return false;
    }
    const auto* dynstr = dynamic_cast<const zStrTabSection*>(sh_table.get((size_t)dynsym->link));
    if (!dynstr) {
        return false;
    }

    // Step 2: 查找 .hash / .gnu.hash 节点，决定是否原地覆盖或重定位。
    const int hash_idx = sh_table.findByName(".hash");
    const int gnu_idx = sh_table.findByName(".gnu.hash");
    auto* hash_sec = hash_idx >= 0 ? sh_table.get((size_t)hash_idx) : nullptr;
    auto* gnu_sec = gnu_idx >= 0 ? sh_table.get((size_t)gnu_idx) : nullptr;
    const bool has_sysv = (hash_sec != nullptr);
    const bool has_gnu = (gnu_sec != nullptr);
    if (!has_sysv && !has_gnu) {
        LOGD("未发现 .hash/.gnu.hash，跳过重建");
        return true;
    }

    // Step 3: 从现有 section 解析 SysV/GNU 参数，确保“重建但保持字节不变”。
    const uint32_t nchain = (uint32_t)dynsym->symbols.size();
    uint32_t nbucket = nchain > 0 ? nchain : 1;
    bool sysv_head_insert = false;
    bool sysv_mode_known = false;
    std::vector<uint32_t> old_sysv_buckets;
    std::vector<uint32_t> old_sysv_chains;

    uint32_t symoffset = 1;
    uint32_t nbuckets_gnu = std::max<uint32_t>(1, nchain / 4);
    uint32_t bloom_size = 1;
    uint32_t bloom_shift = 6;

    bool sysv_params_from_file = false;
    if (has_sysv) {
        // Step 3.1: 解析 .hash 头部参数（nbucket/nchain），用于还原链表布局。
        std::vector<uint8_t> hash_bytes;
        if (read_section_bytes(hash_sec, file_image, &hash_bytes) && hash_bytes.size() >= 8) {
            const uint32_t old_nbucket = read_u32_le(hash_bytes.data());
            const uint32_t old_nchain = read_u32_le(hash_bytes.data() + 4);
            const uint64_t expect = 8ULL +
                                    4ULL * (uint64_t)old_nbucket +
                                    4ULL * (uint64_t)old_nchain;
            if (old_nbucket > 0 && old_nchain == nchain && expect == hash_bytes.size()) {
                nbucket = old_nbucket;
                sysv_params_from_file = true;
                old_sysv_buckets.resize(old_nbucket);
                old_sysv_chains.resize(old_nchain);
                if (old_nbucket > 0) {
                    std::memcpy(old_sysv_buckets.data(),
                                hash_bytes.data() + 8,
                                old_nbucket * sizeof(uint32_t));
                }
                if (old_nchain > 0) {
                    std::memcpy(old_sysv_chains.data(),
                                hash_bytes.data() + 8 + old_nbucket * sizeof(uint32_t),
                                old_nchain * sizeof(uint32_t));
                }
            }
        }
    }

    bool gnu_params_from_file = false;
    if (has_gnu) {
        // Step 3.2: 解析 .gnu.hash 头部参数（nbuckets/symoffset/bloom_size/bloom_shift）。
        std::vector<uint8_t> gnu_bytes;
        if (read_section_bytes(gnu_sec, file_image, &gnu_bytes) && gnu_bytes.size() >= 16) {
            const uint32_t old_nbuckets = read_u32_le(gnu_bytes.data());
            const uint32_t old_symoffset = read_u32_le(gnu_bytes.data() + 4);
            const uint32_t old_bloom_size = read_u32_le(gnu_bytes.data() + 8);
            const uint32_t old_bloom_shift = read_u32_le(gnu_bytes.data() + 12);
            if (old_nbuckets > 0 && old_bloom_size > 0 && old_symoffset <= nchain) {
                const uint64_t expect = 16ULL +
                                        8ULL * (uint64_t)old_bloom_size +
                                        4ULL * (uint64_t)old_nbuckets +
                                        4ULL * (uint64_t)(nchain - old_symoffset);
                if (expect == gnu_bytes.size()) {
                    nbuckets_gnu = old_nbuckets;
                    symoffset = old_symoffset;
                    bloom_size = old_bloom_size;
                    bloom_shift = old_bloom_shift;
                    gnu_params_from_file = true;
                }
            }
        }
    }

    if (has_sysv) {
        if (sysv_params_from_file) {
            LOGD("读取原始 .hash 参数：nbucket=%u nchain=%u", nbucket, nchain);
        } else {
            LOGD("未找到可用的 .hash 参数，使用默认：nbucket=%u nchain=%u", nbucket, nchain);
        }
    } else {
        LOGD("未发现 .hash，跳过 SysV hash 重建");
    }
    if (has_gnu) {
        if (gnu_params_from_file) {
            LOGD("读取原始 .gnu.hash 参数：nbuckets=%u symoffset=%u bloom_size=%u bloom_shift=%u",
                 nbuckets_gnu, symoffset, bloom_size, bloom_shift);
        } else {
            LOGD("未找到可用的 .gnu.hash 参数，使用默认：nbuckets=%u symoffset=%u bloom_size=%u bloom_shift=%u",
                 nbuckets_gnu, symoffset, bloom_size, bloom_shift);
        }
    } else {
        LOGD("未发现 .gnu.hash，跳过 GNU hash 重建");
    }

    std::vector<uint8_t> hash_payload;
    if (has_sysv) {
        // Step 4: 识别 SysV hash 的链表插入策略（头插/尾插），用于复现原始字节序列。
        if (!old_sysv_buckets.empty() && old_sysv_chains.size() == nchain) {
            std::vector<uint32_t> cand_buckets;
            std::vector<uint32_t> cand_chains;
            build_sysv_hash_tables(*dynsym, *dynstr, nbucket, false, &cand_buckets, &cand_chains);
            if (cand_buckets == old_sysv_buckets && cand_chains == old_sysv_chains) {
                sysv_mode_known = true;
                sysv_head_insert = false;
            } else {
                build_sysv_hash_tables(*dynsym, *dynstr, nbucket, true, &cand_buckets, &cand_chains);
                if (cand_buckets == old_sysv_buckets && cand_chains == old_sysv_chains) {
                    sysv_mode_known = true;
                    sysv_head_insert = true;
                }
            }
        }
        if (sysv_mode_known) {
            LOGD("SysV hash 链表模式：%s", sysv_head_insert ? "头插" : "尾插");
        } else {
            LOGD("SysV hash 链表模式未知，默认使用尾插");
        }

        // Step 5: 重建 SysV hash buckets/chains，并组装 .hash payload。
        std::vector<uint32_t> buckets;
        std::vector<uint32_t> chains;
        build_sysv_hash_tables(*dynsym, *dynstr, nbucket,
                               sysv_mode_known ? sysv_head_insert : false,
                               &buckets, &chains);

        hash_payload.resize(sizeof(uint32_t) * (2 + nbucket + nchain));
        uint32_t* hash_words = reinterpret_cast<uint32_t*>(hash_payload.data());
        hash_words[0] = nbucket;
        hash_words[1] = nchain;
        std::memcpy(hash_words + 2, buckets.data(), nbucket * sizeof(uint32_t));
        std::memcpy(hash_words + 2 + nbucket, chains.data(), nchain * sizeof(uint32_t));
    }

    std::vector<uint8_t> gnu_payload;
    if (has_gnu) {
        // Step 6: 重建 GNU hash bloom/buckets/chain，并组装 .gnu.hash payload。
        std::vector<uint64_t> bloom(bloom_size, 0);
        std::vector<uint32_t> gnu_buckets(nbuckets_gnu, 0);
        std::vector<uint32_t> gnu_chain;
        if (nchain > symoffset) {
            gnu_chain.resize(nchain - symoffset, 0);
        }
        std::vector<uint32_t> last_in_bucket(nbuckets_gnu, 0);

        for (uint32_t idx = symoffset; idx < nchain; ++idx) {
            const auto& sym = dynsym->symbols[idx];
            const char* name = dynstr->getStringAt(sym.st_name);
            if (!name) {
                continue;
            }
            const uint32_t h = gnu_hash_name(name);
            const uint32_t b = h % nbuckets_gnu;
            if (gnu_buckets[b] == 0) {
                gnu_buckets[b] = idx;
            }
            last_in_bucket[b] = idx;
            const uint32_t word = (h / 64) % bloom_size;
            const uint32_t bit1 = h % 64;
            const uint32_t bit2 = (h >> bloom_shift) % 64;
            bloom[word] |= (1ULL << bit1) | (1ULL << bit2);
        }

        for (uint32_t idx = symoffset; idx < nchain; ++idx) {
            const auto& sym = dynsym->symbols[idx];
            const char* name = dynstr->getStringAt(sym.st_name);
            if (!name) {
                continue;
            }
            const uint32_t h = gnu_hash_name(name);
            const uint32_t b = h % nbuckets_gnu;
            const uint32_t chain_idx = idx - symoffset;
            uint32_t val = h & ~1U;
            if (idx == last_in_bucket[b]) {
                val |= 1U;
            }
            if (chain_idx < gnu_chain.size()) {
                gnu_chain[chain_idx] = val;
            }
        }

        gnu_payload.resize(sizeof(uint32_t) * 4 +
                           sizeof(uint64_t) * bloom_size +
                           sizeof(uint32_t) * nbuckets_gnu +
                           sizeof(uint32_t) * gnu_chain.size());
        uint8_t* out = gnu_payload.data();
        write_u32_le(&out, nbuckets_gnu);
        write_u32_le(&out, symoffset);
        write_u32_le(&out, bloom_size);
        write_u32_le(&out, bloom_shift);
        std::memcpy(out, bloom.data(), bloom_size * sizeof(uint64_t));
        out += bloom_size * sizeof(uint64_t);
        std::memcpy(out, gnu_buckets.data(), nbuckets_gnu * sizeof(uint32_t));
        out += nbuckets_gnu * sizeof(uint32_t);
        if (!gnu_chain.empty()) {
            std::memcpy(out, gnu_chain.data(), gnu_chain.size() * sizeof(uint32_t));
        }
    }

    // Step 7: 放置 .hash/.gnu.hash（优先原地，否则放到只读 LOAD 段末尾）。
    Elf64_Off ro_cursor = 0;
    if (has_sysv) {
        if (hash_payload.size() <= hash_sec->size) {
            hash_sec->payload = hash_payload;
            hash_sec->syncHeader();
            LOGD("SysV .hash 原地重建完成：size=0x%llx",
                 (unsigned long long)hash_sec->size);
        } else {
            if (!place_section_at_ro_end(ph_table.elements,
                                         hash_sec,
                                         hash_payload,
                                         SHT_HASH,
                                         sizeof(uint32_t),
                                         (Elf64_Word)dynsym_idx,
                                         file_align,
                                         &ro_cursor)) {
                return false;
            }
            LOGD("SysV .hash 已重定位：off=0x%llx size=0x%llx",
                 (unsigned long long)hash_sec->offset,
                 (unsigned long long)hash_sec->size);
        }
    }

    if (has_gnu) {
        if (gnu_payload.size() <= gnu_sec->size) {
            gnu_sec->payload = gnu_payload;
            gnu_sec->syncHeader();
            LOGD("GNU .gnu.hash 原地重建完成：size=0x%llx",
                 (unsigned long long)gnu_sec->size);
        } else {
            if (!place_section_at_ro_end(ph_table.elements,
                                         gnu_sec,
                                         gnu_payload,
                                         SHT_GNU_HASH,
                                         0,
                                         (Elf64_Word)dynsym_idx,
                                         file_align,
                                         &ro_cursor)) {
                return false;
            }
            LOGD("GNU .gnu.hash 已重定位：off=0x%llx size=0x%llx",
                 (unsigned long long)gnu_sec->offset,
                 (unsigned long long)gnu_sec->size);
        }
    }

    // Step 8: 仅完成 hash payload/尺寸/offset 的重建，动态表指针延后更新。
    return true;
}

} // namespace

bool zElf::reconstructionStep1ValidateAndPrepare(ReconstructionContext* ctx) {
    // Step 1: 校验上下文指针，避免空指针访问。
    if (!ctx) {
        LOGE("Reconstruction failed: null context at Step 1");
        return false;
    }

    // Step 2: 动态标签校验，确保 Android REL 与 RELSZ 配对存在。
    std::unordered_map<int64_t, uint64_t> dynamic_tags;
    std::string tag_error;
    if (!collect_dynamic_tags(*this, &dynamic_tags, &tag_error)) {
        LOGE("Reconstruction failed: cannot collect dynamic tags: %s", tag_error.c_str());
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

bool zElf::reconstructionStep2LayoutPht(ReconstructionContext* ctx) {
    // Step 1: 校验上下文指针与关键输入。
    if (!ctx) {
        LOGE("Reconstruction failed: null context at Step 2");
        return false;
    }

    // Step 2: 若无 PHT，保持 e_phoff=0 并直接返回。
    if (ctx->pht_size_bytes == 0 || header_model_.raw.e_phnum == 0) {
        header_model_.raw.e_phoff = 0;
        LOGD("未包含 PHT，跳过布局");
        return true;
    }

    // Step 3: 保持原始 e_phoff（不迁移 PHT）。
    header_model_.raw.e_phoff = ctx->old_phoff;
    LOGD("保持 PHT 位置：phoff=0x%llx pht_size=0x%llx",
         (unsigned long long)header_model_.raw.e_phoff,
         (unsigned long long)ctx->pht_size_bytes);

    // Step 4: 仅做映射/冲突检查日志（不迁移）。
    if (!is_phdr_range_mapped(ph_table_model_.elements, ctx->pht_size_bytes, header_model_.raw.e_phoff)) {
        LOGW("PHT 未被 PT_LOAD 覆盖：phoff=0x%llx size=0x%llx",
             (unsigned long long)header_model_.raw.e_phoff,
             (unsigned long long)ctx->pht_size_bytes);
    }
    if (!is_phdr_range_safe(sh_table_model_.elements, ctx->blob_ranges,
                            ctx->old_phoff, ctx->old_pht_size_bytes,
                            ctx->pht_size_bytes, header_model_.raw.e_phoff)) {
        LOGW("PHT 与现有数据范围冲突：phoff=0x%llx size=0x%llx",
             (unsigned long long)header_model_.raw.e_phoff,
             (unsigned long long)ctx->pht_size_bytes);
    }
    return true;
}

bool zElf::reconstructionStep3LayoutData(ReconstructionContext* ctx) {
    // Step 1: 校验上下文指针。
    if (!ctx) {
        LOGE("Reconstruction failed: null context at Step 3");
        return false;
    }

    // Step 2: 初始化文件“游标”，起点为 PHT 末尾（用于后续布局起点）。
    ctx->next_file_off = header_model_.raw.e_phoff +
                         (Elf64_Off)header_model_.raw.e_phnum * (Elf64_Off)sizeof(Elf64_Phdr);
    ctx->next_file_off = align_up_off(ctx->next_file_off, ctx->file_align);

    // Step 3: 重建 .gnu.hash / .hash 的 payload/尺寸（DT_* 指针延后更新）。
    if (!rebuild_dynamic_hash_tables(sh_table_model_, ph_table_model_, file_image_, ctx->file_align)) {
        LOGE("Reconstruction failed: rebuild hash tables");
        return false;
    }

    // Step 4: 自动化统计/校验 GOT/PLT/RELA 元信息（必要时修正 entsize）。
    if (!rebuild_got_plt_rela_metadata(sh_table_model_, file_image_)) {
        LOGE("Reconstruction failed: rebuild GOT/PLT/RELA metadata");
        return false;
    }

    // Step 5: 记录旧 section 地址快照与可执行节 payload（仅首次采样）。
    if (!ctx->old_sections_ready) {
        ctx->old_sections.clear();
        ctx->exec_sections.clear();
        for (size_t idx = 0; idx < sh_table_model_.elements.size(); ++idx) {
            const auto* section = sh_table_model_.elements[idx].get();
            if (!section || section->size == 0) {
                continue;
            }
            if ((section->flags & SHF_ALLOC) != 0 && section->addr != 0) {
                SectionSnapshot snap;
                snap.index = idx;
                snap.addr = section->addr;
                snap.size = section->size;
                ctx->old_sections.push_back(snap);
            }
            if ((section->flags & SHF_EXECINSTR) != 0 &&
                section->type != SHT_NOBITS &&
                section->addr != 0) {
                ExecSectionSnapshot exec;
                exec.index = idx;
                exec.name = section->resolved_name;
                exec.old_addr = section->addr;
                if (!load_section_payload(*section, file_image_, &exec.payload)) {
                    return false;
                }
                if (!exec.payload.empty()) {
                    ctx->exec_sections.push_back(std::move(exec));
                }
            }
        }
        ctx->old_sections_ready = true;
    }

    // Step 6: 延后地址相关修复（重定位/失败），在布局稳定后统一处理。

    // Step 7: 修正 LOAD 对齐与 memsz/filesz 关系。
    for (auto& ph : ph_table_model_.elements) {
        if (ph.type != PT_LOAD) {
            continue;
        }
        if (ph.align == 0) {
            ph.align = ctx->page_size;
        }
        if (ph.filesz > 0 && ph.memsz < ph.filesz) {
            ph.memsz = ph.filesz;
        }
    }
    return true;
}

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
        return false;
    }
    // Step 6: 在地址稳定后回写完整 dynamic 表（指针/大小类 tag）。
    if (!rebuild_dynamic_table_after_layout(ctx, sh_table_model_)) {
        LOGE("Reconstruction failed: rebuild dynamic table after layout");
        return false;
    }
    // Step 7: 统一回填所有 PHDR（first/last section => offset/vaddr/filesz/memsz）。
    if (!set_phdrs_after_layout(ctx, sh_table_model_, ph_table_model_.elements)) {
        LOGE("Reconstruction failed: set phdrs after layout");
        return false;
    }
    // Step 8: 确保 PHT 被某个 PT_LOAD 覆盖，并同步 PT_PHDR。
    if (!ensure_phdr_in_load(ph_table_model_.elements,
                             header_model_.raw.e_phoff,
                             ctx->pht_size_bytes,
                             ctx->page_size)) {
        LOGE("Reconstruction failed: PHT not mapped by PT_LOAD");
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

bool zElf::reconstructionStep5Finalize(ReconstructionContext* ctx) {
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
        return false;
    }

    // Step 5: 创建新镜像并写回 blob/section/pht/sht/header。
    std::vector<uint8_t> new_image((size_t)new_size, 0);
    std::memcpy(new_image.data(), file_image_.data(), std::min(new_image.size(), file_image_.size()));

    for (const auto& blob : pending_blobs_) {
        if (blob.offset + blob.bytes.size() > new_image.size()) {
            LOGE("Reconstruction failed: blob out of range");
            return false;
        }
        std::memcpy(new_image.data() + blob.offset, blob.bytes.data(), blob.bytes.size());
    }

    std::unordered_map<zDataBlock*, bool> written_blocks;
    std::vector<zDataBlock*> blocks_to_write;
    std::vector<const zSectionTableElement*> sections_no_block;
    for (const auto& section : sh_table_model_.elements) {
        if (section->type == SHT_NOBITS) {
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
        if (block->has_payload) {
            if (block->payload.size() != block->size) {
                LOGE("Reconstruction failed: block payload size mismatch off=0x%llx payload=0x%llx size=0x%llx",
                     (unsigned long long)block->offset,
                     (unsigned long long)block->payload.size(),
                     (unsigned long long)block->size);
                return false;
            }
            bytes = block->payload;
        } else {
            const uint64_t begin = block->offset;
            const uint64_t end = begin + block->size;
            if (end > file_image_.size()) {
                LOGE("Reconstruction failed: block out of range off=0x%llx size=0x%llx",
                     (unsigned long long)block->offset,
                     (unsigned long long)block->size);
                return false;
            }
            bytes.assign(file_image_.begin() + (size_t)begin, file_image_.begin() + (size_t)end);
        }
        if (block->offset + bytes.size() > new_image.size()) {
            LOGE("Reconstruction failed: block out of range off=0x%llx size=0x%llx",
                 (unsigned long long)block->offset,
                 (unsigned long long)bytes.size());
            return false;
        }
        if (!bytes.empty()) {
            std::memcpy(new_image.data() + block->offset, bytes.data(), bytes.size());
        }
    }

    for (const auto* section : sections_no_block) {
        if (!section || section->type == SHT_NOBITS) {
            continue;
        }
        std::vector<uint8_t> bytes;
        if (!read_section_bytes(section, file_image_, &bytes)) {
            LOGE("Reconstruction failed: section out of range name=%s",
                 section->resolved_name.empty() ? "<unnamed>" : section->resolved_name.c_str());
            return false;
        }
        if (section->offset + bytes.size() > new_image.size()) {
            LOGE("Reconstruction failed: section out of range name=%s",
                 section->resolved_name.empty() ? "<unnamed>" : section->resolved_name.c_str());
            return false;
        }
        if (!bytes.empty()) {
            std::memcpy(new_image.data() + section->offset, bytes.data(), bytes.size());
        }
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

bool zElf::reconstructionImpl() {

    if (file_image_.empty()) {
        LOGE("Reconstruction failed: empty file image");
        setLastError("reconstruction failed: empty file image");
        return false;
    }
    LOGI("重构开始：file_size=%zu phnum=%zu shnum=%zu",
         file_image_.size(),
         ph_table_model_.elements.size(),
         sh_table_model_.elements.size());

    // 重构流程总览（1~5 步）：
    // 1) 校验与准备：动态标签校验、Header 基础字段修正、推断页大小/对齐。
    // 2) PHT 布局：保持原始 e_phoff（不迁移）。
    // 3) 数据布局：重建 hash 表、分配注入数据 blob，推进文件游标。
    // 4) Section 映射：ALLOC/NOBITS 映射到 PT_LOAD，更新 filesz/memsz。
    // 5) 输出组装：计算新文件大小并回写 Header/PHT/SHT/Section 数据。

    // Step 1: 校验与准备（动态标签、对齐参数、PHT 旧信息、blob 范围）。
    ReconstructionContext ctx;
    if (!reconstructionStep1ValidateAndPrepare(&ctx)) {
        return false;
    }

    // Step 2: 保持原始 e_phoff（不迁移）。
    if (!reconstructionStep2LayoutPht(&ctx)) {
        return false;
    }

    // Step 3: 地址依赖内容固定点迭代（生成内容 -> 重新布局 -> 若 size 变化则再来一轮）。
    const int kMaxAddressPass = 4;
    std::vector<Elf64_Xword> prev_sizes;
    std::vector<Elf64_Xword> prev_block_sizes;
    std::vector<Elf64_Off> prev_offsets;
    std::vector<Elf64_Addr> prev_addrs;
    std::vector<Elf64_Off> prev_block_offsets;
    snapshot_section_sizes(sh_table_model_, &prev_sizes, &prev_block_sizes);
    snapshot_section_layout(sh_table_model_, &prev_offsets, &prev_addrs, &prev_block_offsets);
    bool size_stable = false;
    for (int pass = 0; pass < kMaxAddressPass; ++pass) {
        LOGD("地址依赖内容迭代：pass=%d/%d", pass + 1, kMaxAddressPass);

        // Pass A: 数据布局与快照收集（hash/blob/section）。
        if (!reconstructionStep3LayoutData(&ctx)) {
            return false;
        }

        // Pass B: Section 映射与段扩展、NOBITS 处理。
        if (!reconstructionStep4LayoutSections(&ctx)) {
            return false;
        }

        std::vector<Elf64_Xword> cur_sizes;
        std::vector<Elf64_Xword> cur_block_sizes;
        std::vector<Elf64_Off> cur_offsets;
        std::vector<Elf64_Addr> cur_addrs;
        std::vector<Elf64_Off> cur_block_offsets;
        snapshot_section_sizes(sh_table_model_, &cur_sizes, &cur_block_sizes);
        snapshot_section_layout(sh_table_model_, &cur_offsets, &cur_addrs, &cur_block_offsets);

        size_t changed_idx = 0;
        size_t layout_idx = 0;
        const bool size_changed = section_sizes_changed(prev_sizes, cur_sizes,
                                                        prev_block_sizes, cur_block_sizes,
                                                        &changed_idx);
        const bool layout_changed = section_layout_changed(prev_offsets, cur_offsets,
                                                           prev_addrs, cur_addrs,
                                                           prev_block_offsets, cur_block_offsets,
                                                           &layout_idx);
        if (!size_changed && !layout_changed) {
            size_stable = true;
            break;
        }
        if (size_changed) {
            LOGD("地址依赖内容尺寸变化：idx=%zu，继续迭代", changed_idx);
        } else {
            LOGD("地址依赖内容布局变化：idx=%zu，继续迭代", layout_idx);
        }
        prev_sizes = std::move(cur_sizes);
        prev_block_sizes = std::move(cur_block_sizes);
        prev_offsets = std::move(cur_offsets);
        prev_addrs = std::move(cur_addrs);
        prev_block_offsets = std::move(cur_block_offsets);
    }
    if (!size_stable) {
        LOGE("地址依赖内容迭代未收敛，终止重构");
        return false;
    }

    // Step 4: 若 ALLOC 地址发生变化，执行基础重定位修复（或 fail fast）。
    if (!apply_basic_relocations_after_layout(*this, &ctx, sh_table_model_, header_model_)) {
        return false;
    }

    // Step 5: 输出组装并写回镜像。
    if (!reconstructionStep5Finalize(&ctx)) {
        return false;
    }

    return true;
}
