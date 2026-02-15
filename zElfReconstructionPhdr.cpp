#include "zElfReconstruction.h"
#include "zElfUtils.h"
#include "zLog.h"

#include <algorithm>
#include <limits>
#include <string>
#include <vector>

namespace {

/**
 * @brief 判断某 section 是否需要参与 PT_LOAD。
 * @param sec section 对象。
 * @return 需要返回 true，否则返回 false。
 */
bool needs_pt_load(const zSectionTableElement* sec) {
    if (!sec) {
        return false;
    }
    if ((sec->flags & SHF_ALLOC) == 0) {
        return false;
    }
    // TLS NOBITS 由 PT_TLS 管理，不占用 PT_LOAD。
    if ((sec->flags & SHF_TLS) != 0 && sec->type == SHT_NOBITS) {
        return false;
    }
    return true;
}

/**
 * @brief 判断动态表是否启用 -z now（BIND_NOW）。
 * @param ctx 重构上下文。
 * @return 启用返回 true，否则返回 false。
 */
bool dynamic_has_bind_now(const ReconstructionContext* ctx) {
    if (!ctx) {
        return false;
    }
    const auto& tags = ctx->original_dynamic_tags;
    auto it = tags.find(DT_BIND_NOW);
    if (it != tags.end() && it->second != 0) {
        return true;
    }
    it = tags.find(DT_FLAGS);
    if (it != tags.end() && (it->second & DF_BIND_NOW) != 0) {
        return true;
    }
    it = tags.find(DT_FLAGS_1);
    if (it != tags.end() && (it->second & DF_1_NOW) != 0) {
        return true;
    }
    return false;
}

/**
 * @brief 判断是否为 .data.rel.ro 变体（近似 LLD 逻辑）。
 * @param name section 名称。
 * @return 是返回 true，否则返回 false。
 */
bool is_relro_data_section(const std::string& name) {
    constexpr size_t kPrefixLen = sizeof(".data.rel.ro") - 1;
    if (name.rfind(".data.rel.ro", 0) != 0) {
        return false;
    }
    if (name.size() == kPrefixLen) {
        return true;
    }
    if (name == ".data.rel.ro.hot" || name == ".data.rel.ro.unlikely") {
        return true;
    }
    return false;
}

/**
 * @brief 判断 section 是否应纳入 PT_GNU_RELRO（按 LLD 策略近似）。
 * @param ctx 重构上下文。
 * @param sec section 对象。
 * @return 属于 RELRO 返回 true，否则返回 false。
 */
bool is_relro_section(const ReconstructionContext* ctx, const zSectionTableElement* sec) {
    if (!ctx || !sec) {
        return false;
    }
    // 未开启 RELRO 时直接返回。
    bool has_relro_phdr = false;
    for (const auto& ph : ctx->old_phdrs) {
        if (ph.type == PT_GNU_RELRO) {
            has_relro_phdr = true;
            break;
        }
    }
    if (!has_relro_phdr) {
        return false;
    }

    const uint64_t flags = sec->flags;
    if ((flags & SHF_ALLOC) == 0 || (flags & SHF_WRITE) == 0) {
        return false;
    }
    if ((flags & SHF_TLS) != 0) {
        return true;
    }

    const uint32_t type = sec->type;
    if (type == SHT_INIT_ARRAY || type == SHT_FINI_ARRAY || type == SHT_PREINIT_ARRAY) {
        return true;
    }

    const std::string& name = sec->resolved_name;
    if (name == ".got") {
        return true;
    }
    if (name == ".toc") {
        return true;
    }
    if (name == ".got.plt") {
        return dynamic_has_bind_now(ctx);
    }
    if (name == ".dynamic") {
        return true;
    }

    if (is_relro_data_section(name) ||
        name == ".bss.rel.ro" ||
        name == ".ctors" ||
        name == ".dtors" ||
        name == ".jcr" ||
        name == ".relro_padding" ||
        name == ".eh_frame" ||
        name == ".fini_array" ||
        name == ".init_array" ||
        name == ".preinit_array") {
        return true;
    }
    return false;
}

/**
 * @brief 收集 RELRO section（按地址顺序取连续片段）。
 * @param ctx 重构上下文。
 * @param sh_table Section Header 表模型。
 * @param out_indices [输出] RELRO section 索引列表。
 * @return 找到返回 true，否则返回 false。
 */
bool collect_relro_sections(const ReconstructionContext* ctx,
                            const zElfSectionHeaderTable& sh_table,
                            std::vector<size_t>* out_indices) {
    if (!out_indices) {
        return false;
    }
    out_indices->clear();

    struct SecRef {
        size_t idx = 0;
        uint64_t addr = 0;
        uint64_t offset = 0;
    };
    std::vector<SecRef> candidates;
    candidates.reserve(sh_table.elements.size());
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        const auto* sec = sh_table.elements[idx].get();
        if (!sec || sec->type == SHT_NULL || sec->size == 0) {
            continue;
        }
        if (!needs_pt_load(sec)) {
            continue;
        }
        SecRef ref;
        ref.idx = idx;
        ref.addr = (uint64_t)sec->addr;
        ref.offset = (uint64_t)sec->offset;
        candidates.push_back(ref);
    }
    if (candidates.empty()) {
        return false;
    }
    std::sort(candidates.begin(), candidates.end(),
              [](const SecRef& a, const SecRef& b) {
                  if (a.addr != b.addr) {
                      return a.addr < b.addr;
                  }
                  return a.offset < b.offset;
              });

    bool in_relro = false;
    bool closed = false;
    for (const auto& ref : candidates) {
        const auto* sec = sh_table.elements[ref.idx].get();
        if (!sec) {
            continue;
        }
        const bool relro = is_relro_section(ctx, sec);
        if (relro) {
            if (closed) {
                // LLD 会报错：RELRO 非连续。这里仅记录并停止扩展。
                LOGW("RELRO sections not contiguous, stop at idx=%zu name=%s",
                     ref.idx,
                     sec->resolved_name.empty() ? "<unnamed>" : sec->resolved_name.c_str());
                break;
            }
            in_relro = true;
            out_indices->push_back(ref.idx);
        } else if (in_relro) {
            closed = true;
        }
    }
    return !out_indices->empty();
}

/**
 * @brief 判断 RELRO 是否可按页对齐扩展（末尾无非 RELRO section）。
 * @param ctx 重构上下文。
 * @param sh_table Section Header 表模型。
 * @param phs Program Header 列表。
 * @param relro_indices RELRO section 列表。
 * @param relro_end_addr RELRO 末尾虚拟地址。
 * @return 可扩展返回 true，否则返回 false。
 */
bool relro_can_pad(const ReconstructionContext* ctx,
                   const zElfSectionHeaderTable& sh_table,
                   const std::vector<zProgramTableElement>& phs,
                   const std::vector<size_t>& relro_indices,
                   uint64_t relro_end_addr) {
    if (!ctx || relro_indices.empty()) {
        return false;
    }
    const auto* first = sh_table.get(relro_indices.front());
    if (!first) {
        return false;
    }
    size_t load_idx = phs.size();
    for (size_t idx = 0; idx < phs.size(); ++idx) {
        const auto& ph = phs[idx];
        if (ph.type != PT_LOAD || ph.memsz == 0) {
            continue;
        }
        const uint64_t begin = (uint64_t)ph.vaddr;
        const uint64_t end = begin + ph.memsz;
        if ((uint64_t)first->addr >= begin && (uint64_t)first->addr < end) {
            load_idx = idx;
            break;
        }
    }
    if (load_idx >= phs.size()) {
        return false;
    }
    const auto& load = phs[load_idx];
    const uint64_t load_begin = (uint64_t)load.vaddr;
    const uint64_t load_end = load_begin + load.memsz;
    if (load.memsz == 0 || load_end < load_begin) {
        return false;
    }
    // 对齐后的 RELRO 不能越过所在 PT_LOAD 的末尾。
    if (ctx->page_size > 0) {
        const uint64_t aligned_end = align_up_u64(relro_end_addr, ctx->page_size);
        if (aligned_end > load_end) {
            return false;
        }
    }
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        const auto* sec = sh_table.elements[idx].get();
        if (!sec || sec->size == 0 || !needs_pt_load(sec)) {
            continue;
        }
        const uint64_t sec_addr = (uint64_t)sec->addr;
        if (sec_addr < load_begin || sec_addr >= load_end) {
            continue;
        }
        if (is_relro_section(ctx, sec)) {
            continue;
        }
        if (sec_addr >= relro_end_addr) {
            return false;
        }
    }
    return true;
}

/**
 * @brief 判断 PHT 区间是否被某个 PT_LOAD 覆盖。
 * @param phs Program Header 列表。
 * @param pht_size_bytes PHT 总字节数。
 * @param phoff PHT 文件偏移。
 * @return 覆盖返回 true，否则返回 false。
 */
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

/**
 * @brief 判断给定区间是否与旧 PHT 重叠。
 * @param begin 区间起始偏移。
 * @param size 区间大小（字节）。
 * @param old_phoff 旧 PHT 文件偏移。
 * @param old_pht_size 旧 PHT 总字节数。
 * @return 重叠返回 true，否则返回 false。
 */
bool overlap_is_old_phdr(uint64_t begin, uint64_t size, uint64_t old_phoff, uint64_t old_pht_size) {
    // Step 1: 旧 PHT 大小为 0 时无重叠概念。
    if (old_pht_size == 0) {
        return false;
    }
    // Step 2: 计算是否与旧 PHT 范围重叠，用于冲突容忍判断。
    return ranges_overlap_u64(begin, size, old_phoff, old_pht_size);
}

/**
 * @brief 检查 PHT 区间是否与现有 section/blob 冲突。
 * @param sections Section 列表。
 * @param blobs 待注入 blob 范围列表。
 * @param old_phoff 旧 PHT 文件偏移。
 * @param old_pht_size_bytes 旧 PHT 总字节数。
 * @param pht_size_bytes 新 PHT 总字节数。
 * @param phoff 新 PHT 文件偏移。
 * @return 无冲突返回 true，否则返回 false。
 */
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

} // namespace

/**
 * @brief 重构 Step 2：布局 PHT（保持原始位置）。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @return 成功返回 true，失败返回 false。
 */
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

/**
 * @brief 布局完成后重建 section -> phdr 绑定关系。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param sh_table Section Header 表模型。
 * @param phs Program Header 列表。
 * @return 成功返回 true，失败返回 false。
 */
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

/**
 * @brief 设置PHDR之后布局。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param sh_table Section Header 表模型。
 * @param phs Program Header 列表。
 * @return 成功返回 true，失败返回 false。
 */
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
        if (ph.type == PT_GNU_RELRO) {
            // Step 4.0: PT_GNU_RELRO 按 LLD 规则重新计算范围（first/last + 可选对齐）。
            std::vector<size_t> relro_indices;
            if (collect_relro_sections(ctx, sh_table, &relro_indices)) {
                const auto* first = sh_table.get(relro_indices.front());
                const auto* last = sh_table.get(relro_indices.back());
                if (first && last) {
                    ph.offset = first->offset;
                    ph.vaddr = first->addr;
                    ph.paddr = ph.vaddr;
                    if (last->type != SHT_NOBITS) {
                        ph.filesz = (Elf64_Xword)((last->offset + last->size) - first->offset);
                    } else {
                        ph.filesz = (Elf64_Xword)(last->offset - first->offset);
                    }
                    const uint64_t relro_end_addr = (uint64_t)last->addr + last->size;
                    uint64_t memsz = relro_end_addr - (uint64_t)first->addr;
                    if (ctx->page_size > 0 &&
                        relro_can_pad(ctx, sh_table, phs, relro_indices, relro_end_addr)) {
                        const uint64_t aligned_end = align_up_u64(relro_end_addr, ctx->page_size);
                        if (aligned_end >= (uint64_t)first->addr) {
                            memsz = aligned_end - (uint64_t)first->addr;
                        }
                    }
                    ph.memsz = (Elf64_Xword)memsz;
                    ph.align = 1;
                }
            }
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
