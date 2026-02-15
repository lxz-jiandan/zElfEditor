#include "zElfReconstruction.h"
#include "zLog.h"

#include <limits>
#include <utility>
#include <vector>

// 外部辅助函数（实现位于其他重构模块）。
bool apply_basic_relocations_after_layout(const zElf& elf,
                                          const ReconstructionContext* ctx,
                                          zElfSectionHeaderTable& sh_table,
                                          const zElfHeader& header);

namespace {

/**
 * @brief 生成 section 与 data block 的 size 快照。
 * @param sh_table Section Header 表模型。
 * @param out_sizes [输出] 每个 section 的 size。
 * @param out_block_sizes [输出] 每个 data block 的 size。
 * @return 无返回值。
 */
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

/**
 * @brief 生成 section 与 data block 的布局快照。
 * @param sh_table Section Header 表模型。
 * @param out_offsets [输出] 每个 section 的文件偏移。
 * @param out_addrs [输出] 每个 section 的虚拟地址。
 * @param out_block_offsets [输出] 每个 data block 的文件偏移。
 * @return 无返回值。
 */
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

/**
 * @brief 比较两组 section/block size 快照是否发生变化。
 * @param a 旧的 section size 列表。
 * @param b 新的 section size 列表。
 * @param ba 旧的 block size 列表。
 * @param bb 新的 block size 列表。
 * @param out_idx [输出] 首个变化的索引（找不到则为 max）。
 * @return 发生变化返回 true，否则返回 false。
 */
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

/**
 * @brief 比较两组 section/block 布局快照是否发生变化。
 * @param a_off 旧的 section 文件偏移列表。
 * @param b_off 新的 section 文件偏移列表。
 * @param a_addr 旧的 section 虚拟地址列表。
 * @param b_addr 新的 section 虚拟地址列表。
 * @param ba 旧的 block 文件偏移列表。
 * @param bb 新的 block 文件偏移列表。
 * @param out_idx [输出] 首个变化的索引（找不到则为 max）。
 * @return 发生变化返回 true，否则返回 false。
 */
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

} // namespace

/**
 * @brief ELF 重构主流程：驱动校验、布局、迭代收敛与写回。
 * 无入参。
 * @return 重构成功返回 true，失败返回 false。
 */
bool zElf::reconstructionImpl() {
    // 算法意图：
    // 1) 以“校验/布局/写回”的固定流程重建 ELF，避免脏标记分支导致的不可控差异。
    // 2) 针对地址依赖内容（hash/动态表/重定位等）做有限次迭代，直到尺寸与布局稳定。
    // 3) 若布局收敛，则统一做地址修复并输出新镜像；否则明确失败并给出诊断信息。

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
    const auto fail_with_ctx = [&](const char* fallback) -> bool {
        if (ctx.error_message.empty()) {
            ctx.error_message = fallback;
        }
        setLastError(ctx.error_message);
        return false;
    };
    if (!reconstructionStep1ValidateAndPrepare(&ctx)) {
        return fail_with_ctx("reconstruction step1 failed");
    }

    // Step 2: 保持原始 e_phoff（不迁移）。
    if (!reconstructionStep2LayoutPht(&ctx)) {
        return fail_with_ctx("reconstruction step2 failed");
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
            return fail_with_ctx("reconstruction step3 failed");
        }

        // Pass B: Section 映射与段扩展、NOBITS 处理。
        if (!reconstructionStep4LayoutSections(&ctx)) {
            return fail_with_ctx("reconstruction step4 failed");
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
        ctx.error_message = "reconstruction failed: address-dependent layout did not converge";
        setLastError(ctx.error_message);
        return false;
    }

    // Step 4: 若 ALLOC 地址发生变化，执行基础重定位修复（或 fail fast）。
    if (!apply_basic_relocations_after_layout(*this, &ctx, sh_table_model_, header_model_)) {
        return fail_with_ctx("reconstruction failed: apply basic relocations");
    }

    // Step 5: 输出组装并写回镜像。
    if (!reconstructionStep5Finalize(&ctx)) {
        return fail_with_ctx("reconstruction step5 failed");
    }

    return true;
}
