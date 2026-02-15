/**
 * @file zElfReconstructionDynamic.cpp
 * @brief ELF 重构动态表与哈希相关实现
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

/**
 * @brief 读取节字节。
 * @param sec 目标 Section 对象。
 * @param file_image ELF 文件镜像字节。
 * @param out 输出结果容器。
 * @return 成功返回 true，失败返回 false。
 */
bool read_section_bytes(const zSectionTableElement* sec,
                        const std::vector<uint8_t>& file_image,
                        std::vector<uint8_t>* out) {
    if (!sec || !out) {
        return false;
    }
    return sec->readBytes(file_image, out);
}

/**
 * @brief 判断 section 的 payload 是否与文件镜像一致。
 * @param sec 目标 section（可为 nullptr）。
 * @param file_image ELF 文件镜像字节。
 * @param out_known [输出] 是否完成了可比对检查。
 * @return 一致或无法判断时返回 true；明确不一致返回 false。
 */
bool section_payload_matches_file(const zSectionTableElement* sec,
                                  const std::vector<uint8_t>& file_image,
                                  bool* out_known) {
    if (out_known) {
        *out_known = false;
    }
    if (!sec || sec->type == SHT_NOBITS || sec->size == 0) {
        if (out_known) {
            *out_known = true;
        }
        return true;
    }
    if (!sec->data_block || !sec->data_block->has_payload) {
        return true;
    }
    const uint64_t begin = sec->data_block->offset;
    const uint64_t size = sec->data_block->size;
    const uint64_t end = begin + size;
    if (begin > file_image.size() || end > file_image.size() || end < begin) {
        return true;
    }
    if (out_known) {
        *out_known = true;
    }
    const auto& payload = sec->data_block->payload;
    if (payload.size() != size) {
        return false;
    }
    if (payload.empty()) {
        return true;
    }
    return std::memcmp(payload.data(), file_image.data() + begin, payload.size()) == 0;
}

namespace {

// 前置声明：old->new 地址映射（实现位于后文）。
bool map_old_addr_to_new(const ReconstructionContext* ctx,
                         const zElfSectionHeaderTable& sh_table,
                         uint64_t old_addr,
                         uint64_t* out_new,
                         size_t* out_sec_idx);

/**
 * @brief 获取 section payload 的字节大小。
 * @param sec 目标 section。
 * @return 返回 payload 大小；无 payload 返回 0。
 */
size_t section_payload_size(const zSectionTableElement* sec) {
    if (!sec || !sec->data_block || !sec->data_block->has_payload) {
        return 0;
    }
    return sec->data_block->payload.size();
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
// SysV ELF hash.
/**
 * @brief 计算 SysV ELF 哈希值。
 * @param name 符号名称字符串。
 * @return 返回 SysV ELF hash 值。
 */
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
/**
 * @brief 计算 GNU hash 值。
 * @param name 符号名称字符串。
 * @return 返回 GNU hash 值。
 */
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

/**
 * @brief 读取小端序 32 位整数。
 * @param p 指向 4 字节小端数据的指针。
 * @return 返回解析出的 32 位值。
 */
uint32_t read_u32_le(const uint8_t* p) {
    // Step 1: 按小端顺序拼接 4 字节，得到 32 位数。
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/**
 * @brief 写入小端序 32 位整数并推进指针。
 * @param out [输入/输出] 输出指针地址，写入后向后移动 4 字节。
 * @param value 要写入的 32 位值。
 * @return 无返回值。
 */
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

/**
 * @brief 获取重定位 section 的标准条目大小。
 * @param type 重定位 section 类型（SHT_REL/SHT_RELA）。
 * @return 返回条目大小；未知类型返回 0。
 */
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

/**
 * @brief 更新relocation节metadata。
 * @param sec 目标 Section 对象。
 * @param allow_update 是否允许update。
 * @param tag 诊断标签。
 * @param out_count 输出count。
 * @return 成功返回 true，失败返回 false。
 */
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

/**
 * @brief 重建GOTPLTRELAmetadata。
 * @param sh_table Section Header 表模型。
 * @param file_image ELF 文件镜像字节。
 * @return 成功返回 true，失败返回 false。
 */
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
    if (plt_sec && !plt_sec->ensureBlockPayloadFromFile(file_image, ".plt")) {
        return false;
    }
    if (got_sec && !got_sec->ensureBlockPayloadFromFile(file_image, ".got")) {
        return false;
    }
    if (gotplt_sec && !gotplt_sec->ensureBlockPayloadFromFile(file_image, ".got.plt")) {
        return false;
    }
    if (rela_plt_sec && !rela_plt_sec->ensureBlockPayloadFromFile(file_image, ".rela.plt")) {
        return false;
    }
    if (rel_plt_sec && !rel_plt_sec->ensureBlockPayloadFromFile(file_image, ".rel.plt")) {
        return false;
    }
    if (rela_dyn_sec && !rela_dyn_sec->ensureBlockPayloadFromFile(file_image, ".rela.dyn")) {
        return false;
    }
    if (rel_dyn_sec && !rel_dyn_sec->ensureBlockPayloadFromFile(file_image, ".rel.dyn")) {
        return false;
    }

    // Step 3: 判断 payload 是否有变化（变化时允许修正元数据）。
    bool known = false;
    const bool plt_unchanged = plt_sec ? section_payload_matches_file(plt_sec, file_image, &known) : true;
    const bool allow_update_plt = known && !plt_unchanged;

    known = false;
    const bool got_unchanged = got_sec ? section_payload_matches_file(got_sec, file_image, &known) : true;
    const bool allow_update_got = known && !got_unchanged;

    known = false;
    const bool gotplt_unchanged = gotplt_sec ? section_payload_matches_file(gotplt_sec, file_image, &known) : true;
    const bool allow_update_gotplt = known && !gotplt_unchanged;

    known = false;
    const bool rela_plt_unchanged = rela_plt_sec ? section_payload_matches_file(rela_plt_sec, file_image, &known) : true;
    const bool allow_update_rela_plt = known && !rela_plt_unchanged;

    known = false;
    const bool rel_plt_unchanged = rel_plt_sec ? section_payload_matches_file(rel_plt_sec, file_image, &known) : true;
    const bool allow_update_rel_plt = known && !rel_plt_unchanged;

    known = false;
    const bool rela_dyn_unchanged = rela_dyn_sec ? section_payload_matches_file(rela_dyn_sec, file_image, &known) : true;
    const bool allow_update_rela_dyn = known && !rela_dyn_unchanged;

    known = false;
    const bool rel_dyn_unchanged = rel_dyn_sec ? section_payload_matches_file(rel_dyn_sec, file_image, &known) : true;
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
        const size_t plt_payload_size = section_payload_size(plt_sec);
        if (plt_entry_size > 0 && (plt_payload_size % plt_entry_size) == 0 &&
            plt_reloc_count > 0) {
            const size_t total_units = plt_payload_size / plt_entry_size;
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
            (plt_payload_size % plt_entry_size) == 0) {
            plt_sec->entsize = plt_entry_size;
            LOGD("自动修正 PLT entsize：.plt entsize=%zu", plt_entry_size);
        }
        LOGD(".plt 统计：size=0x%llx reloc=%zu plt0_units=%zu entry_size=%zu",
             (unsigned long long)plt_payload_size,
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
        const size_t got_payload_size = section_payload_size(got_sec);
        if (count == 0 && got_payload_size % entry_size == 0) {
            count = got_payload_size / entry_size;
        }
        if (allow_update_got && got_sec->entsize == 0 &&
            got_payload_size % entry_size == 0) {
            got_sec->entsize = entry_size;
            LOGD("自动修正 GOT entsize：.got entsize=%zu", entry_size);
        }
        LOGD(".got 统计：count=%zu entry_size=%zu size=0x%llx",
             count,
             entry_size,
             (unsigned long long)got_payload_size);
    }

    if (gotplt_sec && gotplt_sec->size > 0) {
        const size_t entry_size = sizeof(Elf64_Addr);
        size_t count = 0;
        if (auto* got = dynamic_cast<zGotSection*>(gotplt_sec)) {
            count = got->entryCount();
        }
        const size_t gotplt_payload_size = section_payload_size(gotplt_sec);
        if (count == 0 && gotplt_payload_size % entry_size == 0) {
            count = gotplt_payload_size / entry_size;
        }
        if (allow_update_gotplt && gotplt_sec->entsize == 0 &&
            gotplt_payload_size % entry_size == 0) {
            gotplt_sec->entsize = entry_size;
            LOGD("自动修正 GOT entsize：.got.plt entsize=%zu", entry_size);
        }
        LOGD(".got.plt 统计：count=%zu entry_size=%zu size=0x%llx",
             count,
             entry_size,
             (unsigned long long)gotplt_payload_size);
    }

    // Step 7: 完成 GOT/PLT/RELA 自动化统计。
    return true;
}

/**
 * @brief 计算重定位条目数量（优先解析结果，回退 size/entsize）。
 * @param sec 重定位 section。
 * @return 返回条目数量；无法判断返回 0。
 */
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


/**
 * @brief 构建 SysV 哈希表 buckets 与 chains。
 * @param dynsym 动态符号表。
 * @param dynstr 动态字符串表。
 * @param nbucket bucket 数量。
 * @param head_insert 是否采用头插入策略。
 * @param buckets [输出] bucket 数组。
 * @param chains [输出] chain 数组。
 * @return 无返回值。
 */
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

/**
 * @brief 选择只读 PT_LOAD 的索引（无则回退为首个 PT_LOAD）。
 * @param phs Program Header 列表。
 * @return 返回段索引；找不到返回 -1。
 */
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

/**
 * @brief 尝试将 section 放置到指定 PT_LOAD 内的游标位置。
 * @param phs Program Header 列表（可写）。
 * @param idx 目标 PT_LOAD 索引。
 * @param sec 目标 section（写入其元数据）。
 * @param payload section payload 字节。
 * @param type section 类型。
 * @param entsize 条目大小（若适用）。
 * @param link 关联 section 索引。
 * @param file_align 文件布局对齐粒度。
 * @param io_cursor [输入/输出] 文件游标位置。
 * @return 放置成功返回 true，否则返回 false。
 */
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
    sec->setBlockPayload(payload);
    sec->size = (Elf64_Xword)payload.size();
    sec->addralign = file_align;
    sec->entsize = entsize;
    sec->link = link;
    sec->offset = cur;
    sec->addr = (Elf64_Addr)(ph.vaddr + (sec->offset - ph.offset));
    if (sec->data_block) {
        sec->data_block->offset = sec->offset;
    }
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

/**
 * @brief 优先将 section 放到只读 PT_LOAD 末尾，失败则回退到最后一个 PT_LOAD。
 * @param phs Program Header 列表（可写）。
 * @param sec 目标 section（写入其元数据）。
 * @param payload section payload 字节。
 * @param type section 类型。
 * @param entsize 条目大小（若适用）。
 * @param link 关联 section 索引。
 * @param file_align 文件布局对齐粒度。
 * @param io_cursor [输入/输出] 文件游标位置。
 * @return 放置成功返回 true，否则返回 false。
 */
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

/**
 * @brief 查找动态节。
 * @param sh_table Section Header 表模型。
 * @return 返回对象指针（失败返回 nullptr）。
 */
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

/**
 * @brief 查找节按名称。
 * @param sh_table Section Header 表模型。
 * @param name 名称字符串。
 * @return 返回对象指针（失败返回 nullptr）。
 */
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

/**
 * @brief 按名称前缀查找 section（可选 type 约束）。
 * @param sh_table Section Header 表模型。
 * @param prefix 名称前缀。
 * @param type 期望的 section 类型。
 * @param require_type 是否强制匹配 type。
 * @return 找到返回 section 指针，否则返回 nullptr。
 */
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

/**
 * @brief 查找relocation动态节。
 * @param sh_table Section Header 表模型。
 * @param type 类型枚举值。
 * @return 返回对象指针（失败返回 nullptr）。
 */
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

/**
 * @brief 查找relocationPLT节。
 * @param sh_table Section Header 表模型。
 * @param type 类型枚举值。
 * @return 返回对象指针（失败返回 nullptr）。
 */
const zSectionTableElement* find_relocation_plt_section(const zElfSectionHeaderTable& sh_table,
                                                        Elf64_Word type) {
    // Step 1: 优先匹配 .rela.plt/.rel.plt 前缀（含 .plt.sec 变体）。
    const char* prefix = (type == SHT_RELA) ? ".rela.plt" : ".rel.plt";
    return find_section_by_prefix_type(sh_table, prefix, type, true);
}

/**
 * @brief 若动态表已有指定 tag，则更新其值。
 * @param dynamic_sec 动态节对象。
 * @param tag 动态表 tag。
 * @param value 需要写入的值。
 * @param io_changed [输入/输出] 是否发生修改。
 * @return 找到并处理返回 true，否则返回 false。
 */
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

/**
 * @brief 若动态表缺少指定 tag，则插入新条目。
 * @param dynamic_sec 动态节对象。
 * @param tag 动态表 tag。
 * @param value 需要写入的值。
 * @param io_changed [输入/输出] 是否发生修改。
 * @return 插入成功返回 true，已存在或失败返回 false。
 */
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

/**
 * @brief 更新动态条目；必要时按策略插入缺失条目。
 * @param dynamic_sec 动态节对象。
 * @param tag 动态表 tag。
 * @param value 需要写入的值。
 * @param tag_name 诊断用的 tag 名称字符串。
 * @param allow_insert 是否允许插入缺失条目。
 * @param io_changed [输入/输出] 是否发生修改。
 * @return 更新或插入成功返回 true，否则返回 false。
 */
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

/**
 * @brief 查找节索引按ptr。
 * @param sh_table Section Header 表模型。
 * @param sec 目标 Section 对象。
 * @return 返回索引（未找到时为无效值）。
 */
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

/**
 * @brief 判断原始动态表是否包含指定 tag。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param tag 动态表 tag。
 * @return 存在返回 true，否则返回 false。
 */
bool has_original_dynamic_tag(const ReconstructionContext* ctx, Elf64_Sxword tag) {
    // Step 1: 校验上下文。
    if (!ctx) {
        return false;
    }
    // Step 2: 仅判断 tag 是否存在（不关心值是否为 0）。
    return ctx->original_dynamic_tags.find(tag) != ctx->original_dynamic_tags.end();
}

/**
 * @brief 判断当前 section 是否已在布局规则中出现。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param cur_id 当前 section 的身份信息。
 * @return 在规则中返回 true，否则返回 false。
 */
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

/**
 * @brief 判断某 section 相关的动态 tag 是否允许插入。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param sh_table Section Header 表模型。
 * @param sec 目标 section。
 * @param tag 动态表 tag。
 * @return 允许插入返回 true，否则返回 false。
 */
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

/**
 * @brief 根据旧->新地址映射更新动态表中的指针类条目。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param sh_table Section Header 表模型。
 * @param dynamic_sec 动态节对象。
 * @param io_changed [输入/输出] 是否发生修改。
 * @return 返回更新的条目数量。
 */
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

/**
 * @brief 将旧地址映射为重构后的新地址。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param sh_table Section Header 表模型。
 * @param old_addr 旧地址。
 * @param out_new [输出] 新地址。
 * @param out_sec_idx [输出] 命中的 section 索引（可为空）。
 * @return 映射成功返回 true，否则返回 false。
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
 * @brief 加载节字节内容。
 * @param section 目标 Section 对象。
 * @param file_image ELF 文件镜像字节。
 * @param out 输出结果容器。
 * @return 成功返回 true，失败返回 false。
 */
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


/**
 * @brief 重建动态哈希表。
 * @param sh_table Section Header 表模型。
 * @param ph_table Program Header 表模型。
 * @param file_image ELF 文件镜像字节。
 * @param file_align 文件布局对齐粒度。
 * @return 成功返回 true，失败返回 false。
 */
bool rebuild_dynamic_hash_tables(zElfSectionHeaderTable& sh_table,
                                 zElfProgramHeaderTable& ph_table,
                                 const std::vector<uint8_t>& file_image,
                                 Elf64_Off file_align) {
    // 算法意图：
    // 1) 基于 dynsym/dynstr 重新计算 SysV/GNU hash，确保符号解析一致。
    // 2) 优先“原地重建”，若新 hash 无法容纳则迁移到只读段末尾并更新元数据。
    // 3) 尽量复用旧节参数（bucket/chain/bloom 等），减少不必要的二进制差异。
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
            hash_sec->setBlockPayload(hash_payload);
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
            gnu_sec->setBlockPayload(gnu_payload);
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
/**
 * @brief 重建动态表之后布局。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @param sh_table Section Header 表模型。
 * @return 成功返回 true，失败返回 false。
 */
bool rebuild_dynamic_table_after_layout(const ReconstructionContext* ctx,
                                        zElfSectionHeaderTable& sh_table) {
    // Step 1: 定位 .dynamic 节，缺失则无需更新。
    auto* dynamic_sec = find_dynamic_section(sh_table);
    if (!dynamic_sec) {
        return true;
    }
    if (dynamic_sec->entries.empty() && dynamic_sec->size > 0) {
        // Step 1.1: 尝试用 payload 重新解析动态表。
        if (dynamic_sec->data_block && dynamic_sec->data_block->has_payload) {
            const auto& bytes = dynamic_sec->data_block->payload;
            if (!bytes.empty()) {
                dynamic_sec->parseFromBytes(bytes.data(), bytes.size());
            }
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
/**
 * @brief 重构 Step 3：布局数据块并重建动态相关元信息。
 * @param ctx 重构上下文，用于跨步骤共享状态。
 * @return 成功返回 true，失败返回 false。
 */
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
        set_reconstruction_error(ctx, "reconstruction failed: rebuild hash tables");
        return false;
    }

    // Step 4: 自动化统计/校验 GOT/PLT/RELA 元信息（必要时修正 entsize）。
    if (!rebuild_got_plt_rela_metadata(sh_table_model_, file_image_)) {
        LOGE("Reconstruction failed: rebuild GOT/PLT/RELA metadata");
        set_reconstruction_error(ctx, "reconstruction failed: rebuild GOT/PLT/RELA metadata");
        return false;
    }

    // Step 5: 记录旧 section 地址快照与可执行节 payload（仅首次采样）。
    const bool need_old_sections = !ctx->old_sections_ready;
    const bool need_exec_sections = ctx->exec_sections.empty();
    if (need_old_sections || need_exec_sections) {
        if (need_old_sections) {
            ctx->old_sections.clear();
        }
        if (need_exec_sections) {
            ctx->exec_sections.clear();
        }
        for (size_t idx = 0; idx < sh_table_model_.elements.size(); ++idx) {
            const auto* section = sh_table_model_.elements[idx].get();
            if (!section || section->size == 0) {
                continue;
            }
            if (need_old_sections &&
                (section->flags & SHF_ALLOC) != 0 &&
                section->addr != 0) {
                SectionSnapshot snap;
                snap.index = idx;
                snap.addr = section->addr;
                snap.size = section->size;
                ctx->old_sections.push_back(snap);
            }
            if (need_exec_sections &&
                (section->flags & SHF_EXECINSTR) != 0 &&
                section->type != SHT_NOBITS &&
                section->addr != 0) {
                ExecSectionSnapshot exec;
                exec.index = idx;
                exec.name = section->resolved_name;
                exec.old_addr = section->addr;
                if (!load_section_payload(*section, file_image_, &exec.payload)) {
                    set_reconstruction_error(ctx, "reconstruction failed: load exec section payload");
                    return false;
                }
                if (!exec.payload.empty()) {
                    ctx->exec_sections.push_back(std::move(exec));
                }
            }
        }
        if (need_old_sections) {
            ctx->old_sections_ready = true;
        }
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
