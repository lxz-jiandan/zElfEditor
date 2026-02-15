/**
 * @file zElfUtils.cpp
 * @brief ELF 操作公共工具函数实现。
 *
 * 实现需要完整类型定义的共享工具函数，包括段属性推断、
 * 动态标签收集、LOAD 映射等。
 */

#include "zElfUtils.h"
#include "zElf.h"
#include "zSectionTableElement.h"
#include "zElfSectionHeaderTable.h"
#include "zLog.h"

#include <algorithm>
#include <cstring>

namespace {

/**
 * @brief 从动态表条目数组收集首个出现的动态 tag。
 * @param entries 动态条目数组指针。
 * @param count 条目数量。
 * @param tags [输出] 动态 tag -> 值的映射。
 * @return 无返回值。
 */
void collect_dynamic_tags_from_entries(const Elf64_Dyn* entries,
                                       size_t count,
                                       std::unordered_map<int64_t, uint64_t>* tags) {
    // Step 1: 校验输入指针与条目数量，避免空指针解引用。
    if (!tags || !entries || count == 0) {
        return;
    }
    // Step 2: 遍历动态表并收集首个同名 tag（用于后续一致性校验）。
    for (size_t idx = 0; idx < count; ++idx) {
        const Elf64_Dyn& entry = entries[idx];
        const int64_t tag = static_cast<int64_t>(entry.d_tag);
        if (tags->find(tag) == tags->end()) {
            (*tags)[tag] = static_cast<uint64_t>(entry.d_un.d_val);
        }
        if (entry.d_tag == DT_NULL) {
            break;
        }
    }
}

} // namespace

// ============================================================================
// 从 zElfUtils.h 迁入的函数实现（需要完整类型定义）
// ============================================================================

/**
 * @brief 按 section 的文件偏移（或 addr）排序。
 * @param a 第一个 section 索引。
 * @param b 第二个 section 索引。
 * @return a 在 b 之前返回 true，否则返回 false。
 */
bool SectionIndexOffsetLess::operator()(size_t a, size_t b) const {
    if (!elements || a >= elements->size() || b >= elements->size()) {
        return a < b;
    }
    const auto* sa = (*elements)[a].get();
    const auto* sb = (*elements)[b].get();
    const uint64_t ao = sa && sa->offset ? sa->offset : (sa ? (uint64_t)sa->addr : 0);
    const uint64_t bo = sb && sb->offset ? sb->offset : (sb ? (uint64_t)sb->addr : 0);
    if (ao != bo) {
        return ao < bo;
    }
    const Elf64_Word an = sa ? sa->name : 0;
    const Elf64_Word bn = sb ? sb->name : 0;
    return an < bn;
}

/**
 * @brief 判断是否为文件持有文件数据节。
 * @param sec 目标 Section 对象。
 * @return 成功返回 true，失败返回 false。
 */
bool is_file_backed_section(const zSectionTableElement* sec) {
    if (!sec || sec->type == SHT_NULL || sec->type == SHT_NOBITS) {
        return false;
    }
    return sec->size > 0;
}

// 根据 PT_LOAD 的 p_align 推断运行时页大小（默认 4KB）。
/**
 * @brief 从 PT_LOAD 的 p_align 推断运行时页大小。
 * @param phs Program Header 列表。
 * @return 推断出的页大小（字节）。
 */
uint64_t infer_runtime_page_size_from_phdrs(
        const std::vector<zProgramTableElement>& phs) {
    // Step 1: 以 4KB 作为默认页大小。
    uint64_t page_size = 0x1000ULL;
    // Step 2: 扫描 PT_LOAD 的 p_align，选择更大的合法值。
    for (const auto& ph : phs) {
        if (ph.type != PT_LOAD || ph.align == 0) {
            continue;
        }
        if ((ph.align & (ph.align - 1ULL)) != 0) {
            continue;
        }
        if (ph.align > page_size && ph.align <= 0x10000ULL) {
            page_size = ph.align;
            LOGD("更新页大小候选值：0x%llx", (unsigned long long)page_size);
        }
    }
    // Step 3: 返回最终页大小。
    LOGD("推断页大小完成：0x%llx", (unsigned long long)page_size);
    return page_size;
}

// 判断 LOAD 段的权限标志是否匹配 section 标志。
/**
 * @brief 加载段匹配节标志。
 * @param ph Program Header 对象。
 * @param section 目标 Section 对象。
 * @return 成功返回 true，失败返回 false。
 */
bool load_segment_matches_section_flags(
        const zProgramTableElement& ph,
        const zSectionTableElement& section) {
    // Step 1: 必须是 PT_LOAD。
    if (ph.type != PT_LOAD) {
        return false;
    }
    // Step 2: 检查执行与写入权限匹配。
    if ((section.flags & SHF_EXECINSTR) != 0 && (ph.flags & PF_X) == 0) {
        return false;
    }
    if ((section.flags & SHF_WRITE) != 0 && (ph.flags & PF_W) == 0) {
        return false;
    }
    return true;
}

// 判断动态标签是否表示"地址指针字段"。
// 使用最完整的版本（包含 DT_TLSDESC_PLT/GOT）。
/**
 * @brief 判断动态 tag 是否为地址指针类字段。
 * @param tag 动态表 tag。
 * @return 是指针类 tag 返回 true，否则返回 false。
 */
bool is_dynamic_pointer_tag(Elf64_Sxword tag) {
    // Step 1: 根据 tag 判断是否为指针型动态项（影响重定位与地址修复）。
    switch (tag) {
        case DT_PLTGOT:
        case DT_HASH:
        case DT_STRTAB:
        case DT_SYMTAB:
        case DT_RELA:
        case DT_REL:
        case DT_INIT:
        case DT_FINI:
        case DT_INIT_ARRAY_TAG:
        case DT_FINI_ARRAY_TAG:
        case DT_PREINIT_ARRAY_TAG:
        case DT_DEBUG:
        case DT_JMPREL:
        case DT_VERSYM:
        case DT_VERNEED:
        case DT_VERDEF:
        case DT_GNU_HASH:
        case DT_RELR_TAG:
        case DT_ANDROID_REL_TAG:
        case DT_ANDROID_RELA_TAG:
        case 0x6ffffef6: // DT_TLSDESC_PLT
        case 0x6ffffef7: // DT_TLSDESC_GOT
            return true;
        default:
            return false;
    }
}

// 从 PT_DYNAMIC 段读取动态条目（6 参数完整版本）。
/**
 * @brief 从 PT_DYNAMIC 段读取动态条目。
 * @param elf ELF 对象。
 * @param out_entries [输出] 动态条目数组。
 * @param out_off [输出] PT_DYNAMIC 文件偏移。
 * @param out_size [输出] PT_DYNAMIC 文件大小。
 * @param out_has_pt_dynamic [输出] 是否存在 PT_DYNAMIC。
 * @param error 可选错误信息输出。
 * @return 读取成功返回 true，失败返回 false。
 */
bool read_dynamic_entries_from_phdr(
        const zElf& elf,
        std::vector<Elf64_Dyn>* out_entries,
        Elf64_Off* out_off,
        Elf64_Xword* out_size,
        bool* out_has_pt_dynamic,
        std::string* error) {
    if (out_has_pt_dynamic) {
        *out_has_pt_dynamic = false;
    }
    if (out_entries) {
        out_entries->clear();
    }
    // Step 1: 初始化输出并获取文件镜像。
    const uint8_t* file_data = elf.fileImageData();
    const size_t file_size = elf.fileImageSize();
    // Step 2: 遍历 PHDR 寻找 PT_DYNAMIC。
    for (const auto& ph : elf.programHeaderModel().elements) {
        if (ph.type != PT_DYNAMIC || ph.filesz == 0) {
            continue;
        }
        if (out_has_pt_dynamic) {
            *out_has_pt_dynamic = true;
        }
        // Step 3: 校验文件镜像与范围。
        if (!file_data || file_size == 0) {
            if (error) {
                *error = "PT_DYNAMIC exists but file image is empty";
            }
            return false;
        }
        uint64_t range_end = 0;
        if (!add_u64_checked((uint64_t)ph.offset, (uint64_t)ph.filesz, &range_end)
                || range_end > file_size) {
            if (error) {
                *error = "PT_DYNAMIC range exceeds file size";
            }
            return false;
        }
        // Step 4: 检查 filesz 是否为 Elf64_Dyn 的整数倍。
        if (ph.filesz % sizeof(Elf64_Dyn) != 0) {
            if (error) {
                *error = "PT_DYNAMIC filesz is not a multiple of sizeof(Elf64_Dyn)";
            }
            return false;
        }
        // Step 5: 计算条目数量并拷贝。
        const size_t count = (size_t)(ph.filesz / sizeof(Elf64_Dyn));
        if (count == 0) {
            if (error) {
                *error = "PT_DYNAMIC size is too small";
            }
            return false;
        }
        LOGD("从 PT_DYNAMIC 读取动态表：count=%zu off=0x%llx size=0x%llx",
             count,
             (unsigned long long)ph.offset,
             (unsigned long long)ph.filesz);
        if (out_entries) {
            out_entries->resize(count);
            std::memcpy(out_entries->data(), file_data + ph.offset,
                        count * sizeof(Elf64_Dyn));
        }
        // Step 5: 输出偏移与大小。
        if (out_off) {
            *out_off = ph.offset;
        }
        if (out_size) {
            *out_size = ph.filesz;
        }
        return true;
    }
    return false;
}

// 收集动态标签到 map（优先 SHT_DYNAMIC，必要时回退 PT_DYNAMIC）。
// 调用 read_dynamic_entries_from_phdr 而非内嵌 lambda。
/**
 * @brief 收集 ELF 中的动态标签（优先 SHT_DYNAMIC，回退 PT_DYNAMIC）。
 * @param elf ELF 对象。
 * @param tags [输出] 动态 tag -> 值的映射。
 * @param error 可选错误信息输出。
 * @return 收集成功返回 true，失败返回 false。
 */
bool collect_dynamic_tags(
        const zElf& elf,
        std::unordered_map<int64_t, uint64_t>* tags,
        std::string* error) {
    if (!tags) {
        return false;
    }
    // Step 1: 初始化输出 map。
    tags->clear();

    // Step 2: 优先使用 SHT_DYNAMIC section 视图。
    const auto& sections = elf.sectionHeaderModel().elements;
    for (size_t idx = 0; idx < sections.size(); ++idx) {
        const auto* sec = sections[idx].get();
        if (!sec || sec->type != SHT_DYNAMIC) {
            continue;
        }

        const auto* dynamic_sec = dynamic_cast<const zDynamicSection*>(sec);
        if (!dynamic_sec) {
            if (error) {
                *error = "SHT_DYNAMIC section is not parsed as zDynamicSection at index "
                         + std::to_string(idx);
            }
            return false;
        }

        if (dynamic_sec->entries.empty() && sec->size > 0) {
            if (error) {
                *error = "Dynamic section parse failed at index " + std::to_string(idx);
            }
            return false;
        }

        collect_dynamic_tags_from_entries(dynamic_sec->entries.data(),
                                          dynamic_sec->entries.size(),
                                          tags);
        LOGD("从 SHT_DYNAMIC 收集动态标签：count=%zu", dynamic_sec->entries.size());
        return true;
    }

    // Step 3: 回退：通过 PT_DYNAMIC phdr 视图读取。
    std::vector<Elf64_Dyn> phdr_entries;
    bool has_pt_dynamic = false;
    std::string pt_dynamic_error;
    const bool got_pt_dynamic = read_dynamic_entries_from_phdr(
            elf, &phdr_entries, nullptr, nullptr, &has_pt_dynamic, &pt_dynamic_error);
    if (has_pt_dynamic && !got_pt_dynamic) {
        if (error) {
            *error = pt_dynamic_error.empty()
                     ? "PT_DYNAMIC exists but dynamic table is not mapped/parsed"
                     : pt_dynamic_error;
        }
        return false;
    }
    if (got_pt_dynamic) {
        collect_dynamic_tags_from_entries(phdr_entries.data(), phdr_entries.size(), tags);
        LOGD("从 PT_DYNAMIC 收集动态标签：count=%zu", phdr_entries.size());
    }
    // Step 4: 返回结果。
    LOGD("动态标签收集完成：tag_count=%zu", tags->size());
    return true;
}

// ============================================================================
// Section 身份与排序共享函数实现
// ============================================================================

// 组合 name/type/flags 形成分组 key（用于 ordinal 计算）。
/**
 * @brief 构建 section 的分组 key（name/type/flags）。
 * @param sec 目标 section。
 * @return 返回分组 key 字符串。
 */
std::string build_identity_group_key(const zSectionTableElement* sec) {
    if (!sec) {
        return std::string();
    }
    const std::string name = sec->resolved_name.empty() ? "<noname>" : sec->resolved_name;
    return name + "|" + std::to_string(sec->type) + "|" + std::to_string(sec->flags);
}

// 组装 section 的稳定身份标识。
/**
 * @brief 构建 section 的稳定身份标识。
 * @param sec 目标 section。
 * @param ordinal 该 section 在同组内的序号。
 * @return 返回 section 身份信息。
 */
zSectionIdentity build_section_identity(const zSectionTableElement* sec, uint32_t ordinal) {
    zSectionIdentity id;
    if (!sec) {
        return id;
    }
    id.valid = true;
    id.name = sec->resolved_name;
    id.has_name = !id.name.empty();
    id.type = sec->type;
    id.flags = sec->flags;
    id.offset = sec->offset;
    id.size = sec->size;
    id.addralign = sec->addralign;
    id.ordinal = ordinal;
    return id;
}

// 为 section 表中的所有节计算 ordinal（同 name/type/flags 组内递增）。
/**
 * @brief 构建节ordinals。
 * @param sh_table Section Header 表模型。
 * @param out_ordinals 输出ordinals。
 * @return 无返回值。
 */
void build_section_ordinals(const zElfSectionHeaderTable& sh_table,
                            std::vector<uint32_t>* out_ordinals) {
    if (!out_ordinals) {
        return;
    }
    out_ordinals->assign(sh_table.elements.size(), 0);

    // 收集非空节索引并按 offset/addr 排序。
    std::vector<size_t> indices;
    indices.reserve(sh_table.elements.size());
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        const auto* sec = sh_table.elements[idx].get();
        if (!sec || sec->type == SHT_NULL) {
            continue;
        }
        indices.push_back(idx);
    }
    SectionIndexOffsetLess less;
    less.elements = &sh_table.elements;
    std::sort(indices.begin(), indices.end(), less);

    // 按分组 key 分配 ordinal（同组按顺序递增）。
    std::unordered_map<std::string, uint32_t> counters;
    for (size_t idx : indices) {
        const auto* sec = sh_table.elements[idx].get();
        const std::string key = build_identity_group_key(sec);
        const auto it = counters.find(key);
        uint32_t ordinal = 0;
        if (it == counters.end()) {
            counters[key] = 1;
            ordinal = 0;
        } else {
            ordinal = it->second;
            it->second += 1;
        }
        (*out_ordinals)[idx] = ordinal;
    }
}

// 为 section 表中的所有节生成完整身份缓存。
/**
 * @brief 为所有 section 生成完整身份缓存。
 * @param sh_table Section Header 表模型。
 * @param out_ids [输出] identity 列表。
 * @return 无返回值。
 */
void build_section_identity_cache(const zElfSectionHeaderTable& sh_table,
                                  std::vector<zSectionIdentity>* out_ids) {
    if (!out_ids) {
        return;
    }
    // 先计算 ordinals，再逐一生成 identity。
    std::vector<uint32_t> ordinals;
    build_section_ordinals(sh_table, &ordinals);

    out_ids->assign(sh_table.elements.size(), zSectionIdentity{});
    for (size_t idx = 0; idx < sh_table.elements.size(); ++idx) {
        const auto* sec = sh_table.elements[idx].get();
        if (!sec || sec->type == SHT_NULL) {
            continue;
        }
        const uint32_t ordinal = idx < ordinals.size() ? ordinals[idx] : 0;
        (*out_ids)[idx] = build_section_identity(sec, ordinal);
    }
}
