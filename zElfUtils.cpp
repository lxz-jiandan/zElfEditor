/**
 * @file zElfUtils.cpp
 * @brief ELF 操作公共工具函数实现。
 *
 * 实现需要完整类型定义的共享工具函数，包括段属性推断、
 * 动态标签收集、LOAD 映射等。
 */

#include "zElfUtils.h"
#include "zElf.h"
#include "zLog.h"

#include <cstring>

namespace {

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

// 根据 PT_LOAD 的 p_align 推断运行时页大小（默认 4KB）。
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
        if ((uint64_t)ph.offset + (uint64_t)ph.filesz > file_size) {
            if (error) {
                *error = "PT_DYNAMIC range exceeds file size";
            }
            return false;
        }
        // Step 4: 计算条目数量并拷贝。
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
