#include "zElf.h"
#include "zElfUtils.h"
#include "zLog.h"

#include <algorithm>
#include <cstdio>
#include <limits>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// is_file_backed_section、SectionIndexOffsetLess、build_identity_group_key、
// build_section_ordinals、build_section_identity 已迁移到 zElfUtils.h/cpp。

// 前置声明：解析权限字符串（实现位于本文件后部）。
static Elf64_Word parse_pf_flags_text(const std::string& flags_text);

namespace {

/**
 * @brief 将内存镜像写入到指定文件。
 * @param output_path 输出文件路径。
 * @param image 要写出的文件镜像字节。
 * @param error 可选的错误信息输出。
 * @return 写入成功返回 true，失败返回 false。
 */
bool write_image_to_file(const char* output_path,
                         const std::vector<uint8_t>& image,
                         std::string* error) {
    if (!output_path) {
        if (error) {
            *error = "output path is null";
        }
        return false;
    }
    FILE* fp = std::fopen(output_path, "wb");
    if (!fp) {
        LOGE("Failed to open output file: %s", output_path);
        if (error) {
            *error = std::string("failed to open output file: ") + output_path;
        }
        return false;
    }
    const size_t written = std::fwrite(image.data(), 1, image.size(), fp);
    std::fclose(fp);
    if (written != image.size()) {
        LOGE("Failed to write complete file, written=%zu expected=%zu", written, image.size());
        if (error) {
            *error = "failed to write complete file";
        }
        return false;
    }
    return true;
}

/**
 * @brief 计算两个无符号 64 位整数的最大公约数。
 * @param a 第一个数。
 * @param b 第二个数。
 * @return 返回 a 与 b 的最大公约数。
 */
uint64_t gcd_u64(uint64_t a, uint64_t b) {
    while (b != 0) {
        const uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

/**
 * @brief 获取数值的最大 2 的幂因子（低位 1 的值）。
 * @param value 待分析的数值。
 * @return value 为 0 时返回 0，否则返回最大的 2 次幂因子。
 */
uint64_t max_power_of_two_divisor(uint64_t value) {
    if (value == 0) {
        return 0;
    }
    return value & (~value + 1);
}

/**
 * @brief 根据 section 文件偏移推导 file_align（2 的幂）。
 * @param order 参与统计的 section 索引顺序（按文件顺序）。
 * @param elements Section 表元素列表。
 * @return 推导出的文件对齐粒度；无法推导时返回 0。
 */
Elf64_Off derive_file_align_from_offsets(const std::vector<size_t>& order,
                                         const std::vector<std::unique_ptr<zSectionTableElement>>& elements) {
    // Step 1: 统计所有文件节的 offset gcd。
    uint64_t align_gcd = 0;
    for (size_t idx : order) {
        if (idx >= elements.size()) {
            continue;
        }
        const auto* sec = elements[idx].get();
        if (!sec || sec->offset == 0) {
            continue;
        }
        align_gcd = (align_gcd == 0) ? sec->offset : gcd_u64(align_gcd, sec->offset);
    }
    // Step 2: 提取最大的 2 的幂因子作为 file_align。
    return (Elf64_Off)max_power_of_two_divisor(align_gcd);
}

/**
 * @brief 根据 section 元数据推断其所属 PT_LOAD 段索引。
 * @param sec 目标 section。
 * @param phs Program Header 列表。
 * @return 找到返回段索引，未找到返回 -1。
 */
int find_section_load_index_by_metadata(const zSectionTableElement& sec,
                                        const std::vector<zProgramTableElement>& phs) {
    // Step 1: 仅对 ALLOC 节进行映射推断。
    if ((sec.flags & SHF_ALLOC) == 0 || sec.size == 0) {
        return -1;
    }
    // Step 2: 遍历 PT_LOAD，寻找最匹配的段。
    for (size_t idx = 0; idx < phs.size(); ++idx) {
        const auto& ph = phs[idx];
        if (ph.type != PT_LOAD) {
            continue;
        }
        if (!load_segment_matches_section_flags(ph, sec)) {
            continue;
        }
        if (sec.type != SHT_NOBITS) {
            uint64_t sec_end = 0, ph_end = 0;
            if (!add_u64_checked(sec.offset, sec.size, &sec_end)) continue;
            if (!add_u64_checked(ph.offset, ph.filesz, &ph_end)) continue;
            if (sec.offset >= ph.offset && sec_end <= ph_end) {
                return (int)idx;
            }
        } else if (sec.addr != 0) {
            uint64_t sec_end = 0, ph_end = 0;
            if (!add_u64_checked(sec.addr, sec.size, &sec_end)) continue;
            if (!add_u64_checked(ph.vaddr, ph.memsz, &ph_end)) continue;
            if (sec.addr >= ph.vaddr && sec_end <= ph_end) {
                return (int)idx;
            }
        }
    }
    // Step 3: 未找到匹配段。
    return -1;
}

} // namespace


// 对外重构入口：始终委托到核心实现。
/**
 * @brief 执行 ELF 重构流程并更新内存镜像。
 * 无入参。
 * @return 重构成功返回 true，失败返回 false。
 */
bool zElf::Reconstruction() {
    clearLastError();
    // Step 1: 输出当前镜像状态，用于定位重构起点。
    LOGI("开始重构 ELF，当前文件大小=%zu", file_image_.size());
    // Step 2: 调用核心重构实现，生成新的模型与文件布局。
    const bool ok = reconstructionImpl();
    // Step 3: 输出重构结果（用于调用方判断）。
    if (ok) {
        LOGI("重构完成，文件大小=%zu", file_image_.size());
        relayout_old_sections_.clear();
    } else {
        LOGE("重构失败");
        if (last_error_.empty()) {
            setLastError("reconstruction failed");
        }
    }
    return ok;
}

// ============================================================================
// 高级 API：section()/segment()
// ============================================================================

/**
 * @brief 构造 SectionApi。
 * @param elf 所属 zElf。
 */
zElf::SectionApi::SectionApi(zElf& elf)
    : elf_(elf) {}

/**
 * @brief 列出所有 section（可写）。
 * @return section 指针列表。
 */
std::vector<zSectionTableElement*> zElf::SectionApi::list() {
    std::vector<zSectionTableElement*> out;
    out.reserve(elf_.sh_table_model_.elements.size());
    for (auto& sec : elf_.sh_table_model_.elements) {
        if (sec) {
            out.push_back(sec.get());
        }
    }
    return out;
}

/**
 * @brief 按名称获取 Section（可写）。
 * @param section_name section 名称。
 * @return 返回 Section 指针；不存在返回 nullptr。
 */
zSectionTableElement* zElf::SectionApi::get(const std::string& section_name) {
    return elf_.findSectionByName(section_name);
}

/**
 * @brief 追加一个简单 section。
 * @param name section 名称。
 * @param type section 类型。
 * @param flags section 标志。
 * @param addralign 对齐。
 * @param payload section 内容（NOBITS 可为空）。
 * @param out_index [输出] 新 section 索引。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::SectionApi::addSimple(const std::string& name,
                                 Elf64_Word type,
                                 Elf64_Xword flags,
                                 Elf64_Xword addralign,
                                 const std::vector<uint8_t>& payload,
                                 size_t* out_index) {
    const bool ok = elf_.addSectionSimple(name, type, flags, addralign, payload, out_index);
    if (ok) {
        elf_.rebuildSectionBindings();
        elf_.buildLayoutRulesFromCurrent();
    }
    return ok;
}


/**
 * @brief 构造 SegmentApi。
 * @param elf 所属 zElf。
 */
zElf::SegmentApi::SegmentApi(zElf& elf)
    : elf_(elf) {}

/**
 * @brief 列出所有 segment（可写）。
 * @return segment 指针列表。
 */
std::vector<zProgramTableElement*> zElf::SegmentApi::list() {
    std::vector<zProgramTableElement*> out;
    out.reserve(elf_.ph_table_model_.elements.size());
    for (auto& ph : elf_.ph_table_model_.elements) {
        out.push_back(&ph);
    }
    return out;
}

/**
 * @brief 按类型获取 segment（可写）。
 * @param type 段类型。
 * @param match_index 同类型匹配序号（-1 表示必须唯一）。
 * @return 找到返回指针，失败返回 nullptr。
 */
zProgramTableElement* zElf::SegmentApi::getByType(Elf64_Word type, int match_index) {
    std::vector<size_t> matches;
    for (size_t idx = 0; idx < elf_.ph_table_model_.elements.size(); ++idx) {
        if (elf_.ph_table_model_.elements[idx].type == type) {
            matches.push_back(idx);
        }
    }
    if (matches.empty()) {
        return nullptr;
    }
    if (match_index < 0) {
        if (matches.size() != 1) {
            return nullptr;
        }
        return &elf_.ph_table_model_.elements[matches[0]];
    }
    if ((size_t)match_index >= matches.size()) {
        return nullptr;
    }
    return &elf_.ph_table_model_.elements[matches[(size_t)match_index]];
}

/**
 * @brief 追加一个 segment。
 * @param type 段类型。
 * @param flags_text 权限字符串（如 "R_X"）。
 * @param out_index [输出] 新段索引。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::SegmentApi::add(Elf64_Word type, const std::string& flags_text, size_t* out_index) {
    const bool ok = elf_.add_segment(type, flags_text, out_index);
    if (ok) {
        elf_.rebuildSectionBindings();
        elf_.buildLayoutRulesFromCurrent();
    }
    return ok;
}


/**
 * @brief 获取 Section 高级 API。
 * @return SectionApi 实例。
 */
zElf::SectionApi zElf::section() {
    return SectionApi(*this);
}

/**
 * @brief 获取 Segment 高级 API。
 * @return SegmentApi 实例。
 */
zElf::SegmentApi zElf::segment() {
    return SegmentApi(*this);
}

/**
 * @brief 重建 section 绑定关系（索引/数据块/对齐）。
 * @return 无返回值。
 */
void zElf::rebuildSectionBindings() {
    sh_table_model_.bindOwner(this);
    std::unordered_set<zDataBlock*> seen;
    for (auto& sec : sh_table_model_.elements) {
        if (!sec || !sec->data_block) {
            continue;
        }
        if (seen.insert(sec->data_block.get()).second) {
            sec->data_block->bound_sections.clear();
            sec->data_block->bound_phdrs.clear();
            sec->data_block->addralign = 1;
        }
    }
    for (size_t idx = 0; idx < sh_table_model_.elements.size(); ++idx) {
        auto* sec = sh_table_model_.get(idx);
        if (!sec || !sec->data_block) {
            continue;
        }
        sec->data_block->bindSection(idx);
        const Elf64_Xword align = sec->addralign == 0 ? 1 : sec->addralign;
        if (sec->data_block->addralign < align) {
            sec->data_block->addralign = align;
        }
    }
}

// 保存 ELF：写出 file_image_。
/**
 * @brief 重构当前 ELF 并写出到文件。
 * @param output_path 输出文件路径。
 * @return 保存成功返回 true，失败返回 false。
 */
bool zElf::save(const char* output_path) {
    if (!output_path) {
        setLastError("output path is null");
        return false;
    }
    clearLastError();
    LOGI("准备保存 ELF：%s", output_path);
    // Step 2: 保存前总是执行重构，确保布局一致。
    if (!Reconstruction()) {
        return false;
    }
    // Step 3: 写入文件内容。
    std::string write_error;
    if (!write_image_to_file(output_path, file_image_, &write_error)) {
        setLastError(write_error.empty() ? "failed to write output file" : write_error);
        return false;
    }
    // Step 4: 保存完成。
    LOGI("保存完成：%s（%zu 字节）", output_path, file_image_.size());
    return true;
}

/**
 * @brief 判断当前是否加载了有效的 ELF64 AArch64。
 * 无入参。
 * @return 已加载且头部合法返回 true，否则返回 false。
 */
bool zElf::isLoaded() const {
    // Step 1: 同时校验文件镜像与 ELF Header 解析状态。
    return !file_image_.empty() && header_model_.isElf64AArch64();
}

/**
 * @brief 获取最近一次错误信息。
 * 无入参。
 * @return 返回错误信息字符串的只读引用。
 */
const std::string& zElf::lastError() const {
    return last_error_;
}

/**
 * @brief 清空错误信息。
 * 无入参。
 * @return 无返回值。
 */
void zElf::clearLastError() {
    last_error_.clear();
}

/**
 * @brief 设置错误信息。
 * @param msg 错误描述字符串。
 * @return 无返回值。
 */
void zElf::setLastError(const std::string& msg) {
    last_error_ = msg;
}

/**
 * @brief 获取当前文件镜像的字节大小。
 * 无入参。
 * @return 返回 file_image_ 的长度（字节）。
 */
size_t zElf::fileImageSize() const {
    // Step 1: 返回当前文件镜像字节大小。
    return file_image_.size();
}

/**
 * @brief 获取当前文件镜像的只读指针。
 * 无入参。
 * @return 镜像非空时返回数据指针，否则返回 nullptr。
 */
const uint8_t* zElf::fileImageData() const {
    // Step 1: 空镜像返回 nullptr，否则返回数据指针。
    return file_image_.empty() ? nullptr : file_image_.data();
}

/**
 * @brief 从当前模型提取布局规则（用于重构时复现布局）。
 * 无入参。
 * @return 无返回值。
 */
void zElf::buildLayoutRulesFromCurrent() {
    // Step 1: 初始化规则结构。
    layout_rules_.valid = false;
    layout_rules_.section_file_order.clear();
    layout_rules_.section_load_rules.clear();
    layout_rules_.section_load_rules.reserve(sh_table_model_.elements.size());

    // Step 2: 计算 section ordinals（稳定身份的一部分）。
    std::vector<uint32_t> ordinals;
    build_section_ordinals(sh_table_model_, &ordinals);

    // Step 3: 收集文件节索引（排除 NOBITS/NULL）。
    std::vector<size_t> order;
    order.reserve(sh_table_model_.elements.size());
    for (size_t idx = 0; idx < sh_table_model_.elements.size(); ++idx) {
        const auto* sec = sh_table_model_.elements[idx].get();
        if (!sec) {
            continue;
        }
        if (!is_file_backed_section(sec)) {
            continue;
        }
        order.push_back(idx);
    }

    // Step 4: 按 offset 排序，作为布局顺序规则。
    SectionIndexOffsetLess less;
    less.elements = &sh_table_model_.elements;
    std::sort(order.begin(), order.end(), less);
    layout_rules_.section_file_order.reserve(order.size());
    for (size_t idx : order) {
        const auto* sec = sh_table_model_.elements[idx].get();
        const uint32_t ordinal = idx < ordinals.size() ? ordinals[idx] : 0;
        layout_rules_.section_file_order.push_back(build_section_identity(sec, ordinal));
    }

    // Step 5: 记录首个文件节偏移，用于复现头部 padding。
    layout_rules_.first_section_off = 0;
    if (!order.empty()) {
        const auto* first_sec = sh_table_model_.elements[order.front()].get();
        if (first_sec) {
            layout_rules_.first_section_off = first_sec->offset;
        }
    }

    // Step 6: 推断 file_align（取 offset gcd 的最大 2 的幂因子）。
    layout_rules_.file_align = derive_file_align_from_offsets(order, sh_table_model_.elements);
    if (layout_rules_.file_align == 0) {
        layout_rules_.file_align = 0x10;
    }

    // Step 7: 建立 section -> PT_LOAD 映射规则（稳定身份 + 段元数据）。
    for (size_t idx = 0; idx < sh_table_model_.elements.size(); ++idx) {
        const auto* sec = sh_table_model_.elements[idx].get();
        if (!sec) {
            continue;
        }
        zSectionLoadRule rule;
        const uint32_t ordinal = idx < ordinals.size() ? ordinals[idx] : 0;
        rule.id = build_section_identity(sec, ordinal);
        rule.load_index = find_section_load_index_by_metadata(*sec, ph_table_model_.elements);
        if (rule.load_index >= 0 && (size_t)rule.load_index < ph_table_model_.elements.size()) {
            const auto& ph = ph_table_model_.elements[(size_t)rule.load_index];
            rule.load_flags = ph.flags;
            rule.load_offset = ph.offset;
            rule.load_filesz = ph.filesz;
        }
        layout_rules_.section_load_rules.push_back(rule);
    }

    // Step 8: 完成规则提取并记录日志。
    layout_rules_.valid = true;
    LOGD("布局规则提取完成：order=%zu load_rules=%zu file_align=0x%llx first_off=0x%llx",
         layout_rules_.section_file_order.size(),
         layout_rules_.section_load_rules.size(),
         (unsigned long long)layout_rules_.file_align,
         (unsigned long long)layout_rules_.first_section_off);
}


namespace {
struct LayoutBlock {
    uint64_t start = 0;
    uint64_t size = 0;
    int level = 0;
    std::string label;
    std::vector<LayoutBlock> children;
};

/**
 * @brief 将 PF_R/PF_W/PF_X 转为可读的 "(RWX)" 字符串。
 * @param flags 段权限标志位。
 * @return 返回权限字符串。
 */
static std::string format_ph_flags(uint32_t flags) {
    // Step 1: 将 PF_R/W/X 标志转换为可读字符串。
    const char r = (flags & PF_R) ? 'R' : '_';
    const char w = (flags & PF_W) ? 'W' : '_';
    const char x = (flags & PF_X) ? 'X' : '_';
    return std::string("(") + r + w + x + ")";
}

/**
 * @brief 返回 Program Header 类型的可读描述。
 * @param type 段类型枚举值。
 * @return 返回描述字符串常量。
 */
static const char* program_type_desc(uint32_t type) {
    // Step 1: 根据段类型选择描述字符串，用于布局打印。
    switch (type) {
    case PT_PHDR:
        return "Program Header";
    case PT_INTERP:
        return "Interpreter Path";
    case PT_LOAD:
        return "Loadable Segment";
    case PT_DYNAMIC:
        return "Dynamic Segment";
    case PT_NOTE:
        return "Note";
    case PT_GNU_RELRO:
        return "GNU Read-only After Relocation";
    case PT_GNU_EH_FRAME:
        return "GCC .eh_frame_hdr Segment";
    case PT_GNU_STACK:
        return "GNU Stack (executability)";
    default:
        return "Program Header";
    }
}

/**
 * @brief 比较两个布局块的起始偏移（用于排序）。
 * @param a 第一个布局块。
 * @param b 第二个布局块。
 * @return a.start < b.start 返回 true，否则返回 false。
 */
static bool layout_block_start_less(const LayoutBlock& a, const LayoutBlock& b) {
    // Step 1: 按文件偏移起点排序，用于 print_layout 的可视化输出。
    return a.start < b.start;
}

/**
 * @brief 打印单个布局块的区间与标签。
 * @param block 待打印的布局块。
 * @return 无返回值。
 */
static void print_block_line(const LayoutBlock& block) {
    // Step 1: 空块直接跳过，避免输出噪音。
    if (block.size == 0) {
        return;
    }
    // Step 2: 计算区间并按缩进打印一行描述。
    const uint64_t end = block.start + block.size - 1;
    std::string indent((size_t)block.level * 4, ' ');
    std::printf("%s0x%08llx-0x%08llx    0x%08llx    %s\n",
                indent.c_str(),
                (unsigned long long)block.start,
                (unsigned long long)end,
                (unsigned long long)block.size,
                block.label.c_str());
}
} // namespace

// 打印当前模型视图下的 ELF 布局信息（按文件偏移降序）。
/**
 * @brief 打印当前 ELF 的文件布局视图。
 * 无入参。
 * @return 无返回值。
 */
void zElf::print_layout() {
    if (!isLoaded()) {
        std::printf("ELF file not loaded\n");
        return;
    }

    // Step 1: 初始化顶层块列表，用于收集布局信息。
    std::vector<LayoutBlock> top_blocks;

    // Step 2: 追加 ELF Header 块，用于展示文件头占用区间。
    const uint64_t eh_size = header_model_.raw.e_ehsize;
    if (eh_size > 0) {
        LayoutBlock eh;
        eh.start = 0;
        eh.size = eh_size;
        eh.label = "elf_header";
        top_blocks.push_back(std::move(eh));
    }

    // Step 3: 追加 Program Header Table 块及子条目，展示段布局。
    if (header_model_.raw.e_phoff != 0 && header_model_.raw.e_phnum > 0 && header_model_.raw.e_phentsize > 0) {
        LayoutBlock pht;
        pht.start = header_model_.raw.e_phoff;
        pht.size = (uint64_t)header_model_.raw.e_phnum * header_model_.raw.e_phentsize;
        pht.label = "program_header_table";
        for (size_t idx = 0; idx < ph_table_model_.elements.size(); ++idx) {
            LayoutBlock child;
            child.start = header_model_.raw.e_phoff + (uint64_t)idx * header_model_.raw.e_phentsize;
            child.size = header_model_.raw.e_phentsize;
            const auto& ph = ph_table_model_.elements[idx];
            const std::string flags = format_ph_flags(ph.flags);
            const uint64_t file_size = (uint64_t)ph.filesz;
            const uint64_t file_end = file_size ? ((uint64_t)ph.offset + file_size - 1) : (uint64_t)ph.offset;
            char buf[160];
            std::snprintf(buf,
                          sizeof(buf),
                          "program_table_element[0x%02zx] 0x%08llx-0x%08llx %s %s",
                          idx,
                          (unsigned long long)ph.offset,
                          (unsigned long long)file_end,
                          flags.c_str(),
                          program_type_desc(ph.type));
            child.label = buf;
            pht.children.push_back(std::move(child));
        }
        std::sort(pht.children.begin(), pht.children.end(), layout_block_start_less);
        top_blocks.push_back(std::move(pht));
    }

    // Step 4: 追加各 Section 块，并标注它们被哪些段覆盖。
    for (size_t idx = 0; idx < sh_table_model_.elements.size(); ++idx) {
        const auto& sec = *sh_table_model_.elements[idx];
        if (sec.type == SHT_NOBITS || sec.size == 0) {
            continue;
        }
        LayoutBlock sec_block;
        sec_block.start = sec.offset;
        sec_block.size = sec.size;
        std::string prefix;
        std::string load_prefix;
        std::string other_prefix;
        for (size_t ph_idx = 0; ph_idx < ph_table_model_.elements.size(); ++ph_idx) {
            const auto& ph = ph_table_model_.elements[ph_idx];
            if (ph.filesz == 0) {
                continue;
            }
            const uint64_t ph_begin = ph.offset;
            const uint64_t ph_end = ph.offset + (uint64_t)ph.filesz;
            const uint64_t sec_begin = sec.offset;
            const uint64_t sec_end = sec.offset + (uint64_t)sec.size;
            if (sec_begin >= ph_begin && sec_end <= ph_end) {
                const std::string flags = format_ph_flags(ph.flags);
                char ph_buf[160];
                std::snprintf(ph_buf,
                              sizeof(ph_buf),
                              "program_table_element[0x%02zx] %s %s",
                              ph_idx,
                              flags.c_str(),
                              program_type_desc(ph.type));
                if (ph.type == PT_LOAD) {
                    if (!load_prefix.empty()) {
                        load_prefix.append(" | ");
                    }
                    load_prefix.append(ph_buf);
                } else {
                    if (!other_prefix.empty()) {
                        other_prefix.append(" | ");
                    }
                    other_prefix.append(ph_buf);
                }
            }
        }
        if (!load_prefix.empty()) {
            prefix = load_prefix;
        }
        if (!other_prefix.empty()) {
            if (!prefix.empty()) {
                prefix.append(" | ");
            }
            prefix.append(other_prefix);
        }
        if (!prefix.empty()) {
            prefix.append("    ");
        }
        char buf[200];
        std::snprintf(buf,
                      sizeof(buf),
                      "section[0x%02zx] %s %s",
                      idx,
                      sec.resolved_name.empty() ? "<unnamed>" : sec.resolved_name.c_str(),
                      prefix.c_str());
        sec_block.label = buf;
        top_blocks.push_back(std::move(sec_block));
    }

    // Step 5: 追加 Section Header Table 块及子条目。
    if (header_model_.raw.e_shoff != 0 && header_model_.raw.e_shnum > 0 && header_model_.raw.e_shentsize > 0) {
        LayoutBlock sht;
        sht.start = header_model_.raw.e_shoff;
        sht.size = (uint64_t)header_model_.raw.e_shnum * header_model_.raw.e_shentsize;
        sht.label = "section_header_table";
        for (size_t idx = 0; idx < sh_table_model_.elements.size(); ++idx) {
            LayoutBlock child;
            child.start = header_model_.raw.e_shoff + (uint64_t)idx * header_model_.raw.e_shentsize;
            child.size = header_model_.raw.e_shentsize;
            const auto& sec = *sh_table_model_.elements[idx];
            const char* name = (idx == 0) ? "SHN_UNDEF" :
                               (sec.resolved_name.empty() ? "<unnamed>" : sec.resolved_name.c_str());
            char buf[128];
            std::snprintf(buf,
                          sizeof(buf),
                          "section_table_element[0x%02zx] %s",
                          idx,
                          name);
            child.label = buf;
            sht.children.push_back(std::move(child));
        }
        std::sort(sht.children.begin(), sht.children.end(), layout_block_start_less);
        top_blocks.push_back(std::move(sht));
    }

    // Step 6: 扫描块间空洞并生成 padding 记录（用于可视化对齐空白）。
    std::vector<LayoutBlock> padding_blocks;
    std::vector<LayoutBlock> sorted = top_blocks;
    std::sort(sorted.begin(), sorted.end(), layout_block_start_less);
    for (size_t i = 0; i + 1 < sorted.size(); ++i) {
        const uint64_t cur_end = sorted[i].start + sorted[i].size;
        const uint64_t next_start = sorted[i + 1].start;
        if (next_start > cur_end) {
            LayoutBlock pad;
            pad.start = cur_end;
            pad.size = next_start - cur_end;
            pad.label = "[padding]";
            padding_blocks.push_back(std::move(pad));
        }
    }

    for (auto& pad : padding_blocks) {
        top_blocks.push_back(std::move(pad));
    }

    // Step 7: 全局排序并打印布局。
    std::sort(top_blocks.begin(), top_blocks.end(), layout_block_start_less);

    for (const auto& block : top_blocks) {
        print_block_line(block);
        for (const auto& child : block.children) {
            LayoutBlock child_line = child;
            child_line.level = block.level + 1;
            print_block_line(child_line);
        }
    }
}

// 迁移并扩容 Program Header Table（常用于给新增段预留 phdr 条目）。
/**
 * @brief 迁移并扩容 Program Header Table，必要时写出新文件。
 * @param extra_entries 需要预留的额外 phdr 条目数量。
 * @param output_path 可选输出路径，传 nullptr 表示只更新内存镜像。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::relocate_and_expand_pht(int extra_entries, const char* output_path) {
    clearLastError();
    if (extra_entries <= 0) {
        LOGE("extra_entries must be positive");
        setLastError("extra_entries must be positive");
        return false;
    }

    // Step 1: 追加空的 PHDR 槽位。
    for (int i = 0; i < extra_entries; ++i) {
        zProgramTableElement entry;
        entry.type = PT_NULL;
        ph_table_model_.elements.push_back(entry);
    }

    // Step 2: 计算新的 PHT 偏移并更新 header。
    const Elf64_Off PAGE_SIZE = (Elf64_Off)infer_runtime_page_size_from_phdrs(ph_table_model_.elements);
    const Elf64_Off new_pht_offset = align_up_off((Elf64_Off)currentMaxFileEnd(), PAGE_SIZE);
    header_model_.raw.e_phoff = new_pht_offset;
    header_model_.raw.e_phnum = (Elf64_Half)ph_table_model_.elements.size();

    // Step 3: 同步 PT_PHDR 段信息。
    int pt_phdr_idx = ph_table_model_.findFirstByType(PT_PHDR);
    if (pt_phdr_idx >= 0) {
        auto& pt_phdr = ph_table_model_.elements[pt_phdr_idx];
        pt_phdr.offset = new_pht_offset;
        Elf64_Addr mapped_vaddr = 0;
        for (const auto& ph : ph_table_model_.elements) {
            if (ph.type != PT_LOAD || ph.filesz == 0) {
                continue;
            }
            if (new_pht_offset >= ph.offset && new_pht_offset < ph.offset + ph.filesz) {
                mapped_vaddr = (Elf64_Addr)(ph.vaddr + (new_pht_offset - ph.offset));
                break;
            }
        }
        pt_phdr.vaddr = mapped_vaddr;
        pt_phdr.paddr = pt_phdr.vaddr;
        pt_phdr.filesz = (Elf64_Xword)(ph_table_model_.elements.size() * sizeof(Elf64_Phdr));
        pt_phdr.memsz = pt_phdr.filesz;
        pt_phdr.align = PAGE_SIZE;
    }

    // Step 4: 触发重构并保存。
    if (!Reconstruction()) {
        return false;
    }

    if (!output_path) {
        return true;
    }
    std::string write_error;
    if (!write_image_to_file(output_path, file_image_, &write_error)) {
        setLastError(write_error.empty() ? "failed to write output file" : write_error);
        return false;
    }
    return true;
}


// Header 模型可写访问。
/**
 * @brief 获取 Header 模型的可写引用。
 * 无入参。
 * @return 返回 Header 模型引用。
 */
zElfHeader& zElf::headerModel() {
    // Step 1: 返回 Header 模型可写引用。
    return header_model_;
}

// Program Header 模型可写访问。
/**
 * @brief 获取 Program Header 模型的可写引用。
 * 无入参。
 * @return 返回 Program Header 模型引用。
 */
zElfProgramHeaderTable& zElf::programHeaderModel() {
    // Step 1: 返回 Program Header 模型可写引用。
    return ph_table_model_;
}

// Section Header 模型可写访问。
/**
 * @brief 获取 Section Header 模型的可写引用。
 * 无入参。
 * @return 返回 Section Header 模型引用。
 */
zElfSectionHeaderTable& zElf::sectionHeaderModel() {
    // Step 1: 返回 Section Header 模型可写引用。
    return sh_table_model_;
}

// Header 模型只读访问。
/**
 * @brief 获取 Header 模型的只读引用。
 * 无入参。
 * @return 返回 Header 模型只读引用。
 */
const zElfHeader& zElf::headerModel() const {
    // Step 1: 返回 Header 模型只读引用。
    return header_model_;
}

// Program Header 模型只读访问。
/**
 * @brief 获取 Program Header 模型的只读引用。
 * 无入参。
 * @return 返回 Program Header 模型只读引用。
 */
const zElfProgramHeaderTable& zElf::programHeaderModel() const {
    // Step 1: 返回 Program Header 模型只读引用。
    return ph_table_model_;
}

// Section Header 模型只读访问。
/**
 * @brief 获取 Section Header 模型的只读引用。
 * 无入参。
 * @return 返回 Section Header 模型只读引用。
 */
const zElfSectionHeaderTable& zElf::sectionHeaderModel() const {
    // Step 1: 返回 Section Header 模型只读引用。
    return sh_table_model_;
}

/**
 * @brief 获取指定索引的 Program Header（可写）。
 * @param idx Program Header 索引。
 * @return 索引有效返回指针，否则返回 nullptr。
 */
zProgramTableElement* zElf::getProgramHeader(size_t idx) {
    // Step 1: 边界检查并返回可写指针。
    if (idx >= ph_table_model_.elements.size()) {
        return nullptr;
    }
    return &ph_table_model_.elements[idx];
}

/**
 * @brief 获取指定索引的 Program Header（只读）。
 * @param idx Program Header 索引。
 * @return 索引有效返回指针，否则返回 nullptr。
 */
const zProgramTableElement* zElf::getProgramHeader(size_t idx) const {
    // Step 1: 边界检查并返回只读指针。
    if (idx >= ph_table_model_.elements.size()) {
        return nullptr;
    }
    return &ph_table_model_.elements[idx];
}

/**
 * @brief 查找第一个指定类型的 Program Header（可写）。
 * @param type 段类型枚举值。
 * @return 找到返回指针，否则返回 nullptr。
 */
zProgramTableElement* zElf::findFirstProgramHeader(Elf64_Word type) {
    // Step 1: 查询首个匹配类型的 Program Header。
    const int idx = ph_table_model_.findFirstByType(type);
    return idx >= 0 ? &ph_table_model_.elements[(size_t)idx] : nullptr;
}

/**
 * @brief 查找第一个指定类型的 Program Header（只读）。
 * @param type 段类型枚举值。
 * @return 找到返回指针，否则返回 nullptr。
 */
const zProgramTableElement* zElf::findFirstProgramHeader(Elf64_Word type) const {
    // Step 1: 查询首个匹配类型的 Program Header（只读）。
    const int idx = ph_table_model_.findFirstByType(type);
    return idx >= 0 ? &ph_table_model_.elements[(size_t)idx] : nullptr;
}

/**
 * @brief 收集所有指定类型的 Program Header 指针（可写）。
 * @param type 段类型枚举值。
 * @return 返回匹配指针列表（可能为空）。
 */
std::vector<zProgramTableElement*> zElf::findAllProgramHeaders(Elf64_Word type) {
    // Step 1: 收集全部匹配类型的 Program Header 指针。
    std::vector<zProgramTableElement*> result;
    for (int idx : ph_table_model_.findAllByType(type)) {
        if (idx >= 0 && (size_t)idx < ph_table_model_.elements.size()) {
            result.push_back(&ph_table_model_.elements[(size_t)idx]);
        }
    }
    return result;
}

/**
 * @brief 收集所有指定类型的 Program Header 指针（只读）。
 * @param type 段类型枚举值。
 * @return 返回匹配指针列表（可能为空）。
 */
std::vector<const zProgramTableElement*> zElf::findAllProgramHeaders(Elf64_Word type) const {
    // Step 1: 收集全部匹配类型的 Program Header 只读指针。
    std::vector<const zProgramTableElement*> result;
    for (int idx : ph_table_model_.findAllByType(type)) {
        if (idx >= 0 && (size_t)idx < ph_table_model_.elements.size()) {
            result.push_back(&ph_table_model_.elements[(size_t)idx]);
        }
    }
    return result;
}

/**
 * @brief 获取指定索引的 Section（可写）。
 * @param idx Section 索引。
 * @return 索引有效返回指针，否则返回 nullptr。
 */
zSectionTableElement* zElf::getSection(size_t idx) {
    // Step 1: 委托 SHT 模型获取可写 section。
    return sh_table_model_.get(idx);
}

/**
 * @brief 获取指定索引的 Section（只读）。
 * @param idx Section 索引。
 * @return 索引有效返回指针，否则返回 nullptr。
 */
const zSectionTableElement* zElf::getSection(size_t idx) const {
    // Step 1: 委托 SHT 模型获取只读 section。
    return sh_table_model_.get(idx);
}

/**
 * @brief 按名称查找 Section（可写）。
 * @param section_name section 名称（解析后的字符串）。
 * @return 找到返回指针，否则返回 nullptr。
 */
zSectionTableElement* zElf::findSectionByName(const std::string& section_name) {
    // Step 1: 按名称查找并返回可写指针。
    const int idx = sh_table_model_.findByName(section_name);
    return idx >= 0 ? sh_table_model_.get((size_t)idx) : nullptr;
}

/**
 * @brief 按名称查找 Section（只读）。
 * @param section_name section 名称（解析后的字符串）。
 * @return 找到返回指针，否则返回 nullptr。
 */
const zSectionTableElement* zElf::findSectionByName(const std::string& section_name) const {
    // Step 1: 按名称查找并返回只读指针。
    const int idx = sh_table_model_.findByName(section_name);
    return idx >= 0 ? sh_table_model_.get((size_t)idx) : nullptr;
}

/**
 * @brief 追加一个 Program Header 条目。
 * @param ph 待追加的 Program Header 条目。
 * @param out_index 可选输出：新条目的索引。
 * @return 追加成功返回 true，否则返回 false。
 */
bool zElf::addProgramHeader(const zProgramTableElement& ph, size_t* out_index) {
    // Step 1: 追加到 Program Header 表。
    ph_table_model_.elements.push_back(ph);
    if (out_index) {
        *out_index = ph_table_model_.elements.size() - 1;
    }
    LOGD("添加 Program Header 成功，当前 phnum=%zu", ph_table_model_.elements.size());
    return true;
}

/**
 * @brief 添加一个简单的 Section（可选 payload）。
 * @param name section 名称。
 * @param type section 类型。
 * @param flags section 标志位。
 * @param addralign 对齐要求（0 表示使用 1）。
 * @param payload section 内容字节（NOBITS 时忽略）。
 * @param out_index 可选输出：新 section 索引。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::addSectionSimple(const std::string& name,
                            Elf64_Word type,
                            Elf64_Xword flags,
                            Elf64_Xword addralign,
                            const std::vector<uint8_t>& payload,
                            size_t* out_index) {
    // Step 1: 参数与依赖校验。
    if (name.empty()) {
        return false;
    }
    if (header_model_.raw.e_shstrndx >= sh_table_model_.elements.size()) {
        return false;
    }
    auto* shstrtab = dynamic_cast<zStrTabSection*>(sh_table_model_.get(header_model_.raw.e_shstrndx));
    if (!shstrtab) {
        return false;
    }
    if (!shstrtab->ensureBlockPayloadFromFile(file_image_, "shstrtab")) {
        return false;
    }

    // Step 2: 构建 section 模型并填充字段。
    auto section = std::make_unique<zSectionTableElement>();
    section->type = type;
    section->flags = flags;
    section->addralign = addralign == 0 ? 1 : addralign;
    section->resolved_name = name;
    uint32_t name_offset = 0;
    if (!shstrtab->addString(name, &name_offset)) {
        LOGE("字符串表溢出，无法添加 section 名称：%s", name.c_str());
        return false;
    }
    // Step 2.1: 若 .shstrtab 扩容导致与后续文件节重叠，则将其移动到文件末尾。
    const Elf64_Off shstr_off = shstrtab->offset;
    const uint64_t shstr_end = (uint64_t)shstrtab->offset + (uint64_t)shstrtab->size;
    uint64_t next_off = std::numeric_limits<uint64_t>::max();
    for (size_t idx = 0; idx < sh_table_model_.elements.size(); ++idx) {
        const auto* sec = sh_table_model_.elements[idx].get();
        if (!sec || sec == shstrtab) {
            continue;
        }
        if (!is_file_backed_section(sec)) {
            continue;
        }
        if (sec->offset > shstr_off) {
            next_off = std::min<uint64_t>(next_off, sec->offset);
        }
    }
    if (next_off != std::numeric_limits<uint64_t>::max() && shstr_end > next_off) {
        uint64_t max_end = 0;
        for (const auto& sec_ptr : sh_table_model_.elements) {
            const auto* sec = sec_ptr.get();
            if (!sec || sec == shstrtab) {
                continue;
            }
            if (!is_file_backed_section(sec)) {
                continue;
            }
            const uint64_t end = (uint64_t)sec->offset + (uint64_t)sec->size;
            if (end > max_end) {
                max_end = end;
            }
        }
        const Elf64_Off align = shstrtab->addralign == 0 ? 1 : (Elf64_Off)shstrtab->addralign;
        const Elf64_Off new_off = align_up_off((Elf64_Off)max_end, align);
        LOGW(".shstrtab 扩容与后续节重叠，迁移：old=0x%llx new=0x%llx size=0x%llx",
             (unsigned long long)shstrtab->offset,
             (unsigned long long)new_off,
             (unsigned long long)shstrtab->size);
        shstrtab->offset = new_off;
        if (shstrtab->data_block) {
            shstrtab->data_block->offset = new_off;
        }
    }
    section->name = name_offset;
    // Step 3: 非 ALLOC 且有 payload 时，预先分配文件偏移（用于后续写回文件）。
    if ((flags & SHF_ALLOC) == 0 && type != SHT_NOBITS && !payload.empty()) {
        section->offset = align_up_off((Elf64_Off)currentMaxFileEnd(), (Elf64_Off)section->addralign);
    }
    if (type != SHT_NOBITS) {
        auto block = std::make_shared<zDataBlock>();
        block->payload = payload;
        block->has_payload = true;
        block->size = block->payload.size();
        block->addralign = section->addralign;
        section->bindDataBlock(block);
        block->offset = section->offset;
    }
    section->syncHeader();

    // Step 4: 追加到 SHT。
    const size_t new_index = sh_table_model_.elements.size();
    sh_table_model_.elements.push_back(std::move(section));
    sh_table_model_.elements.back()->bindOwner(this, new_index);
    if (out_index) {
        *out_index = new_index;
    }
    LOGD("添加 Section 成功：%s index=%zu type=0x%x", name.c_str(), new_index, type);
    return true;
}

/**
 * @brief 按名称扩展指定 section 的 padding。
 * @param section_name 目标 section 名称。
 * @param pad_size 追加的字节数。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::addSectionPaddingByName(const std::string& section_name, size_t pad_size) {
    // Step 1: 根据名称查找 section 并转为索引调用。
    const int idx = sh_table_model_.findByName(section_name);
    if (idx < 0) {
        return false;
    }
    return addSectionPaddingByIndex((size_t)idx, pad_size);
}

/**
 * @brief 按索引扩展指定 section 的 padding。
 * @param idx section 索引。
 * @param pad_size 追加的字节数。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::addSectionPaddingByIndex(size_t idx, size_t pad_size) {
    // Step 1: 参数与对象校验。
    if (pad_size == 0) {
        return true;
    }
    // Step 2: 统一走扩容 API（默认允许重排）。
    const SectionExpandOptions opt{};
    return expandSectionSizeByIndex(idx, (uint64_t)pad_size, opt);
}

/**
 * @brief 扩展指定 Section 的大小（支持原地扩容或重排）。
 * @param idx section 索引。
 * @param add_bytes 需要增加的字节数。
 * @param opt 扩容选项。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::expandSectionSizeByIndex(size_t idx, uint64_t add_bytes, const SectionExpandOptions& opt) {
    // Step 1: 参数与索引校验。
    if (add_bytes == 0) {
        return true;
    }
    auto* section = sh_table_model_.get(idx);
    if (!section) {
        setLastError("expandSectionSize failed: invalid section index");
        return false;
    }
    if (section->type == SHT_NULL) {
        setLastError("expandSectionSize failed: SHT_NULL section");
        return false;
    }

    // Step 2: 禁止 alias 扩容，避免影响多个 section。
    if (section->data_block && section->data_block->bound_sections.size() > 1) {
        for (size_t other : section->data_block->bound_sections) {
            if (other != idx) {
                setLastError("expandSectionSize failed: section shares data block");
                return false;
            }
        }
    }

    // Step 2.1: 允许重排时记录旧 section 快照（仅首次采样）。
    if (opt.policy == ExpandPolicy::AllowRelayout && relayout_old_sections_.empty()) {
        relayout_old_sections_.clear();
        relayout_old_sections_.reserve(sh_table_model_.elements.size());
        for (size_t sidx = 0; sidx < sh_table_model_.elements.size(); ++sidx) {
            const auto* sec = sh_table_model_.elements[sidx].get();
            if (!sec || sec->size == 0) {
                continue;
            }
            if ((sec->flags & SHF_ALLOC) == 0 || sec->addr == 0) {
                continue;
            }
            RelayoutSectionSnapshot snap;
            snap.index = sidx;
            snap.addr = sec->addr;
            snap.size = sec->size;
            relayout_old_sections_.push_back(snap);
        }
        LOGD("重排快照采样完成：count=%zu", relayout_old_sections_.size());
    }

    // Step 3: 计算新 size（可选对齐）。
    uint64_t new_size = 0;
    if (!add_u64_checked(section->size, add_bytes, &new_size)) {
        setLastError("expandSectionSize failed: size overflow");
        return false;
    }
    if (opt.align > 1) {
        new_size = align_up_u64(new_size, opt.align);
    }
    if (new_size == section->size) {
        return true;
    }

    const bool is_nobits = section->type == SHT_NOBITS;
    const bool is_alloc = (section->flags & SHF_ALLOC) != 0;

    // Step 4: ALLOC section 必须找到所属 PT_LOAD。
    int load_idx = -1;
    if (is_alloc) {
        load_idx = find_section_load_index_by_metadata(*section, ph_table_model_.elements);
        if (load_idx < 0 || (size_t)load_idx >= ph_table_model_.elements.size()) {
            setLastError("expandSectionSize failed: cannot find PT_LOAD for section");
            return false;
        }
    }

    // Step 4.1: 记录扩容前后文件区间与下一个文件节起点。
    uint64_t sec_end_old = 0;
    uint64_t sec_end_new = 0;
    uint64_t next_file_off = std::numeric_limits<uint64_t>::max();
    if (!is_nobits) {
        if (!add_u64_checked(section->offset, section->size, &sec_end_old) ||
            !add_u64_checked(section->offset, new_size, &sec_end_new)) {
            setLastError("expandSectionSize failed: section end overflow");
            return false;
        }
        for (size_t sidx = 0; sidx < sh_table_model_.elements.size(); ++sidx) {
            const auto* sec = sh_table_model_.elements[sidx].get();
            if (!sec || sec == section) {
                continue;
            }
            if (sec->type == SHT_NOBITS || sec->size == 0) {
                continue;
            }
            if (sec->offset >= sec_end_old) {
                next_file_off = std::min<uint64_t>(next_file_off, sec->offset);
            }
        }
        for (const auto& blob : pending_blobs_) {
            if (blob.bytes.empty() || blob.offset == 0) {
                continue;
            }
            if (blob.offset >= sec_end_old) {
                next_file_off = std::min<uint64_t>(next_file_off, (uint64_t)blob.offset);
            }
        }
    }

    // Step 5: 原地扩容需要空间检查（仅文件节）。
    if (opt.policy == ExpandPolicy::InPlaceOnly && !is_nobits) {
        if (next_file_off != std::numeric_limits<uint64_t>::max() && sec_end_new > next_file_off) {
            setLastError("expandSectionSize failed: no in-place gap");
            return false;
        }
    }

    // Step 6: 同步扩展 PT_LOAD（仅 ALLOC）。
    if (is_alloc && opt.update_phdrs && load_idx >= 0) {
        auto& ph = ph_table_model_.elements[(size_t)load_idx];
        if (section->offset < ph.offset) {
            setLastError("expandSectionSize failed: section offset before segment");
            return false;
        }
        uint64_t new_filesz = ph.filesz;
        uint64_t new_memsz = ph.memsz;
        if (!is_nobits) {
            uint64_t sec_file_end = 0;
            if (!add_u64_checked(section->offset, new_size, &sec_file_end)) {
                setLastError("expandSectionSize failed: filesz overflow");
                return false;
            }
            if (sec_file_end < ph.offset) {
                setLastError("expandSectionSize failed: filesz underflow");
                return false;
            }
            const uint64_t needed_filesz = sec_file_end - ph.offset;
            new_filesz = std::max<uint64_t>(new_filesz, needed_filesz);
        }
        if (section->addr != 0) {
            if (section->addr < ph.vaddr) {
                setLastError("expandSectionSize failed: section addr before segment");
                return false;
            }
            uint64_t sec_mem_end = 0;
            if (!add_u64_checked((uint64_t)section->addr, new_size, &sec_mem_end)) {
                setLastError("expandSectionSize failed: memsz overflow");
                return false;
            }
            const uint64_t needed_memsz = sec_mem_end - (uint64_t)ph.vaddr;
            new_memsz = std::max<uint64_t>(new_memsz, needed_memsz);
        }
        if (new_memsz < new_filesz) {
            new_memsz = new_filesz;
        }

        if (opt.policy == ExpandPolicy::AllowRelayout) {
            uint64_t delta_file = 0;
            uint64_t delta_mem = 0;
            uint64_t cutoff_off = 0;
            bool have_cutoff = false;
            if (!is_nobits &&
                next_file_off != std::numeric_limits<uint64_t>::max() &&
                sec_end_new > next_file_off) {
                delta_file = sec_end_new - next_file_off;
                cutoff_off = next_file_off;
                have_cutoff = true;
            }
            // NOBITS 或仅内存扩展：判断是否与下一个 PT_LOAD 内存区间重叠。
            size_t next_load_idx = ph_table_model_.elements.size();
            for (size_t pidx = 0; pidx < ph_table_model_.elements.size(); ++pidx) {
                const auto& other = ph_table_model_.elements[pidx];
                if (other.type != PT_LOAD || other.offset <= ph.offset) {
                    continue;
                }
                next_load_idx = pidx;
                break;
            }
            if (next_load_idx < ph_table_model_.elements.size()) {
                const auto& next_load = ph_table_model_.elements[next_load_idx];
                const uint64_t mem_end = (uint64_t)ph.vaddr + new_memsz;
                if (mem_end > (uint64_t)next_load.vaddr) {
                    delta_mem = mem_end - (uint64_t)next_load.vaddr;
                    if (!have_cutoff) {
                        cutoff_off = (uint64_t)next_load.offset;
                        have_cutoff = true;
                    }
                }
            }

            if (have_cutoff) {
                uint64_t delta = std::max<uint64_t>(delta_file, delta_mem);
                const uint64_t page_size = std::max<uint64_t>(
                        0x1000, infer_runtime_page_size_from_phdrs(ph_table_model_.elements));
                delta = align_up_u64(delta, page_size);
                if (delta == 0) {
                    delta = std::max<uint64_t>(delta_file, delta_mem);
                }

                LOGW("扩容触发段后移：cutoff=0x%llx delta=0x%llx",
                     (unsigned long long)cutoff_off,
                     (unsigned long long)delta);

                // 1) 后移 PT_LOAD（保持 offset/vaddr 同步移动）。
                for (auto& other : ph_table_model_.elements) {
                    if (other.type != PT_LOAD || other.offset < cutoff_off) {
                        continue;
                    }
                    uint64_t new_off = 0;
                    uint64_t new_vaddr = 0;
                    if (!add_u64_checked(other.offset, delta, &new_off) ||
                        !add_u64_checked(other.vaddr, delta, &new_vaddr)) {
                        setLastError("expandSectionSize failed: PT_LOAD shift overflow");
                        return false;
                    }
                    other.offset = (Elf64_Off)new_off;
                    other.vaddr = (Elf64_Addr)new_vaddr;
                    other.paddr = other.vaddr;
                }

                // 2) 后移 section/file block 与 ALLOC 地址。
                std::unordered_set<zDataBlock*> shifted_blocks;
                for (auto& sec_ptr : sh_table_model_.elements) {
                    if (!sec_ptr || sec_ptr->size == 0) {
                        continue;
                    }
                    if (sec_ptr->offset >= cutoff_off) {
                        if (sec_ptr->data_block) {
                            if (!shifted_blocks.count(sec_ptr->data_block.get())) {
                                uint64_t new_off = 0;
                                if (!add_u64_checked(sec_ptr->data_block->offset, delta, &new_off)) {
                                    setLastError("expandSectionSize failed: block shift overflow");
                                    return false;
                                }
                                sec_ptr->data_block->offset = (Elf64_Off)new_off;
                                shifted_blocks.insert(sec_ptr->data_block.get());
                            }
                            sec_ptr->offset = sec_ptr->data_block->offset;
                        } else {
                            uint64_t new_off = 0;
                            if (!add_u64_checked(sec_ptr->offset, delta, &new_off)) {
                                setLastError("expandSectionSize failed: section offset shift overflow");
                                return false;
                            }
                            sec_ptr->offset = (Elf64_Off)new_off;
                        }
                        if ((sec_ptr->flags & SHF_ALLOC) && sec_ptr->addr != 0) {
                            uint64_t new_addr = 0;
                            if (!add_u64_checked((uint64_t)sec_ptr->addr, delta, &new_addr)) {
                                setLastError("expandSectionSize failed: section addr shift overflow");
                                return false;
                            }
                            sec_ptr->addr = (Elf64_Addr)new_addr;
                        }
                    }
                }

                // 3) 后移待注入 blob。
                for (auto& blob : pending_blobs_) {
                    if (blob.bytes.empty() || blob.offset == 0) {
                        continue;
                    }
                    if (blob.offset >= cutoff_off) {
                        uint64_t new_off = 0;
                        if (!add_u64_checked((uint64_t)blob.offset, delta, &new_off)) {
                            setLastError("expandSectionSize failed: blob shift overflow");
                            return false;
                        }
                        blob.offset = (Elf64_Off)new_off;
                    }
                }
            }
        } else {
            for (size_t pidx = 0; pidx < ph_table_model_.elements.size(); ++pidx) {
                if ((int)pidx == load_idx) {
                    continue;
                }
                const auto& other = ph_table_model_.elements[pidx];
                if (other.type != PT_LOAD) {
                    continue;
                }
                if (other.filesz > 0 &&
                    ranges_overlap_u64((uint64_t)ph.offset, new_filesz,
                                       (uint64_t)other.offset, (uint64_t)other.filesz)) {
                    setLastError("expandSectionSize failed: PT_LOAD file overlap");
                    return false;
                }
                if (other.memsz > 0 &&
                    ranges_overlap_u64((uint64_t)ph.vaddr, new_memsz,
                                       (uint64_t)other.vaddr, (uint64_t)other.memsz)) {
                    setLastError("expandSectionSize failed: PT_LOAD mem overlap");
                    return false;
                }
            }
        }

        ph.filesz = (Elf64_Xword)new_filesz;
        ph.memsz = (Elf64_Xword)new_memsz;
    }

    // Step 7: 更新 section size 与 payload。
    if (!is_nobits) {
        const char* tag = section->resolved_name.empty() ? "<unnamed>" : section->resolved_name.c_str();
        if (!section->ensureBlockPayloadFromFile(file_image_, tag)) {
            setLastError("expandSectionSize failed: cannot load payload");
            return false;
        }
        if (!section->data_block) {
            setLastError("expandSectionSize failed: missing data block");
            return false;
        }
        section->data_block->bindSection(idx);
        section->data_block->payload.resize((size_t)new_size, opt.zero_fill ? 0 : 0);
        section->data_block->has_payload = true;
        section->data_block->size = section->data_block->payload.size();
    }
    section->size = (Elf64_Xword)new_size;
    section->syncHeader();

    // Step 8: 记录扩容策略与布局规则。
    allow_relayout_ = allow_relayout_ || (opt.policy == ExpandPolicy::AllowRelayout);
    buildLayoutRulesFromCurrent();

    LOGD("扩展 Section[%zu] add=0x%llx new_size=0x%llx policy=%s",
         idx,
         (unsigned long long)add_bytes,
         (unsigned long long)new_size,
         opt.policy == ExpandPolicy::InPlaceOnly ? "inplace" : "relayout");
    return true;
}

/**
 * @brief 按名称扩展指定 Section 的大小（支持原地扩容或重排）。
 * @param section_name section 名称。
 * @param add_bytes 需要增加的字节数。
 * @param opt 扩容选项。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::expandSection(const std::string& section_name,
                         uint64_t add_bytes,
                         const SectionExpandOptions& opt) {
    if (section_name.empty()) {
        setLastError("expandSection failed: empty section name");
        return false;
    }
    const int idx = sh_table_model_.findByName(section_name);
    if (idx < 0) {
        setLastError("expandSection failed: section not found");
        return false;
    }
    return expandSectionSizeByIndex((size_t)idx, add_bytes, opt);
}

/**
 * @brief 按类型扩展指定 Segment 的 memsz（支持原地扩容或重排）。
 * @param type 段类型（PT_*）。
 * @param add_memsz 需要增加的 memsz。
 * @param opt 扩容选项（match_index 用于多段同类时指定序号）。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::expandSegment(Elf64_Word type,
                         uint64_t add_memsz,
                         const SegmentExpandOptions& opt) {
    // Step 1: 参数校验。
    if (add_memsz == 0) {
        return true;
    }
    // Step 2: 收集同类型段索引。
    std::vector<size_t> matches;
    for (size_t idx = 0; idx < ph_table_model_.elements.size(); ++idx) {
        if (ph_table_model_.elements[idx].type == type) {
            matches.push_back(idx);
        }
    }
    if (matches.empty()) {
        setLastError("expandSegment failed: segment type not found");
        return false;
    }
    size_t target_idx = 0;
    if (matches.size() == 1 && opt.match_index < 0) {
        target_idx = matches[0];
    } else if (opt.match_index >= 0 && (size_t)opt.match_index < matches.size()) {
        target_idx = matches[(size_t)opt.match_index];
    } else {
        setLastError("expandSegment failed: multiple segments match type, set match_index");
        return false;
    }

    // Step 3: 仅支持 PT_LOAD 扩容（避免破坏非 LOAD 语义）。
    auto& ph = ph_table_model_.elements[target_idx];
    if (ph.type != PT_LOAD) {
        setLastError("expandSegment failed: only PT_LOAD is supported");
        return false;
    }

    // Step 4: 允许重排时记录旧 section 快照（仅首次采样）。
    if (opt.policy == ExpandPolicy::AllowRelayout && relayout_old_sections_.empty()) {
        relayout_old_sections_.clear();
        relayout_old_sections_.reserve(sh_table_model_.elements.size());
        for (size_t sidx = 0; sidx < sh_table_model_.elements.size(); ++sidx) {
            const auto* sec = sh_table_model_.elements[sidx].get();
            if (!sec || sec->size == 0) {
                continue;
            }
            if ((sec->flags & SHF_ALLOC) == 0 || sec->addr == 0) {
                continue;
            }
            RelayoutSectionSnapshot snap;
            snap.index = sidx;
            snap.addr = sec->addr;
            snap.size = sec->size;
            relayout_old_sections_.push_back(snap);
        }
        LOGD("重排快照采样完成：count=%zu", relayout_old_sections_.size());
    }

    // Step 5: 计算新 memsz 并保持 >= filesz。
    uint64_t new_memsz = 0;
    if (!add_u64_checked(ph.memsz, add_memsz, &new_memsz)) {
        setLastError("expandSegment failed: memsz overflow");
        return false;
    }
    if (new_memsz < ph.filesz) {
        new_memsz = ph.filesz;
    }

    // Step 6: 原地扩容需检查与其它 PT_LOAD 的内存重叠。
    if (opt.policy == ExpandPolicy::InPlaceOnly) {
        for (size_t idx = 0; idx < ph_table_model_.elements.size(); ++idx) {
            if (idx == target_idx) {
                continue;
            }
            const auto& other = ph_table_model_.elements[idx];
            if (other.type != PT_LOAD || other.memsz == 0) {
                continue;
            }
            if (ranges_overlap_u64((uint64_t)ph.vaddr, new_memsz,
                                   (uint64_t)other.vaddr, (uint64_t)other.memsz)) {
                setLastError("expandSegment failed: PT_LOAD mem overlap");
                return false;
            }
        }
    } else {
        // Step 6.1: 允许重排时，必要则后移后续 PT_LOAD 并同步 section/blocks。
        size_t next_load_idx = ph_table_model_.elements.size();
        uint64_t next_vaddr = std::numeric_limits<uint64_t>::max();
        for (size_t idx = 0; idx < ph_table_model_.elements.size(); ++idx) {
            const auto& other = ph_table_model_.elements[idx];
            if (other.type != PT_LOAD || other.vaddr <= ph.vaddr) {
                continue;
            }
            if ((uint64_t)other.vaddr < next_vaddr) {
                next_vaddr = (uint64_t)other.vaddr;
                next_load_idx = idx;
            }
        }
        if (next_load_idx < ph_table_model_.elements.size()) {
            const auto& next_load = ph_table_model_.elements[next_load_idx];
            const uint64_t mem_end = (uint64_t)ph.vaddr + new_memsz;
            if (mem_end > (uint64_t)next_load.vaddr) {
                uint64_t delta = mem_end - (uint64_t)next_load.vaddr;
                const uint64_t page_size = std::max<uint64_t>(
                        0x1000, infer_runtime_page_size_from_phdrs(ph_table_model_.elements));
                delta = align_up_u64(delta, page_size);
                if (delta == 0) {
                    delta = mem_end - (uint64_t)next_load.vaddr;
                }
                const uint64_t cutoff_off = (uint64_t)next_load.offset;
                LOGW("扩容触发段后移：cutoff=0x%llx delta=0x%llx",
                     (unsigned long long)cutoff_off,
                     (unsigned long long)delta);

                // 1) 后移 PT_LOAD（保持 offset/vaddr 同步移动）。
                for (auto& other : ph_table_model_.elements) {
                    if (other.type != PT_LOAD || other.offset < cutoff_off) {
                        continue;
                    }
                    uint64_t new_off = 0;
                    uint64_t new_vaddr = 0;
                    if (!add_u64_checked(other.offset, delta, &new_off) ||
                        !add_u64_checked(other.vaddr, delta, &new_vaddr)) {
                        setLastError("expandSegment failed: PT_LOAD shift overflow");
                        return false;
                    }
                    other.offset = (Elf64_Off)new_off;
                    other.vaddr = (Elf64_Addr)new_vaddr;
                    other.paddr = other.vaddr;
                }

                // 2) 后移 section/file block 与 ALLOC 地址。
                std::unordered_set<zDataBlock*> shifted_blocks;
                for (auto& sec_ptr : sh_table_model_.elements) {
                    if (!sec_ptr || sec_ptr->size == 0) {
                        continue;
                    }
                    if (sec_ptr->offset >= cutoff_off) {
                        if (sec_ptr->data_block) {
                            if (!shifted_blocks.count(sec_ptr->data_block.get())) {
                                uint64_t new_off = 0;
                                if (!add_u64_checked(sec_ptr->data_block->offset, delta, &new_off)) {
                                    setLastError("expandSegment failed: block shift overflow");
                                    return false;
                                }
                                sec_ptr->data_block->offset = (Elf64_Off)new_off;
                                shifted_blocks.insert(sec_ptr->data_block.get());
                            }
                            sec_ptr->offset = sec_ptr->data_block->offset;
                        } else {
                            uint64_t new_off = 0;
                            if (!add_u64_checked(sec_ptr->offset, delta, &new_off)) {
                                setLastError("expandSegment failed: section offset shift overflow");
                                return false;
                            }
                            sec_ptr->offset = (Elf64_Off)new_off;
                        }
                        if ((sec_ptr->flags & SHF_ALLOC) && sec_ptr->addr != 0) {
                            uint64_t new_addr = 0;
                            if (!add_u64_checked((uint64_t)sec_ptr->addr, delta, &new_addr)) {
                                setLastError("expandSegment failed: section addr shift overflow");
                                return false;
                            }
                            sec_ptr->addr = (Elf64_Addr)new_addr;
                        }
                    }
                }

                // 3) 后移待注入 blob。
                for (auto& blob : pending_blobs_) {
                    if (blob.bytes.empty() || blob.offset == 0) {
                        continue;
                    }
                    if (blob.offset >= cutoff_off) {
                        uint64_t new_off = 0;
                        if (!add_u64_checked((uint64_t)blob.offset, delta, &new_off)) {
                            setLastError("expandSegment failed: blob shift overflow");
                            return false;
                        }
                        blob.offset = (Elf64_Off)new_off;
                    }
                }
            }
        }
    }

    // Step 7: 回写 memsz 并记录布局。
    ph.memsz = (Elf64_Xword)new_memsz;
    if (ph.memsz < ph.filesz) {
        ph.memsz = ph.filesz;
    }
    allow_relayout_ = allow_relayout_ || (opt.policy == ExpandPolicy::AllowRelayout);
    buildLayoutRulesFromCurrent();

    LOGD("扩展 Segment[%zu] add=0x%llx new_memsz=0x%llx policy=%s",
         target_idx,
         (unsigned long long)add_memsz,
         (unsigned long long)new_memsz,
         opt.policy == ExpandPolicy::InPlaceOnly ? "inplace" : "relayout");
    return true;
}

/**
 * @brief 扩展指定段的 memsz（用于追加零填充）。
 * @param idx Program Header 索引。
 * @param extra_memsz 需要增加的内存大小。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::addZeroFillToSegment(size_t idx, Elf64_Xword extra_memsz) {
    // Step 1: 参数与索引校验。
    if (idx >= ph_table_model_.elements.size()) {
        return false;
    }
    if (extra_memsz == 0) {
        return true;
    }
    // Step 2: 只扩展 memsz，保证不小于 filesz。
    auto& ph = ph_table_model_.elements[idx];
    ph.memsz += extra_memsz;
    if (ph.memsz < ph.filesz) {
        ph.memsz = ph.filesz;
    }
    LOGD("扩展段[%zu] memsz+=0x%llx 新memsz=0x%llx",
         idx,
         (unsigned long long)extra_memsz,
         (unsigned long long)ph.memsz);
    return true;
}

/**
 * @brief 解析形如 "RWX" 的权限字符串为 PF_* 标志位。
 * @param flags_text 权限字符串，至少 3 个字符。
 * @return 解析得到的标志位；非法时返回 0。
 */
static Elf64_Word parse_pf_flags_text(const std::string& flags_text) {
    // Step 1: 基本长度校验，避免访问越界。
    if (flags_text.size() < 3) {
        return 0;
    }
    // Step 2: 按 R/W/X 字符解析权限位。
    Elf64_Word flags = 0;
    if (flags_text[0] == 'R') {
        flags |= PF_R;
    }
    if (flags_text[1] == 'W') {
        flags |= PF_W;
    }
    if (flags_text[2] == 'X') {
        flags |= PF_X;
    }
    return flags;
}

/**
 * @brief 追加一个新的 Program Header 段并初始化偏移/地址。
 * @param type 段类型枚举值。
 * @param flags_text 权限字符串（如 "RWE"）。
 * @param out_index 可选输出：新段索引。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::add_segment(Elf64_Word type,
                       const std::string& flags_text,
                       size_t* out_index) {
    const Elf64_Off page_size = (Elf64_Off)infer_runtime_page_size_from_phdrs(ph_table_model_.elements);

    // Step 0: 检查 PHT 扩容是否覆盖首个文件节；默认允许重排并自动后移。
    const uint64_t phentsize = header_model_.raw.e_phentsize != 0
                               ? (uint64_t)header_model_.raw.e_phentsize
                               : (uint64_t)sizeof(Elf64_Phdr);
    const uint64_t old_pht_size = ph_table_model_.elements.size() * phentsize;
    const uint64_t new_pht_size = (ph_table_model_.elements.size() + 1) * phentsize;
    uint64_t first_section_off = 0;
    if (layout_rules_.valid && layout_rules_.first_section_off > 0) {
        first_section_off = (uint64_t)layout_rules_.first_section_off;
    } else {
        first_section_off = std::numeric_limits<uint64_t>::max();
        for (const auto& sec_ptr : sh_table_model_.elements) {
            const auto* sec = sec_ptr.get();
            if (!sec || !is_file_backed_section(sec)) {
                continue;
            }
            if ((uint64_t)sec->offset < first_section_off) {
                first_section_off = (uint64_t)sec->offset;
            }
        }
        if (first_section_off == std::numeric_limits<uint64_t>::max()) {
            first_section_off = 0;
        }
    }
    if (header_model_.raw.e_phoff > 0 && first_section_off > 0) {
        const uint64_t old_pht_end = (uint64_t)header_model_.raw.e_phoff + old_pht_size;
        const uint64_t new_pht_end = (uint64_t)header_model_.raw.e_phoff + new_pht_size;
        if (new_pht_end > first_section_off) {
            // 触发自动重排：将后续数据整体后移。
            if (relayout_old_sections_.empty()) {
                relayout_old_sections_.clear();
                relayout_old_sections_.reserve(sh_table_model_.elements.size());
                for (size_t idx = 0; idx < sh_table_model_.elements.size(); ++idx) {
                    const auto* sec_ptr = sh_table_model_.elements[idx].get();
                    if (!sec_ptr || sec_ptr->size == 0 || sec_ptr->type == SHT_NULL) {
                        continue;
                    }
                    RelayoutSectionSnapshot snap;
                    snap.index = idx;
                    snap.addr = sec_ptr->addr;
                    snap.size = sec_ptr->size;
                    relayout_old_sections_.push_back(snap);
                }
                LOGD("重排快照采样完成：count=%zu", relayout_old_sections_.size());
            }
            allow_relayout_ = true;

            uint64_t delta = new_pht_end - first_section_off;
            const uint64_t align = page_size != 0
                                   ? (uint64_t)page_size
                                   : ((layout_rules_.valid && layout_rules_.file_align != 0)
                                      ? (uint64_t)layout_rules_.file_align
                                      : 0x10);
            delta = align_up_u64(delta, align);
            if (delta == 0) {
                delta = new_pht_end - first_section_off;
            }
            LOGW("PHT 扩容触发段后移：old_end=0x%llx new_end=0x%llx cutoff=0x%llx delta=0x%llx",
                 (unsigned long long)old_pht_end,
                 (unsigned long long)new_pht_end,
                 (unsigned long long)first_section_off,
                 (unsigned long long)delta);

            // 1) 后移相关 Program Header（保持 offset/vaddr 同步移动）。
            for (auto& other : ph_table_model_.elements) {
                if (other.type == PT_NULL || other.type == PT_PHDR || other.type == PT_GNU_STACK) {
                    continue;
                }
                if (other.offset < first_section_off) {
                    continue;
                }
                uint64_t new_off = 0;
                if (!add_u64_checked(other.offset, delta, &new_off)) {
                    setLastError("add segment failed: phdr offset shift overflow");
                    return false;
                }
                other.offset = (Elf64_Off)new_off;
                if (other.vaddr != 0) {
                    uint64_t new_vaddr = 0;
                    if (!add_u64_checked(other.vaddr, delta, &new_vaddr)) {
                        setLastError("add segment failed: phdr vaddr shift overflow");
                        return false;
                    }
                    other.vaddr = (Elf64_Addr)new_vaddr;
                    other.paddr = other.vaddr;
                }
            }

            // 2) 后移 section/file block 与 ALLOC 地址。
            std::unordered_set<zDataBlock*> shifted_blocks;
            for (auto& sec_ptr : sh_table_model_.elements) {
                if (!sec_ptr || sec_ptr->size == 0) {
                    continue;
                }
                if (sec_ptr->offset >= first_section_off) {
                    if (sec_ptr->data_block) {
                        if (!shifted_blocks.count(sec_ptr->data_block.get())) {
                            uint64_t new_off = 0;
                            if (!add_u64_checked(sec_ptr->data_block->offset, delta, &new_off)) {
                                setLastError("add segment failed: block shift overflow");
                                return false;
                            }
                            sec_ptr->data_block->offset = (Elf64_Off)new_off;
                            shifted_blocks.insert(sec_ptr->data_block.get());
                        }
                        sec_ptr->offset = sec_ptr->data_block->offset;
                    } else {
                        uint64_t new_off = 0;
                        if (!add_u64_checked(sec_ptr->offset, delta, &new_off)) {
                            setLastError("add segment failed: section offset shift overflow");
                            return false;
                        }
                        sec_ptr->offset = (Elf64_Off)new_off;
                    }
                    if ((sec_ptr->flags & SHF_ALLOC) && sec_ptr->addr != 0) {
                        uint64_t new_addr = 0;
                        if (!add_u64_checked((uint64_t)sec_ptr->addr, delta, &new_addr)) {
                            setLastError("add segment failed: section addr shift overflow");
                            return false;
                        }
                        sec_ptr->addr = (Elf64_Addr)new_addr;
                    }
                }
            }

            // 2.1) 若入口地址位于被移动的 ALLOC 节中，更新 e_entry。
            if (header_model_.raw.e_entry != 0 && !relayout_old_sections_.empty()) {
                const uint64_t old_entry = (uint64_t)header_model_.raw.e_entry;
                for (const auto& snap : relayout_old_sections_) {
                    if (snap.size == 0) {
                        continue;
                    }
                    if (old_entry < snap.addr || old_entry >= snap.addr + snap.size) {
                        continue;
                    }
                    const auto* sec = sh_table_model_.get(snap.index);
                    if (!sec || (sec->flags & SHF_ALLOC) == 0) {
                        break;
                    }
                    const uint64_t delta_entry = old_entry - snap.addr;
                    header_model_.raw.e_entry = (Elf64_Addr)((uint64_t)sec->addr + delta_entry);
                    break;
                }
            }

            // 3) 后移待注入 blob。
            for (auto& blob : pending_blobs_) {
                if (blob.offset >= first_section_off) {
                    uint64_t new_off = 0;
                    if (!add_u64_checked(blob.offset, delta, &new_off)) {
                        setLastError("add segment failed: blob shift overflow");
                        return false;
                    }
                    blob.offset = (Elf64_Off)new_off;
                }
            }
        }
    }

    // Step 1: 计算新段的文件偏移与虚拟地址（按类型选择更安全的默认值）。
    Elf64_Off new_off = 0;
    Elf64_Addr new_vaddr = 0;
    Elf64_Xword new_filesz = 0;
    Elf64_Xword new_memsz = 0;
    Elf64_Xword new_align = 0;
    const zProgramTableElement* note_ref = nullptr;
    if (type == PT_NOTE) {
        for (const auto& ph : ph_table_model_.elements) {
            if (ph.type == PT_NOTE && ph.filesz > 0) {
                note_ref = &ph;
                break;
            }
        }
    }
    if (type == PT_LOAD) {
        new_off = align_up_off((Elf64_Off)currentMaxFileEnd(), page_size);
        const uint64_t vaddr_base = (uint64_t)align_up_off((Elf64_Off)currentMaxLoadVaddrEnd(), page_size);
        new_vaddr = (Elf64_Addr)(vaddr_base + ((uint64_t)new_off % (uint64_t)page_size));
        new_align = page_size;
    } else if (note_ref) {
        new_off = note_ref->offset;
        new_vaddr = note_ref->vaddr;
        new_filesz = note_ref->filesz;
        new_memsz = note_ref->memsz;
        new_align = note_ref->align != 0 ? note_ref->align : 4;
    } else {
        new_off = (Elf64_Off)currentMaxFileEnd();
        new_vaddr = 0;
        new_align = (type == PT_NOTE) ? 4 : 1;
    }

    // Step 2: 组装 Program Header 并追加。
    zProgramTableElement ph;
    ph.type = type;
    ph.flags = parse_pf_flags_text(flags_text);
    ph.offset = new_off;
    ph.vaddr = new_vaddr;
    ph.paddr = new_vaddr;
    ph.filesz = new_filesz;
    ph.memsz = new_memsz;
    ph.align = new_align;

    ph_table_model_.elements.push_back(ph);
    if (out_index) {
        *out_index = ph_table_model_.elements.size() - 1;
    }
    LOGD("添加新段 type=0x%x index=%zu off=0x%llx vaddr=0x%llx",
         type,
         ph_table_model_.elements.size() - 1,
         (unsigned long long)ph.offset,
         (unsigned long long)ph.vaddr);
    return true;
}

/**
 * @brief 在指定 PT_LOAD 段中添加一个默认 section。
 * @param name section 名称。
 * @param load_segment_idx 承载该 section 的 PT_LOAD 索引。
 * @param out_index 可选输出：新 section 索引。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::add_section(const std::string& name,
                       size_t load_segment_idx,
                       size_t* out_index) {
    // Step 1: 参数与依赖校验。
    if (load_segment_idx >= ph_table_model_.elements.size()) {
        return false;
    }
    auto& seg = ph_table_model_.elements[load_segment_idx];
    if (seg.type != PT_LOAD) {
        return false;
    }
    if (header_model_.raw.e_shstrndx >= sh_table_model_.elements.size()) {
        return false;
    }
    auto* shstrtab = dynamic_cast<zStrTabSection*>(sh_table_model_.get(header_model_.raw.e_shstrndx));
    if (!shstrtab) {
        return false;
    }

    const Elf64_Off align = 0x10;
    const size_t payload_size = 0x10;

    // Step 2: 计算与下一个 LOAD 的冲突边界。
    uint64_t next_load_off = std::numeric_limits<uint64_t>::max();
    for (const auto& ph : ph_table_model_.elements) {
        if (ph.type != PT_LOAD || ph.offset <= seg.offset) {
            continue;
        }
        next_load_off = std::min<uint64_t>(next_load_off, ph.offset);
    }

    const Elf64_Off sec_off = align_up_off((Elf64_Off)(seg.offset + seg.filesz), align);
    const uint64_t sec_end = (uint64_t)sec_off + payload_size;
    const bool overlap_next_load = next_load_off != std::numeric_limits<uint64_t>::max() &&
                                   sec_end > next_load_off;

    // Step 3: 按是否冲突选择 PROGBITS 或 NOBITS。
    auto section = std::make_unique<zSectionTableElement>();
    section->flags = SHF_ALLOC;
    section->addralign = align;
    if (overlap_next_load) {
        // 回退为 NOBITS，避免与后续 PT_LOAD 文件区间重叠。
        const uint64_t aligned_addr = align_up_off((Elf64_Off)(seg.vaddr + seg.memsz), align);
        section->type = SHT_NOBITS;
        section->size = payload_size;
        section->addr = (Elf64_Addr)aligned_addr;
        section->offset = (Elf64_Off)(seg.offset + (section->addr - seg.vaddr));
    } else {
        section->type = SHT_PROGBITS;
        auto block = std::make_shared<zDataBlock>();
        block->payload.assign(payload_size, 0);
        block->has_payload = true;
        block->size = block->payload.size();
        block->addralign = section->addralign;
        section->bindDataBlock(block);
        section->offset = sec_off;
        section->addr = (Elf64_Addr)(seg.vaddr + (sec_off - seg.offset));
        const Elf64_Off new_end = sec_off + (Elf64_Off)payload_size;
        if (new_end > seg.offset + seg.filesz) {
            seg.filesz = (Elf64_Xword)(new_end - seg.offset);
        }
    }
    section->resolved_name = name;
    uint32_t name_off2 = 0;
    if (!shstrtab->addString(name, &name_off2)) {
        LOGE("字符串表溢出，无法添加 section 名称：%s", name.c_str());
        return false;
    }
    section->name = name_off2;
    section->syncHeader();

    // Step 4: 更新目标段的 memsz。
    if (seg.memsz < seg.filesz) {
        seg.memsz = seg.filesz;
    }
    if (section->type == SHT_NOBITS) {
        const uint64_t sec_mem_end = section->addr + section->size;
        const uint64_t seg_mem_end = seg.vaddr + seg.memsz;
        if (sec_mem_end > seg_mem_end) {
            seg.memsz = (Elf64_Xword)(sec_mem_end - seg.vaddr);
        }
    }

    // Step 5: 追加到 SHT。
    const size_t new_index = sh_table_model_.elements.size();
    sh_table_model_.elements.push_back(std::move(section));
    sh_table_model_.elements.back()->bindOwner(this, new_index);
    if (out_index) {
        *out_index = new_index;
    }
    LOGD("添加 Section 成功：%s index=%zu load=%zu", name.c_str(), new_index, load_segment_idx);
    return true;
}

/**
 * @brief 在最后一个 PT_LOAD 段中添加一个默认 section。
 * @param name section 名称。
 * @param out_index 可选输出：新 section 索引。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::add_section(const std::string& name, size_t* out_index) {
    // Step 1: 选取最后一个 PT_LOAD 作为默认承载段。
    const int idx = get_last_load_segment();
    if (idx < 0) {
        return false;
    }
    return add_section(name, (size_t)idx, out_index);
}

/**
 * @brief 获取首个 PT_LOAD 段索引。
 * 无入参。
 * @return 找到返回索引，否则返回 -1。
 */
int zElf::get_first_load_segment() const {
    // Step 1: 返回首个 PT_LOAD 索引（找不到返回 -1）。
    return ph_table_model_.findFirstByType(PT_LOAD);
}

/**
 * @brief 获取最后一个 PT_LOAD 段索引。
 * 无入参。
 * @return 找到返回索引，否则返回 -1。
 */
int zElf::get_last_load_segment() const {
    // Step 1: 扫描所有 PT_LOAD，选择索引最大的一个。
    int last = -1;
    for (int idx : ph_table_model_.findAllByType(PT_LOAD)) {
        if (idx > last) {
            last = idx;
        }
    }
    // Step 2: 返回结果（无 PT_LOAD 则为 -1）。
    return last;
}

/**
 * @brief 将当前镜像保存到指定路径（relocate 的别名）。
 * @param output_path 输出文件路径。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::relocate(const std::string& output_path) {
    // Step 1: relocate 目前等价于保存当前镜像。
    return save(output_path.c_str());
}

/**
 * @brief 回滚到源文件重新加载。
 * 无入参。
 * @return 成功返回 true，失败返回 false。
 */
bool zElf::backup() {
    // Step 1: 若无源路径，无法回滚。
    if (source_path_.empty()) {
        return false;
    }
    // Step 2: 重新加载原始文件。
    return load_elf_file(source_path_.c_str());
}

/**
 * @brief 析构函数，释放资源（依赖 RAII 容器）。
 * 无入参。
 * @return 无返回值。
 */
zElf::~zElf() {
    // Step 1: 当前无显式资源需要释放（依赖 RAII 容器自动清理）。
}

// ============================================================================
// validate — 轻量 ELF 完整性校验
// ============================================================================

/**
 * @brief 执行轻量一致性校验（header/pht/sht/section）。
 * @param error 可选错误信息输出。
 * @return 校验通过返回 true，失败返回 false。
 */
bool zElf::validate(std::string* error) const {
    const auto fail = [&](const std::string& msg) -> bool {
        if (error) {
            *error = msg;
        }
        return false;
    };

    const size_t image_size = file_image_.size();
    const auto& eh = header_model_.raw;

    // --- 1. Header 基础校验 ---
    if (image_size < sizeof(Elf64_Ehdr)) {
        return fail("file image smaller than ELF header");
    }
    if (!header_model_.isElf64AArch64()) {
        return fail("not a valid ELF64 AArch64 file");
    }

    // --- 2. PHT 边界校验 ---
    if (eh.e_phnum > 0) {
        if (eh.e_phentsize < sizeof(Elf64_Phdr)) {
            return fail("e_phentsize too small");
        }
        uint64_t pht_end = 0;
        if (!mul_u64_checked((uint64_t)eh.e_phnum, (uint64_t)eh.e_phentsize, &pht_end) ||
            !add_u64_checked((uint64_t)eh.e_phoff, pht_end, &pht_end)) {
            return fail("PHT offset+size overflow");
        }
        if (pht_end > image_size) {
            return fail("PHT extends beyond file image");
        }
    }

    // --- 3. SHT 边界校验 ---
    if (eh.e_shnum > 0) {
        if (eh.e_shentsize < sizeof(Elf64_Shdr)) {
            return fail("e_shentsize too small");
        }
        uint64_t sht_end = 0;
        if (!mul_u64_checked((uint64_t)eh.e_shnum, (uint64_t)eh.e_shentsize, &sht_end) ||
            !add_u64_checked((uint64_t)eh.e_shoff, sht_end, &sht_end)) {
            return fail("SHT offset+size overflow");
        }
        if (sht_end > image_size) {
            return fail("SHT extends beyond file image");
        }
        if (eh.e_shstrndx != SHN_UNDEF && eh.e_shstrndx >= eh.e_shnum) {
            return fail("e_shstrndx out of range");
        }
    }

    // --- 4. PT_LOAD 段约束：memsz >= filesz, offset/vaddr 同余 ---
    for (size_t idx = 0; idx < ph_table_model_.elements.size(); ++idx) {
        const auto& ph = ph_table_model_.elements[idx];
        if (ph.type != PT_LOAD) {
            continue;
        }
        if (ph.memsz < ph.filesz) {
            return fail("PT_LOAD[" + std::to_string(idx) + "] memsz < filesz");
        }
        if (ph.filesz > 0) {
            uint64_t seg_end = 0;
            if (!add_u64_checked((uint64_t)ph.offset, (uint64_t)ph.filesz, &seg_end)) {
                return fail("PT_LOAD[" + std::to_string(idx) + "] offset+filesz overflow");
            }
            if (seg_end > image_size) {
                return fail("PT_LOAD[" + std::to_string(idx) + "] extends beyond file image");
            }
        }
        if (ph.align > 1 && is_power_of_two_u64(ph.align)) {
            if ((ph.offset % ph.align) != (ph.vaddr % ph.align)) {
                return fail("PT_LOAD[" + std::to_string(idx) +
                            "] offset/vaddr not congruent mod p_align");
            }
        }
    }

    // --- 5. Section 数据边界校验 ---
    for (size_t idx = 0; idx < sh_table_model_.elements.size(); ++idx) {
        const auto* sec = sh_table_model_.elements[idx].get();
        if (!sec || sec->type == SHT_NULL || sec->type == SHT_NOBITS || sec->size == 0) {
            continue;
        }
        uint64_t sec_end = 0;
        if (!add_u64_checked((uint64_t)sec->offset, (uint64_t)sec->size, &sec_end)) {
            return fail("section[" + std::to_string(idx) + "] offset+size overflow");
        }
        if (sec_end > image_size) {
            return fail("section[" + std::to_string(idx) + "] '" +
                        sec->resolved_name + "' extends beyond file image");
        }
    }

    // --- 6. 动态表基本一致性 ---
    for (size_t idx = 0; idx < sh_table_model_.elements.size(); ++idx) {
        const auto* sec = sh_table_model_.elements[idx].get();
        if (!sec || sec->type != SHT_DYNAMIC) {
            continue;
        }
        const auto* dyn = dynamic_cast<const zDynamicSection*>(sec);
        if (!dyn) {
            break;
        }
        for (const auto& entry : dyn->entries) {
            if (entry.d_tag == DT_NULL) {
                break;
            }
            // DT_STRTAB / DT_SYMTAB 应指向某个 ALLOC section 的 vaddr
            if (entry.d_tag == DT_STRTAB || entry.d_tag == DT_SYMTAB) {
                const uint64_t ptr = (uint64_t)entry.d_un.d_ptr;
                if (ptr == 0) {
                    continue;
                }
                bool found = false;
                for (const auto& s : sh_table_model_.elements) {
                    if (!s || s->size == 0 || (s->flags & SHF_ALLOC) == 0) {
                        continue;
                    }
                    if (ptr >= (uint64_t)s->addr &&
                        ptr < (uint64_t)s->addr + (uint64_t)s->size) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    const char* tag_name = entry.d_tag == DT_STRTAB ? "DT_STRTAB" : "DT_SYMTAB";
                    return fail(std::string(tag_name) +
                                " (0x" + std::to_string(ptr) +
                                ") does not point into any ALLOC section");
                }
            }
        }
        break; // 只校验第一个 SHT_DYNAMIC
    }

    return true;
}
