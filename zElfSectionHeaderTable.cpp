#include "zElfSectionHeaderTable.h"
#include "zLog.h"

// 根据 section 类型与名称选择合适的模型派生类（所有类定义在同一文件以减少文件数量）。
static std::unique_ptr<zSectionTableElement> create_section_element_from_shdr(const Elf64_Shdr& raw,
                                                                              const std::string& section_name) {
    // Step 1: 字符串表节优先构造 zStrTabSection。
    if (raw.sh_type == SHT_STRTAB) {
        return std::make_unique<zStrTabSection>();
    }
    // Step 2: 动态节优先构造 zDynamicSection（类型或名称匹配）。
    if (raw.sh_type == SHT_DYNAMIC || section_name == ".dynamic") {
        return std::make_unique<zDynamicSection>();
    }
    // Step 3: 符号表节优先构造 zSymbolSection（类型或名称匹配）。
    if (raw.sh_type == SHT_SYMTAB || raw.sh_type == SHT_DYNSYM ||
        section_name == ".symtab" || section_name == ".dynsym") {
        return std::make_unique<zSymbolSection>();
    }
    // Step 4: 重定位节构造 zRelocationSection（类型或名称前缀匹配）。
    const bool rela_name_match =
            section_name == ".rela" || section_name.rfind(".rela.", 0) == 0;
    const bool rel_name_match =
            section_name == ".rel" || section_name.rfind(".rel.", 0) == 0;
    if (raw.sh_type == SHT_RELA || raw.sh_type == SHT_REL ||
        rela_name_match || rel_name_match) {
        return std::make_unique<zRelocationSection>();
    }
    // Step 5: GOT 节构造 zGotSection（名称前缀匹配 .got）。
    if (section_name.rfind(".got", 0) == 0) {
        return std::make_unique<zGotSection>();
    }
    // Step 6: PLT 节构造 zPltSection（名称前缀匹配 .plt）。
    if (section_name.rfind(".plt", 0) == 0) {
        return std::make_unique<zPltSection>();
    }
    // Step 7: 其余节使用基类模型。
    return std::make_unique<zSectionTableElement>();
}

// 从原始 SHT 与文件字节构建多态 section 模型。
bool zElfSectionHeaderTable::fromRaw(const uint8_t* file_data,
                                     size_t file_size,
                                     const Elf64_Shdr* section_headers,
                                     size_t section_count,
                                     uint16_t shstrndx) {
    // Step 1: 初始化输出并检查输入。
    elements.clear();
    if (!section_headers || section_count == 0) {
        return true;
    }
    LOGD("开始解析 Section Header：count=%zu shstrndx=%u", section_count, shstrndx);

    // Step 2: 定位 .shstrtab，用于解析节名。
    const char* shstr = nullptr;
    size_t shstr_size = 0;
    if (shstrndx < section_count) {
        const Elf64_Shdr& sh = section_headers[shstrndx];
        if ((uint64_t)sh.sh_offset + sh.sh_size <= file_size) {
            shstr = reinterpret_cast<const char*>(file_data + sh.sh_offset);
            shstr_size = sh.sh_size;
        }
    }
    if (!shstr) {
        // 没有 shstrtab 时，resolved_name 会为空，但仍可解析结构。
        LOGW("未找到有效的 .shstrtab，后续节名可能为空");
    }

    // Step 3: 逐节解析，构建多态模型并加载 payload。
    elements.reserve(section_count);
    for (size_t idx = 0; idx < section_count; ++idx) {
        const Elf64_Shdr& raw = section_headers[idx];
        std::string resolved_name;
        if (shstr && raw.sh_name < shstr_size) {
            resolved_name = std::string(shstr + raw.sh_name);
        }
        std::unique_ptr<zSectionTableElement> item = create_section_element_from_shdr(raw, resolved_name);

        item->fromShdr(raw);
        item->resolved_name = std::move(resolved_name);

        if (raw.sh_type != SHT_NOBITS && raw.sh_size > 0) {
            if ((uint64_t)raw.sh_offset + raw.sh_size > file_size) {
                return false;
            }
            item->parseFromBytes(file_data + raw.sh_offset, (size_t)raw.sh_size);
        }
        item->syncHeader();
        item->markPayloadFromFile();
        elements.push_back(std::move(item));
        LOGD("解析 Section[%zu] name=%s type=0x%x off=0x%llx size=0x%llx",
             idx,
             elements.back()->resolved_name.empty() ? "<unnamed>" : elements.back()->resolved_name.c_str(),
             elements.back()->type,
             (unsigned long long)elements.back()->offset,
             (unsigned long long)elements.back()->size);
    }
    // Step 4: 完成汇总。
    LOGD("Section Header 解析完成：%zu 个条目", elements.size());
    return true;
}

// 将 section 模型序列化回原始 SHT。
std::vector<Elf64_Shdr> zElfSectionHeaderTable::toRaw() const {
    // Step 1: 预留输出数组。
    std::vector<Elf64_Shdr> out;
    out.reserve(elements.size());
    // Step 2: 逐节序列化。
    for (const auto& element : elements) {
        out.push_back(element->toShdr());
    }
    return out;
}

// 按节名查找索引（找不到返回 -1）。
int zElfSectionHeaderTable::findByName(const std::string& section_name) const {
    // Step 1: 线性查找名称匹配项。
    for (size_t idx = 0; idx < elements.size(); ++idx) {
        if (elements[idx]->resolved_name == section_name) {
            return (int)idx;
        }
    }
    // Step 2: 找不到返回 -1。
    return -1;
}

// 获取可写 section 对象。
zSectionTableElement* zElfSectionHeaderTable::get(size_t idx) {
    // Step 1: 边界检查后返回可写指针。
    return idx < elements.size() ? elements[idx].get() : nullptr;
}

// 获取只读 section 对象。
const zSectionTableElement* zElfSectionHeaderTable::get(size_t idx) const {
    // Step 1: 边界检查后返回只读指针。
    return idx < elements.size() ? elements[idx].get() : nullptr;
}

