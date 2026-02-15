#include "zSectionTableElement.h"
#include "zElf.h"
#include "zLog.h"

#include <climits>
#include <cstring>

// ============================================================================
// 基类实现
// ============================================================================

/**
 * @brief 绑定节。
 * @param idx 索引位置。
 * @return 无返回值。
 */
void zDataBlock::bindSection(size_t idx) {
    // Step 1: 去重绑定 section 索引。
    for (size_t existing : bound_sections) {
        if (existing == idx) {
            return;
        }
    }
    // Step 2: 追加新绑定。
    bound_sections.push_back(idx);
}

/**
 * @brief 绑定Program头部。
 * @param idx 索引位置。
 * @return 无返回值。
 */
void zDataBlock::bindProgramHeader(size_t idx) {
    // Step 1: 去重绑定 program header 索引。
    for (size_t existing : bound_phdrs) {
        if (existing == idx) {
            return;
        }
    }
    // Step 2: 追加新绑定。
    bound_phdrs.push_back(idx);
}

/**
 * @brief 绑定所属 zElf 与索引。
 * @param owner 所属 zElf 指针。
 * @param index 当前 section 索引。
 * @return 无返回值。
 */
void zSectionTableElement::bindOwner(zElf* owner, size_t index) {
    // Step 1: 记录 owner 与索引。
    owner_ = owner;
    index_ = index;
}

/**
 * @brief 获取当前 section 索引。
 * 无入参。
 * @return 返回索引值。
 */
size_t zSectionTableElement::index() const {
    // Step 1: 返回绑定索引。
    return index_;
}

/**
 * @brief 获取所属 zElf 指针。
 * 无入参。
 * @return 返回 owner 指针，未绑定返回 nullptr。
 */
zElf* zSectionTableElement::owner() const {
    // Step 1: 返回 owner 指针。
    return owner_;
}

/**
 * @brief 扩展当前 section 的大小。
 * @param add_bytes 需要增加的字节数。
 * @param opt 扩容选项。
 * @return 成功返回 true，失败返回 false。
 */
bool zSectionTableElement::expandSectionSize(uint64_t add_bytes, const SectionExpandOptions& opt) {
    // Step 1: 仅允许绑定 owner 后调用。
    if (!owner_) {
        LOGE("expandSectionSize failed: section has no owner");
        return false;
    }
    // Step 2: 转交给 zElf 执行实际扩容逻辑。
    return owner_->expandSectionSizeByIndex(index_, add_bytes, opt);
}

// 基类默认解析逻辑：将原始字节保存到 data block payload。
/**
 * @brief 解析从字节。
 * @param data 字节数据指针。
 * @param data_size 大小（字节）。
 * @return 无返回值。
 */
void zSectionTableElement::parseFromBytes(const uint8_t* data, size_t data_size) {
    // Step 1: NOBITS 或空节无需加载 payload。
    if (type == SHT_NOBITS || data_size == 0) {
        return;
    }
    // Step 2: 无 data block 时创建（兜底）。
    if (!data_block) {
        data_block = std::make_shared<zDataBlock>();
        data_block->offset = offset;
        data_block->size = size;
        data_block->addralign = addralign;
    }
    // Step 3: 拷贝原始字节到 block payload。
    data_block->payload.clear();
    if (data && data_size > 0) {
        data_block->payload.assign(data, data + data_size);
        data_block->has_payload = true;
        data_block->size = data_block->payload.size();
    }
}

// 基类默认序列化逻辑：直接返回 data block payload。
/**
 * @brief 序列化 section 为字节数组（默认返回 payload）。
 * 无入参。
 * @return 返回序列化后的字节数组。
 */
std::vector<uint8_t> zSectionTableElement::toByteArray() const {
    if (data_block && data_block->has_payload) {
        return data_block->payload;
    }
    return {};
}

// 同步 header 中与 data block 相关的字段（NOBITS 不占文件内容）。
/**
 * @brief 同步头部。
 * @return 无返回值。
 */
void zSectionTableElement::syncHeader() {
    if (data_block) {
        // Step 1: 非 NOBITS 时，section size 跟随 block。
        if (type != SHT_NOBITS) {
            if (data_block->has_payload) {
                data_block->size = data_block->payload.size();
            }
            size = data_block->size;
        } else {
            data_block->size = size;
        }
    }
}

// 返回解析后的 section 名称。
/**
 * @brief 获取解析后的 section 名称。
 * 无入参。
 * @return 返回 section 名称字符串引用。
 */
const std::string& zSectionTableElement::sectionName() const {
    // Step 1: 返回解析后的节名字符串。
    return resolved_name;
}

// 返回 section 类型。
/**
 * @brief 获取 section 类型。
 * 无入参。
 * @return 返回 section 类型值。
 */
Elf64_Word zSectionTableElement::sectionType() const {
    // Step 1: 返回节类型字段。
    return type;
}

// 返回 section 标志位。
/**
 * @brief 获取 section 标志位。
 * 无入参。
 * @return 返回 section 标志位。
 */
Elf64_Xword zSectionTableElement::sectionFlags() const {
    // Step 1: 返回节标志位。
    return flags;
}

// 序列化为原始 Elf64_Shdr 结构。
/**
 * @brief 序列化为原始 Elf64_Shdr 结构。
 * 无入参。
 * @return 返回序列化后的 Elf64_Shdr。
 */
Elf64_Shdr zSectionTableElement::toShdr() const {
    // Step 1: 填充原始 section header 字段。
    Elf64_Shdr sh{};
    sh.sh_name = name;
    sh.sh_type = type;
    sh.sh_flags = flags;
    sh.sh_addr = addr;
    sh.sh_offset = dataOffset();
    sh.sh_size = dataSize();
    sh.sh_link = link;
    sh.sh_info = info;
    sh.sh_addralign = addralign;
    sh.sh_entsize = entsize;
    return sh;
}

// 从原始 Elf64_Shdr 反序列化字段。
/**
 * @brief 从原始 Elf64_Shdr 反序列化字段。
 * @param shdr 原始 section header。
 * @return 无返回值。
 */
void zSectionTableElement::fromShdr(const Elf64_Shdr& shdr) {
    // Step 1: 逐字段拷贝。
    name = shdr.sh_name;
    type = shdr.sh_type;
    flags = shdr.sh_flags;
    addr = shdr.sh_addr;
    offset = shdr.sh_offset;
    size = shdr.sh_size;
    link = shdr.sh_link;
    info = shdr.sh_info;
    // Step 2: 保持原始 addralign（允许 0），避免引入额外差异。
    addralign = shdr.sh_addralign;
    entsize = shdr.sh_entsize;
}

/**
 * @brief 判断是否具备Data数据块。
 * @return 成功返回 true，失败返回 false。
 */
bool zSectionTableElement::hasDataBlock() const {
    // Step 1: 判断 data block 是否存在。
    return data_block != nullptr;
}

/**
 * @brief 绑定 data block，并写回 section 索引。
 * @param block 数据块。
 * @param section_index section 索引。
 * @return 无返回值。
 */
void zSectionTableElement::bindDataBlock(const std::shared_ptr<zDataBlock>& block, size_t section_index) {
    // Step 1: 绑定 block。
    data_block = block;
    if (data_block) {
        // Step 2: 回填 block 与 section 的绑定关系。
        data_block->bindSection(section_index);
    }
}

/**
 * @brief 绑定 data block（不写回索引）。
 * @param block 数据块。
 * @return 无返回值。
 */
void zSectionTableElement::bindDataBlock(const std::shared_ptr<zDataBlock>& block) {
    // Step 1: 仅绑定 block，不写回索引。
    data_block = block;
}

/**
 * @brief 获取 data block 的文件偏移（无 block 时回退 section offset）。
 * 无入参。
 * @return 返回文件偏移。
 */
Elf64_Off zSectionTableElement::dataOffset() const {
    // Step 1: 优先使用 data block 的 offset。
    if (data_block) {
        return data_block->offset;
    }
    // Step 2: 回退到 section 本地 offset。
    return offset;
}

/**
 * @brief 获取 data block 的大小（无 block 时回退 section size）。
 * 无入参。
 * @return 返回字节大小。
 */
Elf64_Xword zSectionTableElement::dataSize() const {
    // Step 1: 优先使用 data block 的 size。
    if (data_block) {
        return data_block->size;
    }
    // Step 2: 回退到 section 本地 size。
    return size;
}

/**
 * @brief 设置Data偏移。
 * @param off 文件偏移。
 * @return 无返回值。
 */
void zSectionTableElement::setDataOffset(Elf64_Off off) {
    // Step 1: 更新 section offset。
    offset = off;
    // Step 2: 若绑定 block，同步其 offset。
    if (data_block) {
        data_block->offset = off;
    }
}

/**
 * @brief 设置 data 大小，并同步到 data block。
 * @param sz 新的大小（字节）。
 * @return 无返回值。
 */
void zSectionTableElement::setDataSize(Elf64_Xword sz) {
    // Step 1: 更新 section size。
    size = sz;
    // Step 2: 若绑定 block，同步其 size。
    if (data_block) {
        data_block->size = sz;
    }
}

/**
 * @brief 同步节从数据块。
 * @return 无返回值。
 */
void zSectionTableElement::syncSectionFromBlock() {
    // Step 1: 若绑定 block，则同步 offset/size。
    if (!data_block) {
        return;
    }
    offset = data_block->offset;
    size = data_block->size;
}

/**
 * @brief 同步数据块从节。
 * @return 无返回值。
 */
void zSectionTableElement::syncBlockFromSection() {
    // Step 1: 若绑定 block，则同步其 offset/size。
    if (!data_block) {
        return;
    }
    data_block->offset = offset;
    data_block->size = size;
}

/**
 * @brief 判断是否具备数据块字节内容。
 * @return 成功返回 true，失败返回 false。
 */
bool zSectionTableElement::hasBlockPayload() const {
    return data_block && data_block->has_payload;
}

/**
 * @brief 读取字节。
 * @param file_image ELF 文件镜像字节。
 * @param out 输出结果容器。
 * @return 成功返回 true，失败返回 false。
 */
bool zSectionTableElement::readBytes(const std::vector<uint8_t>& file_image,
                                     std::vector<uint8_t>* out) const {
    if (!out) {
        return false;
    }
    out->clear();
    if (type == SHT_NOBITS || size == 0) {
        return true;
    }
    if (data_block && data_block->has_payload) {
        if (data_block->payload.size() != data_block->size) {
            return false;
        }
        *out = data_block->payload;
        return true;
    }
    const uint64_t begin = data_block ? data_block->offset : offset;
    const uint64_t sz = data_block ? data_block->size : size;
    const uint64_t end = begin + sz;
    if (begin > file_image.size() || end > file_image.size() || end < begin) {
        return false;
    }
    out->assign(file_image.begin() + (size_t)begin, file_image.begin() + (size_t)end);
    return true;
}

/**
 * @brief 确保数据块字节内容从文件。
 * @param file_image ELF 文件镜像字节。
 * @param tag 诊断标签。
 * @return 成功返回 true，失败返回 false。
 */
bool zSectionTableElement::ensureBlockPayloadFromFile(const std::vector<uint8_t>& file_image, const char* tag) {
    if (type == SHT_NOBITS || size == 0) {
        return true;
    }
    if (!data_block) {
        data_block = std::make_shared<zDataBlock>();
        data_block->offset = offset;
        data_block->size = size;
        data_block->addralign = addralign;
    }
    if (data_block->has_payload && data_block->payload.size() == data_block->size) {
        return true;
    }
    std::vector<uint8_t> bytes;
    if (!readBytes(file_image, &bytes)) {
        LOGE("恢复 section payload 失败：%s", tag ? tag : "<unnamed>");
        return false;
    }
    data_block->payload = bytes;
    data_block->has_payload = true;
    data_block->size = bytes.size();
    LOGD("恢复 section payload：%s size=0x%llx",
         tag ? tag : "<unnamed>",
         (unsigned long long)data_block->payload.size());
    return true;
}

/**
 * @brief 设置数据块字节内容。
 * @param bytes 字节数据。
 * @return 无返回值。
 */
void zSectionTableElement::setBlockPayload(const std::vector<uint8_t>& bytes) {
    if (!data_block) {
        data_block = std::make_shared<zDataBlock>();
        data_block->offset = offset;
        data_block->size = size;
        data_block->addralign = addralign;
    }
    data_block->payload = bytes;
    data_block->has_payload = true;
    data_block->size = data_block->payload.size();
}

// ============================================================================
// 派生类实现：zStrTabSection
// ============================================================================

// 向字符串表追加一个以 '\0' 结尾的字符串；溢出时返回 false。
/**
 * @brief 添加String。
 * @param value 动态 tag 值。
 * @param out_offset 输出offset。
 * @return 成功返回 true，失败返回 false。
 */
bool zStrTabSection::addString(const std::string& value, uint32_t* out_offset) {
    // Step 1: 确保 data block 存在并可写。
    if (!data_block) {
        data_block = std::make_shared<zDataBlock>();
    }
    data_block->has_payload = true;
    auto& bytes = data_block->payload;
    // Step 2: 确保字符串表以空字符开头。
    if (bytes.empty()) {
        bytes.push_back('\0');
    }
    // Step 3: 溢出检查 — payload 偏移必须可表示为 uint32_t。
    const size_t new_end = bytes.size() + value.size() + 1;
    if (bytes.size() > UINT32_MAX || new_end > UINT32_MAX) {
        LOGE("字符串表溢出：当前大小=%zu 新增=%zu", bytes.size(), value.size());
        return false;
    }
    // Step 4: 追加字符串与终止符。
    const uint32_t off = static_cast<uint32_t>(bytes.size());
    bytes.insert(bytes.end(), value.begin(), value.end());
    bytes.push_back('\0');
    syncHeader();
    if (out_offset) {
        *out_offset = off;
    }
    return true;
}

// 按偏移获取字符串指针；越界或无 NUL 终止符时返回 nullptr。
/**
 * @brief 获取StringAt。
 * @param off 文件偏移。
 * @return 返回对象指针（失败返回 nullptr）。
 */
const char* zStrTabSection::getStringAt(uint32_t off) const {
    // Step 1: 越界返回 nullptr。
    if (!data_block || !data_block->has_payload || off >= data_block->payload.size()) {
        return nullptr;
    }
    // Step 2: 验证 NUL 终止符存在于 payload 范围内。
    const auto& bytes = data_block->payload;
    const void* nul = std::memchr(bytes.data() + off, '\0',
                                  bytes.size() - off);
    if (!nul) {
        return nullptr;
    }
    // Step 3: 返回偏移位置的指针。
    return reinterpret_cast<const char*>(bytes.data() + off);
}

// ============================================================================
// 派生类实现：zSymbolSection
// ============================================================================

// 解析符号表：读取 payload 并按 Elf64_Sym 切分。
/**
 * @brief 解析从字节。
 * @param data 字节数据指针。
 * @param data_size 大小（字节）。
 * @return 无返回值。
 */
void zSymbolSection::parseFromBytes(const uint8_t* data, size_t data_size) {
    // Step 1: 复用基类读取 payload。
    zSectionTableElement::parseFromBytes(data, data_size);
    symbols.clear();
    if (!data || data_size == 0) {
        return;
    }
    // Step 2: 校验条目大小与对齐。
    const size_t entry_size = entsize == 0 ? sizeof(Elf64_Sym) : (size_t)entsize;
    if (entry_size != sizeof(Elf64_Sym) || (data_size % entry_size) != 0) {
        return;
    }
    // Step 3: 拷贝条目数组。
    const size_t count = data_size / sizeof(Elf64_Sym);
    symbols.resize(count);
    std::memcpy(symbols.data(), data, data_size);
}

// 将符号数组序列化回字节；若未维护 symbols，则回退使用 payload。
/**
 * @brief 将符号表序列化为字节数组。
 * 无入参。
 * @return 返回序列化后的字节数组。
 */
std::vector<uint8_t> zSymbolSection::toByteArray() const {
    // Step 1: 若未维护 symbols，直接回退 payload。
    if (symbols.empty()) {
        return zSectionTableElement::toByteArray();
    }
    // Step 2: 序列化符号表条目。
    std::vector<uint8_t> bytes(symbols.size() * sizeof(Elf64_Sym));
    std::memcpy(bytes.data(), symbols.data(), bytes.size());
    return bytes;
}

// 同步节头：更新 payload、entsize 与 size。
/**
 * @brief 同步头部。
 * @return 无返回值。
 */
void zSymbolSection::syncHeader() {
    // Step 1: 同步 payload 与 entsize。
    setBlockPayload(toByteArray());
    entsize = sizeof(Elf64_Sym);
    // Step 2: 同步 size。
    zSectionTableElement::syncHeader();
}

// 返回符号数量。
/**
 * @brief 返回符号条目数量。
 * 无入参。
 * @return 返回符号条目数。
 */
size_t zSymbolSection::symbolCount() const {
    // Step 1: 返回符号条目数量。
    return symbols.size();
}

// ============================================================================
// 派生类实现：zDynamicSection
// ============================================================================

// 解析 `.dynamic` 节：先复用基类读取 payload，再按 Elf64_Dyn 切分条目。
/**
 * @brief 解析从字节。
 * @param data 字节数据指针。
 * @param data_size 大小（字节）。
 * @return 无返回值。
 */
void zDynamicSection::parseFromBytes(const uint8_t* data, size_t data_size) {
    // Step 1: 复用基类读取 payload。
    zSectionTableElement::parseFromBytes(data, data_size);
    entries.clear();
    if (!data || data_size == 0) {
        return;
    }
    // Step 2: 校验条目大小与对齐。
    const size_t entry_size = entsize == 0 ? sizeof(Elf64_Dyn) : (size_t)entsize;
    if (entry_size != sizeof(Elf64_Dyn) || (data_size % entry_size) != 0) {
        return;
    }
    // Step 3: 拷贝动态表条目。
    const size_t count = data_size / sizeof(Elf64_Dyn);
    entries.resize(count);
    std::memcpy(entries.data(), data, data_size);
}

// 将动态条目序列化回字节；若当前未维护 entries，则回退使用基类 payload。
/**
 * @brief 将动态表序列化为字节数组。
 * 无入参。
 * @return 返回序列化后的字节数组。
 */
std::vector<uint8_t> zDynamicSection::toByteArray() const {
    // Step 1: 若未维护 entries，直接回退 payload。
    if (entries.empty()) {
        return zSectionTableElement::toByteArray();
    }
    // Step 2: 序列化动态表条目。
    std::vector<uint8_t> bytes(entries.size() * sizeof(Elf64_Dyn));
    std::memcpy(bytes.data(), entries.data(), bytes.size());
    return bytes;
}

// 同步 section header：确保 payload/entsize 与动态条目一致。
/**
 * @brief 同步头部。
 * @return 无返回值。
 */
void zDynamicSection::syncHeader() {
    // Step 1: 同步 payload 与 entsize。
    setBlockPayload(toByteArray());
    entsize = sizeof(Elf64_Dyn);
    // Step 2: 同步 size。
    zSectionTableElement::syncHeader();
}

// 返回当前动态表条目数。
/**
 * @brief 返回动态表条目数量。
 * 无入参。
 * @return 返回条目数量。
 */
size_t zDynamicSection::entryCount() const {
    // Step 1: 返回动态表条目数量。
    return entries.size();
}

// ============================================================================
// 派生类实现：zRelocationSection
// ============================================================================

// 解析重定位节：根据 section 类型区分 RELA 与 REL。
/**
 * @brief 解析从字节。
 * @param data 字节数据指针。
 * @param data_size 大小（字节）。
 * @return 无返回值。
 */
void zRelocationSection::parseFromBytes(const uint8_t* data, size_t data_size) {
    // Step 1: 复用基类读取 payload。
    zSectionTableElement::parseFromBytes(data, data_size);
    relocations.clear();
    rel_relocations.clear();
    if (!data || data_size == 0) {
        return;
    }
    // Step 2: 按类型解析 REL 或 RELA。
    if (type == SHT_REL) {
        const size_t entry_size = entsize == 0 ? sizeof(Elf64_Rel) : (size_t)entsize;
        if (entry_size != sizeof(Elf64_Rel) || (data_size % entry_size) != 0) {
            return;
        }
        const size_t count = data_size / sizeof(Elf64_Rel);
        rel_relocations.resize(count);
        std::memcpy(rel_relocations.data(), data, data_size);
        return;
    }

    const size_t entry_size = entsize == 0 ? sizeof(Elf64_Rela) : (size_t)entsize;
    if (entry_size != sizeof(Elf64_Rela) || (data_size % entry_size) != 0) {
        return;
    }
    // Step 3: 解析 RELA 条目。
    const size_t count = data_size / sizeof(Elf64_Rela);
    relocations.resize(count);
    std::memcpy(relocations.data(), data, data_size);
}

// 序列化重定位条目：按当前类型输出 REL 或 RELA 字节流。
/**
 * @brief 将重定位表序列化为字节数组。
 * 无入参。
 * @return 返回序列化后的字节数组。
 */
std::vector<uint8_t> zRelocationSection::toByteArray() const {
    // Step 1: 按类型输出 REL 或 RELA。
    if (type == SHT_REL) {
        if (rel_relocations.empty()) {
            return zSectionTableElement::toByteArray();
        }
        std::vector<uint8_t> bytes(rel_relocations.size() * sizeof(Elf64_Rel));
        std::memcpy(bytes.data(), rel_relocations.data(), bytes.size());
        return bytes;
    }
    if (relocations.empty()) {
        return zSectionTableElement::toByteArray();
    }
    // Step 2: 序列化 RELA 条目。
    std::vector<uint8_t> bytes(relocations.size() * sizeof(Elf64_Rela));
    std::memcpy(bytes.data(), relocations.data(), bytes.size());
    return bytes;
}

// 同步 header：更新 payload、entsize 与 size。
/**
 * @brief 同步头部。
 * @return 无返回值。
 */
void zRelocationSection::syncHeader() {
    // Step 1: 同步 payload 与 entsize。
    setBlockPayload(toByteArray());
    entsize = type == SHT_REL ? sizeof(Elf64_Rel) : sizeof(Elf64_Rela);
    // Step 2: 同步 size。
    zSectionTableElement::syncHeader();
}

// 返回当前重定位条目总数。
/**
 * @brief 返回重定位条目数量。
 * 无入参。
 * @return 返回重定位条目数。
 */
size_t zRelocationSection::relocationCount() const {
    // Step 1: 按节类型返回对应条目数量。
    if (type == SHT_REL) {
        return rel_relocations.size();
    }
    return relocations.size();
}

// ============================================================================
// 派生类实现：zGotSection
// ============================================================================

/**
 * @brief 解析从字节。
 * @param data 字节数据指针。
 * @param data_size 大小（字节）。
 * @return 无返回值。
 */
void zGotSection::parseFromBytes(const uint8_t* data, size_t data_size) {
    // Step 1: 复用基类读取 payload，并清空旧条目。
    zSectionTableElement::parseFromBytes(data, data_size);
    entries.clear();
    parsed_ok_ = false;

    // Step 2: 选择条目步长（优先 entsize，否则使用 8 字节）。
    const size_t stride = entsize != 0 ? (size_t)entsize : sizeof(Elf64_Addr);
    if (stride != sizeof(Elf64_Addr) || stride == 0) {
        LOGW("GOT 解析跳过：stride=%zu entsize=0x%llx",
             stride, (unsigned long long)entsize);
        return;
    }
    if (!data || (data_size % stride) != 0) {
        LOGW("GOT 解析跳过：payload_size=0x%llx stride=%zu",
             (unsigned long long)data_size, stride);
        return;
    }

    // Step 3: 按 8 字节条目解析 GOT 数组。
    const size_t count = data_size / stride;
    entries.resize(count);
    if (!entries.empty()) {
        std::memcpy(entries.data(), data, entries.size() * sizeof(Elf64_Addr));
    }
    parsed_ok_ = true;
    LOGD("GOT 解析完成：count=%zu", entries.size());
}

/**
 * @brief 将 GOT 条目序列化为字节数组。
 * 无入参。
 * @return 返回序列化后的字节数组。
 */
std::vector<uint8_t> zGotSection::toByteArray() const {
    // Step 1: 若解析失败，直接回退原始 payload，保证字节不变。
    if (!parsed_ok_) {
        return zSectionTableElement::toByteArray();
    }
    // Step 2: 按条目数组序列化为字节流。
    std::vector<uint8_t> bytes(entries.size() * sizeof(Elf64_Addr));
    if (!bytes.empty()) {
        std::memcpy(bytes.data(), entries.data(), bytes.size());
    }
    return bytes;
}

/**
 * @brief 同步头部。
 * @return 无返回值。
 */
void zGotSection::syncHeader() {
    // Step 1: 同步 payload（若解析失败则保持原始字节）。
    setBlockPayload(toByteArray());
    // Step 2: 同步 size（不强行修改 entsize，保持原始元数据）。
    zSectionTableElement::syncHeader();
}

/**
 * @brief 返回 GOT 条目数量。
 * 无入参。
 * @return 返回条目数量（解析失败则为 0）。
 */
size_t zGotSection::entryCount() const {
    // Step 1: 返回条目数量（若未解析成功则为 0）。
    return parsed_ok_ ? entries.size() : 0;
}

// ============================================================================
// 派生类实现：zPltSection
// ============================================================================

/**
 * @brief 解析从字节。
 * @param data 字节数据指针。
 * @param data_size 大小（字节）。
 * @return 无返回值。
 */
void zPltSection::parseFromBytes(const uint8_t* data, size_t data_size) {
    // Step 1: 复用基类读取 payload（保持原始字节不变）。
    zSectionTableElement::parseFromBytes(data, data_size);
    // Step 2: 若 entsize 合法则用作 PLT 单元大小，否则保留默认值。
    if (entsize != 0 && entsize < (Elf64_Xword)(1ULL << 30)) {
        entry_size_ = (size_t)entsize;
    }
    LOGD("PLT 解析完成：payload=0x%llx entry_size=%zu",
         (unsigned long long)data_size,
         entry_size_);
}

/**
 * @brief 获取 PLT 单元大小。
 * 无入参。
 * @return 返回当前 PLT 单元大小。
 */
size_t zPltSection::entrySize() const {
    // Step 1: 返回当前 PLT 单元大小。
    return entry_size_;
}

/**
 * @brief 设置条目大小。
 * @param size 数据大小。
 * @return 无返回值。
 */
void zPltSection::setEntrySize(size_t size) {
    // Step 1: 防御性设置，避免 0 或异常值。
    if (size == 0 || size > (size_t)(1ULL << 30)) {
        return;
    }
    // Step 2: 更新单元大小，仅影响视图，不改写 payload。
    entry_size_ = size;
}

/**
 * @brief 返回 PLT 单元数量。
 * 无入参。
 * @return 返回条目数量。
 */
size_t zPltSection::entryCount() const {
    // Step 1: 依据 payload 大小估算 PLT 单元数量。
    if (entry_size_ == 0) {
        return 0;
    }
    if (!data_block || !data_block->has_payload) {
        return 0;
    }
    return data_block->payload.size() / entry_size_;
}
