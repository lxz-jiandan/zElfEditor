#ifndef OVERT_ZSECTION_TABLE_ELEMENT_H
#define OVERT_ZSECTION_TABLE_ELEMENT_H

#include "elf.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

class zElf;

/**
 * @brief Section 扩容策略。
 */
enum class ExpandPolicy {
    InPlaceOnly,   ///< 仅允许原地扩容（失败即返回）。
    AllowRelayout  ///< 允许触发布局重排（地址变化可接受）。
};

/**
 * @brief Section 扩容选项。
 */
struct SectionExpandOptions {
    ExpandPolicy policy = ExpandPolicy::AllowRelayout;  ///< 扩容策略（默认允许重排）。
    bool zero_fill = true;                            ///< PROGBITS 扩展时是否补 0。
    uint64_t align = 0;                               ///< 额外对齐需求（0 表示不变）。
    bool update_phdrs = true;                         ///< 是否同步扩展 PT_LOAD。
};

/**
 * @brief Segment 扩容选项。
 */
struct SegmentExpandOptions {
    ExpandPolicy policy = ExpandPolicy::AllowRelayout;  ///< 扩容策略（默认允许重排）。
    int match_index = -1;                             ///< 同类型段匹配序号（-1 表示必须唯一）。
};

/**
 * @brief 文件数据块（section/segment 共享的区间）
 *
 * 多个 section 可以绑定到同一个 data block，实现 alias 语义。
 */
struct zDataBlock {
    Elf64_Off offset = 0;           ///< 文件偏移。
    Elf64_Xword size = 0;           ///< 数据大小。
    Elf64_Xword addralign = 1;      ///< 对齐要求（取绑定节的最大值）。
    bool fixed = false;             ///< 是否为规则固定区间（不可移动）。
    bool has_payload = false;       ///< 是否持有原始字节（data block 作为权威字节源）。
    std::vector<uint8_t> payload;   ///< 原始字节内容。
    std::vector<size_t> bound_sections; ///< 绑定的 section 索引列表。
    std::vector<size_t> bound_phdrs;    ///< 绑定的 program header 索引列表。

    /** @brief 绑定 section 索引（去重）。 */
    void bindSection(size_t idx);

    /** @brief 绑定 program header 索引（去重）。 */
    void bindProgramHeader(size_t idx);
};

/**
 * @brief Section 条目的通用模型基类。
 *
 * 该类保存 `Elf64_Shdr` 的核心字段与解析后的结构化数据，
 * 原始字节由 data_block 统一承载（payload 为唯一字节来源）。
 */
class zSectionTableElement {
public:
    Elf64_Word name = 0;            ///< 节名在 `.shstrtab` 中的偏移。
    Elf64_Word type = SHT_NULL;     ///< 节类型（`SHT_*`）。
    Elf64_Xword flags = 0;          ///< 节标志（`SHF_*`）。
    Elf64_Addr addr = 0;            ///< 虚拟地址 `sh_addr`。
    Elf64_Off offset = 0;           ///< 文件偏移 `sh_offset`。
    Elf64_Xword size = 0;           ///< 节大小 `sh_size`。
    Elf64_Word link = 0;            ///< 关联节索引 `sh_link`。
    Elf64_Word info = 0;            ///< 附加信息 `sh_info`。
    Elf64_Xword addralign = 1;      ///< 对齐约束 `sh_addralign`。
    Elf64_Xword entsize = 0;        ///< 表项大小 `sh_entsize`（若为表类型节）。
    std::string resolved_name;      ///< 解析后的节名字符串。
    std::shared_ptr<zDataBlock> data_block; ///< 绑定的数据块（alias 共享，绑定后为权威数据源）。

    virtual ~zSectionTableElement() = default;

    /** @brief 从字节流解析（基类为写入 data_block payload）。 */
    virtual void parseFromBytes(const uint8_t* data, size_t data_size);

    /** @brief 序列化为字节流（基类直接返回 data_block payload）。 */
    virtual std::vector<uint8_t> toByteArray() const;

    /** @brief 根据 payload/节类型同步 header 相关字段。 */
    virtual void syncHeader();

    /** @brief 转换为原始 `Elf64_Shdr` 结构。 */
    Elf64_Shdr toShdr() const;

    /** @brief 获取解析后的节名。 */
    const std::string& sectionName() const;

    /** @brief 获取节类型。 */
    Elf64_Word sectionType() const;

    /** @brief 获取节标志。 */
    Elf64_Xword sectionFlags() const;

    /** @brief 从原始 `Elf64_Shdr` 反序列化字段。 */
    void fromShdr(const Elf64_Shdr& shdr);

    /** @brief 是否绑定 data block。 */
    bool hasDataBlock() const;

    /** @brief 绑定 data block（同步绑定信息）。 */
    void bindDataBlock(const std::shared_ptr<zDataBlock>& block, size_t section_index);

    /** @brief 绑定 data block（不写回索引）。 */
    void bindDataBlock(const std::shared_ptr<zDataBlock>& block);

    /** @brief 获取数据偏移（优先 data block）。 */
    Elf64_Off dataOffset() const;

    /** @brief 获取数据大小（优先 data block）。 */
    Elf64_Xword dataSize() const;

    /** @brief 设置数据偏移（同步到 data block）。 */
    void setDataOffset(Elf64_Off off);

    /** @brief 设置数据大小（同步到 data block）。 */
    void setDataSize(Elf64_Xword size);

    /** @brief 从 data block 同步 section 的 offset/size。 */
    void syncSectionFromBlock();

    /** @brief 从 section 的 offset/size 同步到 data block。 */
    void syncBlockFromSection();
    /** @brief 判断 data block 是否持有 payload。 */
    bool hasBlockPayload() const;

    /** @brief 从 data block 或文件镜像读取原始字节。 */
    bool readBytes(const std::vector<uint8_t>& file_image,
                   std::vector<uint8_t>* out) const;

    /** @brief 确保 data block payload 已加载（必要时从文件镜像回填）。 */
    bool ensureBlockPayloadFromFile(const std::vector<uint8_t>& file_image, const char* tag);

    /** @brief 设置 data block payload（写入后视为权威字节）。 */
    void setBlockPayload(const std::vector<uint8_t>& bytes);

    /**
     * @brief 扩展当前 section 的大小（默认允许重排）。
     * @param add_bytes 需要增加的字节数。
     * @param opt 扩容选项（默认 InPlaceOnly）。
     * @return 成功返回 true，失败返回 false。
     */
    bool expandSectionSize(uint64_t add_bytes, const SectionExpandOptions& opt = SectionExpandOptions{});

    /**
     * @brief 绑定所属 zElf 与索引（内部使用）。
     * @param owner 所属 zElf 指针。
     * @param index 当前 section 索引。
     */
    void bindOwner(zElf* owner, size_t index);

    /**
     * @brief 获取当前 section 索引（若未绑定返回 0）。
     */
    size_t index() const;

    /**
     * @brief 获取所属 zElf（未绑定返回 nullptr）。
     */
    zElf* owner() const;

private:
    zElf* owner_ = nullptr;  ///< 所属 zElf（用于回调扩容等操作）。
    size_t index_ = 0;       ///< 在 SHT 中的索引位置。
};

// ============================================================================
// 派生类：字符串表节（所有派生类定义在同一文件以减少文件数量）
// ============================================================================

/**
 * @brief 字符串表节模型（`.strtab` / `.dynstr`）。
 */
class zStrTabSection : public zSectionTableElement {
public:
    /**
     * @brief 向字符串表末尾追加一个以 `\0` 结尾的字符串。
     * @param value 要追加的字符串（不含末尾空字符）。
     * @param out_offset [输出] 新字符串在表内的偏移。
     * @return true 成功，false 溢出（payload 超过 UINT32_MAX）。
     */
    bool addString(const std::string& value, uint32_t* out_offset);

    /**
     * @brief 按偏移读取字符串指针。
     * @param off 字符串偏移。
     * @return 成功返回 C 字符串指针，失败返回 `nullptr`。
     */
    const char* getStringAt(uint32_t off) const;
};

// ============================================================================
// 派生类：符号表节
// ============================================================================

/**
 * @brief 符号表节模型（`.symtab` / `.dynsym`）。
 */
class zSymbolSection : public zSectionTableElement {
public:
    std::vector<Elf64_Sym> symbols;  ///< 符号条目列表。

    /** @brief 从节 payload 解析符号表条目。 */
    void parseFromBytes(const uint8_t* data, size_t data_size) override;

    /** @brief 将符号条目序列化为节 payload。 */
    std::vector<uint8_t> toByteArray() const override;

    /** @brief 同步节头元数据（size/entsize）。 */
    void syncHeader() override;

    /** @brief 获取符号条目数量。 */
    size_t symbolCount() const;
};

// ============================================================================
// 派生类：动态节
// ============================================================================

/**
 * @brief `.dynamic` 节的模型封装。
 */
class zDynamicSection : public zSectionTableElement {
public:
    std::vector<Elf64_Dyn> entries;  ///< 动态表条目（DT_*）列表。

    /** @brief 从原始字节解析动态表条目。 */
    void parseFromBytes(const uint8_t* data, size_t data_size) override;

    /** @brief 将动态表条目序列化为字节数组。 */
    std::vector<uint8_t> toByteArray() const override;

    /** @brief 同步 header 元数据（size/entsize 等）。 */
    void syncHeader() override;

    /** @brief 获取当前动态表条目数量。 */
    size_t entryCount() const;
};

// ============================================================================
// 派生类：重定位表节
// ============================================================================

/**
 * @brief 重定位节模型（支持 RELA 与 REL 两种格式）。
 */
class zRelocationSection : public zSectionTableElement {
public:
    std::vector<Elf64_Rela> relocations;      ///< `SHT_RELA` 条目列表。
    std::vector<Elf64_Rel> rel_relocations;   ///< `SHT_REL` 条目列表。

    /** @brief 从节 payload 解析重定位条目。 */
    void parseFromBytes(const uint8_t* data, size_t data_size) override;

    /** @brief 将当前重定位条目序列化为节 payload。 */
    std::vector<uint8_t> toByteArray() const override;

    /** @brief 同步 section header 元数据（size/entsize）。 */
    void syncHeader() override;

    /** @brief 获取当前重定位条目总数。 */
    size_t relocationCount() const;
};

// ============================================================================
// 派生类：GOT 节
// ============================================================================

/**
 * @brief GOT 节模型（`.got` / `.got.plt`）。
 *
 * 默认按 8 字节条目解析（AArch64），若解析失败则保留原始 payload。
 */
class zGotSection : public zSectionTableElement {
public:
    std::vector<Elf64_Addr> entries;  ///< GOT 条目列表。

    /** @brief 从节 payload 解析 GOT 条目。 */
    void parseFromBytes(const uint8_t* data, size_t data_size) override;

    /** @brief 将 GOT 条目序列化为节 payload。 */
    std::vector<uint8_t> toByteArray() const override;

    /** @brief 同步 section header 元数据（size）。 */
    void syncHeader() override;

    /** @brief 获取 GOT 条目数量。 */
    size_t entryCount() const;

private:
    bool parsed_ok_ = false;  ///< 标记是否成功解析为条目数组。
};

// ============================================================================
// 派生类：PLT 节
// ============================================================================

/**
 * @brief PLT 节模型（`.plt` / `.plt.got` / `.plt.sec`）。
 *
 * 仅维护原始字节与条目大小的视图，不强行重写字节内容。
 */
class zPltSection : public zSectionTableElement {
public:
    /** @brief 从节 payload 解析 PLT 视图（保持原始字节不变）。 */
    void parseFromBytes(const uint8_t* data, size_t data_size) override;

    /** @brief 获取 PLT 单元大小（默认 16 字节，AArch64）。 */
    size_t entrySize() const;

    /** @brief 设置 PLT 单元大小（仅影响视图，不改写 payload）。 */
    void setEntrySize(size_t size);

    /** @brief 获取 PLT 单元数量（按 entrySize 估算）。 */
    size_t entryCount() const;

private:
    size_t entry_size_ = 16;  ///< 默认 PLT 单元大小（AArch64）。
};

#endif // OVERT_ZSECTION_TABLE_ELEMENT_H
