/**
 * @file zElf.h
 * @brief zElf 主类 - ELF 文件操作的统一接口
 *
 * 本类提供 ELF 文件的完整操作接口，包括：
 * - 加载和解析 ELF 文件
 * - 修改 ELF 结构（添加/删除 Section/Segment）
 * - 重构文件布局
 * - 验证文件完整性
 * - 代码和数据注入
 *
 * 设计特点：
 * 1. 单视图架构：Model View（现代 C++ 容器）+ file_image_ 字节镜像
 * 2. 保存前统一重构：不依赖脏标记
 * 3. 零复制加载：直接在内存中操作，避免不必要的复制
 * 4. 类型安全：使用强类型封装，避免原始指针错误
 *
 * @author zElfEditor Team
 * @version 2.0 (2026-02-10)
 */

#ifndef OVERT_ZELF_H
#define OVERT_ZELF_H

#include "elf.h"

#include "zElfHeader.h"
#include "zElfProgramHeaderTable.h"
#include "zElfSectionHeaderTable.h"
#include "zElfUtils.h"
#include "zSectionTableElement.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

// zSectionIdentity 和 zSectionLoadRule 已迁移到 zElfUtils.h

class zElf;
struct ReconstructionContext;

/**
 * @class zElf
 * @brief ELF 文件操作主类
 *
 * 提供完整的 ELF 文件加载、编辑、验证和保存功能。
 * 支持 ELF64 + AArch64 架构，兼容 Android linker。
 */
class zElf {
public:
    // ========================================================================
    // 构造函数和析构函数
    // ========================================================================

    /**
     * @brief 默认构造函数
     * @note 创建空的 zElf 对象，需要后续调用 load_elf_file() 加载文件
     */
    zElf();

    /**
     * @brief 从文件构造
     * @param elf_file_name ELF 文件路径
     * @note 自动加载并解析文件
     */
    explicit zElf(const char* elf_file_name);

    /**
     * @brief 析构函数
     * @note 释放所有分配的内存
     */
    ~zElf();

    // ========================================================================
    // 公共方法 - 文件操作
    // ========================================================================

    /**
     * @brief 从文件加载 ELF
     * @param elf_path ELF 文件路径
     * @return true 成功，false 失败
     * @note 读取整个文件到 file_image_，并构建 Model View
     */
    bool load_elf_file(const char* elf_path);

    /**
     * @brief 打印 ELF 布局信息
     * @note 输出 Program Headers 和 Section Headers 的详细信息到控制台
     */
    void print_layout();

    /**
     * @brief 重定位并扩展 Program Header Table
     * @param extra_entries 需要添加的 Program Header 数量
     * @param output_path 输出文件路径
     * @return true 成功，false 失败
     * @deprecated 请使用 Model View API 进行操作
     */
    bool relocate_and_expand_pht(int extra_entries, const char* output_path);

    /**
     * @brief 注入 VMP 段（从 donor 文件）
     * @param donor_path 提供注入数据的文件路径
     * @param output_path 输出文件路径
     * @return true 成功，false 失败
     * @deprecated 请使用 Model View API 进行操作
     */
    bool inject_vmp_segments(const char* donor_path, const char* output_path);

    /**
     * @brief 重构 ELF 文件
     * @return true 成功，false 失败
     * @note 重新布局所有 Headers、Sections 和 Segments
     * @note 确保满足所有 ELF 约束（offset/vaddr 同余、无冲突等）
     */
    bool Reconstruction();

    /**
     * @brief 保存 ELF 文件
     * @param output_path 输出文件路径
     * @return true 成功，false 失败
     * @note 保存前总是调用 Reconstruction()
     */
    bool save(const char* output_path);

    /**
     * @brief 判断 ELF 是否已成功加载并通过基础格式检查。
     */
    bool isLoaded() const;

    /**
     * @brief 获取最近一次失败的错误信息（成功时为空）。
     */
    const std::string& lastError() const;

    /**
     * @brief 清空最近一次错误信息。
     */
    void clearLastError();

    /**
     * @brief 获取当前文件镜像大小。
     */
    size_t fileImageSize() const;

    /**
     * @brief 获取当前文件镜像只读指针。
     */
    const uint8_t* fileImageData() const;

    /**
     * @brief 验证 ELF 文件完整性
     * @param error [输出] 错误信息（可选）
     * @return true 验证通过，false 验证失败
     * @note 执行 6 层验证：基础、Segment布局、Section映射、符号、PLT/GOT、重解析
     */
    bool validate(std::string* error = nullptr) const;

    // ========================================================================
    // 公共方法 - Model View 访问器
    // ========================================================================

    /**
     * @brief 获取 ELF Header 模型（可修改）
     * @return ELF Header 模型引用
     */
    zElfHeader& headerModel();

    /**
     * @brief 获取 Program Header Table 模型（可修改）
     * @return Program Header Table 模型引用
     */
    zElfProgramHeaderTable& programHeaderModel();

    /**
     * @brief 获取 Section Header Table 模型（可修改）
     * @return Section Header Table 模型引用
     */
    zElfSectionHeaderTable& sectionHeaderModel();

    /**
     * @brief 获取 ELF Header 模型（只读）
     * @return ELF Header 模型常量引用
     */
    const zElfHeader& headerModel() const;

    /**
     * @brief 获取 Program Header Table 模型（只读）
     * @return Program Header Table 模型常量引用
     */
    const zElfProgramHeaderTable& programHeaderModel() const;

    /**
     * @brief 获取 Section Header Table 模型（只读）
     * @return Section Header Table 模型常量引用
     */
    const zElfSectionHeaderTable& sectionHeaderModel() const;

    // ========================================================================
    // 公共方法 - 便捷访问器（段/节）
    // ========================================================================

    /**
     * @brief 按索引获取 Program Header（可写）。
     */
    zProgramTableElement* getProgramHeader(size_t idx);

    /**
     * @brief 按索引获取 Program Header（只读）。
     */
    const zProgramTableElement* getProgramHeader(size_t idx) const;

    /**
     * @brief 按类型获取首个 Program Header（可写）。
     */
    zProgramTableElement* findFirstProgramHeader(Elf64_Word type);

    /**
     * @brief 按类型获取首个 Program Header（只读）。
     */
    const zProgramTableElement* findFirstProgramHeader(Elf64_Word type) const;

    /**
     * @brief 按类型获取全部 Program Header（可写）。
     */
    std::vector<zProgramTableElement*> findAllProgramHeaders(Elf64_Word type);

    /**
     * @brief 按类型获取全部 Program Header（只读）。
     */
    std::vector<const zProgramTableElement*> findAllProgramHeaders(Elf64_Word type) const;

    /**
     * @brief 按索引获取 Section（可写）。
     */
    zSectionTableElement* getSection(size_t idx);

    /**
     * @brief 按索引获取 Section（只读）。
     */
    const zSectionTableElement* getSection(size_t idx) const;

    /**
     * @brief 按名称获取 Section（可写）。
     */
    zSectionTableElement* findSectionByName(const std::string& section_name);

    /**
     * @brief 按名称获取 Section（只读）。
     */
    const zSectionTableElement* findSectionByName(const std::string& section_name) const;

    // ========================================================================
    // 公共方法 - 高级 API 分组（section/segment）
    // ========================================================================

    /**
     * @brief Section 高级 API 入口。
     */
    class SectionApi {
    public:
        /**
         * @brief 构造 SectionApi。
         * @param elf 所属 zElf。
         */
        explicit SectionApi(zElf& elf);

        /**
         * @brief 列出所有 section（可写）。
         * @return section 指针列表。
         */
        std::vector<zSectionTableElement*> list();

        /**
         * @brief 按名称获取 Section（可写）。
         * @param section_name section 名称。
         * @return 返回 Section 指针；不存在返回 nullptr。
         */
        zSectionTableElement* get(const std::string& section_name);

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
        bool addSimple(const std::string& name,
                       Elf64_Word type,
                       Elf64_Xword flags,
                       Elf64_Xword addralign,
                       const std::vector<uint8_t>& payload,
                       size_t* out_index = nullptr);

    private:
        zElf& elf_;
    };

    /**
     * @brief Segment 高级 API 入口。
     */
    class SegmentApi {
    public:
        /**
         * @brief 构造 SegmentApi。
         * @param elf 所属 zElf。
         */
        explicit SegmentApi(zElf& elf);

        /**
         * @brief 列出所有 segment（可写）。
         * @return segment 指针列表。
         */
        std::vector<zProgramTableElement*> list();

        /**
         * @brief 按类型获取 segment（可写）。
         * @param type 段类型。
         * @param match_index 同类型匹配序号（-1 表示必须唯一）。
         * @return 找到返回指针，失败返回 nullptr。
         */
        zProgramTableElement* getByType(Elf64_Word type, int match_index = -1);

        /**
         * @brief 追加一个 segment。
         * @param type 段类型。
         * @param flags_text 权限字符串（如 "R_X"）。
         * @param out_index [输出] 新段索引。
         * @return 成功返回 true，失败返回 false。
         */
        bool add(Elf64_Word type, const std::string& flags_text, size_t* out_index = nullptr);

    private:
        zElf& elf_;
    };

    /**
     * @brief 获取 Section 高级 API。
     */
    SectionApi section();

    /**
     * @brief 获取 Segment 高级 API。
     */
    SegmentApi segment();

    /**
     * @brief 追加一个 Program Header。
     * @param ph 要追加的 Program Header。
     * @param out_index [输出] 新条目索引（可选）。
     */
    bool addProgramHeader(const zProgramTableElement& ph, size_t* out_index = nullptr);

    /**
     * @brief 追加一个普通 Section（默认使用基类节模型）。
     * @param name 节名称（将写入 .shstrtab）。
     * @param type 节类型（SHT_*）。
     * @param flags 节标志（SHF_*）。
     * @param addralign 对齐（sh_addralign）。
     * @param payload 节数据（SHT_NOBITS 可为空）。
     * @param out_index [输出] 新条目索引（可选）。
     */
    bool addSectionSimple(const std::string& name,
                          Elf64_Word type,
                          Elf64_Xword flags,
                          Elf64_Xword addralign,
                          const std::vector<uint8_t>& payload,
                          size_t* out_index = nullptr);

    /**
     * @brief 给指定 Section 追加空白数据（或扩大 NOBITS）。
     */
    bool addSectionPaddingByName(const std::string& section_name, size_t pad_size);

    /**
     * @brief 给指定 Section 追加空白数据（或扩大 NOBITS）。
     */
    bool addSectionPaddingByIndex(size_t idx, size_t pad_size);

    /**
     * @brief 扩展指定 Section 的大小（支持原地扩容或重排）。
     * @param idx section 索引。
     * @param add_bytes 需要增加的字节数。
     * @param opt 扩容选项。
     * @return 成功返回 true，失败返回 false。
     */
    bool expandSectionSizeByIndex(size_t idx, uint64_t add_bytes,
                                  const SectionExpandOptions& opt = SectionExpandOptions{});

    /**
     * @brief 按名称扩展指定 Section 的大小（支持原地扩容或重排）。
     * @param section_name section 名称。
     * @param add_bytes 需要增加的字节数。
     * @param opt 扩容选项。
     * @return 成功返回 true，失败返回 false。
     */
    bool expandSection(const std::string& section_name,
                       uint64_t add_bytes,
                       const SectionExpandOptions& opt = SectionExpandOptions{});

    /**
     * @brief 按类型扩展指定 Segment 的 memsz（支持原地扩容或重排）。
     * @param type 段类型（PT_*）。
     * @param add_memsz 需要增加的 memsz。
     * @param opt 扩容选项（match_index 用于多段同类时指定序号）。
     * @return 成功返回 true，失败返回 false。
     */
    bool expandSegment(Elf64_Word type,
                       uint64_t add_memsz,
                       const SegmentExpandOptions& opt = SegmentExpandOptions{});

    /**
     * @brief 给指定 Program Header 增加零填充的内存大小（仅扩容 memsz）。
     */
    bool addZeroFillToSegment(size_t idx, Elf64_Xword extra_memsz);

    /**
     * @brief 追加一个段（由 p_type 指定）。
     * @param type 段类型（PT_*）。
     * @param flags_text 三字符权限串（如 "R_X"/"RW_"/"R__"）。
     * @param out_index [输出] 新段索引（可选）。
     */
    bool add_segment(Elf64_Word type,
                     const std::string& flags_text,
                     size_t* out_index = nullptr);

    /**
     * @brief 追加一个 Section 并放置到指定 PT_LOAD 内（默认 PROGBITS+ALLOC）。
     * @param name 节名称。
     * @param load_segment_idx PT_LOAD 索引。
     * @param out_index [输出] 新节索引（可选）。
     */
    bool add_section(const std::string& name,
                     size_t load_segment_idx,
                     size_t* out_index = nullptr);

    /**
     * @brief 追加一个 Section（默认放到最后一个 PT_LOAD）。
     */
    bool add_section(const std::string& name, size_t* out_index = nullptr);

    /**
     * @brief 获取第一个 PT_LOAD 索引（不存在返回 -1）。
     */
    int get_first_load_segment() const;

    /**
     * @brief 获取最后一个 PT_LOAD 索引（不存在返回 -1）。
     */
    int get_last_load_segment() const;

    /**
     * @brief 重构并输出文件。
     */
    bool relocate(const std::string& output_path);

    /**
     * @brief 恢复到原始加载状态（重新解析源文件）。
     */
    bool backup();

    // ========================================================================
    // 公共方法 - 注入/扩容辅助数据结构
    // ========================================================================

    struct LoadMergeState {
        int idx = -1;
        Elf64_Off old_offset = 0;
        Elf64_Addr old_vaddr = 0;
        Elf64_Addr old_paddr = 0;
        Elf64_Xword old_filesz = 0;
        Elf64_Xword old_memsz = 0;
        Elf64_Off shift = 0;
        Elf64_Xword new_filesz = 0;
        Elf64_Xword new_memsz = 0;
    };

    struct OldSectionState {
        Elf64_Off offset = 0;
        Elf64_Addr addr = 0;
        Elf64_Word type = SHT_NULL;
        Elf64_Xword flags = 0;
    };

    struct SegmentRelocation {
        Elf64_Off donor_offset = 0;
        Elf64_Xword donor_filesz = 0;
        Elf64_Off new_offset = 0;
        Elf64_Addr donor_vaddr = 0;
        Elf64_Xword donor_memsz = 0;
        Elf64_Addr new_vaddr = 0;
    };

    struct LoadExpansionResult {
        std::vector<LoadMergeState> load_states;
        std::unordered_map<int, size_t> load_state_pos;
        std::unordered_map<int, std::vector<uint64_t>> donor_base_deltas_for_target;
        std::vector<zProgramTableElement> old_ph;
        std::vector<OldSectionState> old_sections;
    };

    // ========================================================================
    // 公共方法 - 注入/扩容封装 API
    // ========================================================================

    /**
     * @brief 计算 LOAD 扩容计划（不直接修改当前对象）
     * @param donor_elf donor ELF（用于计算 donor 段插入对齐与大小）
     * @param target_load_indices target 中可承载注入的 PT_LOAD 索引集合
     * @param donor_for_target_load target->donor 的 LOAD 配对关系
     * @param out_result [输出] 扩容结果（位移映射等）
     */
    bool buildLoadExpansionPlanForInjection(
            const zElf& donor_elf,
            const std::vector<int>& target_load_indices,
            const std::unordered_map<int, std::vector<int>>& donor_for_target_load,
            LoadExpansionResult* out_result);

    /**
     * @brief 按 Section 视角应用扩容（依赖已计算的 LOAD 扩容结果）
     * @param expansion 扩容结果（包含旧 section 快照与位移映射）
     */
    bool expandSectionsForInjection(const LoadExpansionResult& expansion);

    /**
     * @brief 按 LOAD 视角应用扩容（依赖已计算的 LOAD 扩容结果）
     * @param expansion 扩容结果（包含旧 PHDR 快照与位移映射）
     */
    bool expandLoadSegmentsForInjection(const LoadExpansionResult& expansion);

    /**
     * @brief 在段尾追加 donor 数据并合并关键 section，同时建立段迁移映射
     */
    bool appendLoadDataAndMirrorSections(
            const zElf& donor_elf,
            const std::vector<std::pair<int, int>>& donor_target_pairs,
            const LoadExpansionResult& expansion,
            std::vector<SegmentRelocation>* segment_relocations,
            std::unordered_map<uint16_t, uint16_t>* donor_section_index_remap,
            int* mirrored_text_target_idx,
            size_t* mirrored_text_blob_idx,
            size_t* mirrored_text_blob_off,
            size_t* mirrored_text_size);

private:
    // ========================================================================
    // 友元类
    // ========================================================================

    friend class zElfAddressRewriter;
    friend class SectionApi;
    friend class SegmentApi;

    // ========================================================================
    // 私有数据结构
    // ========================================================================

    struct PendingBlob {
        Elf64_Off offset = 0;        ///< 文件偏移（0 表示自动分配）
        Elf64_Addr vaddr = 0;         ///< 虚拟地址（用于地址计算）
        bool executable = false;      ///< 是否可执行（影响段标志位）
        std::vector<uint8_t> bytes;  ///< 数据内容
    };

    struct LayoutRules {
        bool valid = false;                 ///< 是否已完成规则提取。
        uint32_t rule_version = 2;          ///< 规则版本号（便于后续扩展）。
        Elf64_Off file_align = 0x10;        ///< 文件布局的全局最小对齐。
        Elf64_Off first_section_off = 0;    ///< 首个文件节起始偏移（用于复现头部 padding）。
        std::vector<zSectionIdentity> section_file_order; ///< 文件布局顺序（稳定身份）。
        std::vector<zSectionLoadRule> section_load_rules; ///< section -> PT_LOAD 映射规则。
    };

    /**
     * @brief 允许重排时的旧 section 快照（用于 old->new 映射）。
     */
    struct RelayoutSectionSnapshot {
        size_t index = 0;       ///< section 索引。
        Elf64_Addr addr = 0;    ///< 旧虚拟地址。
        Elf64_Xword size = 0;   ///< 旧尺寸。
    };

    // ========================================================================
    // 私有成员 - Model View
    // ========================================================================

    zElfHeader header_model_;

    zElfProgramHeaderTable ph_table_model_;

    zElfSectionHeaderTable sh_table_model_;

    std::vector<uint8_t> file_image_;

    std::string source_path_;

    std::vector<PendingBlob> pending_blobs_;

    LayoutRules layout_rules_;

    bool allow_relayout_ = false;  ///< 是否允许地址变化并触发重排。

    std::vector<RelayoutSectionSnapshot> relayout_old_sections_; ///< 允许重排时的旧 section 快照。

    std::string last_error_;

    // ========================================================================
    // 私有方法
    // ========================================================================

    /**
     * @brief 重构实现（内部）
     * @return true 成功，false 失败
     * @note 执行 10 阶段重构流程，详见 zElfReconstruction.cpp
     */
    bool reconstructionImpl();

    /**
     * @brief 重建 section 绑定关系（索引/数据块/对齐）。
     */
    void rebuildSectionBindings();

    /**
     * @brief 设置错误信息（内部）。
     */
    void setLastError(const std::string& msg);

    /**
     * @brief 重构 Step 1：校验动态标签与准备布局参数。
     * @param ctx 重构上下文（输入/输出）。
     */
    bool reconstructionStep1ValidateAndPrepare(ReconstructionContext* ctx);

    /**
     * @brief 重构 Step 2：保持原始 e_phoff（不迁移 PHT）。
     * @param ctx 重构上下文（输入/输出）。
     */
    bool reconstructionStep2LayoutPht(ReconstructionContext* ctx);

    /**
     * @brief 重构 Step 3：重建 hash/分配 blob/收集快照。
     * @param ctx 重构上下文（输入/输出）。
     */
    bool reconstructionStep3LayoutData(ReconstructionContext* ctx);

    /**
     * @brief 重构 Step 4：Section 映射与段扩展、NOBITS 处理。
     * @param ctx 重构上下文（输入/输出）。
     */
    bool reconstructionStep4LayoutSections(ReconstructionContext* ctx);

    /**
     * @brief 重构 Step 5：输出组装并写回 header/PHT/SHT/sections。
     * @param ctx 重构上下文（输入/输出）。
     */
    bool reconstructionStep5Finalize(ReconstructionContext* ctx);

    /**
     * @brief 从当前模型提取布局规则（供重构使用）。
     */
    void buildLayoutRulesFromCurrent();

    /**
     * @brief 加载失败时清理内部状态并回滚路径。
     * @param old_source 失败前的路径备份。
     */
    void resetOnLoadFailure(const std::string& old_source);

    /**
     * @brief 注入实现（内部）
     * @param donor_path Donor 文件路径
     * @param output_path 输出文件路径
     * @return true 成功，false 失败
     */
    bool injectImpl(const char* donor_path, const char* output_path);

    /**
     * @brief 虚拟地址 → 文件偏移转换
     * @param vaddr 虚拟地址
     * @param off [输出] 文件偏移
     * @return true 成功（vaddr 被某个 PT_LOAD 映射），false 失败
     * @note 遍历 PT_LOAD 段，查找包含 vaddr 的段
     */
    bool vaddrToFileOffset(Elf64_Addr vaddr, Elf64_Off* off) const;

    /**
     * @brief 文件偏移 → 虚拟地址转换
     * @param off 文件偏移
     * @return 虚拟地址（失败返回 0）
     * @note 遍历 PT_LOAD 段，查找包含 offset 的段
     */
    Elf64_Addr fileOffsetToVaddr(Elf64_Off off) const;

    /**
     * @brief 获取当前文件的最大结束偏移
     * @return 最大文件偏移（所有数据的末尾）
     * @note 用于确定新数据的分配位置
     */
    uint64_t currentMaxFileEnd() const;

    /**
     * @brief 获取当前最大的 LOAD 段虚拟地址结束位置
     * @return 最大虚拟地址（所有 LOAD 段的末尾）
     * @note 用于确定新段的虚拟地址
     */
    uint64_t currentMaxLoadVaddrEnd() const;
};

#endif // OVERT_ZELF_H
