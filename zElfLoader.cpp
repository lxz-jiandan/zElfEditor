/**
 * @file zElfLoader.cpp
 * @brief ELF 文件加载和解析模块
 *
 * 本文件实现 ELF 文件的加载与解析流程，包括：
 * 1. 文件加载 - 读取完整文件到内存（file_image_）
 * 2. ELF Header 解析 - 验证魔数、架构和基本信息
 * 3. Program Header 解析 - 构建 Program Header 模型
 * 4. Section Header 解析 - 构建 Section 模型（支持多态）
 *
 * 关键特性：
 * - 单视图架构：Model View + file_image_ 字节镜像
 * - 零复制设计：直接在文件镜像上构建模型，避免额外复制
 * - 虚拟地址转换：提供 vaddr ↔ offset 双向转换功能
 * - 多态 Section 创建：根据 section 类型自动创建特定的派生类对象
 *
 * 解析流程：
 * ```
 * load_elf_file()
 *   ├─ 读取文件到 file_image_
 *   ├─ 验证 ELF64 + AArch64
 *   ├─ 解析 Program Header Table
 *   └─ 解析 Section Header Table
 * ```
 *
 * @version 2.0 (2026-02-10)
 * @see zElf.h - 主类定义
 */

#include "zElf.h"
#include "zElfLoader.h"
#include "zElfUtils.h"
#include "zLog.h"

#include <algorithm>
#include <cstdio>

// 最大支持的 ELF 文件大小（512 MB）。
static constexpr size_t kMaxElfFileSize = 512ULL * 1024 * 1024;

namespace zElfLoader {

/**
 * @brief 加载文件与解析。
 *
 * 这是一个高层封装函数，执行完整的加载和解析流程。
 * 如果任何步骤失败，对象会保持在一致但不完整的状态。
 *
 * 执行流程：
 * 1. 验证参数
 * 2. 调用 load_elf_file() 加载文件并构建模型
 *
 * @param elf [输出] zElf 对象指针，必须非空
 * @param elf_path ELF 文件路径，必须非空
 * @return true 成功加载并解析，false 失败
 *
 * @note 此函数不抛出异常，所有错误通过返回值处理
 * @note 失败时，elf 对象可能处于部分解析状态
 *
 * @see zElf::load_elf_file()
 */
bool loadFileAndParse(zElf* elf, const char* elf_path) {
    // Step 1: 校验输入参数。
    if (!elf || !elf_path) {
        return false;
    }

    // Step 2: 委托到 zElf::load_elf_file 执行完整加载流程。
    // 加载文件并构建 Model View。
    return elf->load_elf_file(elf_path);
}

} // namespace zElfLoader

// ============================================================================
// 构造函数和析构函数
// ============================================================================

/**
 * @brief 默认构造，不加载文件。
 * 无入参。
 * @return 无返回值。
 */
zElf::zElf() {
    // Step 1: 默认构造仅打印日志，不执行加载。
    LOGD("Default constructor called");
    // Step 2: 绑定 Section 表所属对象（用于后续扩容 API）。
    sh_table_model_.bindOwner(this);
}

/**
 * @brief 构造并尝试加载指定 ELF 文件。
 * @param elf_file_name ELF 文件路径（可为 nullptr）。
 * @return 无返回值。
 */
zElf::zElf(const char* elf_file_name) {
    // Step 1: 输出参数日志，便于定位调用入口。
    LOGD("Constructor called with elf_file_name: %s", elf_file_name ? elf_file_name : "(null)");
    // Step 2: 绑定 Section 表所属对象（用于后续扩容 API）。
    sh_table_model_.bindOwner(this);
    // Step 3: 尝试加载并解析文件。
    zElfLoader::loadFileAndParse(this, elf_file_name);
}

// ============================================================================
// 文件加载
// ============================================================================

/**
 * @brief 加载ELF文件。
 *
 * 完整的文件加载流程，包括文件读取、格式验证和 Model View 构建。
 * 这是 ELF 解析的入口函数。
 *
 * 执行步骤：
 * 1. 打开文件并读取到 file_image_（vector<uint8_t>）
 * 2. 验证 ELF 魔数、64 位格式和 AArch64 架构
 * 3. 验证 Program Header Table 在文件范围内
 * 4. 解析 Program Headers 到 ph_table_model_
 * 5. 验证 Section Header Table 在文件范围内
 * 6. 解析 Section Headers 到 sh_table_model_（多态创建特定类型的 Section）
 * 7. 清空 pending_blobs_（新加载的文件没有待注入数据）
 *
 * 支持的格式：
 * - ELF64（64 位）
 * - AArch64（ARM 64 位）
 * - 小端序（Little Endian）
 *
 * @param elf_path ELF 文件路径，必须可读
 * @return true 成功加载，false 失败（文件不存在、格式错误、内存不足等）
 *
 * @note 失败时会清空 file_image_，对象处于干净状态
 * @note 成功后 file_image_ 与 Model View 就绪
 * @warning 不支持 ELF32 或其他架构（如 x86、ARM32）
 *
 * @see zElfHeader::isElf64AArch64()
 */
bool zElf::load_elf_file(const char* elf_path) {
    if (!elf_path) {
        setLastError("elf_path is null");
        return false;
    }
    clearLastError();
    const std::string old_source = source_path_;
    source_path_ = elf_path;
    LOGI("开始加载 ELF：%s", elf_path);

    // Step 1: 打开文件（二进制只读模式）。
    FILE* fp = std::fopen(elf_path, "rb");
    if (!fp) {
        LOGE("Failed to open file: %s", elf_path);
        setLastError(std::string("failed to open file: ") + elf_path);
        resetOnLoadFailure(old_source);
        return false;
    }

    // Step 2: 获取文件大小（用于一次性读取）。
    std::fseek(fp, 0, SEEK_END);
    long size_signed = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    if (size_signed <= 0) {
        std::fclose(fp);
        setLastError("file is empty or ftell failed");
        resetOnLoadFailure(old_source);
        return false;  // 文件为空或 ftell 失败
    }

    // Step 3: 检查文件大小限制并读取整个文件到 file_image_。
    const size_t file_size = (size_t)size_signed;
    if (file_size > kMaxElfFileSize) {
        LOGE("文件超出最大限制：%zu > %zu", file_size, kMaxElfFileSize);
        std::fclose(fp);
        setLastError("file exceeds maximum supported size");
        resetOnLoadFailure(old_source);
        return false;
    }
    file_image_.assign(file_size, 0);
    size_t read_size = std::fread(file_image_.data(), 1, file_size, fp);
    std::fclose(fp);

    if (read_size != file_size) {
        setLastError("failed to read complete file");
        resetOnLoadFailure(old_source);
        return false;  // 读取不完整
    }
    LOGI("读取文件成功，大小=%zu 字节", file_size);

    // Step 4: 验证 ELF 格式并解析 Header。
    if (!header_model_.fromRaw(file_image_.data(), file_image_.size()) || !header_model_.isElf64AArch64()) {
        setLastError("invalid ELF64 AArch64 header");
        resetOnLoadFailure(old_source);
        return false;  // 不是有效的 ELF64 + AArch64 文件
    }
    LOGI("ELF Header 解析完成：phoff=0x%llx shoff=0x%llx phnum=%u shnum=%u",
         (unsigned long long)header_model_.raw.e_phoff,
         (unsigned long long)header_model_.raw.e_shoff,
         header_model_.raw.e_phnum,
         header_model_.raw.e_shnum);

    const Elf64_Ehdr& header = header_model_.raw;

    // Step 5: 验证并解析 Program Header Table（带溢出保护）。
    {
        uint64_t pht_total = 0, pht_end = 0;
        if (!mul_u64_checked((uint64_t)header.e_phentsize, (uint64_t)header.e_phnum, &pht_total)
            || !add_u64_checked((uint64_t)header.e_phoff, pht_total, &pht_end)
            || pht_end > file_image_.size()) {
            setLastError("program header table out of range");
            resetOnLoadFailure(old_source);
            return false;  // PHT 超出文件范围或溢出
        }
    }
    ph_table_model_.fromRaw(reinterpret_cast<const Elf64_Phdr*>(file_image_.data() + header.e_phoff), header.e_phnum);
    LOGI("Program Header 解析完成：%u 个条目", header.e_phnum);

    // Step 6: 验证并解析 Section Header Table（允许 e_shnum == 0）。
    if (header.e_shnum == 0) {
        sh_table_model_.elements.clear();
    } else {
        {
            uint64_t sht_total = 0, sht_end = 0;
            if (!mul_u64_checked((uint64_t)header.e_shentsize, (uint64_t)header.e_shnum, &sht_total)
                || !add_u64_checked((uint64_t)header.e_shoff, sht_total, &sht_end)
                || sht_end > file_image_.size()) {
                setLastError("section header table out of range");
                resetOnLoadFailure(old_source);
                return false;  // SHT 超出文件范围或溢出
            }
        }
        if (!sh_table_model_.fromRaw(file_image_.data(),
                                     file_image_.size(),
                                     reinterpret_cast<const Elf64_Shdr*>(file_image_.data() + header.e_shoff),
                                     header.e_shnum,
                                     header.e_shstrndx)) {
            setLastError("failed to parse section headers");
            resetOnLoadFailure(old_source);
            return false;  // Section 解析失败
        }
        sh_table_model_.bindOwner(this);
        LOGI("Section Header 解析完成：%u 个条目，shstrndx=%u", header.e_shnum, header.e_shstrndx);
    }

    // Step 7: 构建布局规则快照（用于后续元数据驱动重构）。
    buildLayoutRulesFromCurrent();

    // Step 8: 清空状态标志。
    pending_blobs_.clear();        // 新加载的文件没有待注入数据
    relayout_old_sections_.clear();
    allow_relayout_ = false;
    LOGI("加载完成：%s", elf_path);
    return true;
}

/**
 * @brief 载入失败时回滚内部状态到干净状态。
 * @param old_source 失败前的源路径，用于回滚。
 * @return 无返回值。
 */
void zElf::resetOnLoadFailure(const std::string& old_source) {
    // Step 1: 清空文件镜像，避免半旧半新数据。
    file_image_.clear();
    // Step 2: 清空 Header/PHDR/SHT 模型。
    header_model_ = zElfHeader{};
    ph_table_model_.elements.clear();
    sh_table_model_.elements.clear();
    // Step 3: 清空待注入数据与布局规则。
    pending_blobs_.clear();
    relayout_old_sections_.clear();
    layout_rules_ = LayoutRules{};
    allow_relayout_ = false;
    // Step 4: 回滚路径，避免指向失败的文件。
    source_path_ = old_source;
}

// ============================================================================
// 地址转换函数
// ============================================================================

/**
 * @brief 将虚拟地址映射到文件偏移（仅 PT_LOAD）。
 *
 * 遍历所有 PT_LOAD 段，查找包含 vaddr 的段，计算对应的文件偏移。
 *
 * 算法：
 * 1. 遍历所有 PT_LOAD 段
 * 2. 检查 vaddr 是否在 [p_vaddr, p_vaddr + p_memsz) 范围内
 * 3. 计算 delta = vaddr - p_vaddr
 * 4. 验证 delta < p_filesz（确保在文件范围内，不是 BSS）
 * 5. 返回 offset = p_offset + delta
 *
 * 示例：
 * ```
 * LOAD 段: offset=0x1000  vaddr=0x400000  filesz=0x2000  memsz=0x3000
 *
 * vaddr=0x400500 → offset=0x1500  (在文件范围内)
 * vaddr=0x402500 → 失败 (在 BSS 范围，无对应文件偏移)
 * ```
 *
 * @param vaddr 虚拟地址。
 * @param off [输出] 文件偏移。
 * @return 映射成功返回 true，否则返回 false。
 *
 * @note 使用 Model View (ph_table_model_)
 * @note 只检查 PT_LOAD 段（PT_DYNAMIC 等不参与地址映射）
 *
 * @see fileOffsetToVaddr() - 反向转换
 */
bool zElf::vaddrToFileOffset(Elf64_Addr vaddr, Elf64_Off* off) const {
    if (!off) {
        return false;
    }
    for (const auto& ph : ph_table_model_.elements) {
        if (ph.type != PT_LOAD || ph.memsz == 0) {
            continue;
        }
        const uint64_t seg_start = ph.vaddr;
        const uint64_t seg_end = ph.vaddr + ph.memsz;
        if (vaddr < seg_start || vaddr >= seg_end) {
            continue;
        }
        const uint64_t delta = vaddr - seg_start;
        if (delta >= ph.filesz) {
            return false;
        }
        *off = (Elf64_Off)(ph.offset + delta);
        return true;
    }
    return false;
}

/**
 * @brief 将文件偏移映射到虚拟地址（仅 PT_LOAD）。
 *
 * 遍历所有 PT_LOAD 段，查找包含 off 的段，计算对应的虚拟地址。
 * 这是 vaddrToFileOffset() 的反向操作。
 *
 * 算法：
 * 1. 遍历所有 PT_LOAD 段
 * 2. 检查 off 是否在 [p_offset, p_offset + p_filesz) 范围内
 * 3. 计算 delta = off - p_offset
 * 4. 返回 vaddr = p_vaddr + delta
 *
 * 示例：
 * ```
 * LOAD 段: offset=0x1000  vaddr=0x400000  filesz=0x2000
 *
 * off=0x1500 → vaddr=0x400500  (文件偏移 +0x500 → 虚拟地址 +0x500)
 * off=0x3000 → 失败 (不在任何 LOAD 段范围内)
 * ```
 *
 * @param off 文件偏移。
 * @return 成功返回虚拟地址，失败返回 0。
 *
 * @note 返回 0 可能表示失败，也可能是合法的虚拟地址 0
 * @note 只检查 PT_LOAD 段（其他段不参与地址映射）
 *
 * @see vaddrToFileOffset() - 正向转换
 */
Elf64_Addr zElf::fileOffsetToVaddr(Elf64_Off off) const {
    for (const auto& ph : ph_table_model_.elements) {
        if (ph.type != PT_LOAD || ph.filesz == 0) {
            continue;
        }
        const uint64_t seg_start = ph.offset;
        const uint64_t seg_end = ph.offset + ph.filesz;
        if (off < seg_start || off >= seg_end) {
            continue;
        }
        return (Elf64_Addr)(ph.vaddr + (off - ph.offset));
    }
    return 0;
}

// ============================================================================
// 辅助函数 - 计算当前文件和虚拟地址范围
// ============================================================================

/**
 * @brief 计算当前 PT_LOAD 覆盖的最大文件末尾偏移。
 *
 * 遍历所有 PT_LOAD 段，找到最大的文件结束位置（p_offset + p_filesz）。
 * 这个值用于确定在哪里分配新的数据块，避免与现有内容冲突。
 *
 * 计算规则：
 * 1. 初始值为 file_image_.size()（当前文件大小）
 * 2. 遍历所有 PT_LOAD 段，更新为 max(max_end, p_offset + p_filesz)
 * 3. 返回最大的结束偏移
 *
 * 示例：
 * ```
 * file_image_.size() = 0x3000
 * LOAD 1: offset=0x0000  filesz=0x2000  → fileEnd=0x2000
 * LOAD 2: offset=0x2000  filesz=0x1500  → fileEnd=0x3500
 *
 * currentMaxFileEnd() = max(0x3000, 0x2000, 0x3500) = 0x3500
 * ```
 *
 * @return 文件的最大结束偏移（字节）。
 *
 * @note 使用 Model View (ph_table_model_)
 * @note 只考虑 PT_LOAD 段（其他段不占文件空间或不需要加载）
 * @note 用于 reconstruction 时分配新数据块的起始位置
 *
 * @see zProgramTableElement::fileEnd() - 返回 offset + filesz
 * @see currentMaxLoadVaddrEnd() - 计算虚拟地址范围
 */
uint64_t zElf::currentMaxFileEnd() const {
    uint64_t max_end = file_image_.size();
    for (const auto& ph : ph_table_model_.elements) {
        if (ph.type == PT_LOAD) {
            uint64_t end = 0;
            if (ph.fileEnd(&end)) {
                max_end = std::max(max_end, end);
            }
        }
    }
    return max_end;
}

/**
 * @brief 计算当前 PT_LOAD 覆盖的最大虚拟地址末尾。
 *
 * 遍历所有 PT_LOAD 段，找到最大的虚拟地址结束位置（p_vaddr + p_memsz）。
 * 这个值用于确定新段的虚拟地址，确保不与现有段冲突。
 *
 * 计算规则：
 * 1. 初始值为 0
 * 2. 遍历所有 PT_LOAD 段，更新为 max(max_end, p_vaddr + p_memsz)
 * 3. 返回最大的虚拟地址结束位置
 *
 * 示例：
 * ```
 * LOAD 1 (RX): vaddr=0x400000  memsz=0x2000  → vaddrEnd=0x402000
 * LOAD 2 (RW): vaddr=0x410000  memsz=0x3000  → vaddrEnd=0x413000
 *
 * currentMaxLoadVaddrEnd() = max(0x402000, 0x413000) = 0x413000
 * ```
 *
 * @return 最大的虚拟地址结束位置。
 *
 * @note 使用 Model View (ph_table_model_)
 * @note 只考虑 PT_LOAD 段（其他段不参与虚拟地址空间布局）
 * @note 用于 reconstruction 时分配新段的虚拟地址
 * @note 使用 p_memsz 而不是 p_filesz（包含 BSS 段等未初始化数据）
 *
 * @see zProgramTableElement::vaddrEnd() - 返回 vaddr + memsz
 * @see currentMaxFileEnd() - 计算文件偏移范围
 */
uint64_t zElf::currentMaxLoadVaddrEnd() const {
    uint64_t max_end = 0;
    for (const auto& ph : ph_table_model_.elements) {
        if (ph.type == PT_LOAD) {
            uint64_t end = 0;
            if (ph.vaddrEnd(&end)) {
                max_end = std::max(max_end, end);
            }
        }
    }
    return max_end;
}
