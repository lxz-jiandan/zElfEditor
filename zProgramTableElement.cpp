#include "zProgramTableElement.h"
#include "zElfUtils.h"

// 从 ELF 原始 Program Header 构建内部模型对象。
/**
 * @brief 从原始 Elf64_Phdr 构建内部模型对象。
 * @param phdr 原始 Program Header。
 * @return 返回构建好的模型对象。
 */
zProgramTableElement zProgramTableElement::fromPhdr(const Elf64_Phdr& phdr) {
    // Step 1: 创建空对象并逐字段拷贝。
    zProgramTableElement item;
    item.type = phdr.p_type;
    item.flags = phdr.p_flags;
    item.offset = phdr.p_offset;
    item.vaddr = phdr.p_vaddr;
    item.paddr = phdr.p_paddr;
    item.filesz = phdr.p_filesz;
    item.memsz = phdr.p_memsz;
    item.align = phdr.p_align;
    return item;
}

// 将内部模型转换回 ELF 原始 Program Header。
/**
 * @brief 将内部模型转换为原始 Elf64_Phdr。
 * 无入参。
 * @return 返回序列化后的 Program Header。
 */
Elf64_Phdr zProgramTableElement::toPhdr() const {
    // Step 1: 逐字段填充原始结构体。
    Elf64_Phdr ph{};
    ph.p_type = type;
    ph.p_flags = flags;
    ph.p_offset = offset;
    ph.p_vaddr = vaddr;
    ph.p_paddr = paddr;
    ph.p_filesz = filesz;
    ph.p_memsz = memsz;
    ph.p_align = align;
    return ph;
}

// 判断地址是否落在段虚拟地址区间内（左闭右开）。
/**
 * @brief 判断包含虚拟地址。
 * @param addr 地址。
 * @return 成功返回 true，失败返回 false。
 */
bool zProgramTableElement::containsVaddr(Elf64_Addr addr) const {
    // Step 1: memsz 为 0 时不包含任何地址。
    if (memsz == 0) {
        return false;
    }
    // Step 2: 安全计算区间终点，溢出时视为不包含。
    uint64_t end = 0;
    if (!add_u64_checked((uint64_t)vaddr, (uint64_t)memsz, &end)) {
        return false;
    }
    // Step 3: 判断地址是否落入 [vaddr, end) 区间。
    return addr >= vaddr && addr < end;
}

// 判断文件偏移是否落在段文件区间内（左闭右开）。
/**
 * @brief 判断包含文件偏移。
 * @param off 文件偏移。
 * @return 成功返回 true，失败返回 false。
 */
bool zProgramTableElement::containsFileOffset(Elf64_Off off) const {
    // Step 1: filesz 为 0 时不包含任何偏移。
    if (filesz == 0) {
        return false;
    }
    // Step 2: 安全计算区间终点，溢出时视为不包含。
    uint64_t end = 0;
    if (!add_u64_checked((uint64_t)offset, (uint64_t)filesz, &end)) {
        return false;
    }
    // Step 3: 判断偏移是否落入 [offset, end) 区间。
    return off >= offset && off < end;
}

// ELF 基础约束：段内存尺寸不得小于文件尺寸。
/**
 * @brief 校验 memsz 与 filesz 的基本关系。
 * 无入参。
 * @return memsz >= filesz 返回 true，否则返回 false。
 */
bool zProgramTableElement::validateMemFileRelation() const {
    // Step 1: memsz 必须不小于 filesz，满足 ELF 基础约束。
    return memsz >= filesz;
}

// 安全计算段文件区间结束位置，溢出时返回 false。
/**
 * @brief 计算文件区间末尾（offset + filesz）。
 * @param out [输出] 计算结果。
 * @return 计算成功返回 true，溢出返回 false。
 */
bool zProgramTableElement::fileEnd(uint64_t* out) const {
    // Step 1: 使用安全加法计算文件区间末尾（offset + filesz）。
    return add_u64_checked((uint64_t)offset, (uint64_t)filesz, out);
}

// 安全计算段虚拟地址区间结束位置，溢出时返回 false。
/**
 * @brief 计算虚拟地址区间末尾（vaddr + memsz）。
 * @param out [输出] 计算结果。
 * @return 计算成功返回 true，溢出返回 false。
 */
bool zProgramTableElement::vaddrEnd(uint64_t* out) const {
    // Step 1: 使用安全加法计算虚拟地址区间末尾（vaddr + memsz）。
    return add_u64_checked((uint64_t)vaddr, (uint64_t)memsz, out);
}
