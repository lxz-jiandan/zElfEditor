#include "zElfProgramHeaderTable.h"
#include "zLog.h"

// 从原始 phdr 数组构建模型对象序列。
/**
 * @brief 从原始 phdr 数组构建 Program Header 模型。
 * @param raw 原始 phdr 数组指针。
 * @param count 条目数量。
 * @return 无返回值。
 */
void zElfProgramHeaderTable::fromRaw(const Elf64_Phdr* raw, size_t count) {
    // Step 1: 清理并预留容量。
    elements.clear();
    elements.reserve(count);
    // Step 2: 逐条转换 phdr，构建模型对象。
    for (size_t idx = 0; idx < count; ++idx) {
        elements.push_back(zProgramTableElement::fromPhdr(raw[idx]));
        const auto& ph = elements.back();
        LOGD("解析 Program Header[%zu] type=0x%x flags=0x%x off=0x%llx vaddr=0x%llx filesz=0x%llx memsz=0x%llx",
             idx,
             ph.type,
             ph.flags,
             (unsigned long long)ph.offset,
             (unsigned long long)ph.vaddr,
             (unsigned long long)ph.filesz,
             (unsigned long long)ph.memsz);
    }
    // Step 3: 完成汇总。
    LOGD("Program Header 解析完成：%zu 个条目", elements.size());
}

// 将模型对象回写为原始 phdr 数组。
/**
 * @brief 将模型序列化为原始 Elf64_Phdr 数组。
 * 无入参。
 * @return 返回序列化后的 phdr 数组。
 */
std::vector<Elf64_Phdr> zElfProgramHeaderTable::toRaw() const {
    // Step 1: 预留输出数组。
    std::vector<Elf64_Phdr> out;
    out.reserve(elements.size());
    // Step 2: 逐条序列化。
    for (const auto& element : elements) {
        out.push_back(element.toPhdr());
    }
    return out;
}

// 查找首个指定类型段（找不到返回 -1）。
/**
 * @brief 查找第一个指定类型的 Program Header。
 * @param type 段类型枚举值。
 * @return 找到返回索引，未找到返回 -1。
 */
int zElfProgramHeaderTable::findFirstByType(Elf64_Word type) const {
    // Step 1: 线性扫描查找第一个匹配类型。
    for (size_t idx = 0; idx < elements.size(); ++idx) {
        if (elements[idx].type == type) {
            return (int)idx;
        }
    }
    // Step 2: 找不到返回 -1。
    return -1;
}

// 收集全部指定类型段索引。
/**
 * @brief 收集全部指定类型的 Program Header 索引。
 * @param type 段类型枚举值。
 * @return 返回匹配索引列表（可能为空）。
 */
std::vector<int> zElfProgramHeaderTable::findAllByType(Elf64_Word type) const {
    // Step 1: 线性扫描收集全部匹配索引。
    std::vector<int> out;
    for (size_t idx = 0; idx < elements.size(); ++idx) {
        if (elements[idx].type == type) {
            out.push_back((int)idx);
        }
    }
    // Step 2: 返回结果。
    return out;
}
