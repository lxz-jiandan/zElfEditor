#include "zElfHeader.h"
#include <cstring>

// 从原始字节拷贝 ELF 头；仅负责长度检查与复制，不做语义合法性判断。
/**
 * @brief 从原始字节拷贝 ELF 头部结构。
 * @param data 原始字节缓冲区指针。
 * @param size 缓冲区长度（字节）。
 * @return 数据充足并拷贝成功返回 true，否则返回 false。
 */
bool zElfHeader::fromRaw(const uint8_t* data, size_t size) {
    // Step 1: 校验输入缓冲区与最小长度。
    if (!data || size < sizeof(Elf64_Ehdr)) {
        return false;
    }
    // Step 2: 直接拷贝原始头部数据。
    std::memcpy(&raw, data, sizeof(Elf64_Ehdr));
    return true;
}

// 校验是否为本项目支持的目标格式：ELF64 + 小端 + AArch64。
/**
 * @brief 判断是否为 ELF64 小端 AArch64。
 * 无入参。
 * @return 匹配目标格式返回 true，否则返回 false。
 */
bool zElfHeader::isElf64AArch64() const {
    // Step 1: 校验 ELF 魔数与位宽/端序。
    return raw.e_ident[EI_MAG0] == ELFMAG0 &&
           raw.e_ident[EI_MAG1] == ELFMAG1 &&
           raw.e_ident[EI_MAG2] == ELFMAG2 &&
           raw.e_ident[EI_MAG3] == ELFMAG3 &&
           raw.e_ident[EI_CLASS] == ELFCLASS64 &&
           raw.e_ident[EI_DATA] == ELFDATA2LSB &&
           // Step 2: 校验机器架构类型。
           raw.e_machine == EM_AARCH64;
}
