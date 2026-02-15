#include <iostream>
#include "zLog.h"
#include "zElf.h"

/**
 * @brief 检查文件是否存在且可读。
 * @param path 待检查的文件路径。
 * @return 文件可打开时返回 true，否则返回 false。
 */
static bool file_exists(const std::string& path) {
    // Step 1: 尝试以只读二进制方式打开文件。
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) {
        return false;
    }
    // Step 2: 打开成功则立即关闭并返回 true。
    std::fclose(fp);
    return true;
}

// 在当前目录与上级目录中解析 demo 文件路径，便于从不同工作目录执行。
/**
 * @brief 在当前目录及上级目录中解析 demo 文件路径。
 * @param filename demo 文件名（不包含路径）。
 * @return 返回可用的文件路径；若均不存在则返回原始文件名。
 */
static std::string resolve_demo_path(const char* filename) {
    // Step 1: 先尝试当前目录直连路径。
    const std::string direct = filename;
    if (file_exists(direct)) {
        return direct;
    }
    // Step 2: 回退到上级目录，方便不同工作目录运行。
    const std::string parent = std::string("..\\") + filename;
    if (file_exists(parent)) {
        return parent;
    }
    // Step 3: 均不存在时返回原始路径，留给调用方处理。
    return direct;
}

/**
 * @brief 示例入口：加载 demo ELF，打印布局并保存重构结果。
 * 无入参。
 * @return 成功返回 0，失败返回非 0。
 */
int main() {
    // Step 1: 输出启动日志并解析示例文件路径。
    LOGI("test_step1 start");
    const std::string demo1 = resolve_demo_path("libdemo1.so");
    const std::string demo1_origin = resolve_demo_path("libdemo1_origin.so");
    const std::string demo1_add_segment = resolve_demo_path("demo1_add_segment");
    const std::string demo1_add_section = resolve_demo_path("demo1_add_section");
    const std::string demo1_add_section_segment = resolve_demo_path("demo1_add_section_segment");

    // Step 2: 加载示例 ELF 并检查状态。
    LOGI("test_step1 input: %s", demo1.c_str());
    zElf elf(demo1.c_str());
    if (!elf.isLoaded()) {
        LOGE("Failed to load target ELF: %s", demo1.c_str());
        return 2;
    }

    // Step 3: 打印布局、执行重构并保存输出。
    elf.print_layout();


    elf.save(demo1_origin.c_str());

    // Step 4: 正常退出。
    return 0;
}
