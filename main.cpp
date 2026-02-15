#include <iostream>
#include <vector>
#include <cstdio>
#include <cstdint>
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

static std::string basename_from_path(const std::string& path) {
    const size_t pos = path.find_last_of("\\/");
    if (pos == std::string::npos) {
        return path;
    }
    return path.substr(pos + 1);
}

static bool run_device_regression(const std::string& local_demo3_path) {
    LOGI("Device regression start: local=%s", local_demo3_path.c_str());
    const std::string base = basename_from_path(local_demo3_path);
    const std::string device_path = "/data/local/tmp/" + base;
    std::string cmd;

    cmd = "adb push \"" + local_demo3_path + "\" " + device_path;
    LOGI("Device regression: %s", cmd.c_str());
    if (std::system(cmd.c_str()) != 0) {
        LOGE("Device regression failed: adb push");
        return false;
    }

    cmd = "adb shell \"su -c chmod 777 " + device_path + "\"";
    LOGI("Device regression: %s", cmd.c_str());
    if (std::system(cmd.c_str()) != 0) {
        LOGE("Device regression failed: chmod");
        return false;
    }

    cmd = "adb shell \"su -c " + device_path + "\"";
    LOGI("Device regression: %s", cmd.c_str());
    const int run_ret = std::system(cmd.c_str());
    if (run_ret != 0) {
        LOGE("Device regression failed: run (exit=%d)", run_ret);
        std::string exit_cmd = "adb shell \"su -c " + device_path + "; echo EXIT:$?\"";
        (void)std::system(exit_cmd.c_str());
        return false;
    }

    LOGI("Device regression done: %s", device_path.c_str());
    return true;
}

/**
 * @brief 读取文件内容到字节数组。
 * @param path 文件路径。
 * @param out [输出] 文件字节内容。
 * @return 读取成功返回 true，失败返回 false。
 */
static bool read_file_bytes(const std::string& path, std::vector<uint8_t>* out) {
    if (!out) {
        return false;
    }
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) {
        return false;
    }
    if (std::fseek(fp, 0, SEEK_END) != 0) {
        std::fclose(fp);
        return false;
    }
    const long size = std::ftell(fp);
    if (size < 0) {
        std::fclose(fp);
        return false;
    }
    if (std::fseek(fp, 0, SEEK_SET) != 0) {
        std::fclose(fp);
        return false;
    }
    out->assign((size_t)size, 0);
    if (size > 0) {
        if (std::fread(out->data(), 1, (size_t)size, fp) != (size_t)size) {
            std::fclose(fp);
            return false;
        }
    }
    std::fclose(fp);
    return true;
}

/**
 * @brief 二进制比较两个文件是否完全一致。
 * @param a 文件 A 路径。
 * @param b 文件 B 路径。
 * @param error [输出] 错误描述（可选）。
 * @return 完全一致返回 true，否则返回 false。
 */
static bool compare_files_binary(const std::string& a,
                                 const std::string& b,
                                 std::string* error) {
    std::vector<uint8_t> bytes_a;
    std::vector<uint8_t> bytes_b;
    if (!read_file_bytes(a, &bytes_a)) {
        if (error) {
            *error = "failed to read file A";
        }
        return false;
    }
    if (!read_file_bytes(b, &bytes_b)) {
        if (error) {
            *error = "failed to read file B";
        }
        return false;
    }
    if (bytes_a.size() != bytes_b.size()) {
        if (error) {
            *error = "size mismatch";
        }
        return false;
    }
    if (bytes_a != bytes_b) {
        if (error) {
            *error = "content mismatch";
        }
        return false;
    }
    return true;
}

/**
 * @brief 查找包含指定 Section 的 PT_LOAD 段索引。
 * @param elf ELF 对象。
 * @param sec 目标 Section。
 * @return 找到返回索引，失败返回 -1。
 */
static int find_load_for_section(const zElf& elf, const zSectionTableElement& sec) {
    const auto& phs = elf.programHeaderModel().elements;
    for (size_t idx = 0; idx < phs.size(); ++idx) {
        const auto& ph = phs[idx];
        if (ph.type != PT_LOAD) {
            continue;
        }
        if (sec.type == SHT_NOBITS) {
            if (sec.addr == 0 || ph.memsz == 0) {
                continue;
            }
            uint64_t sec_end = 0;
            uint64_t ph_end = 0;
            if (!add_u64_checked((uint64_t)sec.addr, (uint64_t)sec.size, &sec_end) ||
                !add_u64_checked((uint64_t)ph.vaddr, (uint64_t)ph.memsz, &ph_end)) {
                continue;
            }
            if ((uint64_t)sec.addr >= (uint64_t)ph.vaddr && sec_end <= ph_end) {
                return (int)idx;
            }
        } else {
            if (ph.filesz == 0) {
                continue;
            }
            uint64_t sec_end = 0;
            uint64_t ph_end = 0;
            if (!add_u64_checked((uint64_t)sec.offset, (uint64_t)sec.size, &sec_end) ||
                !add_u64_checked((uint64_t)ph.offset, (uint64_t)ph.filesz, &ph_end)) {
                continue;
            }
            if ((uint64_t)sec.offset >= (uint64_t)ph.offset && sec_end <= ph_end) {
                return (int)idx;
            }
        }
    }
    return -1;
}

/**
 * @brief 单元测试：原始 demo 设备回归。
 * @param demo1 原始 demo 路径。
 * @return 通过返回 true，否则返回 false。
 */
static bool test_device_regression_original(const std::string& demo1) {
    if (!file_exists(demo1)) {
        LOGE("demo1 not found: %s", demo1.c_str());
        return false;
    }
    return run_device_regression(demo1);
}

/**
 * @brief 单元测试：重构后输出与原始文件完全一致。
 * @param demo1 原始 demo 路径。
 * @param demo1_origin 输出路径。
 * @return 通过返回 true，否则返回 false。
 */
static bool test_rebuild_identity(const std::string& demo1,
                                  const std::string& demo1_origin) {
    zElf elf(demo1.c_str());
    if (!elf.isLoaded()) {
        LOGE("failed to load demo1: %s", demo1.c_str());
        return false;
    }
    if (!elf.save(demo1_origin.c_str())) {
        LOGE("failed to save demo1_origin: %s", elf.lastError().c_str());
        return false;
    }
    std::string err;
    if (!compare_files_binary(demo1, demo1_origin, &err)) {
        LOGE("demo1_origin mismatch: %s", err.c_str());
        return false;
    }
    return true;
}

/**
 * @brief 单元测试：原地扩容应失败（无空隙时）。
 * @param demo1 原始 demo 路径。
 * @return 通过返回 true，否则返回 false。
 */
static bool test_inplace_expand_should_fail(const std::string& demo1) {
    zElf elf(demo1.c_str());
    if (!elf.isLoaded()) {
        LOGE("failed to load demo1: %s", demo1.c_str());
        return false;
    }
    auto* text = elf.findSectionByName(".text");
    if (!text) {
        LOGE("missing .text section");
        return false;
    }
    SectionExpandOptions opt;
    opt.policy = ExpandPolicy::InPlaceOnly;
    const bool ok = text->expandSectionSize(0x2000, opt);
    if (ok) {
        LOGE("in-place expansion should fail but succeeded");
        return false;
    }
    if (elf.lastError().empty()) {
        LOGE("in-place expansion failed but error is empty");
        return false;
    }
    return true;
}

/**
 * @brief 单元测试：扩容 .bss 仅增 memsz，不改变 filesz，并回归验证。
 * @param demo1 原始 demo 路径。
 * @param output 输出路径。
 * @return 通过返回 true，否则返回 false。
 */
static bool test_expand_bss_and_run(const std::string& demo1,
                                    const std::string& output) {
    // 算法意图：
    // 1) 扩容 .bss 并确保只影响 memsz；
    // 2) 保存输出文件；
    // 3) 设备回归验证输出可执行性。
    zElf elf(demo1.c_str());
    if (!elf.isLoaded()) {
        LOGE("failed to load demo1: %s", demo1.c_str());
        return false;
    }
    auto* bss = elf.findSectionByName(".bss");
    if (!bss) {
        LOGE("missing .bss section");
        return false;
    }
    const int load_idx = find_load_for_section(elf, *bss);
    if (load_idx < 0) {
        LOGE("failed to find PT_LOAD for .bss");
        return false;
    }
    const auto& ph_before = elf.programHeaderModel().elements[(size_t)load_idx];
    const uint64_t old_filesz = ph_before.filesz;
    const uint64_t old_memsz = ph_before.memsz;
    const uint64_t old_size = bss->size;

    const uint64_t add_bytes = 0x200;
    SectionExpandOptions opt;
    opt.policy = ExpandPolicy::InPlaceOnly;
    if (!bss->expandSectionSize(add_bytes, opt)) {
        LOGE("bss expand failed: %s", elf.lastError().c_str());
        return false;
    }
    const auto& ph_after = elf.programHeaderModel().elements[(size_t)load_idx];
    if (ph_after.filesz != old_filesz) {
        LOGE("bss expand changed filesz: old=0x%llx new=0x%llx",
             (unsigned long long)old_filesz,
             (unsigned long long)ph_after.filesz);
        return false;
    }
    if (ph_after.memsz < old_memsz + add_bytes) {
        LOGE("bss expand memsz not increased: old=0x%llx new=0x%llx",
             (unsigned long long)old_memsz,
             (unsigned long long)ph_after.memsz);
        return false;
    }
    if (bss->size != old_size + add_bytes) {
        LOGE("bss size mismatch: old=0x%llx new=0x%llx",
             (unsigned long long)old_size,
             (unsigned long long)bss->size);
        return false;
    }
    if (!elf.save(output.c_str())) {
        LOGE("failed to save bss output: %s", elf.lastError().c_str());
        return false;
    }
    return run_device_regression(output);
}

/**
 * @brief 单元测试：允许重排扩容 .text，并回归验证。
 * @param demo1 原始 demo 路径。
 * @param output 输出路径。
 * @return 通过返回 true，否则返回 false。
 */
static bool test_expand_text_relayout_and_run(const std::string& demo1,
                                              const std::string& output) {
    // 算法意图：
    // 1) 对 .text 执行可重排扩容，触发 PT_LOAD 后移；
    // 2) 保存输出文件；
    // 3) 设备回归验证输出可执行性。
    zElf elf(demo1.c_str());
    if (!elf.isLoaded()) {
        LOGE("failed to load demo1: %s", demo1.c_str());
        return false;
    }
    SectionExpandOptions opt;
    opt.policy = ExpandPolicy::AllowRelayout;
    if (!elf.expandSection(".text", 0x2000, opt)) {
        LOGE("text relayout expand failed: %s", elf.lastError().c_str());
        return false;
    }
    if (!elf.save(output.c_str())) {
        LOGE("failed to save text relayout output: %s", elf.lastError().c_str());
        return false;
    }
    return run_device_regression(output);
}

/**
 * @brief 单元测试：扩展 PT_LOAD 的 memsz，并回归验证。
 * @param demo1 原始 demo 路径。
 * @param output 输出路径。
 * @return 通过返回 true，否则返回 false。
 */
static bool test_expand_segment_memsz_and_run(const std::string& demo1,
                                              const std::string& output) {
    zElf elf(demo1.c_str());
    if (!elf.isLoaded()) {
        LOGE("failed to load demo1: %s", demo1.c_str());
        return false;
    }
    auto* bss = elf.findSectionByName(".bss");
    if (!bss) {
        LOGE("missing .bss section");
        return false;
    }
    const int load_idx = find_load_for_section(elf, *bss);
    if (load_idx < 0) {
        LOGE("failed to locate PT_LOAD for .bss");
        return false;
    }
    int match_index = -1;
    int ordinal = 0;
    for (size_t idx = 0; idx < elf.programHeaderModel().elements.size(); ++idx) {
        if (elf.programHeaderModel().elements[idx].type != PT_LOAD) {
            continue;
        }
        if ((int)idx == load_idx) {
            match_index = ordinal;
            break;
        }
        ++ordinal;
    }
    if (match_index < 0) {
        LOGE("failed to resolve match_index for PT_LOAD");
        return false;
    }
    const uint64_t old_memsz = elf.programHeaderModel().elements[(size_t)load_idx].memsz;
    SegmentExpandOptions opt;
    opt.policy = ExpandPolicy::InPlaceOnly;
    opt.match_index = match_index;
    if (!elf.expandSegment(PT_LOAD, 0x200, opt)) {
        LOGE("segment memsz expand failed: %s", elf.lastError().c_str());
        return false;
    }
    const uint64_t new_memsz = elf.programHeaderModel().elements[(size_t)load_idx].memsz;
    if (new_memsz < old_memsz + 0x200) {
        LOGE("segment memsz not increased: old=0x%llx new=0x%llx",
             (unsigned long long)old_memsz,
             (unsigned long long)new_memsz);
        return false;
    }
    if (!elf.save(output.c_str())) {
        LOGE("failed to save segment output: %s", elf.lastError().c_str());
        return false;
    }
    return run_device_regression(output);
}

/**
 * @brief 单元测试：Section 增/查高级 API 并回归验证。
 * @param demo1 原始 demo 路径。
 * @param output 输出路径。
 * @return 通过返回 true，否则返回 false。
 */
static bool test_section_crud_and_regression(const std::string& demo1,
                                             const std::string& output) {
    zElf elf(demo1.c_str());
    if (!elf.isLoaded()) {
        LOGE("failed to load demo1: %s", demo1.c_str());
        return false;
    }
    auto sec = elf.section();
    const size_t before_count = sec.list().size();

    const std::vector<uint8_t> payload = {'Z', 'E', 'L', 'F', 0x01, 0x02};
    size_t new_index = 0;
    if (!sec.addSimple(".note.zelf", SHT_NOTE, 0, 4, payload, &new_index)) {
        LOGE("section add failed: %s", elf.lastError().c_str());
        return false;
    }
    auto* added = sec.get(".note.zelf");
    if (!added) {
        LOGE("section get failed");
        return false;
    }
    const size_t after_count = sec.list().size();
    if (after_count != before_count + 1) {
        LOGE("section list mismatch: before=%zu after=%zu", before_count, after_count);
        return false;
    }
    if (!elf.save(output.c_str())) {
        LOGE("failed to save section add output: %s", elf.lastError().c_str());
        return false;
    }
    return run_device_regression(output);
}

/**
 * @brief 单元测试：Segment 增/查高级 API 并回归验证。
 * @param demo1 原始 demo 路径。
 * @param output 输出路径。
 * @return 通过返回 true，否则返回 false。
 */
static bool test_segment_crud_and_regression(const std::string& demo1,
                                             const std::string& output) {
    zElf elf(demo1.c_str());
    if (!elf.isLoaded()) {
        LOGE("failed to load demo1: %s", demo1.c_str());
        return false;
    }
    auto seg = elf.segment();
    const auto list_before = seg.list();
    int note_count = 0;
    for (const auto* ph : list_before) {
        if (ph && ph->type == PT_NOTE) {
            ++note_count;
        }
    }
    size_t new_index = 0;
    if (!seg.add(PT_NOTE, "R__", &new_index)) {
        LOGE("segment add failed: %s", elf.lastError().c_str());
        return false;
    }
    // 新增的 PT_NOTE 应位于同类型最后一个位置。
    const int match_index = note_count;
    auto* added = seg.getByType(PT_NOTE, match_index);
    if (!added) {
        LOGE("segment getByType failed after add");
        return false;
    }
    const auto list_after = seg.list();
    if (list_after.size() != list_before.size() + 1) {
        LOGE("segment list mismatch: before=%zu after=%zu", list_before.size(), list_after.size());
        return false;
    }
    if (!elf.save(output.c_str())) {
        LOGE("failed to save segment add output: %s", elf.lastError().c_str());
        return false;
    }
    return run_device_regression(output);
}

/**
 * @brief 示例入口：加载 demo ELF，打印布局并保存重构结果。
 * 无入参。
 * @return 成功返回 0，失败返回非 0。
 */
int main() {
    // Step 1: 输出启动日志并解析示例文件路径。
    LOGI("unit tests start");
    const std::string demo1 = resolve_demo_path("demo1");
    const std::string demo1_origin = resolve_demo_path("demo1_origin");
    const std::string demo1_add_section = resolve_demo_path("demo1_add_section");
    const std::string demo1_bss_expand = resolve_demo_path("demo1_bss_expand");
    const std::string demo1_seg_expand = resolve_demo_path("demo1_seg_expand");
    const std::string demo1_sec_crud = resolve_demo_path("demo1_sec_crud");
    const std::string demo1_seg_crud = resolve_demo_path("demo1_seg_crud");

    int total = 0;
    int failed = 0;
    const auto record = [&](const char* name, bool ok) {
        ++total;
        if (ok) {
            LOGI("[PASS] %s", name);
        } else {
            LOGE("[FAIL] %s", name);
            ++failed;
        }
    };

    record("device_regression_original", test_device_regression_original(demo1));
    record("rebuild_identity", test_rebuild_identity(demo1, demo1_origin));
    record("section_crud_and_regression", test_section_crud_and_regression(demo1, demo1_sec_crud));
    record("segment_crud_and_regression", test_segment_crud_and_regression(demo1, demo1_seg_crud));
    record("inplace_expand_should_fail", test_inplace_expand_should_fail(demo1));
    record("bss_expand_and_regression", test_expand_bss_and_run(demo1, demo1_bss_expand));
    record("segment_memsz_expand_and_regression", test_expand_segment_memsz_and_run(demo1, demo1_seg_expand));
    record("text_relayout_expand_and_regression", test_expand_text_relayout_and_run(demo1, demo1_add_section));

    LOGI("unit tests done: total=%d failed=%d", total, failed);
    return failed == 0 ? 0 : 1;
}
