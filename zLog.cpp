#include "zLog.h"
#include <cstdio>
#include <cstdlib>
#include <cstdarg>
#include <cstring>

#define MAX_LOG_BUF_LEN 3000
#define MAX_SEGMENT_LEN 3000

// 统一日志输出实现：进行级别过滤、格式化并打印到标准输出。
/**
 * @brief 统一日志输出实现。
 * @param level 日志级别。
 * @param tag 日志标签（当前实现未使用）。
 * @param file_name 源文件名。
 * @param function_name 函数名。
 * @param line_num 行号。
 * @param format printf 风格格式串。
 * @param ... 可变参数列表。
 * @return 无返回值。
 */
void zLogPrint(int level, const char* tag, const char* file_name, const char* function_name, int line_num, const char* format, ...) {
    // Step 1: 过滤日志等级，低于阈值直接返回。
    if(level < CURRENT_LOG_LEVEL) return;

    // Step 2: 格式化变参到临时缓冲区。
    va_list args;
    va_start(args, format);

    char buffer[MAX_LOG_BUF_LEN];
    vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);

    // Step 3: 选择日志级别字符串。
    const char* level_str = "INFO";
    if (level == LOG_LEVEL_ERROR) level_str = "ERROR";
    else if (level == LOG_LEVEL_WARN) level_str = "WARN";
    else if (level == LOG_LEVEL_DEBUG) level_str = "DEBUG";
    else if (level == LOG_LEVEL_VERBOSE) level_str = "VERBOSE";

    // Step 4: 输出到标准输出（包含函数名/文件名/行号）。
    printf("[%s][%s][%s:%d] %s\n", level_str, function_name, file_name, line_num, buffer);
}

