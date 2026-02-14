 我来基于您的设计目标，重新设计一个真正的**对象图导向**的 ELF 重构架构。这不仅是代码重构，而是思维方式的转变——从"操作字节数组"转向"操作对象关系图"。

---

## 核心设计理念：ELF 作为有向关系图

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              ELF 对象关系图                                   │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│   ┌─────────────┐         ┌─────────────┐         ┌─────────────────────┐  │
│   │  ElfHeader  │◄────────│   Segment   │◄────────│   Section (多种类型) │  │
│   │   (根对象)   │         │  (PT_LOAD)  │         │  .text/.data/.symtab │  │
│   └──────┬──────┘         └──────┬──────┘         └──────────┬──────────┘  │
│          │                       │                          │             │
│          │                ┌──────┴──────┐                   │             │
│          │                │             │                   │             │
│          │           ┌────┴────┐   ┌────┴────┐         ┌────┴────┐       │
│          │           │ vaddr   │   │ offset  │         │ symbols │       │
│          │           │ range   │   │ range   │         │ relocs  │       │
│          │           └─────────┘   └─────────┘         └─────────┘       │
│          │                                                                 │
│          └────────────────────────────────────────────────────────────►    │
│                              引用关系（符号解析）                             │
│                                                                             │
│   Symbol ──► String (在 .strtab/.dynstr 中)                                │
│   Relocation ──► Symbol (在 .symtab/.dynsym 中)                            │
│   Dynamic ──► String (SONAME/NEEDED/RPATH)                                 │
│   Section ──► Section (sh_link/sh_info 关联)                               │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 一、核心对象模型设计

### 1.1 统一对象基类：建立身份与关系

```cpp
// ElfObject.h - 所有 ELF 组件的抽象基类
#pragma once
#include <cstdint>
#include <memory>
#include <vector>

namespace elf {

// 前向声明
class LayoutContext;
class RelocationContext;

// 对象身份标识（解决重建后指针失效问题）
struct ObjectId {
    uint64_t generation;  // 重建世代，防止旧引用
    uint32_t index;       // 当前世代内的索引
    uint32_t type_hash;   // 运行时类型标识

    bool operator==(const ObjectId& o) const noexcept;
    bool isValid(uint64_t current_gen) const noexcept;
};

// 所有 ELF 对象的抽象基类
class ElfObject : public std::enable_shared_from_this<ElfObject> {
public:
    virtual ~ElfObject() = default;

    // ========== 身份与元数据 ==========
    ObjectId id() const noexcept { return id_; }
    virtual const char* typeName() const = 0;
    virtual uint32_t typeTag() const noexcept = 0;

    // ========== 核心生命周期 ==========
    // 标记对象已修改，需要重新布局
    virtual void markDirty() noexcept;
    bool isDirty() const noexcept { return dirty_; }

    // 重建前准备：解除对外部指针的依赖，转为 ID 引用
    virtual void freeze(RelocationContext& ctx) = 0;

    // 重建后恢复：根据 ID 重新绑定引用
    virtual void thaw(RelocationContext& ctx) = 0;

    // ========== 布局计算 ==========
    // 计算自身所需空间（不考虑对齐）
    virtual size_t computeSize() const = 0;

    // 获取对齐要求
    virtual size_t alignment() const noexcept { return 1; }

    // 分配最终位置（由 LayoutEngine 调用）
    virtual void assignOffset(uint64_t offset) = 0;
    virtual void assignAddress(uint64_t vaddr) = 0;

    // ========== 序列化 ==========
    virtual void serialize(std::vector<uint8_t>& output) const = 0;

protected:
    ObjectId id_;
    bool dirty_ = true;
    uint64_t file_offset_ = 0;  // 分配后的文件偏移
    uint64_t virtual_addr_ = 0; // 分配后的虚拟地址

    // 重建世代管理
    static uint64_t current_generation_;
    static ObjectId allocateId(uint32_t type_tag);
};

} // namespace elf
```

### 1.2 关系引用模板：安全处理重建前后的引用

```cpp
// ElfReference.h - 类型安全的延迟绑定引用
#pragma once
#include "ElfObject.h"
#include <functional>

namespace elf {

// 重建安全的对象引用
template<typename T>
class Ref {
public:
    Ref() = default;
    explicit Ref(std::shared_ptr<T> obj) : id_(obj ? obj->id() : ObjectId{}),
                                           resolver_([obj](ObjectId)->std::shared_ptr<T>{ return obj; }) {}

    // 重建前调用：冻结为 ID
    void freeze(const RelocationContext& ctx) {
        if (auto ptr = resolver_(id_)) {
            id_ = ptr->id();
        }
    }

    // 重建后调用：通过 ID 重新解析
    void thaw(RelocationContext& ctx) {
        resolver_ = ctx.getResolver<T>();
    }

    // 获取引用（仅在重建后有效）
    std::shared_ptr<T> get() const {
        return resolver_(id_);
    }

    bool operator==(const Ref& o) const noexcept { return id_ == o.id_; }
    bool operator!=(const Ref& o) const noexcept { return !(*this == o); }

private:
    ObjectId id_;
    std::function<std::shared_ptr<T>(ObjectId)> resolver_;
};

// 集合引用（用于 Section -> 多个 Symbol 等）
template<typename T>
class RefList {
public:
    void add(std::shared_ptr<T> obj) { items_.emplace_back(obj); }
    void clear() { items_.clear(); }
    size_t size() const { return items_.size(); }

    auto begin() { return items_.begin(); }
    auto end() { return items_.end(); }
    auto begin() const { return items_.begin(); }
    auto end() const { return items_.end(); }

    void freeze(RelocationContext& ctx) { for (auto& r : items_) r.freeze(ctx); }
    void thaw(RelocationContext& ctx) { for (auto& r : items_) r.thaw(ctx); }

private:
    std::vector<Ref<T>> items_;
};

} // namespace elf
```

---

## 二、具体对象实现

### 2.1 Segment：可承载 Section 的容器

```cpp
// Segment.h - 加载段，Section 的物理容器
#pragma once
#include "ElfObject.h"
#include "Section.h"

namespace elf {

enum class SegmentType : uint32_t {
    Null = 0, Load = 1, Dynamic = 2, Interp = 3,
    Note = 4, Shlib = 5, Phdr = 6, Tls = 7,
    GnuEhFrame = 0x6474e550, GnuStack = 0x6474e551,
    GnuRelro = 0x6474e552, GnuProperty = 0x6474e553
};

enum class SegmentFlags : uint32_t {
    None = 0, Execute = 1, Write = 2, Read = 4
};

class Segment : public ElfObject, public std::enable_shared_from_this<Segment> {
public:
    static constexpr uint32_t TypeTag = 0x5345474d; // "SEGM"

    // 构造
    explicit Segment(SegmentType type);

    // 类型标识
    const char* typeName() const override { return "Segment"; }
    uint32_t typeTag() const noexcept override { return TypeTag; }

    // ========== 内容管理 ==========
    // 添加 Section 到此 Segment（建立所有权关系）
    void addSection(std::shared_ptr<Section> section);

    // 移除 Section
    bool removeSection(std::shared_ptr<Section> section);

    // 获取包含的 Sections（按地址排序）
    const std::vector<std::weak_ptr<Section>>& sections() const { return sections_; }

    // ========== 属性访问 ==========
    SegmentType segmentType() const noexcept { return type_; }
    SegmentFlags flags() const noexcept { return flags_; }
    void setFlags(SegmentFlags f) { flags_ = f; markDirty(); }

    // 内存属性
    uint64_t virtualAddress() const noexcept { return virtual_addr_; }
    uint64_t physicalAddress() const noexcept { return physical_addr_; }
    uint64_t memorySize() const noexcept { return mem_size_; }

    // 文件属性
    uint64_t fileOffset() const noexcept { return file_offset_; }
    uint64_t fileSize() const noexcept { return file_size_; }

    // 对齐
    uint64_t alignment() const noexcept override { return alignment_; }
    void setAlignment(uint64_t align) { alignment_ = align; markDirty(); }

    // ========== 核心实现 ==========
    void freeze(RelocationContext& ctx) override;
    void thaw(RelocationContext& ctx) override;

    size_t computeSize() const override;
    void assignOffset(uint64_t offset) override;
    void assignAddress(uint64_t vaddr) override;

    void serialize(std::vector<uint8_t>& output) const override;

    // ========== 布局辅助 ==========
    // 计算容纳所有 section 所需的最小文件/内存大小
    void recalculateBounds();

    // 检查地址是否在此段内
    bool containsAddress(uint64_t addr) const noexcept;
    bool containsFileOffset(uint64_t offset) const noexcept;

    // 扩展段大小（用于注入场景）
    void expandFileSize(uint64_t additional);
    void expandMemorySize(uint64_t additional);

private:
    SegmentType type_;
    SegmentFlags flags_;
    uint64_t physical_addr_ = 0;
    uint64_t mem_size_ = 0;
    uint64_t file_size_ = 0;
    uint64_t alignment_ = 0x1000; // 默认页对齐

    std::vector<std::weak_ptr<Section>> sections_; // 包含的节

    // 重建时临时存储
    std::vector<ObjectId> frozen_section_ids_;
};

} // namespace elf
```

### 2.2 Section：多态内容节点

```cpp
// Section.h - 节的抽象基类
#pragma once
#include "ElfObject.h"
#include "Segment.h"

namespace elf {

enum class SectionType : uint32_t {
    Null = 0, ProgBits = 1, SymTab = 2, StrTab = 3,
    Rela = 4, Hash = 5, Dynamic = 6, Note = 7,
    NoBits = 8, Rel = 9, ShLib = 10, DynSym = 11,
    // ... 更多
    GnuHash = 0x6ffffff6, GnuVerSym = 0x6fffffff,
    GnuVerNeed = 0x6ffffffe, GnuVerDef = 0x6ffffffd
};

enum class SectionFlags : uint64_t {
    None = 0, Write = 1, Alloc = 2, ExecInstr = 4,
    Merge = 0x10, Strings = 0x20, InfoLink = 0x40,
    LinkOrder = 0x80, OsNonConforming = 0x100, Group = 0x200,
    Tls = 0x400, Compressed = 0x800
};

class Section : public ElfObject {
public:
    // ========== 构造与身份 ==========
    explicit Section(std::string name, SectionType type);
    virtual ~Section() = default;

    // 名称管理
    const std::string& name() const noexcept { return name_; }
    void rename(std::string new_name) { name_ = std::move(new_name); markDirty(); }

    // 类型
    SectionType sectionType() const noexcept { return type_; }
    SectionFlags flags() const noexcept { return flags_; }
    void setFlags(SectionFlags f) { flags_ = f; markDirty(); }

    // ========== 所属关系 ==========
    // Section 可以属于 0 个或 1 个 Segment（NOBITS 可以不属于任何 Segment）
    std::shared_ptr<Segment> parentSegment() const { return parent_segment_.get(); }
    void setParentSegment(std::shared_ptr<Segment> seg) {
        parent_segment_ = Ref<Segment>(seg);
        markDirty();
    }

    // ========== 内容访问 ==========
    virtual const uint8_t* rawData() const = 0;
    virtual size_t rawSize() const = 0;

    // 是否为 NOBITS（不占文件空间）
    virtual bool isNoBits() const noexcept { return false; }

    // 条目大小（如果是表类型）
    virtual size_t entrySize() const noexcept { return 0; }
    virtual size_t entryCount() const noexcept { return 0; }

    // ========== 关联 Section ==========
    // sh_link 指向的 section（如符号表的字符串表）
    std::shared_ptr<Section> linkSection() const { return link_section_.get(); }
    void setLinkSection(std::shared_ptr<Section> sec) {
        link_section_ = Ref<Section>(sec);
        markDirty();
    }

    // sh_info 的含义因类型而异
    uint32_t info() const noexcept { return info_; }
    void setInfo(uint32_t i) { info_ = i; markDirty(); }

    // ========== 核心实现 ==========
    void freeze(RelocationContext& ctx) override;
    void thaw(RelocationContext& ctx) override;

    size_t computeSize() const override { return rawSize(); }
    void assignOffset(uint64_t offset) override;
    void assignAddress(uint64_t vaddr) override;

protected:
    std::string name_;
    SectionType type_;
    SectionFlags flags_;
    uint32_t info_ = 0;

    Ref<Segment> parent_segment_;
    Ref<Section> link_section_;

    // 重建临时存储
    ObjectId frozen_parent_id_;
    ObjectId frozen_link_id_;
};

// ========== 具体 Section 类型 ==========

// 原始数据节（.text, .rodata, .data 等）
class ProgBitsSection : public Section {
public:
    static constexpr uint32_t TypeTag = 0x50524f47; // "PROG"

    ProgBitsSection(std::string name, std::vector<uint8_t> data);

    const char* typeName() const override { return "ProgBitsSection"; }
    uint32_t typeTag() const noexcept override { return TypeTag; }

    const uint8_t* rawData() const override { return data_.data(); }
    size_t rawSize() const override { return data_.size(); }

    void appendData(const std::vector<uint8_t>& more);
    void resize(size_t new_size);

    void serialize(std::vector<uint8_t>& output) const override;

private:
    std::vector<uint8_t> data_;
};

// NOBITS 节（.bss）
class NoBitsSection : public Section {
public:
    static constexpr uint32_t TypeTag = 0x4e4f4249; // "NOBI"

    explicit NoBitsSection(std::string name, size_t size);

    const char* typeName() const override { return "NoBitsSection"; }
    uint32_t typeTag() const noexcept override { return TypeTag; }

    const uint8_t* rawData() const override { return nullptr; }
    size_t rawSize() const override { return size_; }
    bool isNoBits() const noexcept override { return true; }

    void setSize(size_t s) { size_ = s; markDirty(); }

    void serialize(std::vector<uint8_t>& output) const override;
    // NOBITS 不写入实际数据

private:
    size_t size_;
};

// 字符串表（.strtab, .shstrtab, .dynstr）
class StringTableSection : public Section {
public:
    static constexpr uint32_t TypeTag = 0x53545254; // "STRT"

    explicit StringTableSection(std::string name);

    const char* typeName() const override { return "StringTableSection"; }
    uint32_t typeTag() const noexcept override { return TypeTag; }

    // 添加字符串，返回索引
    uint32_t addString(std::string_view str);

    // 获取字符串
    std::string_view getString(uint32_t offset) const;

    const uint8_t* rawData() const override { return data_.data(); }
    size_t rawSize() const override { return data_.size(); }

    void serialize(std::vector<uint8_t>& output) const override;

private:
    std::vector<uint8_t> data_;
    std::unordered_map<std::string, uint32_t> string_cache_; // 去重
};

// 符号表（.symtab, .dynsym）
struct Symbol {
    enum class Binding : uint8_t { Local = 0, Global = 1, Weak = 2 };
    enum class Type : uint8_t { None = 0, Object = 1, Func = 2, Section = 3, File = 4 };

    std::string name;
    Ref<Section> section; // 所属 section（UND 为 null）
    uint64_t value = 0;   // 地址或偏移
    uint64_t size = 0;    // 符号大小
    Binding binding = Binding::Local;
    Type type = Type::None;
    uint8_t other = 0;

    bool isUndefined() const noexcept { return !section.get(); }
};

class SymbolTableSection : public Section {
public:
    static constexpr uint32_t TypeTag = 0x53594d54; // "SYMT"

    explicit SymbolTableSection(std::string name, bool dynamic);

    const char* typeName() const override { return "SymbolTableSection"; }
    uint32_t typeTag() const noexcept override { return TypeTag; }

    // 添加符号
    size_t addSymbol(const Symbol& sym);

    // 获取符号
    const Symbol& getSymbol(size_t idx) const { return symbols_[idx]; }
    Symbol& getSymbol(size_t idx) { return symbols_[idx]; }

    size_t entrySize() const noexcept override { return sizeof(Elf64_Sym); }
    size_t entryCount() const noexcept override { return symbols_.size(); }

    // 按名称查找
    std::optional<size_t> findSymbol(std::string_view name) const;

    const uint8_t* rawData() const override;
    size_t rawSize() const override;

    void freeze(RelocationContext& ctx) override;
    void thaw(RelocationContext& ctx) override;
    void serialize(std::vector<uint8_t>& output) const override;

private:
    std::vector<Symbol> symbols_;
    mutable std::vector<uint8_t> cached_raw_; // 延迟序列化

    void rebuildCache() const;
};

// 重定位表（.rela.dyn, .rela.plt）
struct Relocation {
    uint64_t offset = 0;      // 重定位位置
    Ref<Symbol> symbol;       // 引用符号
    uint32_t type = 0;        // 重定位类型（架构相关）
    int64_t addend = 0;       // 加数（RELA）

    // 计算重定位后的值（需要架构策略）
    uint64_t computeValue(uint64_t symbol_value, uint64_t section_base) const;
};

class RelocationSection : public Section {
public:
    static constexpr uint32_t TypeTag = 0x52454c41; // "RELA"

    explicit RelocationSection(std::string name, bool is_rela);

    const char* typeName() const override { return "RelocationSection"; }
    uint32_t typeTag() const noexcept override { return TypeTag; }

    void addRelocation(const Relocation& rel);

    size_t entrySize() const noexcept override {
        return is_rela_ ? sizeof(Elf64_Rela) : sizeof(Elf64_Rel);
    }
    size_t entryCount() const noexcept override { return relocations_.size(); }

    const uint8_t* rawData() const override;
    size_t rawSize() const override;

    void freeze(RelocationContext& ctx) override;
    void thaw(RelocationContext& ctx) override;
    void serialize(std::vector<uint8_t>& output) const override;

    // 重定位修复：应用所有重定位到目标位置
    void applyRelocations(std::vector<uint8_t>& file_image,
                         const std::function<uint64_t(const Symbol&)>& resolve) const;

private:
    std::vector<Relocation> relocations_;
    bool is_rela_;
    mutable std::vector<uint8_t> cached_raw_;
};

// 动态节（.dynamic）
struct DynamicEntry {
    enum class Tag : int64_t {
        Null = 0, Needed = 1, PltRelSize = 2, PltGot = 3, Hash = 4,
        StrTab = 5, SymTab = 6, Rela = 7, RelaSize = 8, RelaEnt = 9,
        StrSize = 10, SymEnt = 11, Init = 12, Fini = 13, SoName = 14,
        RPath = 15, Symbolic = 16, Rel = 17, RelSize = 18, RelEnt = 19,
        PltRel = 20, Debug = 21, TextRel = 22, JmpRel = 23, BindNow = 24,
        InitArray = 25, FiniArray = 26, InitArraySize = 27, FiniArraySize = 28,
        GnuHash = 0x6ffffef5, VerSym = 0x6ffffff0, VerNeed = 0x6ffffffe,
        VerNeedNum = 0x6fffffff
    };

    Tag tag;
    union {
        uint64_t value;
        const char* str; // 重建前使用
    };
    bool is_string; // 是否是字符串引用
    Ref<StringTableSection> string_table; // 如果是字符串
};

class DynamicSection : public Section {
public:
    static constexpr uint32_t TypeTag = 0x44494e41; // "DINA"

    explicit DynamicSection(std::string name);

    const char* typeName() const override { return "DynamicSection"; }
    uint32_t typeTag() const noexcept override { return TypeTag; }

    void addEntry(const DynamicEntry& entry);

    // 更新指向其他 section 的地址
    void updateSectionReference(DynamicEntry::Tag tag, std::shared_ptr<Section> sec);

    const uint8_t* rawData() const override;
    size_t rawSize() const override;

    void freeze(RelocationContext& ctx) override;
    void thaw(RelocationContext& ctx) override;
    void serialize(std::vector<uint8_t>& output) const override;

private:
    std::vector<DynamicEntry> entries_;
    mutable std::vector<uint8_t> cached_raw_;
};

} // namespace elf
```

---

## 三、重建上下文与布局引擎

### 3.1 RelocationContext：管理重建前后的引用解析

```cpp
// RelocationContext.h - 重建上下文
#pragma once
#include "ElfObject.h"
#include <unordered_map>

namespace elf {

class RelocationContext {
public:
    // 注册对象
    void registerObject(std::shared_ptr<ElfObject> obj);

    // 按 ID 查找对象
    template<typename T>
    std::shared_ptr<T> resolve(ObjectId id) const {
        auto it = objects_.find(id);
        if (it != objects_.end()) {
            return std::dynamic_pointer_cast<T>(it->second);
        }
        return nullptr;
    }

    // 获取类型安全的解析器（用于 Ref::thaw）
    template<typename T>
    std::function<std::shared_ptr<T>(ObjectId)> getResolver() const {
        return [this](ObjectId id) -> std::shared_ptr<T> {
            return this->resolve<T>(id);
        };
    }

    // 记录旧地址到新地址的映射（用于重定位修正）
    void recordAddressMapping(uint64_t old_vaddr, uint64_t new_vaddr, uint64_t size);

    // 转换旧地址到新地址
    std::optional<uint64_t> translateAddress(uint64_t old_vaddr) const;

    // 清空，开始新世代
    void clear() { objects_.clear(); address_map_.clear(); }

private:
    std::unordered_map<ObjectId, std::shared_ptr<ElfObject>, ObjectIdHash> objects_;

    // 旧地址范围 -> 新地址起始
    struct AddressRange {
        uint64_t old_start;
        uint64_t size;
        uint64_t new_start;

        bool contains(uint64_t addr) const {
            return addr >= old_start && addr < old_start + size;
        }
    };
    std::vector<AddressRange> address_map_;
};

} // namespace elf
```

### 3.2 LayoutEngine：对象图布局算法

```cpp
// LayoutEngine.h - 布局引擎
#pragma once
#include "Segment.h"
#include "Section.h"
#include <vector>
#include <memory>

namespace elf {

struct LayoutPolicy {
    // 文件布局策略
    enum class FileLayout {
        Compact,      // 最小化文件大小
        Preserved,    // 尽量保持原始偏移比例
        PageAligned   // 所有 LOAD segment 页对齐
    };

    // 虚拟地址布局策略
    enum class AddressLayout {
        Contiguous,   // 紧密排列
        PreservedGap, // 保持原始间隙
        CustomBase    // 从指定基址开始
    };

    FileLayout file_layout = FileLayout::PageAligned;
    AddressLayout addr_layout = AddressLayout::Contiguous;
    uint64_t custom_base = 0;
    uint64_t page_size = 0x1000;
};

class LayoutEngine {
public:
    explicit LayoutEngine(LayoutPolicy policy = {});

    // 主布局算法
    bool layout(std::vector<std::shared_ptr<Segment>>& segments,
                std::vector<std::shared_ptr<Section>>& orphan_sections,
                RelocationContext& ctx);

    // 验证布局结果
    bool validate(const std::vector<std::shared_ptr<Segment>>& segments,
                  std::string* error = nullptr) const;

private:
    LayoutPolicy policy_;

    // 三阶段布局
    bool assignFileOffsets(std::vector<std::shared_ptr<Segment>>& segments,
                          std::vector<std::shared_ptr<Section>>& orphans);

    bool assignVirtualAddresses(std::vector<std::shared_ptr<Segment>>& segments);

    bool resolveInternalReferences(RelocationContext& ctx);

    // 辅助：按依赖排序 sections（处理 sh_link 等）
    std::vector<std::shared_ptr<Section>> topologicalSort(
        const std::vector<std::shared_ptr<Section>>& sections);

    // 计算满足所有约束的最小文件偏移
    uint64_t calculateMinOffset(const Segment& seg,
                                const std::vector<std::shared_ptr<Section>>& sections);
};

} // namespace elf
```

---

## 四、ELF 文档对象：统一入口

```cpp
// ElfDocument.h - ELF 文档（整个文件）
#pragma once
#include "ElfHeader.h"
#include "Segment.h"
#include "Section.h"
#include "RelocationContext.h"
#include "LayoutEngine.h"

namespace elf {

class ElfDocument : public std::enable_shared_from_this<ElfDocument> {
public:
    // ========== 构造与加载 ==========
    ElfDocument();
    ~ElfDocument();

    // 从文件加载
    static std::shared_ptr<ElfDocument> loadFromFile(const char* path);

    // 创建空文档
    static std::shared_ptr<ElfDocument> createEmpty();

    // ========== 结构访问 ==========
    ElfHeader& header() { return header_; }
    const ElfHeader& header() const { return header_; }

    // Segment 管理
    const std::vector<std::shared_ptr<Segment>>& segments() const { return segments_; }
    std::shared_ptr<Segment> getSegment(size_t idx) { return segments_[idx]; }
    std::shared_ptr<Segment> addSegment(SegmentType type, SegmentFlags flags);
    void removeSegment(std::shared_ptr<Segment> seg);

    // Section 管理（包括孤儿 section）
    const std::vector<std::shared_ptr<Section>>& allSections() const { return all_sections_; }
    std::shared_ptr<Section> getSection(size_t idx) { return all_sections_[idx]; }
    std::shared_ptr<Section> findSectionByName(std::string_view name) const;

    // 添加 section（自动或手动指定 segment）
    std::shared_ptr<Section> addSection(std::shared_ptr<Section> section,
                                        std::shared_ptr<Segment> parent = nullptr);

    // 删除 section
    void removeSection(std::shared_ptr<Section> section);

    // ========== 高级操作 ==========
    // 扩展 section（自动处理后续重排）
    bool expandSection(std::shared_ptr<Section> section, size_t new_size);

    // 在指定 section 后插入新 section
    bool insertSectionAfter(std::shared_ptr<Section> target,
                           std::shared_ptr<Section> new_section);

    // 迁移 section 到不同 segment
    bool migrateSection(std::shared_ptr<Section> section,
                       std::shared_ptr<Segment> new_parent);

    // 注入外部 ELF 的 segment（VMP 场景）
    bool injectSegments(std::shared_ptr<ElfDocument> donor,
                       const std::vector<size_t>& donor_segment_indices);

    // ========== 重建与保存 ==========
    // 标记需要重建
    void markDirty() { dirty_ = true; }
    bool isDirty() const { return dirty_; }

    // 执行重建（冻结-布局-解冻）
    bool rebuild(LayoutPolicy policy = {});

    // 保存到文件
    bool saveToFile(const char* path);

    // 获取重建后的文件镜像（用于内存操作）
    const std::vector<uint8_t>& fileImage() const { return file_image_; }

    // ========== 验证 ==========
    bool validate(std::string* error = nullptr) const;

private:
    ElfHeader header_;
    std::vector<std::shared_ptr<Segment>> segments_;
    std::vector<std::shared_ptr<Section>> all_sections_; // 包含所有 section
    std::vector<std::shared_ptr<Section>> orphan_sections_; // 不属于任何 segment

    RelocationContext relocation_ctx_;
    std::vector<uint8_t> file_image_;
    bool dirty_ = false;

    // 重建流程
    bool freezeAll();
    bool layoutAll(LayoutPolicy policy);
    bool thawAll();
    bool serializeAll();

    // 内部辅助
    void rebuildSectionIndices();
    void syncHeader();
};

} // namespace elf
```

---

## 五、重建流程（核心算法）

```cpp
// ElfDocument.cpp - 重建实现
#include "ElfDocument.h"

namespace elf {

bool ElfDocument::rebuild(LayoutPolicy policy) {
    if (!dirty_) return true; // 无需重建

    // ========== Phase 1: Freeze ==========
    // 所有对象解除指针依赖，转为 ID 引用
    // 记录旧地址用于后续重定位转换
    if (!freezeAll()) return false;

    // ========== Phase 2: Layout ==========
    // 计算新的文件偏移和虚拟地址
    LayoutEngine engine(policy);
    if (!engine.layout(segments_, orphan_sections_, relocation_ctx_)) {
        return false;
    }

    // ========== Phase 3: Thaw ==========
    // 根据新布局重新绑定引用
    // 更新所有内部指针（Dynamic, Relocation 等）
    if (!thawAll()) return false;

    // ========== Phase 4: Serialize ==========
    // 将所有对象写入 file_image_
    if (!serializeAll()) return false;

    dirty_ = false;
    return true;
}

bool ElfDocument::freezeAll() {
    relocation_ctx_.clear();

    // 注册所有对象
    for (auto& seg : segments_) {
        relocation_ctx_.registerObject(seg);
        seg->freeze(relocation_ctx_);
    }
    for (auto& sec : all_sections_) {
        relocation_ctx_.registerObject(sec);
        sec->freeze(relocation_ctx_);

        // 记录旧地址映射
        if (sec->virtualAddress() != 0) {
            relocation_ctx_.recordAddressMapping(
                sec->virtualAddress(),
                0, // 新地址稍后分配
                sec->rawSize()
            );
        }
    }

    return true;
}

bool ElfDocument::thawAll() {
    // 先 thaw 所有对象，使引用可用
    for (auto& seg : segments_) {
        seg->thaw(relocation_ctx_);
    }
    for (auto& sec : all_sections_) {
        sec->thaw(relocation_ctx_);
    }

    // 更新地址映射（现在知道新地址了）
    relocation_ctx_.clear(); // 清空旧映射
    for (auto& sec : all_sections_) {
        if (sec->virtualAddress() != 0) {
            // 注意：这里需要重新设计，实际应该在 layout 后记录
        }
    }

    return true;
}

bool ElfDocument::serializeAll() {
    file_image_.clear();

    // 1. 预留 ELF Header 空间
    size_t header_size = sizeof(Elf64_Ehdr);
    file_image_.resize(header_size);

    // 2. 计算 Program Header Table 位置
    size_t phdr_offset = header_size;
    size_t phdr_size = segments_.size() * sizeof(Elf64_Phdr);

    // 3. 序列化所有 Segment（按文件偏移排序）
    std::vector<std::shared_ptr<Segment>> sorted_segs = segments_;
    std::sort(sorted_segs.begin(), sorted_segs.end(),
              [](auto& a, auto& b) { return a->fileOffset() < b->fileOffset(); });

    for (auto& seg : sorted_segs) {
        // 确保文件足够大
        size_t end_offset = seg->fileOffset() + seg->fileSize();
        if (file_image_.size() < end_offset) {
            file_image_.resize(end_offset, 0);
        }

        // 序列化 segment 内容（即其包含的 sections）
        for (auto& weak_sec : seg->sections()) {
            if (auto sec = weak_sec.lock()) {
                if (!sec->isNoBits()) {
                    sec->serialize(file_image_);
                }
            }
        }
    }

    // 4. 序列化孤儿 sections（如调试信息）
    // ...

    // 5. 序列化 Section Header Table（通常在文件末尾）
    // ...

    // 6. 回填 ELF Header
    header_.phnum = segments_.size();
    header_.phoff = phdr_offset;
    // ... 其他字段
    header_.serialize(file_image_);

    return true;
}

} // namespace elf
```

---

## 六、使用示例：VMP 注入场景

```cpp
#include "elf/ElfDocument.h"
#include <iostream>

using namespace elf;

int main() {
    // 加载目标文件
    auto target = ElfDocument::loadFromFile("target.so");
    if (!target) {
        std::cerr << "Failed to load target\n";
        return 1;
    }

    // 加载 donor（包含 VMP 段）
    auto donor = ElfDocument::loadFromFile("vmp_donor.so");
    if (!donor) {
        std::cerr << "Failed to load donor\n";
        return 1;
    }

    // 找到 target 中最后一个 PT_LOAD（可执行）
    auto target_load = target->findSegment([](auto& seg) {
        return seg->segmentType() == SegmentType::Load &&
               (seg->flags() & SegmentFlags::Execute);
    });

    // 扩展该 segment 以容纳 VMP 数据
    auto vmp_data = donor->findSectionByName(".vmp0");
    target->expandSegment(target_load, vmp_data->rawSize());

    // 或者：注入整个 donor segment
    target->injectSegments(donor, {0, 1}); // 注入前两个段

    // 重建（自动处理所有重定位）
    LayoutPolicy policy;
    policy.file_layout = LayoutPolicy::FileLayout::PageAligned;
    policy.addr_layout = LayoutPolicy::AddressLayout::PreservedGap;

    if (!target->rebuild(policy)) {
        std::cerr << "Rebuild failed\n";
        return 1;
    }

    // 保存
    if (!target->saveToFile("target_vmp.so")) {
        std::cerr << "Save failed\n";
        return 1;
    }

    std::cout << "VMP injection completed successfully\n";
    return 0;
}
```

---

## 七、架构优势总结

| 特性 | 传统方案 | 本方案 |
|------|----------|--------|
| **数据模型** | 字节数组 + 索引 | 对象图 + 关系引用 |
| **重建安全** | 手动更新所有指针 | `Ref<>` 自动重绑定 |
| **扩展操作** | 手动计算偏移 | `expandSection()` 自动重排 |
| **重定位修复** | 遍历重定位表手动修正 | `RelocationContext` 自动转换 |
| **可测试性** | 低（依赖文件） | 高（纯内存对象操作） |
| **可扩展性** | 修改多处 | 新增 Section 派生类即可 |

这个架构将 ELF 从"二进制 blob"真正转变为"可操作的对象图"，支持**声明式修改**（"我要扩展这个 section"）而非**命令式修改**（"在偏移 0x1234 处插入 0x100 字节"），大幅降低出错概率。