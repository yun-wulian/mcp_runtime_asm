# 运行时内存 + 汇编分析 MCP 计划（草案）

## 目标
为指定进程提供“访问指定内存地址的汇编分析”能力，输出可用于定位基址或 AOB 注入点的线索。

## 非目标
- 不实现通用值扫描器（CE 的 First/Next Scan）
- 不实现自动注入/修改逻辑（只做分析与读取）
- 不做反作弊绕过

## 功能范围（MVP）
1) 进程与模块
- `list_processes` / `attach(pid|name)` / `detach`
- `list_modules`（基址、大小、路径）

2) 内存读取
- `read(address, type, count)`：u8/u16/u32/u64/i32/i64/float/double
- `hexdump(address, size)`：便于结构判读
- `query_region(address)`：VirtualQueryEx 信息

3) 代码分析（核心）
- `disasm(address, count)`：对指定地址反汇编（含模块+偏移显示）
- 输出内容仅包含指令本身与地址（不包含调用栈/寄存器快照）

## 实现策略（C++）
- 进程读：`OpenProcess` + `ReadProcessMemory` + `VirtualQueryEx`
- 反汇编：优先 Capstone（纯静态反汇编库）
- 不实现断点/监控（由外部调试工具负责）

## 安全/限制
- 仅分析本机进程
- 反作弊/受保护进程可能失败，错误信息需可诊断
- 需要管理员权限时给出明确提示

## 交付物
- MCP 服务端（C++ 可执行程序）
- 简易命令行样例
- 使用说明（如何 attach / 如何反汇编 / 如何读取内存）

## 验证方式
- 对已知模块地址 disasm 与静态反汇编一致

## 待确认问题
- 是否需要支持 32 位进程（x86）反汇编？
