# mcp-runtime-asm

用于在运行中进程内读取内存并对指定地址反汇编的 MCP 服务端（C++）。本工具只输出指令本身，不包含调用栈或寄存器快照。

## 依赖
- Windows 10/11
- CMake + MSVC
- Capstone（反汇编库）

> Capstone 需自行安装。建议从官方发布包安装，并设置 `CAPSTONE_DIR` 指向解压目录（含 `include` 和 `lib` 子目录）。

## 构建
```
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

如果未设置 `CAPSTONE_DIR` 或找不到 Capstone，程序仍可编译，但 `disasm` 会返回错误提示。

## MCP 使用方式（stdio）
服务通过标准输入/输出接收 JSON-RPC 请求。以下是简化示例：

```
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"attach","arguments":{"name":"nioh2.exe"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"disasm","arguments":{"address":"nioh2.exe+0x123456","count":20}}}
```

stdin 同时支持 UTF-8 与 UTF-16LE（PowerShell 管道）。

## 支持的工具
- `list_processes`
- `attach(pid|name)`
- `detach`
- `list_modules`
- `read(address, type, count)`（`u64/i64` 返回字符串以避免精度丢失）
- `hexdump(address, size)`
- `query_region(address)`
- `disasm(address, count)`（跳转目标会格式化为 `module+offset`）

## 地址格式
- 推荐使用字符串：`"0x7FF612341234"` 或 `"module.exe+0x1234"`
- JSON 数字在 2^53 以上会失真，因此高地址请用字符串。

## 常见问题
- `OpenProcess failed`：尝试以管理员运行，或目标进程被反作弊/系统保护。
- 反汇编结果为空：检查地址是否有效、模块是否正确、进程是否同位数（x86/x64）。
## 不以管理员运行 IDE 的方案
若 `attach` 遇到 `OpenProcess failed`，工具会自动启动提升权限的 helper（UAC 弹窗一次），之后通过命名管道转发读取/反汇编。
如果 UAC 弹窗被拦截或未出现，可手动以管理员运行：
`F:\mcp_runtime_asm\build\Release\mcp_runtime_asm_next.exe --helper`

helper 启动后会自动隐藏控制台窗口，适合通过任务计划程序常驻后台运行。
