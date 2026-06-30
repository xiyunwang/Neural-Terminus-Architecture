# NTA Core SDK 示例

本目录包含NTA Core SDK的使用示例。

## 示例列表

### hook_file_operations

演示如何使用Hook接口拦截文件操作。

```bash
# Windows平台（需要impl feature启用实际Hook实现）
cargo run --example hook_file_operations --features impl
```

## 平台特定说明

### Windows

实际Hook实现使用 `windows-sys` crate 调用以下Win32 API：
- `VirtualAlloc` - 分配可执行内存
- `VirtualProtect` - 修改内存保护属性
- `VirtualFree` - 释放内存
- `ReadProcessMemory` - 读取原始指令
- `GetModuleHandleA` / `GetProcAddress` - 解析函数地址

### macOS

使用 `__interpose` 机制进行Hook，注意SIP（系统完整性保护）会阻止系统库的Hook。

### Linux

使用 `LD_PRELOAD` 机制，需要设置环境变量：

```bash
LD_PRELOAD=./libnta_hook.so ./target_program
```

## 测试

### 框架测试（默认）

```bash
cargo test -p nta-core-sdk
```

### 实际Hook测试（需要impl feature）

```bash
# Windows
cargo test -p nta-core-sdk --features impl -- --ignored

# 注意：这些测试需要实际操作系统API支持
```

## 安全警告

⚠️ Hook实现涉及修改进程内存，可能导致：
- 系统不稳定
- 被杀毒软件拦截
- 违反操作系统安全策略

仅用于合法的安全研究和测试目的。
