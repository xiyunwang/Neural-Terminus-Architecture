// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! Windows平台Hook实现
//!
//! 支持Inline Hook（5-14字节跳转）和IAT Hook（导入地址表替换）。

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use super::error::{HookError, HookId, HookResult};
use super::types::{HookHandler, HookStatus, HookTarget};

/// Windows Hook管理器
pub struct WindowsHookManager {
    hooks: Mutex<HashMap<HookId, WindowsHook>>,
    next_id: AtomicU64,
}

/// Windows Hook实例
struct WindowsHook {
    id: HookId,
    target: *const c_void,
    original_bytes: Vec<u8>,
    trampoline: *const c_void,
    #[allow(dead_code)]
    handler: Box<dyn HookHandler>,
    status: HookStatus,
    hook_type: WindowsHookType,
}

// 原始指针需要手动实现Send + Sync
unsafe impl Send for WindowsHook {}
unsafe impl Sync for WindowsHook {}

/// Windows Hook类型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsHookType {
    /// Inline Hook（5-14字节跳转）
    Inline,
    /// IAT Hook（导入地址表替换）
    Iat,
}

impl WindowsHookManager {
    /// 创建新的Hook管理器
    pub fn new() -> Self {
        Self {
            hooks: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        }
    }

    /// 安装Hook
    pub fn install_hook(
        &self,
        target: &HookTarget,
        handler: Box<dyn HookHandler>,
    ) -> HookResult<HookId> {
        let id = HookId(self.next_id.fetch_add(1, Ordering::SeqCst));
        let target_addr = self.resolve_target(target)?;

        // 检测最佳Hook方式
        let hook_type = if self.can_use_iat(target) {
            WindowsHookType::Iat
        } else {
            WindowsHookType::Inline
        };

        // 根据类型安装Hook
        let hook = match hook_type {
            WindowsHookType::Inline => self.install_inline_hook(id, target_addr, handler)?,
            WindowsHookType::Iat => self.install_iat_hook(id, target_addr, handler)?,
        };

        self.hooks.lock().unwrap().insert(id, hook);
        Ok(id)
    }

    /// 卸载Hook
    pub fn uninstall_hook(&self, id: HookId) -> HookResult<()> {
        let mut hooks = self.hooks.lock().unwrap();
        let hook = hooks
            .remove(&id)
            .ok_or_else(|| HookError::HookNotFound(id))?;

        match hook.hook_type {
            WindowsHookType::Inline => self.uninstall_inline_hook(&hook),
            WindowsHookType::Iat => self.uninstall_iat_hook(&hook),
        }
    }

    /// 启用Hook
    pub fn enable_hook(&self, id: HookId) -> HookResult<()> {
        let mut hooks = self.hooks.lock().unwrap();
        let hook = hooks
            .get_mut(&id)
            .ok_or_else(|| HookError::HookNotFound(id))?;

        if hook.status == HookStatus::Disabled {
            match hook.hook_type {
                WindowsHookType::Inline => self.enable_inline_hook(hook)?,
                WindowsHookType::Iat => self.enable_iat_hook(hook)?,
            }
            hook.status = HookStatus::Enabled;
        }
        Ok(())
    }

    /// 禁用Hook
    pub fn disable_hook(&self, id: HookId) -> HookResult<()> {
        let mut hooks = self.hooks.lock().unwrap();
        let hook = hooks
            .get_mut(&id)
            .ok_or_else(|| HookError::HookNotFound(id))?;

        if hook.status == HookStatus::Enabled {
            match hook.hook_type {
                WindowsHookType::Inline => self.disable_inline_hook(hook)?,
                WindowsHookType::Iat => self.disable_iat_hook(hook)?,
            }
            hook.status = HookStatus::Disabled;
        }
        Ok(())
    }

    /// 获取Hook状态
    pub fn get_status(&self, id: HookId) -> Option<HookStatus> {
        self.hooks.lock().unwrap().get(&id).map(|h| h.status)
    }

    /// 解析Hook目标地址
    fn resolve_target(&self, target: &HookTarget) -> HookResult<*const c_void> {
        match target {
            HookTarget::Function { module, name } => self.resolve_function_address(module, name),
            HookTarget::Address(addr) => Ok(*addr),
            HookTarget::Symbol { library, symbol } => {
                self.resolve_function_address(library, symbol)
            }
        }
    }

    /// 解析函数地址
    fn resolve_function_address(&self, module: &str, name: &str) -> HookResult<*const c_void> {
        // 简化实现：实际应调用Windows API GetModuleHandle/GetProcAddress
        // 由于是跨平台SDK，这里仅提供接口框架
        Err(HookError::TargetResolutionFailed {
            target: format!("{}!{}", module, name),
            reason: "Windows API not available in cross-platform SDK".to_string(),
        })
    }

    /// 判断是否可以使用IAT Hook
    fn can_use_iat(&self, _target: &HookTarget) -> bool {
        // 简化实现：实际应检查目标是否在导入表中
        false
    }

    /// 安装Inline Hook
    fn install_inline_hook(
        &self,
        id: HookId,
        target: *const c_void,
        handler: Box<dyn HookHandler>,
    ) -> HookResult<WindowsHook> {
        // 读取原始指令（至少14字节用于x64跳转）
        let original_bytes = self.read_original_bytes(target, 14)?;

        // 创建跳板（trampoline）
        let trampoline = self.create_trampoline(target, &original_bytes)?;

        // 构造跳转指令
        let hook_bytes = self.create_jump_instruction(target, trampoline)?;

        // 保存原始指令并写入Hook
        self.write_hook_bytes(target, &hook_bytes, false)?;

        Ok(WindowsHook {
            id,
            target,
            original_bytes,
            trampoline,
            handler,
            status: HookStatus::Enabled,
            hook_type: WindowsHookType::Inline,
        })
    }

    /// 卸载Inline Hook
    fn uninstall_inline_hook(&self, hook: &WindowsHook) -> HookResult<()> {
        // 恢复原始指令
        self.write_hook_bytes(hook.target, &hook.original_bytes, true)?;

        // 释放跳板内存
        self.free_trampoline(hook.trampoline)?;

        Ok(())
    }

    /// 启用Inline Hook
    fn enable_inline_hook(&self, hook: &WindowsHook) -> HookResult<()> {
        let hook_bytes = self.create_jump_instruction(hook.target, hook.trampoline)?;
        self.write_hook_bytes(hook.target, &hook_bytes, false)?;
        Ok(())
    }

    /// 禁用Inline Hook
    fn disable_inline_hook(&self, hook: &WindowsHook) -> HookResult<()> {
        self.write_hook_bytes(hook.target, &hook.original_bytes, true)?;
        Ok(())
    }

    /// 读取原始字节
    fn read_original_bytes(&self, _target: *const c_void, _len: usize) -> HookResult<Vec<u8>> {
        // 简化实现：实际应调用ReadProcessMemory或memcpy
        Ok(vec![0x90; 14]) // 返回NOP填充
    }

    /// 创建跳板函数
    fn create_trampoline(
        &self,
        target: *const c_void,
        original_bytes: &[u8],
    ) -> HookResult<*const c_void> {
        // 分配可执行内存
        let trampoline = self.allocate_executable_memory(32)?;

        // 复制原始指令到跳板
        unsafe {
            std::ptr::copy_nonoverlapping(
                original_bytes.as_ptr(),
                trampoline as *mut u8,
                original_bytes.len(),
            );
        }

        // 添加跳回原函数的指令
        let return_addr = (target as usize + original_bytes.len()) as *const c_void;
        let jmp_back = self.create_jump_instruction(trampoline, return_addr)?;

        unsafe {
            std::ptr::copy_nonoverlapping(
                jmp_back.as_ptr(),
                (trampoline as *mut u8).add(original_bytes.len()),
                jmp_back.len(),
            );
        }

        Ok(trampoline)
    }

    /// 释放跳板内存
    fn free_trampoline(&self, _trampoline: *const c_void) -> HookResult<()> {
        // 简化实现：实际应调用VirtualFree
        Ok(())
    }

    /// 分配可执行内存
    fn allocate_executable_memory(&self, _size: usize) -> HookResult<*const c_void> {
        // 简化实现：实际应调用VirtualAlloc
        Ok(0x10000 as *const c_void)
    }

    /// 创建跳转指令
    fn create_jump_instruction(
        &self,
        from: *const c_void,
        to: *const c_void,
    ) -> HookResult<Vec<u8>> {
        if cfg!(target_arch = "x86_64") {
            // x64: mov rax, addr (10字节) + jmp rax (2字节) + nop nop (2字节)
            let mut bytes = vec![0x48, 0xB8]; // mov rax, imm64
            bytes.extend_from_slice(&(to as u64).to_le_bytes());
            bytes.extend_from_slice(&[0xFF, 0xE0]); // jmp rax
            bytes.extend_from_slice(&[0x90, 0x90]); // nop nop
            Ok(bytes)
        } else {
            // x86: 5字节 jmp rel32
            let offset = (to as isize - from as isize - 5) as i32;
            let mut bytes = vec![0xE9]; // jmp rel32
            bytes.extend_from_slice(&offset.to_le_bytes());
            Ok(bytes)
        }
    }

    /// 写入Hook字节
    fn write_hook_bytes(
        &self,
        _target: *const c_void,
        _bytes: &[u8],
        _restore: bool,
    ) -> HookResult<()> {
        // 简化实现：实际应修改内存保护（VirtualProtect）并写入
        Ok(())
    }

    /// 安装IAT Hook
    fn install_iat_hook(
        &self,
        id: HookId,
        target: *const c_void,
        handler: Box<dyn HookHandler>,
    ) -> HookResult<WindowsHook> {
        // 简化实现：实际应修改导入地址表
        Err(HookError::PlatformNotSupported {
            platform: "IAT Hook".to_string(),
        })
    }

    /// 卸载IAT Hook
    fn uninstall_iat_hook(&self, _hook: &WindowsHook) -> HookResult<()> {
        Ok(())
    }

    /// 启用IAT Hook
    fn enable_iat_hook(&self, _hook: &WindowsHook) -> HookResult<()> {
        Ok(())
    }

    /// 禁用IAT Hook
    fn disable_iat_hook(&self, _hook: &WindowsHook) -> HookResult<()> {
        Ok(())
    }
}

impl Default for WindowsHookManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Windows关键API拦截清单
pub mod api_targets {
    // 文件操作
    pub const CREATE_FILE_W: &str = "CreateFileW";
    pub const CREATE_FILE_A: &str = "CreateFileA";
    pub const DELETE_FILE_W: &str = "DeleteFileW";
    pub const MOVE_FILE_W: &str = "MoveFileW";
    pub const WRITE_FILE: &str = "WriteFile";
    pub const READ_FILE: &str = "ReadFile";

    // 进程管理
    pub const CREATE_PROCESS_W: &str = "CreateProcessW";
    pub const CREATE_PROCESS_AS_USER_W: &str = "CreateProcessAsUserW";
    pub const CREATE_PROCESS_WITH_LOGON_W: &str = "CreateProcessWithLogonW";
    pub const OPEN_PROCESS: &str = "OpenProcess";
    pub const TERMINATE_PROCESS: &str = "TerminateProcess";

    // 注册表操作
    pub const REG_CREATE_KEY_EX_W: &str = "RegCreateKeyExW";
    pub const REG_OPEN_KEY_EX_W: &str = "RegOpenKeyExW";
    pub const REG_SET_VALUE_EX_W: &str = "RegSetValueExW";
    pub const REG_DELETE_VALUE_W: &str = "RegDeleteValueW";

    // 网络通信
    pub const WIN_HTTP_CONNECT: &str = "WinHttpConnect";
    pub const WIN_HTTP_OPEN_REQUEST: &str = "WinHttpOpenRequest";
    pub const WIN_HTTP_SEND_REQUEST: &str = "WinHttpSendRequest";
    pub const INTERNET_CONNECT_W: &str = "InternetConnectW";
    pub const SOCKET: &str = "socket";
    pub const CONNECT: &str = "connect";
    pub const SEND: &str = "send";
    pub const RECV: &str = "recv";

    // 内存操作
    pub const VIRTUAL_ALLOC: &str = "VirtualAlloc";
    pub const VIRTUAL_ALLOC_EX: &str = "VirtualAllocEx";
    pub const WRITE_PROCESS_MEMORY: &str = "WriteProcessMemory";
    pub const READ_PROCESS_MEMORY: &str = "ReadProcessMemory";
    pub const CREATE_REMOTE_THREAD: &str = "CreateRemoteThread";

    // 权限提升
    pub const ADJUST_TOKEN_PRIVILEGES: &str = "AdjustTokenPrivileges";
    pub const OPEN_PROCESS_TOKEN: &str = "OpenProcessToken";
    pub const LOOKUP_PRIVILEGE_VALUE_W: &str = "LookupPrivilegeValueW";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hook_manager_creation() {
        let manager = WindowsHookManager::new();
        assert!(manager.get_status(HookId(999)).is_none());
    }

    #[test]
    fn test_hook_not_found() {
        let manager = WindowsHookManager::new();
        let result = manager.uninstall_hook(HookId(999));
        assert!(matches!(result, Err(HookError::HookNotFound(_))));
    }

    #[test]
    fn test_api_targets() {
        assert_eq!(api_targets::CREATE_FILE_W, "CreateFileW");
        assert_eq!(api_targets::CREATE_PROCESS_W, "CreateProcessW");
    }

    #[test]
    fn test_create_jump_instruction_x64() {
        if cfg!(target_arch = "x86_64") {
            let manager = WindowsHookManager::new();
            let from = 0x1000 as *const c_void;
            let to = 0x2000 as *const c_void;

            let jmp = manager.create_jump_instruction(from, to).unwrap();
            assert_eq!(jmp.len(), 14); // x64跳转指令长度
            assert_eq!(jmp[0], 0x48); // mov rax前缀
            assert_eq!(jmp[1], 0xB8); // mov rax操作码
        }
    }
}
