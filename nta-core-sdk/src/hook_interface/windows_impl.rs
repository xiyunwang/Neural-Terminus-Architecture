// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! Windows平台Hook实现 - 字节码写入版本
//!
//! 使用windows-sys crate实现实际的内存操作。

use std::ffi::{c_void, CString};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{GetLastError, FALSE, TRUE};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, VirtualProtect, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use super::error::{HookError, HookId, HookResult};
use super::types::{HookHandler, HookStatus, HookTarget};

/// Windows Hook管理器 - 实现版本
pub struct WindowsHookManagerImpl {
    hooks: std::collections::HashMap<HookId, WindowsHook>,
    next_id: std::sync::atomic::AtomicU64,
}

/// Windows Hook实例
struct WindowsHook {
    id: HookId,
    target: *const c_void,
    original_bytes: Vec<u8>,
    trampoline: *mut c_void,
    #[allow(dead_code)]
    handler: Box<dyn HookHandler>,
    status: HookStatus,
}

// 原始指针需要手动实现Send + Sync
unsafe impl Send for WindowsHook {}
unsafe impl Sync for WindowsHook {}

/// x64跳转指令长度
const X64_HOOK_SIZE: usize = 14;
/// x86跳转指令长度
const X86_HOOK_SIZE: usize = 5;

impl WindowsHookManagerImpl {
    /// 创建新的Hook管理器
    pub fn new() -> Self {
        Self {
            hooks: std::collections::HashMap::new(),
            next_id: std::sync::atomic::AtomicU64::new(1),
        }
    }

    /// 安装Hook
    pub unsafe fn install_hook(
        &mut self,
        target: &HookTarget,
        handler: Box<dyn HookHandler>,
    ) -> HookResult<HookId> {
        let id = HookId(
            self.next_id
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst),
        );
        let target_addr = self.resolve_target(target)?;

        // 读取原始指令
        let original_bytes = self.read_original_bytes(target_addr, X64_HOOK_SIZE)?;

        // 分配可执行内存作为跳板
        let trampoline = self.allocate_trampoline(&original_bytes, target_addr)?;

        // 构造Hook字节码（跳转到跳板）
        let hook_bytes = self.create_x64_jump(target_addr, trampoline)?;

        // 修改内存保护并写入Hook
        self.write_hook_bytes(target_addr, &hook_bytes)?;

        let hook = WindowsHook {
            id,
            target: target_addr,
            original_bytes,
            trampoline,
            handler,
            status: HookStatus::Enabled,
        };

        self.hooks.insert(id, hook);
        Ok(id)
    }

    /// 卸载Hook
    pub unsafe fn uninstall_hook(&mut self, id: HookId) -> HookResult<()> {
        let hook = self
            .hooks
            .remove(&id)
            .ok_or_else(|| HookError::HookNotFound(id))?;

        // 恢复原始指令
        self.write_hook_bytes(hook.target, &hook.original_bytes)?;

        // 释放跳板内存
        self.free_trampoline(hook.trampoline)?;

        Ok(())
    }

    /// 禁用Hook
    pub unsafe fn disable_hook(&mut self, id: HookId) -> HookResult<()> {
        let hook = self
            .hooks
            .get_mut(&id)
            .ok_or_else(|| HookError::HookNotFound(id))?;

        if hook.status == HookStatus::Enabled {
            self.write_hook_bytes(hook.target, &hook.original_bytes)?;
            hook.status = HookStatus::Disabled;
        }
        Ok(())
    }

    /// 启用Hook
    pub unsafe fn enable_hook(&mut self, id: HookId) -> HookResult<()> {
        let hook = self
            .hooks
            .get_mut(&id)
            .ok_or_else(|| HookError::HookNotFound(id))?;

        if hook.status == HookStatus::Disabled {
            let hook_bytes = self.create_x64_jump(hook.target, hook.trampoline)?;
            self.write_hook_bytes(hook.target, &hook_bytes)?;
            hook.status = HookStatus::Enabled;
        }
        Ok(())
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

    /// 解析函数地址（使用GetModuleHandle/GetProcAddress）
    fn resolve_function_address(&self, module: &str, name: &str) -> HookResult<*const c_void> {
        unsafe {
            let module_name =
                CString::new(module).map_err(|_| HookError::TargetResolutionFailed {
                    target: module.to_string(),
                    reason: "Invalid module name".to_string(),
                })?;

            let hmodule = GetModuleHandleA(module_name.as_ptr() as *const u8);
            if hmodule.is_null() {
                return Err(HookError::TargetResolutionFailed {
                    target: module.to_string(),
                    reason: "Module not found".to_string(),
                });
            }

            let proc_name = CString::new(name).map_err(|_| HookError::TargetResolutionFailed {
                target: name.to_string(),
                reason: "Invalid function name".to_string(),
            })?;

            let addr = GetProcAddress(hmodule, proc_name.as_ptr() as *const u8);
            if addr.is_none() {
                return Err(HookError::TargetResolutionFailed {
                    target: format!("{}!{}", module, name),
                    reason: "Function not found".to_string(),
                });
            }

            Ok(addr.unwrap() as *const c_void)
        }
    }

    /// 读取原始字节
    unsafe fn read_original_bytes(&self, target: *const c_void, len: usize) -> HookResult<Vec<u8>> {
        let mut buffer = vec![0u8; len];
        let mut bytes_read = 0usize;

        let result = ReadProcessMemory(
            GetCurrentProcess(),
            target as *const c_void,
            buffer.as_mut_ptr() as *mut c_void,
            len,
            &mut bytes_read,
        );

        if result == FALSE || bytes_read != len {
            return Err(HookError::MemoryProtectionFailed {
                address: target as usize,
                error: format!("ReadProcessMemory failed: {}", GetLastError()),
            });
        }

        Ok(buffer)
    }

    /// 分配跳板内存
    unsafe fn allocate_trampoline(
        &self,
        original_bytes: &[u8],
        target: *const c_void,
    ) -> HookResult<*mut c_void> {
        // 分配可执行内存
        let trampoline = VirtualAlloc(
            null_mut(),
            32,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        );

        if trampoline.is_null() {
            return Err(HookError::MemoryAllocationFailed);
        }

        // 复制原始指令到跳板
        std::ptr::copy_nonoverlapping(
            original_bytes.as_ptr(),
            trampoline as *mut u8,
            original_bytes.len(),
        );

        // 添加跳回原函数的指令
        let return_addr = (target as usize + original_bytes.len()) as *const c_void;
        let jmp_back = self.create_x64_jump(trampoline, return_addr)?;

        std::ptr::copy_nonoverlapping(
            jmp_back.as_ptr(),
            (trampoline as *mut u8).add(original_bytes.len()),
            jmp_back.len(),
        );

        // 修改内存保护为RX（执行+读取，不可写入）
        let mut old_protect = 0;
        let result = VirtualProtect(trampoline, 32, PAGE_EXECUTE_READ, &mut old_protect);

        if result == FALSE {
            VirtualFree(trampoline, 0, MEM_RELEASE);
            return Err(HookError::MemoryProtectionFailed {
                address: trampoline as usize,
                error: format!("VirtualProtect failed: {}", GetLastError()),
            });
        }

        Ok(trampoline)
    }

    /// 释放跳板内存
    unsafe fn free_trampoline(&self, trampoline: *mut c_void) -> HookResult<()> {
        if VirtualFree(trampoline, 0, MEM_RELEASE) == FALSE {
            return Err(HookError::MemoryProtectionFailed {
                address: trampoline as usize,
                error: format!("VirtualFree failed: {}", GetLastError()),
            });
        }
        Ok(())
    }

    /// 创建x64跳转指令（14字节）
    /// mov rax, addr (10字节) + jmp rax (2字节) + nop nop (2字节)
    unsafe fn create_x64_jump(
        &self,
        from: *const c_void,
        to: *const c_void,
    ) -> HookResult<Vec<u8>> {
        let mut bytes = vec![0x48, 0xB8]; // mov rax, imm64
        bytes.extend_from_slice(&(to as u64).to_le_bytes());
        bytes.extend_from_slice(&[0xFF, 0xE0]); // jmp rax
        bytes.extend_from_slice(&[0x90, 0x90]); // nop nop (对齐到14字节)
        Ok(bytes)
    }

    /// 写入Hook字节
    unsafe fn write_hook_bytes(&self, target: *const c_void, bytes: &[u8]) -> HookResult<()> {
        // 修改内存保护为RWX
        let mut old_protect = 0;
        let result = VirtualProtect(
            target as *mut c_void,
            bytes.len(),
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        );

        if result == FALSE {
            return Err(HookError::MemoryProtectionFailed {
                address: target as usize,
                error: format!("VirtualProtect failed: {}", GetLastError()),
            });
        }

        // 写入字节
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), target as *mut u8, bytes.len());

        // 恢复原始保护
        let mut _unused = 0;
        VirtualProtect(
            target as *mut c_void,
            bytes.len(),
            old_protect,
            &mut _unused,
        );

        Ok(())
    }
}

impl Default for WindowsHookManagerImpl {
    fn default() -> Self {
        Self::new()
    }
}

/// 文件操作Hook处理器示例
///
/// 拦截文件创建/删除/修改操作，编码为NTAAction并发送验证
pub struct FileOperationHookHandler {
    encoder: super::encoder::ActionEncoder,
}

impl FileOperationHookHandler {
    /// 创建新的处理器
    pub fn new() -> Self {
        Self {
            encoder: super::encoder::ActionEncoder::new(),
        }
    }
}

impl Default for FileOperationHookHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl super::types::HookHandler for FileOperationHookHandler {
    fn on_enter(&self, context: &mut super::types::HookContext) -> super::types::HookAction {
        // 提取文件路径参数
        let path = context
            .args
            .get(0)
            .and_then(|v| v.as_string())
            .unwrap_or("unknown");

        tracing::info!(target: "nta_hook", "File operation: {} on {}", context.process.name, path);

        // 对于敏感路径，可能需要阻断
        if path.contains("System32") || path.contains("Windows") {
            return super::types::HookAction::Block {
                reason: "System directory access",
            };
        }

        super::types::HookAction::Allow
    }

    fn on_exit(
        &self,
        _context: &mut super::types::HookContext,
        _result: &super::types::HookResult,
    ) {
        // 记录操作结果
    }
}

/// 网络操作Hook处理器示例
///
/// 拦截网络连接，验证目标地址
pub struct NetworkHookHandler;

impl NetworkHookHandler {
    /// 创建新的处理器
    pub fn new() -> Self {
        Self
    }
}

impl Default for NetworkHookHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl super::types::HookHandler for NetworkHookHandler {
    fn on_enter(&self, context: &mut super::types::HookContext) -> super::types::HookAction {
        // 提取地址参数（简化处理）
        let addr = context.args.get(1).map(|v| format!("{:?}", v));

        tracing::info!(target: "nta_hook", "Network operation: {:?}", addr);

        super::types::HookAction::Allow
    }

    fn on_exit(
        &self,
        _context: &mut super::types::HookContext,
        _result: &super::types::HookResult,
    ) {
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hook_manager_impl_creation() {
        let _manager = WindowsHookManagerImpl::new();
    }

    #[test]
    fn test_create_x64_jump() {
        unsafe {
            let manager = WindowsHookManagerImpl::new();
            let from = 0x1000 as *const c_void;
            let to = 0x2000 as *const c_void;

            let jmp = manager.create_x64_jump(from, to).unwrap();
            assert_eq!(jmp.len(), 14);
            assert_eq!(jmp[0], 0x48); // mov rax前缀
            assert_eq!(jmp[1], 0xB8); // mov rax操作码
        }
    }

    #[test]
    fn test_file_handler() {
        let handler = FileOperationHookHandler::new();
        assert!(handler.encoder.session_id != uuid::Uuid::nil());
    }

    // 注意：以下测试需要实际Windows环境，标记为ignored
    #[test]
    #[ignore = "Requires actual Windows API and kernel32.dll"]
    fn test_real_hook_install() {
        // 此测试需要实际Windows环境
        // 使用cargo test -- --ignored运行
    }
}
