// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! Hook接口公共类型定义
//!
//! 定义跨平台的Hook抽象类型，包括Hook目标、上下文、动作等。

use std::any::Any;
use std::collections::HashMap;
use std::ffi::c_void;
use std::fmt;
use std::time::Instant;

use super::error::HookId;

/// Hook目标
#[derive(Debug, Clone)]
pub enum HookTarget {
    /// 函数名（通过导出表查找）
    Function { module: String, name: String },
    /// 内存地址（直接指定）
    Address(*const c_void),
    /// 符号地址（通过符号表）
    Symbol { library: String, symbol: String },
}

// HookTarget需要手动实现Send + Sync，因为包含原始指针
unsafe impl Send for HookTarget {}
unsafe impl Sync for HookTarget {}

impl HookTarget {
    /// 从函数名创建目标
    pub fn function(module: impl Into<String>, name: impl Into<String>) -> Self {
        Self::Function {
            module: module.into(),
            name: name.into(),
        }
    }

    /// 从内存地址创建目标
    pub fn address(addr: *const c_void) -> Self {
        Self::Address(addr)
    }

    /// 从符号创建目标
    pub fn symbol(library: impl Into<String>, symbol: impl Into<String>) -> Self {
        Self::Symbol {
            library: library.into(),
            symbol: symbol.into(),
        }
    }
}

impl fmt::Display for HookTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Function { module, name } => write!(f, "{}!{}", module, name),
            Self::Address(addr) => write!(f, "@{:?}", addr),
            Self::Symbol { library, symbol } => write!(f, "{}:{}", library, symbol),
        }
    }
}

/// Hook处理器trait
pub trait HookHandler: Send + Sync {
    /// Hook函数进入时调用
    fn on_enter(&self, context: &mut HookContext) -> HookAction;

    /// 原始函数返回后调用
    fn on_exit(&self, context: &mut HookContext, result: &HookResult);
}

/// Hook上下文
pub struct HookContext {
    /// 原始函数参数
    pub args: Vec<HookValue>,
    /// 调用进程信息
    pub process: ProcessInfo,
    /// 调用线程ID
    pub thread_id: u64,
    /// 调用时间戳
    pub timestamp: Instant,
    /// 用户数据（用于在on_enter和on_exit间传递数据）
    pub user_data: Option<Box<dyn Any>>,
}

impl fmt::Debug for HookContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HookContext")
            .field("args", &self.args)
            .field("process", &self.process)
            .field("thread_id", &self.thread_id)
            .field("timestamp", &self.timestamp)
            .field("has_user_data", &self.user_data.is_some())
            .finish()
    }
}

/// 进程信息
#[derive(Debug, Clone)]
pub struct ProcessInfo {
    /// 进程ID
    pub pid: u32,
    /// 进程名
    pub name: String,
    /// 可执行路径
    pub executable_path: String,
    /// 命令行参数
    pub command_line: Vec<String>,
}

/// Hook动作
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookAction {
    /// 允许继续执行
    Allow,
    /// 阻断调用
    Block { reason: &'static str },
    /// 修改参数后执行
    ModifyArgs,
    /// 替换返回值（不执行原函数）
    ReplaceResult { value: HookValue },
}

impl HookAction {
    /// 是否允许执行
    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow | Self::ModifyArgs)
    }

    /// 是否阻断
    pub fn is_block(&self) -> bool {
        matches!(self, Self::Block { .. } | Self::ReplaceResult { .. })
    }
}

/// Hook结果
#[derive(Debug, Clone)]
pub struct HookResult {
    /// 返回值
    pub value: HookValue,
    /// 是否被修改
    pub modified: bool,
    /// 原始返回值
    pub original_value: Option<HookValue>,
}

impl HookResult {
    /// 创建新结果
    pub fn new(value: HookValue) -> Self {
        Self {
            value,
            modified: false,
            original_value: None,
        }
    }

    /// 创建被修改的结果
    pub fn modified(original: HookValue, new: HookValue) -> Self {
        Self {
            value: new,
            modified: true,
            original_value: Some(original),
        }
    }
}

/// Hook值类型
#[derive(Debug, Clone)]
pub enum HookValue {
    /// 无返回值
    Void,
    /// 有符号整数
    Integer(i64),
    /// 无符号整数
    Unsigned(u64),
    /// 指针
    Pointer(*mut c_void),
    /// 字符串
    String(String),
    /// 字节数组
    Bytes(Vec<u8>),
    /// 布尔值
    Bool(bool),
    /// 句柄/文件描述符
    Handle(u64),
}

// 原始指针需要手动实现Send + Sync
unsafe impl Send for HookValue {}
unsafe impl Sync for HookValue {}

impl PartialEq for HookValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Void, Self::Void) => true,
            (Self::Integer(a), Self::Integer(b)) => a == b,
            (Self::Unsigned(a), Self::Unsigned(b)) => a == b,
            (Self::Pointer(a), Self::Pointer(b)) => *a == *b,
            (Self::String(a), Self::String(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a == b,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Handle(a), Self::Handle(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for HookValue {}

impl HookValue {
    /// 尝试获取整数
    pub fn as_integer(&self) -> Option<i64> {
        match self {
            Self::Integer(v) => Some(*v),
            Self::Unsigned(v) if *v <= i64::MAX as u64 => Some(*v as i64),
            _ => None,
        }
    }

    /// 尝试获取无符号整数
    pub fn as_unsigned(&self) -> Option<u64> {
        match self {
            Self::Unsigned(v) => Some(*v),
            Self::Integer(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }

    /// 尝试获取指针
    pub fn as_pointer(&self) -> Option<*mut c_void> {
        match self {
            Self::Pointer(p) => Some(*p),
            Self::Unsigned(v) => Some(*v as *mut c_void),
            _ => None,
        }
    }

    /// 尝试获取字符串
    pub fn as_string(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// 尝试获取字节数组
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    /// 尝试获取布尔值
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Integer(0) => Some(false),
            Self::Integer(1) => Some(true),
            _ => None,
        }
    }

    /// 尝试获取句柄
    pub fn as_handle(&self) -> Option<u64> {
        match self {
            Self::Handle(h) => Some(*h),
            Self::Unsigned(v) => Some(*v),
            _ => None,
        }
    }
}

/// Hook状态
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookStatus {
    /// 已安装
    Installed,
    /// 已启用
    Enabled,
    /// 已禁用
    Disabled,
    /// 错误状态
    Error,
}

/// Hook信息
#[derive(Debug, Clone)]
pub struct HookInfo {
    /// Hook ID
    pub id: HookId,
    /// 目标
    pub target: HookTarget,
    /// 状态
    pub status: HookStatus,
    /// 安装时间
    pub installed_at: Instant,
    /// 调用计数
    pub call_count: u64,
    /// 阻断计数
    pub block_count: u64,
}

/// Hook配置
#[derive(Debug, Clone)]
pub struct HookConfig {
    /// 是否自动启用
    pub auto_enable: bool,
    /// 是否记录调用
    pub log_calls: bool,
    /// 采样率 (0.0-1.0)
    pub sample_rate: f64,
    /// 超时时间
    pub timeout_ms: u64,
    /// 额外元数据
    pub metadata: HashMap<String, String>,
}

impl Default for HookConfig {
    fn default() -> Self {
        Self {
            auto_enable: true,
            log_calls: false,
            sample_rate: 1.0,
            timeout_ms: 1000,
            metadata: HashMap::new(),
        }
    }
}

/// 平台特定Hook类型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformHookType {
    /// Windows Inline Hook
    WindowsInline,
    /// Windows IAT Hook
    WindowsIat,
    /// macOS __interpose
    MacOSInterpose,
    /// Linux LD_PRELOAD
    LinuxLDPreload,
    /// 通用trampoline
    GenericTrampoline,
}

/// Hook元数据
#[derive(Debug, Clone)]
pub struct HookMetadata {
    /// 平台类型
    pub platform_type: PlatformHookType,
    /// 目标模块
    pub target_module: String,
    /// 目标函数
    pub target_function: String,
    /// 原始地址
    pub original_address: *const c_void,
    /// 跳板地址
    pub trampoline_address: *const c_void,
    /// Hook处理器地址
    pub handler_address: *const c_void,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hook_target_display() {
        let target = HookTarget::function("kernel32.dll", "CreateFileW");
        assert_eq!(target.to_string(), "kernel32.dll!CreateFileW");
    }

    #[test]
    fn test_hook_action() {
        assert!(HookAction::Allow.is_allow());
        assert!(!HookAction::Allow.is_block());

        assert!(!HookAction::Block { reason: "test" }.is_allow());
        assert!(HookAction::Block { reason: "test" }.is_block());
    }

    #[test]
    fn test_hook_value_conversions() {
        let val = HookValue::Integer(42);
        assert_eq!(val.as_integer(), Some(42));
        assert_eq!(val.as_unsigned(), Some(42));

        let val = HookValue::String("test".to_string());
        assert_eq!(val.as_string(), Some("test"));
        assert_eq!(val.as_integer(), None);
    }
}
