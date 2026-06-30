// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! Hook接口错误类型

use std::fmt;

/// Hook错误类型
#[derive(Debug, Clone)]
pub enum HookError {
    /// Hook未找到
    HookNotFound(HookId),
    /// 目标解析失败
    TargetResolutionFailed { target: String, reason: String },
    /// 内存分配失败
    MemoryAllocationFailed,
    /// 内存保护修改失败
    MemoryProtectionFailed { address: usize, error: String },
    /// 平台不支持
    PlatformNotSupported { platform: String },
    /// Hook已存在
    HookAlreadyExists { target: String },
    /// 无效Hook配置
    InvalidConfiguration { field: String, reason: String },
    /// 后端切换失败
    BackendSwitchFailed { from: String, to: String },
    /// 系统调用失败
    SystemCallFailed { call: String, code: i32 },
    /// SIP阻止（macOS）
    SIPBlocked { operation: String },
    /// 杀软拦截
    AVInterception { av_name: String },
    /// 内部错误
    InternalError(String),
}

/// Hook ID类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HookId(pub u64);

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HookNotFound(id) => write!(f, "Hook not found: {:?}", id),
            Self::TargetResolutionFailed { target, reason } => {
                write!(f, "Failed to resolve target '{}': {}", target, reason)
            }
            Self::MemoryAllocationFailed => write!(f, "Memory allocation failed"),
            Self::MemoryProtectionFailed { address, error } => {
                write!(f, "Memory protection failed at 0x{:X}: {}", address, error)
            }
            Self::PlatformNotSupported { platform } => {
                write!(f, "Platform '{}' not supported", platform)
            }
            Self::HookAlreadyExists { target } => {
                write!(f, "Hook already exists for target: {}", target)
            }
            Self::InvalidConfiguration { field, reason } => {
                write!(f, "Invalid configuration for field '{}': {}", field, reason)
            }
            Self::BackendSwitchFailed { from, to } => {
                write!(f, "Backend switch from '{}' to '{}' failed", from, to)
            }
            Self::SystemCallFailed { call, code } => {
                write!(f, "System call '{}' failed with code {}", call, code)
            }
            Self::SIPBlocked { operation } => {
                write!(f, "SIP blocked operation: {}", operation)
            }
            Self::AVInterception { av_name } => {
                write!(f, "Antivirus '{}' intercepted the operation", av_name)
            }
            Self::InternalError(msg) => write!(f, "Internal error: {}", msg),
        }
    }
}

impl std::error::Error for HookError {}

/// Hook结果类型
pub type HookResult<T> = Result<T, HookError>;

/// 编码结果类型
pub type EncodeResult<T> = Result<T, EncodeError>;

/// 兼容性错误
#[derive(Debug, Clone)]
pub enum CompatibilityError {
    /// 签名验证失败
    SignatureVerificationFailed { path: String },
    /// 白名单注册失败
    WhitelistRegistrationFailed { vendor: String },
    /// 混淆应用失败
    ObfuscationFailed { technique: String },
    /// 权限不足
    InsufficientPrivileges { operation: String },
}

impl fmt::Display for CompatibilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SignatureVerificationFailed { path } => {
                write!(f, "Code signature verification failed for: {}", path)
            }
            Self::WhitelistRegistrationFailed { vendor } => {
                write!(f, "Failed to register with whitelist: {}", vendor)
            }
            Self::ObfuscationFailed { technique } => {
                write!(f, "Obfuscation technique '{}' failed", technique)
            }
            Self::InsufficientPrivileges { operation } => {
                write!(f, "Insufficient privileges for operation: {}", operation)
            }
        }
    }
}

impl std::error::Error for CompatibilityError {}

/// 编码错误
#[derive(Debug, Clone)]
pub enum EncodeError {
    /// 缺少必需参数
    MissingParameter(&'static str),
    /// 不支持的操作
    UnsupportedOperation(String),
    /// 序列化失败
    SerializationFailed(String),
    /// 无效参数值
    InvalidParameterValue { param: String, value: String },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingParameter(name) => write!(f, "Missing required parameter: {}", name),
            Self::UnsupportedOperation(op) => write!(f, "Unsupported operation: {}", op),
            Self::SerializationFailed(reason) => write!(f, "Serialization failed: {}", reason),
            Self::InvalidParameterValue { param, value } => {
                write!(f, "Invalid value '{}' for parameter '{}'", value, param)
            }
        }
    }
}

impl std::error::Error for EncodeError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = HookError::HookNotFound(HookId(42));
        assert!(err.to_string().contains("42"));
    }

    #[test]
    fn test_compatibility_error_display() {
        let err = CompatibilityError::WhitelistRegistrationFailed {
            vendor: "Microsoft".to_string(),
        };
        assert!(err.to_string().contains("Microsoft"));
    }

    #[test]
    fn test_encode_error_display() {
        let err = EncodeError::MissingParameter("path");
        assert!(err.to_string().contains("path"));
    }
}
