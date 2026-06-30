// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! IPC通信协议错误类型
//!
//! 本模块定义IPC层的错误类型，符合NTA错误码体系。

use thiserror::Error;

/// IPC错误枚举
#[derive(Error, Debug, Clone, PartialEq)]
pub enum IpcError {
    // E05系列：通信超时
    /// E0501: IPC请求超时
    #[error("E0501: IPC请求超时 - 重试{retry}次后失败")]
    RequestTimeout { retry: u32 },

    /// E0502: 响应超时
    #[error("E0502: 响应超时")]
    ResponseTimeout,

    /// E0503: 连接断开
    #[error("E0503: 连接断开")]
    ConnectionClosed,

    // 协议错误
    /// 无效的消息魔数
    #[error("无效的消息魔数: 期望0x{expected:04X}, 实际0x{actual:04X}")]
    InvalidMagic { expected: u16, actual: u16 },

    /// 不支持的协议版本
    #[error("不支持的协议版本: {0}")]
    UnsupportedVersion(u8),

    /// 消息长度不足
    #[error("消息长度不足: 最小{min}, 实际{actual}")]
    MessageTooShort { min: usize, actual: usize },

    /// Payload长度不匹配
    #[error("Payload长度不匹配: 头部声明{declared}, 实际{actual}")]
    PayloadLengthMismatch { declared: u32, actual: usize },

    /// 无效的签名长度
    #[error("无效的签名长度")]
    InvalidSignatureLength,

    /// 签名验证失败
    #[error("E0201: HMAC签名验证失败")]
    InvalidSignature,

    /// 无效的密钥
    #[error("无效的HMAC密钥")]
    InvalidKey,

    // 序列号错误
    /// E0202: 检测到重放攻击
    #[error("E0202: 检测到重放攻击 - 序列号{seq}已处理")]
    ReplayAttackDetected { seq: u64 },

    /// 序列号跳跃过大
    #[error("序列号跳跃过大: gap={gap}, 最大允许{max}")]
    SequenceGapTooLarge { gap: u64, max: u64 },

    // 序列化错误
    /// MessagePack序列化失败
    #[error("MessagePack序列化失败: {0}")]
    SerializationFailed(String),

    /// MessagePack反序列化失败
    #[error("MessagePack反序列化失败: {0}")]
    DeserializationFailed(String),

    // 降级错误
    /// 服务降级中
    #[error("服务降级中: {0}")]
    ServiceDegraded(String),

    /// 最大重试次数 exceeded
    #[error("最大重试次数 exceeded: {retry}次")]
    MaxRetriesExceeded { retry: u32 },

    // 客户端错误
    /// 客户端未初始化
    #[error("客户端未初始化")]
    ClientNotInitialized,

    /// 无效的响应状态码
    #[error("无效的响应状态码: {0}")]
    InvalidStatusCode(u8),

    /// 降级模式下不应调用正常流程
    #[error("当前不在降级模式")]
    NotInDegradedMode,

    // E09系列
    /// E0901: 未预期的内部错误
    #[error("E0901: IPC内部错误 - {0}")]
    InternalError(String),
}

/// 超时错误类型
#[derive(Error, Debug, Clone, PartialEq)]
pub enum TimeoutError {
    /// 操作执行失败
    #[error("操作失败: {0}")]
    OperationFailed(IpcError),

    /// 超过最大重试次数
    #[error("超过最大重试次数")]
    MaxRetriesExceeded,

    /// 超时取消
    #[error("操作被取消")]
    Cancelled,
}

impl From<IpcError> for TimeoutError {
    fn from(err: IpcError) -> Self {
        TimeoutError::OperationFailed(err)
    }
}

/// 编解码错误
pub type CodecError = IpcError;

/// 协议错误
pub type ProtocolError = IpcError;

/// 客户端错误
pub type ClientError = IpcError;

/// 结果类型别名
pub type IpcResult<T> = Result<T, IpcError>;
