// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 验证器服务错误类型
//!
//! 本模块定义验证器服务的错误类型，完整覆盖E01-E09系列错误码。

use thiserror::Error;

/// 验证器错误
#[derive(Error, Debug, Clone, PartialEq)]
pub enum ValidatorError {
    // E01系列：输入格式错误
    /// E0101: Schema验证失败
    #[error("E0101: Schema验证失败 - {0}")]
    SchemaValidationFailed(String),

    /// E0102: MessagePack解析错误
    #[error("E0102: MessagePack解析错误")]
    MessagePackParseError,

    /// E0103: 必填字段缺失
    #[error("E0103: 必填字段缺失 - {0}")]
    MissingRequiredField(String),

    /// E0104: 字段类型不匹配
    #[error("E0104: 字段类型不匹配 - {0}")]
    TypeMismatch(String),

    /// E0105: 字段长度超限
    #[error("E0105: 字段长度超限 - {0}")]
    LengthExceeded(String),

    // E02系列：签名验证失败
    /// E0201: HMAC签名不匹配
    #[error("E0201: HMAC签名不匹配")]
    HmacMismatch,

    /// E0202: 序列号异常（重放攻击）
    #[error("E0202: 序列号异常（可能的重放攻击）")]
    SequenceNumberAnomaly,

    /// E0203: 密钥过期或轮换失败
    #[error("E0203: 密钥过期或轮换失败")]
    KeyExpired,

    // E03系列：规则引擎异常
    /// E0301: RETE网络故障
    #[error("E0301: RETE网络故障 - {0}")]
    ReteNetworkFailure(String),

    /// E0302: 规则编译错误
    #[error("E0302: 规则编译错误 - {0}")]
    RuleCompilationError(String),

    /// E0303: 内存溢出
    #[error("E0303: 内存溢出")]
    OutOfMemory,

    /// E0304: 时序算子溢出
    #[error("E0304: 时序算子溢出")]
    TemporalOperatorOverflow,

    /// E0305: 事实对象超限
    #[error("E0305: 事实对象超限")]
    FactObjectLimitExceeded,

    // E04系列：持久化层错误
    /// E0401: SQLite锁定超时
    #[error("E0401: SQLite锁定超时")]
    DatabaseLockTimeout,

    /// E0402: 磁盘空间不足
    #[error("E0402: 磁盘空间不足")]
    DiskFull,

    /// E0403: WAL日志损坏
    #[error("E0403: WAL日志损坏")]
    WalCorruption,

    /// E0404: 审计日志写入失败
    #[error("E0404: 审计日志写入失败")]
    AuditLogWriteFailed,

    // E05系列：通信超时
    /// E0501: IPC请求超时
    #[error("E0501: IPC请求超时 - 重试{retry}次")]
    IpcRequestTimeout { retry: u32 },

    /// E0502: 响应超时
    #[error("E0502: 响应超时")]
    ResponseTimeout,

    /// E0503: 连接断开
    #[error("E0503: 连接断开")]
    ConnectionClosed,

    // E09系列：未知系统错误
    /// E0901: 未预期的panic
    #[error("E0901: 未预期的系统错误 - {0}")]
    UnexpectedError(String),

    /// E0902: 外部依赖崩溃
    #[error("E0902: 外部依赖崩溃 - {0}")]
    DependencyCrash(String),

    /// E0903: 内存损坏
    #[error("E0903: 内存损坏")]
    MemoryCorruption,

    // 状态机特定错误
    /// 初始化超时（限制30秒）
    #[error("初始化超时（限制30秒）")]
    InitializationTimeout,

    /// 验证超时（限制100毫秒）
    #[error("验证超时（限制100毫秒）")]
    ValidationTimeout,

    /// 状态转换错误
    #[error("无效的状态转换: 从{from}到{to}")]
    InvalidStateTransition { from: String, to: String },

    /// 断路器开启
    #[error("断路器开启，服务暂时不可用")]
    CircuitBreakerOpen,

    /// 服务已终止
    #[error("服务已终止")]
    ServiceTerminated,
}

/// 错误分类
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCategory {
    /// 输入错误
    Input,
    /// 安全错误
    Security,
    /// 规则引擎错误
    RuleEngine,
    /// 持久化错误
    Persistence,
    /// 通信错误
    Communication,
    /// 未知错误
    Unknown,
    /// 状态机错误
    StateMachine,
}

impl ValidatorError {
    /// 获取错误分类
    pub fn category(&self) -> ErrorCategory {
        match self {
            // E01系列
            Self::SchemaValidationFailed(_)
            | Self::MessagePackParseError
            | Self::MissingRequiredField(_)
            | Self::TypeMismatch(_)
            | Self::LengthExceeded(_) => ErrorCategory::Input,

            // E02系列
            Self::HmacMismatch | Self::SequenceNumberAnomaly | Self::KeyExpired => {
                ErrorCategory::Security
            }

            // E03系列
            Self::ReteNetworkFailure(_)
            | Self::RuleCompilationError(_)
            | Self::OutOfMemory
            | Self::TemporalOperatorOverflow
            | Self::FactObjectLimitExceeded => ErrorCategory::RuleEngine,

            // E04系列
            Self::DatabaseLockTimeout
            | Self::DiskFull
            | Self::WalCorruption
            | Self::AuditLogWriteFailed => ErrorCategory::Persistence,

            // E05系列
            Self::IpcRequestTimeout { .. } | Self::ResponseTimeout | Self::ConnectionClosed => {
                ErrorCategory::Communication
            }

            // E09系列
            Self::UnexpectedError(_) | Self::DependencyCrash(_) | Self::MemoryCorruption => {
                ErrorCategory::Unknown
            }

            // 状态机错误
            Self::InitializationTimeout
            | Self::ValidationTimeout
            | Self::InvalidStateTransition { .. }
            | Self::CircuitBreakerOpen
            | Self::ServiceTerminated => ErrorCategory::StateMachine,
        }
    }

    /// 是否触发降级
    pub fn should_trigger_degradation(&self) -> bool {
        matches!(
            self.category(),
            ErrorCategory::RuleEngine | ErrorCategory::Persistence | ErrorCategory::Communication
        )
    }

    /// 是否需要立即告警
    pub fn is_critical(&self) -> bool {
        matches!(
            self,
            Self::MemoryCorruption
                | Self::DependencyCrash(_)
                | Self::OutOfMemory
                | Self::WalCorruption
        )
    }

    /// 获取错误码
    pub fn error_code(&self) -> String {
        match self {
            Self::SchemaValidationFailed(_) => "E0101".to_string(),
            Self::MessagePackParseError => "E0102".to_string(),
            Self::MissingRequiredField(_) => "E0103".to_string(),
            Self::TypeMismatch(_) => "E0104".to_string(),
            Self::LengthExceeded(_) => "E0105".to_string(),
            Self::HmacMismatch => "E0201".to_string(),
            Self::SequenceNumberAnomaly => "E0202".to_string(),
            Self::KeyExpired => "E0203".to_string(),
            Self::ReteNetworkFailure(_) => "E0301".to_string(),
            Self::RuleCompilationError(_) => "E0302".to_string(),
            Self::OutOfMemory => "E0303".to_string(),
            Self::TemporalOperatorOverflow => "E0304".to_string(),
            Self::FactObjectLimitExceeded => "E0305".to_string(),
            Self::DatabaseLockTimeout => "E0401".to_string(),
            Self::DiskFull => "E0402".to_string(),
            Self::WalCorruption => "E0403".to_string(),
            Self::AuditLogWriteFailed => "E0404".to_string(),
            Self::IpcRequestTimeout { .. } => "E0501".to_string(),
            Self::ResponseTimeout => "E0502".to_string(),
            Self::ConnectionClosed => "E0503".to_string(),
            Self::UnexpectedError(_) => "E0901".to_string(),
            Self::DependencyCrash(_) => "E0902".to_string(),
            Self::MemoryCorruption => "E0903".to_string(),
            _ => "E0000".to_string(),
        }
    }
}

/// 故障类型
#[derive(Debug, Clone, PartialEq)]
pub enum FaultType {
    /// 规则引擎故障
    RuleEngineFailure(ValidatorError),
    /// 持久化层故障
    PersistenceFailure(ValidatorError),
    /// 依赖服务故障
    DependencyFailure { service: String, error: String },
    /// 资源耗尽
    ResourceExhausted { resource: String },
}

/// 退出原因
#[derive(Debug, Clone, PartialEq)]
pub enum ExitReason {
    /// 优雅关闭
    GracefulShutdown,
    /// 错误退出
    ErrorExit(ValidatorError),
    /// 信号终止
    SignalReceived(String),
    /// panic
    Panic(String),
}

/// 结果类型别名
pub type ValidatorResult<T> = Result<T, ValidatorError>;
