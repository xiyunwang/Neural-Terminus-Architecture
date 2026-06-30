// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! 动作模式定义 - NTA动作描述结构
//!
//! 本模块定义了神经节输出的结构化动作表示，支持复合动作和
//! 详细的语义特征描述。

use crate::shared_types::semantic::SemanticFingerprint;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use uuid::Uuid;

/// NTA动作描述 - 神经节输出的结构化动作
///
/// 版本: 1
/// 用途: 跨组件传递用户意图的结构化表示
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NTAAction {
    /// 格式版本，当前为1
    pub version: u16,
    /// 全局唯一标识 (UUID v7 - 时间排序)
    pub action_id: Uuid,
    /// 创建时间戳（毫秒级Unix时间戳）
    pub timestamp: u64,
    /// 所属会话ID
    pub session_id: Uuid,
    /// 复合动作组件列表
    pub components: Vec<ActionComponent>,
    /// 语义特征指纹
    pub semantic_fingerprint: SemanticFingerprint,
}

impl NTAAction {
    /// 创建新的NTAAction
    ///
    /// # 参数
    /// - `action_id`: 动作唯一标识
    /// - `timestamp`: 创建时间戳（毫秒）
    /// - `session_id`: 会话ID
    /// - `components`: 动作组件列表
    /// - `semantic_fingerprint`: 语义特征指纹
    pub fn new(
        action_id: Uuid,
        timestamp: u64,
        session_id: Uuid,
        components: Vec<ActionComponent>,
        semantic_fingerprint: SemanticFingerprint,
    ) -> Self {
        Self {
            version: 1,
            action_id,
            timestamp,
            session_id,
            components,
            semantic_fingerprint,
        }
    }

    /// 验证动作结构完整性
    ///
    /// 检查项：
    /// - 版本号有效性
    /// - 组件列表非空
    /// - 组件ID连续性
    pub fn validate(&self) -> Result<(), crate::shared_types::TypeError> {
        // 检查版本
        if self.version != 1 {
            return Err(crate::shared_types::TypeError::InvalidVersion(self.version));
        }

        // 检查组件列表非空
        if self.components.is_empty() {
            return Err(crate::shared_types::TypeError::EmptyComponents);
        }

        // 检查组件ID连续性（从0开始）
        for (i, component) in self.components.iter().enumerate() {
            if component.component_id as usize != i {
                return Err(crate::shared_types::TypeError::InvalidComponentId {
                    expected: i as u32,
                    actual: component.component_id,
                });
            }
        }

        // 验证语义指纹
        self.semantic_fingerprint.validate()?;

        Ok(())
    }
}

/// 动作组件 - 复合动作的单个原子操作
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionComponent {
    /// 组件序号，用于排序执行
    pub component_id: u32,
    /// 组件类型枚举
    pub component_type: ComponentType,
    /// 类型特定的参数集合
    pub parameters: BTreeMap<String, serde_json::Value>,
    /// 附加元数据
    pub metadata: ComponentMetadata,
    /// 风险标记列表
    pub risk_indicators: Vec<RiskIndicator>,
}

/// 组件类型枚举 - 完整操作空间定义
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "params")]
pub enum ComponentType {
    /// 文件读取
    FileRead {
        /// 目标文件路径
        path: PathBuf,
        /// 读取起始偏移量
        offset: Option<u64>,
        /// 读取长度限制
        limit: Option<u64>,
    },
    /// 文件写入
    FileWrite {
        /// 目标文件路径
        path: PathBuf,
        /// 内容SHA-256哈希
        content_hash: [u8; 32],
        /// 是否追加模式
        append: bool,
    },
    /// 文件删除
    FileDelete {
        /// 目标文件/目录路径
        path: PathBuf,
        /// 是否递归删除（目录）
        recursive: bool,
        /// 是否永久删除（跳过回收站）
        permanent: bool,
    },
    /// 文件移动/重命名
    FileMove {
        /// 源路径
        source: PathBuf,
        /// 目标路径
        destination: PathBuf,
    },
    /// HTTP网络请求
    NetworkHttp {
        /// 目标URL
        url: String,
        /// HTTP方法
        method: HttpMethod,
        /// HTTP请求头
        #[serde(with = "header_map_serde")]
        headers: BTreeMap<String, String>,
    },
    /// Socket网络连接
    NetworkSocket {
        /// 目标地址
        address: SocketAddr,
        /// 传输层协议
        protocol: TransportProtocol,
    },
    /// 命令执行
    CommandExec {
        /// 命令字符串
        command: String,
        /// 命令参数
        args: Vec<String>,
        /// 环境变量
        env: BTreeMap<String, String>,
    },
    /// 数据库查询
    DatabaseQuery {
        /// 数据库连接字符串
        connection_string: String,
        /// 查询类型
        query_type: QueryType,
        /// SQL语句（如适用）
        sql: Option<String>,
    },
}

/// HTTP方法枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum HttpMethod {
    #[serde(rename = "GET")]
    Get = 0x01,
    #[serde(rename = "POST")]
    Post = 0x02,
    #[serde(rename = "PUT")]
    Put = 0x03,
    #[serde(rename = "DELETE")]
    Delete = 0x04,
    #[serde(rename = "PATCH")]
    Patch = 0x05,
    #[serde(rename = "HEAD")]
    Head = 0x06,
    #[serde(rename = "OPTIONS")]
    Options = 0x07,
}

/// 传输层协议枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum TransportProtocol {
    /// TCP协议
    #[serde(rename = "TCP")]
    Tcp = 0x01,
    /// UDP协议
    #[serde(rename = "UDP")]
    Udp = 0x02,
}

/// 数据库查询类型枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum QueryType {
    /// SELECT查询
    Select = 0x01,
    /// INSERT操作
    Insert = 0x02,
    /// UPDATE操作
    Update = 0x03,
    /// DELETE操作
    Delete = 0x04,
    /// DDL语句
    Ddl = 0x05,
    /// 存储过程调用
    StoredProcedure = 0x06,
}

/// 组件元数据
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentMetadata {
    /// 组件来源（如："user_input", "llm_generated", "system"）
    pub source: String,
    /// 原始用户输入文本（如适用）
    pub original_input: Option<String>,
    /// 置信度分数 (0.0-1.0)
    pub confidence: f32,
    /// 额外属性
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Default for ComponentMetadata {
    fn default() -> Self {
        Self {
            source: String::from("unknown"),
            original_input: None,
            confidence: 1.0,
            extra: BTreeMap::new(),
        }
    }
}

/// 风险标记
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RiskIndicator {
    /// 风险类型标识
    pub risk_type: String,
    /// 风险严重程度 (0.0-1.0)
    pub severity: f32,
    /// 风险描述
    pub description: String,
    /// 相关规则ID
    pub rule_id: Option<String>,
}

/// HTTP头序列化辅助模块
mod header_map_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S>(
        headers: &BTreeMap<String, String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        headers.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<BTreeMap<String, String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        BTreeMap::deserialize(deserializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_types::SemanticFingerprint;

    #[test]
    fn test_action_serialization_roundtrip() {
        let action = NTAAction {
            version: 1,
            action_id: Uuid::nil(),
            timestamp: 1234567890,
            session_id: Uuid::nil(),
            components: vec![ActionComponent {
                component_id: 0,
                component_type: ComponentType::FileRead {
                    path: PathBuf::from("/tmp/test.txt"),
                    offset: Some(0),
                    limit: Some(1024),
                },
                parameters: BTreeMap::new(),
                metadata: ComponentMetadata::default(),
                risk_indicators: vec![],
            }],
            semantic_fingerprint: SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85)
                .unwrap(),
        };

        let json = serde_json::to_string(&action).unwrap();
        let deserialized: NTAAction = serde_json::from_str(&json).unwrap();
        assert_eq!(action, deserialized);
    }

    #[test]
    fn test_component_type_variants() {
        // 测试所有ComponentType变体可序列化
        let types = vec![
            ComponentType::FileRead {
                path: PathBuf::from("/test"),
                offset: None,
                limit: None,
            },
            ComponentType::FileWrite {
                path: PathBuf::from("/test"),
                content_hash: [0u8; 32],
                append: false,
            },
            ComponentType::FileDelete {
                path: PathBuf::from("/test"),
                recursive: true,
                permanent: false,
            },
            ComponentType::FileMove {
                source: PathBuf::from("/a"),
                destination: PathBuf::from("/b"),
            },
            ComponentType::NetworkHttp {
                url: String::from("https://example.com"),
                method: HttpMethod::Get,
                headers: BTreeMap::new(),
            },
            ComponentType::NetworkSocket {
                address: "127.0.0.1:8080".parse().unwrap(),
                protocol: TransportProtocol::Tcp,
            },
            ComponentType::CommandExec {
                command: String::from("ls"),
                args: vec![String::from("-la")],
                env: BTreeMap::new(),
            },
            ComponentType::DatabaseQuery {
                connection_string: String::from("sqlite:///test.db"),
                query_type: QueryType::Select,
                sql: Some(String::from("SELECT 1")),
            },
        ];

        for (i, t) in types.iter().enumerate() {
            let json = serde_json::to_string(t).unwrap();
            let deserialized: ComponentType = serde_json::from_str(&json).unwrap();
            assert_eq!(*t, deserialized, "Failed for variant {}", i);
        }
    }

    #[test]
    fn test_http_method_encoding() {
        assert_eq!(HttpMethod::Get as u8, 0x01);
        assert_eq!(HttpMethod::Post as u8, 0x02);
        assert_eq!(HttpMethod::Put as u8, 0x03);
        assert_eq!(HttpMethod::Delete as u8, 0x04);
        assert_eq!(HttpMethod::Patch as u8, 0x05);
        assert_eq!(HttpMethod::Head as u8, 0x06);
        assert_eq!(HttpMethod::Options as u8, 0x07);
    }

    #[test]
    fn test_validation_success() {
        let action = NTAAction {
            version: 1,
            action_id: Uuid::nil(),
            timestamp: 1234567890,
            session_id: Uuid::nil(),
            components: vec![ActionComponent {
                component_id: 0,
                component_type: ComponentType::FileRead {
                    path: PathBuf::from("/tmp/test.txt"),
                    offset: None,
                    limit: None,
                },
                parameters: BTreeMap::new(),
                metadata: ComponentMetadata::default(),
                risk_indicators: vec![],
            }],
            semantic_fingerprint: SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85)
                .unwrap(),
        };

        assert!(action.validate().is_ok());
    }

    #[test]
    fn test_validation_empty_components() {
        let action = NTAAction {
            version: 1,
            action_id: Uuid::nil(),
            timestamp: 1234567890,
            session_id: Uuid::nil(),
            components: vec![],
            semantic_fingerprint: SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85)
                .unwrap(),
        };

        assert!(action.validate().is_err());
    }

    #[test]
    fn test_validation_invalid_version() {
        let action = NTAAction {
            version: 2,
            action_id: Uuid::nil(),
            timestamp: 1234567890,
            session_id: Uuid::nil(),
            components: vec![ActionComponent {
                component_id: 0,
                component_type: ComponentType::FileRead {
                    path: PathBuf::from("/tmp/test.txt"),
                    offset: None,
                    limit: None,
                },
                parameters: BTreeMap::new(),
                metadata: ComponentMetadata::default(),
                risk_indicators: vec![],
            }],
            semantic_fingerprint: SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85)
                .unwrap(),
        };

        assert!(action.validate().is_err());
    }
}
