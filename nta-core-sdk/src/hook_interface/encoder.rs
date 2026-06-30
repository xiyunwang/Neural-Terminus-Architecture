// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Apache-2.0

//! 动作编码器
//!
//! 将系统API调用转换为NTAAction，供验证器处理。

use std::collections::{BTreeMap, HashMap};

use super::error::{EncodeError, EncodeResult};
use super::types::HookValue;

/// 动作编码器
pub struct ActionEncoder {
    session_id: uuid::Uuid,
    component_id_counter: std::sync::atomic::AtomicU64,
}

impl ActionEncoder {
    /// 创建新的动作编码器
    pub fn new() -> Self {
        Self {
            session_id: uuid::Uuid::new_v4(),
            component_id_counter: std::sync::atomic::AtomicU64::new(1),
        }
    }

    /// 编码文件操作
    pub fn encode_file_operation(
        &self,
        operation: &str,
        path: &str,
        params: HashMap<String, serde_json::Value>,
    ) -> EncodeResult<NTAAction> {
        let component_id = self
            .component_id_counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst) as u32;

        let component = ActionComponent {
            component_id,
            component_type: match operation {
                "create" | "open" | "CreateFile" | "openat" => ComponentType::FileWrite {
                    path: path.into(),
                    content_hash: [0; 32],
                    append: params
                        .get("append")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                },
                "delete" | "DeleteFile" | "unlink" | "unlinkat" => ComponentType::FileDelete {
                    path: path.into(),
                    recursive: params
                        .get("recursive")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    permanent: params
                        .get("permanent")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                },
                "move" | "MoveFile" | "rename" | "renameat" => ComponentType::FileMove {
                    source: path.into(),
                    destination: params
                        .get("destination")
                        .and_then(|v| v.as_str())
                        .ok_or(EncodeError::MissingParameter("destination"))?
                        .into(),
                },
                "read" | "ReadFile" | "pread64" => ComponentType::FileRead {
                    path: path.into(),
                    offset: params.get("offset").and_then(|v| v.as_u64()),
                    limit: params.get("length").and_then(|v| v.as_u64()),
                },
                "modify" | "write" | "WriteFile" | "pwrite64" => ComponentType::FileWrite {
                    path: path.into(),
                    content_hash: self.compute_path_hash(path),
                    append: params
                        .get("append")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                },
                _ => {
                    return Err(EncodeError::UnsupportedOperation(operation.to_string()));
                }
            },
            parameters: params.into_iter().collect(),
            metadata: ComponentMetadata::default(),
            risk_indicators: vec![],
        };

        Ok(NTAAction {
            version: 1,
            action_id: uuid::Uuid::new_v4(),
            timestamp: current_timestamp(),
            session_id: self.session_id,
            components: vec![component],
            semantic_fingerprint: SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85)
                .unwrap(),
        })
    }

    /// 编码网络操作
    pub fn encode_network_operation(
        &self,
        url: &str,
        method: &str,
        params: HashMap<String, serde_json::Value>,
    ) -> EncodeResult<NTAAction> {
        use crate::shared_types::HttpMethod;

        let component_id = self
            .component_id_counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst) as u32;

        // 转换HTTP方法
        let http_method = match method.to_uppercase().as_str() {
            "GET" => HttpMethod::Get,
            "POST" => HttpMethod::Post,
            "PUT" => HttpMethod::Put,
            "DELETE" => HttpMethod::Delete,
            "PATCH" => HttpMethod::Patch,
            "HEAD" => HttpMethod::Head,
            "OPTIONS" => HttpMethod::Options,
            _ => HttpMethod::Get, // 默认GET
        };

        // 从params提取headers
        let headers: std::collections::BTreeMap<String, String> = params
            .get("headers")
            .and_then(|v| v.as_object())
            .map(|obj| {
                obj.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let component = ActionComponent {
            component_id,
            component_type: ComponentType::NetworkHttp {
                url: url.to_string(),
                method: http_method,
                headers,
            },
            parameters: params.into_iter().collect(),
            metadata: ComponentMetadata::default(),
            risk_indicators: vec![],
        };

        Ok(NTAAction {
            version: 1,
            action_id: uuid::Uuid::new_v4(),
            timestamp: current_timestamp(),
            session_id: self.session_id,
            components: vec![component],
            semantic_fingerprint: SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85)
                .unwrap(),
        })
    }

    /// 编码命令执行操作
    pub fn encode_command_exec(
        &self,
        command: &str,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        params: HashMap<String, serde_json::Value>,
    ) -> EncodeResult<NTAAction> {
        let component_id = self
            .component_id_counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst) as u32;

        let component = ActionComponent {
            component_id,
            component_type: ComponentType::CommandExec {
                command: command.to_string(),
                args,
                env,
            },
            parameters: params.into_iter().collect(),
            metadata: ComponentMetadata::default(),
            risk_indicators: vec![],
        };

        Ok(NTAAction {
            version: 1,
            action_id: uuid::Uuid::new_v4(),
            timestamp: current_timestamp(),
            session_id: self.session_id,
            components: vec![component],
            semantic_fingerprint: SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85)
                .unwrap(),
        })
    }

    /// 编码Socket连接
    pub fn encode_socket_connection(
        &self,
        address: std::net::SocketAddr,
        protocol: crate::shared_types::TransportProtocol,
        params: HashMap<String, serde_json::Value>,
    ) -> EncodeResult<NTAAction> {
        let component_id = self
            .component_id_counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst) as u32;

        let component = ActionComponent {
            component_id,
            component_type: ComponentType::NetworkSocket { address, protocol },
            parameters: params.into_iter().collect(),
            metadata: ComponentMetadata::default(),
            risk_indicators: vec![],
        };

        Ok(NTAAction {
            version: 1,
            action_id: uuid::Uuid::new_v4(),
            timestamp: current_timestamp(),
            session_id: self.session_id,
            components: vec![component],
            semantic_fingerprint: SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85)
                .unwrap(),
        })
    }

    /// 编码数据库查询
    pub fn encode_database_query(
        &self,
        connection_string: &str,
        query_type: crate::shared_types::QueryType,
        sql: Option<&str>,
        params: HashMap<String, serde_json::Value>,
    ) -> EncodeResult<NTAAction> {
        let component_id = self
            .component_id_counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst) as u32;

        let component = ActionComponent {
            component_id,
            component_type: ComponentType::DatabaseQuery {
                connection_string: connection_string.to_string(),
                query_type,
                sql: sql.map(|s| s.to_string()),
            },
            parameters: params.into_iter().collect(),
            metadata: ComponentMetadata::default(),
            risk_indicators: vec![],
        };

        Ok(NTAAction {
            version: 1,
            action_id: uuid::Uuid::new_v4(),
            timestamp: current_timestamp(),
            session_id: self.session_id,
            components: vec![component],
            semantic_fingerprint: SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85)
                .unwrap(),
        })
    }

    /// 解析URL
    fn parse_url(&self, url: &str) -> EncodeResult<(String, u16, String)> {
        // 简化实现：实际应使用url crate解析
        if url.starts_with("http://") {
            let rest = &url[7..];
            let parts: Vec<&str> = rest.splitn(2, '/').collect();
            let host_port: Vec<&str> = parts[0].splitn(2, ':').collect();
            let domain = host_port[0].to_string();
            let port = host_port.get(1).and_then(|p| p.parse().ok()).unwrap_or(80);
            let path = parts.get(1).map(|p| format!("/ {}", p)).unwrap_or_default();
            Ok((domain, port, path))
        } else if url.starts_with("https://") {
            let rest = &url[8..];
            let parts: Vec<&str> = rest.splitn(2, '/').collect();
            let host_port: Vec<&str> = parts[0].splitn(2, ':').collect();
            let domain = host_port[0].to_string();
            let port = host_port.get(1).and_then(|p| p.parse().ok()).unwrap_or(443);
            let path = parts.get(1).map(|p| format!("/{}", p)).unwrap_or_default();
            Ok((domain, port, path))
        } else {
            Err(EncodeError::InvalidParameterValue {
                param: "url".to_string(),
                value: url.to_string(),
            })
        }
    }

    /// 计算路径哈希
    fn compute_path_hash(&self, path: &str) -> [u8; 32] {
        // 简化实现：实际应使用SHA-256
        let mut hash = [0u8; 32];
        let bytes = path.as_bytes();
        for (i, byte) in bytes.iter().enumerate().take(32) {
            hash[i] = *byte;
        }
        hash
    }

    /// 将HookValue转换为JSON
    pub fn hook_value_to_json(value: &HookValue) -> serde_json::Value {
        match value {
            HookValue::Void => serde_json::Value::Null,
            HookValue::Integer(v) => serde_json::json!(v),
            HookValue::Unsigned(v) => serde_json::json!(v),
            HookValue::Pointer(p) => serde_json::json!(format!("{:p}", p)),
            HookValue::String(s) => serde_json::json!(s),
            HookValue::Bytes(b) => serde_json::json!(hex::encode(b)),
            HookValue::Bool(b) => serde_json::json!(b),
            HookValue::Handle(h) => serde_json::json!(h),
        }
    }
}

impl Default for ActionEncoder {
    fn default() -> Self {
        Self::new()
    }
}

/// 当前时间戳
fn current_timestamp() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// 类型导入（来自nta-core-sdk的其他模块）
use crate::shared_types::{
    ActionComponent, ComponentMetadata, ComponentType, NTAAction, SemanticFingerprint,
};

/// hex编码辅助（简化实现）
mod hex {
    pub fn encode(data: &[u8]) -> String {
        data.iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_file_operation() {
        let encoder = ActionEncoder::new();
        let mut params = HashMap::new();
        params.insert("append".to_string(), serde_json::json!(false));

        let action = encoder
            .encode_file_operation("create", "test.txt", params)
            .unwrap();

        assert_eq!(action.version, 1);
        assert_eq!(action.components.len(), 1);
    }

    #[test]
    fn test_encode_file_move() {
        let encoder = ActionEncoder::new();
        let mut params = HashMap::new();
        params.insert("destination".to_string(), serde_json::json!("dest.txt"));

        let action = encoder
            .encode_file_operation("move", "source.txt", params)
            .unwrap();

        match &action.components[0].component_type {
            ComponentType::FileMove { source, destination } => {
                assert_eq!(source, "source.txt");
                assert_eq!(destination, "dest.txt");
            }
            _ => panic!("Expected FileMove"),
        }
    }

    #[test]
    fn test_encode_network_operation() {
        use crate::shared_types::HttpMethod;

        let encoder = ActionEncoder::new();
        let params = HashMap::new();

        let action = encoder
            .encode_network_operation("https://example.com/path", "GET", params)
            .unwrap();

        match &action.components[0].component_type {
            ComponentType::NetworkHttp { url, method, .. } => {
                assert_eq!(url, "https://example.com/path");
                assert!(matches!(method, HttpMethod::Get));
            }
            _ => panic!("Expected NetworkHttp"),
        }
    }

    #[test]
    fn test_encode_command_exec() {
        let encoder = ActionEncoder::new();
        let params = HashMap::new();
        let args = vec!["-la".to_string()];
        let env = BTreeMap::new();

        let action = encoder
            .encode_command_exec("ls", args, env, params)
            .unwrap();

        match &action.components[0].component_type {
            ComponentType::CommandExec { command, args, .. } => {
                assert_eq!(command, "ls");
                assert_eq!(args, &["-la"]);
            }
            _ => panic!("Expected CommandExec"),
        }
    }

    #[test]
    fn test_missing_parameter() {
        let encoder = ActionEncoder::new();
        let params = HashMap::new();

        let result = encoder.encode_file_operation("move", "source.txt", params);
        assert!(matches!(result, Err(EncodeError::MissingParameter(_))));
    }

    #[test]
    fn test_unsupported_operation() {
        let encoder = ActionEncoder::new();
        let params = HashMap::new();

        let result = encoder.encode_file_operation("unknown", "test.txt", params);
        assert!(matches!(result, Err(EncodeError::UnsupportedOperation(_))));
    }
}
