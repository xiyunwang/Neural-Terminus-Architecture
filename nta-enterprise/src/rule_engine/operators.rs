// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 条件算子实现
//!
//! 本模块实现各种条件操作符的求值逻辑。

use regex::Regex;
use serde_json::Value;

use super::dsl::Operator;
use super::error::EngineError;

/// 操作符求值器
pub struct OperatorEvaluator;

impl OperatorEvaluator {
    /// 求值原子条件
    pub fn evaluate(operator: Operator, field_value: Option<&Value>, expected: &Value) -> bool {
        match operator {
            Operator::Exists => field_value.is_some(),
            Operator::Equals => Self::evaluate_equals(field_value, expected),
            Operator::NotEquals => !Self::evaluate_equals(field_value, expected),
            Operator::GreaterThan => Self::evaluate_greater_than(field_value, expected),
            Operator::LessThan => Self::evaluate_less_than(field_value, expected),
            Operator::GreaterOrEqual => {
                Self::evaluate_equals(field_value, expected)
                    || Self::evaluate_greater_than(field_value, expected)
            }
            Operator::LessOrEqual => {
                Self::evaluate_equals(field_value, expected)
                    || Self::evaluate_less_than(field_value, expected)
            }
            Operator::Contains => Self::evaluate_contains(field_value, expected),
            Operator::StartsWith => Self::evaluate_starts_with(field_value, expected),
            Operator::EndsWith => Self::evaluate_ends_with(field_value, expected),
            Operator::Matches => Self::evaluate_matches(field_value, expected),
            Operator::In => Self::evaluate_in(field_value, expected),
        }
    }

    /// 求值等于
    fn evaluate_equals(field_value: Option<&Value>, expected: &Value) -> bool {
        match (field_value, expected) {
            (Some(Value::String(a)), Value::String(b)) => a == b,
            (Some(Value::Number(a)), Value::Number(b)) => {
                if let (Some(a_i64), Some(b_i64)) = (a.as_i64(), b.as_i64()) {
                    a_i64 == b_i64
                } else if let (Some(a_f64), Some(b_f64)) = (a.as_f64(), b.as_f64()) {
                    a_f64 == b_f64
                } else {
                    false
                }
            }
            (Some(Value::Bool(a)), Value::Bool(b)) => a == b,
            (Some(Value::Null), Value::Null) => true,
            (Some(Value::Array(a)), Value::Array(b)) => a == b,
            (Some(Value::Object(a)), Value::Object(b)) => a == b,
            _ => false,
        }
    }

    /// 求值大于
    fn evaluate_greater_than(field_value: Option<&Value>, expected: &Value) -> bool {
        match (field_value, expected) {
            (Some(Value::Number(a)), Value::Number(b)) => {
                if let (Some(a_i64), Some(b_i64)) = (a.as_i64(), b.as_i64()) {
                    a_i64 > b_i64
                } else if let (Some(a_f64), Some(b_f64)) = (a.as_f64(), b.as_f64()) {
                    a_f64 > b_f64
                } else {
                    false
                }
            }
            (Some(Value::String(a)), Value::String(b)) => a > b,
            _ => false,
        }
    }

    /// 求值小于
    fn evaluate_less_than(field_value: Option<&Value>, expected: &Value) -> bool {
        match (field_value, expected) {
            (Some(Value::Number(a)), Value::Number(b)) => {
                if let (Some(a_i64), Some(b_i64)) = (a.as_i64(), b.as_i64()) {
                    a_i64 < b_i64
                } else if let (Some(a_f64), Some(b_f64)) = (a.as_f64(), b.as_f64()) {
                    a_f64 < b_f64
                } else {
                    false
                }
            }
            (Some(Value::String(a)), Value::String(b)) => a < b,
            _ => false,
        }
    }

    /// 求值包含
    fn evaluate_contains(field_value: Option<&Value>, expected: &Value) -> bool {
        match (field_value, expected) {
            (Some(Value::String(a)), Value::String(b)) => a.contains(b),
            (Some(Value::Array(arr)), val) => arr.contains(val),
            _ => false,
        }
    }

    /// 求值前缀匹配
    fn evaluate_starts_with(field_value: Option<&Value>, expected: &Value) -> bool {
        match (field_value, expected) {
            (Some(Value::String(a)), Value::String(b)) => a.starts_with(b),
            _ => false,
        }
    }

    /// 求值后缀匹配
    fn evaluate_ends_with(field_value: Option<&Value>, expected: &Value) -> bool {
        match (field_value, expected) {
            (Some(Value::String(a)), Value::String(b)) => a.ends_with(b),
            _ => false,
        }
    }

    /// 求值正则匹配
    fn evaluate_matches(field_value: Option<&Value>, expected: &Value) -> bool {
        match (field_value, expected) {
            (Some(Value::String(text)), Value::String(pattern)) => Regex::new(pattern)
                .map(|re| re.is_match(text))
                .unwrap_or(false),
            _ => false,
        }
    }

    /// 求值在列表中
    fn evaluate_in(field_value: Option<&Value>, expected: &Value) -> bool {
        match expected {
            Value::Array(arr) => field_value.map(|v| arr.contains(v)).unwrap_or(false),
            _ => false,
        }
    }
}

/// JSON Path解析器
pub struct JsonPathParser;

impl JsonPathParser {
    /// 解析JSON Path字符串
    ///
    /// 支持简单格式：
    /// - $.action.target_path
    /// - $.context.user.role
    /// - $.metadata["key"]
    pub fn parse(path: &str) -> Result<Vec<String>, EngineError> {
        if !path.starts_with("$.") && !path.starts_with("$") {
            return Err(EngineError::InvalidJsonPath(String::from(
                "JSON Path必须以$开头",
            )));
        }

        let path = if let Some(stripped) = path.strip_prefix("$.") {
            stripped
        } else if let Some(stripped) = path.strip_prefix('$') {
            stripped
        } else {
            path
        };

        if path.is_empty() {
            return Ok(Vec::new());
        }

        // 简单解析：按点分割，处理括号
        let mut segments = Vec::new();
        let mut current = String::new();
        let mut in_bracket = false;

        for ch in path.chars() {
            match ch {
                '.' if !in_bracket => {
                    if !current.is_empty() {
                        segments.push(current.clone());
                        current.clear();
                    }
                }
                '[' => {
                    if !current.is_empty() {
                        segments.push(current.clone());
                        current.clear();
                    }
                    in_bracket = true;
                }
                ']' => {
                    if in_bracket {
                        segments.push(current.clone());
                        current.clear();
                        in_bracket = false;
                    }
                }
                '"' | '\'' => {
                    // 忽略引号
                }
                _ => current.push(ch),
            }
        }

        if !current.is_empty() {
            segments.push(current);
        }

        Ok(segments)
    }

    /// 从JSON值中提取字段
    pub fn extract<'a>(value: &'a Value, path: &[String]) -> Option<&'a Value> {
        let mut current = value;

        for segment in path {
            match current {
                Value::Object(map) => {
                    current = map.get(segment)?;
                }
                Value::Array(arr) => {
                    if let Ok(index) = segment.parse::<usize>() {
                        current = arr.get(index)?;
                    } else {
                        return None;
                    }
                }
                _ => return None,
            }
        }

        Some(current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_operator_equals() {
        let value = serde_json::json!("test");
        assert!(OperatorEvaluator::evaluate(
            Operator::Equals,
            Some(&value),
            &serde_json::json!("test")
        ));
        assert!(!OperatorEvaluator::evaluate(
            Operator::Equals,
            Some(&value),
            &serde_json::json!("other")
        ));

        // 数字比较
        let num = serde_json::json!(42);
        assert!(OperatorEvaluator::evaluate(
            Operator::Equals,
            Some(&num),
            &serde_json::json!(42)
        ));
    }

    #[test]
    fn test_operator_greater_less() {
        let num = serde_json::json!(10);
        assert!(OperatorEvaluator::evaluate(
            Operator::GreaterThan,
            Some(&num),
            &serde_json::json!(5)
        ));
        assert!(OperatorEvaluator::evaluate(
            Operator::LessThan,
            Some(&num),
            &serde_json::json!(20)
        ));
        assert!(OperatorEvaluator::evaluate(
            Operator::GreaterOrEqual,
            Some(&num),
            &serde_json::json!(10)
        ));
    }

    #[test]
    fn test_operator_contains() {
        let text = serde_json::json!("hello world");
        assert!(OperatorEvaluator::evaluate(
            Operator::Contains,
            Some(&text),
            &serde_json::json!("world")
        ));

        let arr = serde_json::json!([1, 2, 3]);
        assert!(OperatorEvaluator::evaluate(
            Operator::Contains,
            Some(&arr),
            &serde_json::json!(2)
        ));
    }

    #[test]
    fn test_operator_starts_ends_with() {
        let text = serde_json::json!("/home/user/documents");
        assert!(OperatorEvaluator::evaluate(
            Operator::StartsWith,
            Some(&text),
            &serde_json::json!("/home")
        ));
        assert!(OperatorEvaluator::evaluate(
            Operator::EndsWith,
            Some(&text),
            &serde_json::json!("documents")
        ));
    }

    #[test]
    fn test_operator_matches() {
        let text = serde_json::json!("test@example.com");
        assert!(OperatorEvaluator::evaluate(
            Operator::Matches,
            Some(&text),
            &serde_json::json!(r"^\w+@\w+\.\w+$")
        ));
    }

    #[test]
    fn test_operator_in() {
        let value = serde_json::json!("b");
        let list = serde_json::json!(["a", "b", "c"]);
        assert!(OperatorEvaluator::evaluate(
            Operator::In,
            Some(&value),
            &list
        ));
    }

    #[test]
    fn test_operator_exists() {
        assert!(OperatorEvaluator::evaluate(
            Operator::Exists,
            Some(&serde_json::json!("value")),
            &serde_json::json!(null)
        ));
        assert!(!OperatorEvaluator::evaluate(
            Operator::Exists,
            None,
            &serde_json::json!(null)
        ));
    }

    #[test]
    fn test_json_path_parse() {
        let path = "$.action.target_path";
        let segments = JsonPathParser::parse(path).unwrap();
        assert_eq!(segments, vec!["action", "target_path"]);

        let path2 = "$.context.user.role";
        let segments2 = JsonPathParser::parse(path2).unwrap();
        assert_eq!(segments2, vec!["context", "user", "role"]);
    }

    #[test]
    fn test_json_path_extract() {
        let json = serde_json::json!({
            "action": {
                "target_path": "/etc/passwd"
            },
            "user": "admin"
        });

        let path = vec!["action".to_string(), "target_path".to_string()];
        let extracted = JsonPathParser::extract(&json, &path);
        assert_eq!(extracted, Some(&serde_json::json!("/etc/passwd")));

        let path2 = vec!["user".to_string()];
        let extracted2 = JsonPathParser::extract(&json, &path2);
        assert_eq!(extracted2, Some(&serde_json::json!("admin")));
    }

    #[test]
    fn test_json_path_invalid() {
        let result = JsonPathParser::parse("invalid.path");
        assert!(result.is_err());
    }
}
