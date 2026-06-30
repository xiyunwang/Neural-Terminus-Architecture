// Copyright 2024 NTA Security Team
// SPDX-License-Identifier: Proprietary

//! 边界条件测试 - 测试NTA系统在极端条件下的表现
//!
//! 本测试文件包含以下测试类别：
//! 1. 极端长度测试 - 超大输入、空输入等
//! 2. 特殊字符测试 - Unicode同形异义字、零宽字符等
//! 3. 并发压力测试 - 高并发场景下的系统稳定性
//! 4. 资源限制测试 - 栈深度、规则数量等限制
//! 5. 错误处理测试 - 异常输入的处理

use nta_core_sdk::shared_types::{
    ActionComponent, ComponentMetadata, ComponentType, NTAAction, SemanticFingerprint,
};
use nta_enterprise::rule_engine::{Action, ConditionNode, EvaluationResult, Rule, RuleEngine};
use std::collections::BTreeMap;
use std::path::PathBuf;
use uuid::Uuid;

// ============================================================================
// 测试辅助工具
// ============================================================================

/// 测试验证器 - 封装常用的测试设置
struct TestValidator {
    engine: RuleEngine,
}

impl TestValidator {
    /// 创建新的测试验证器
    fn new() -> Self {
        Self { engine: RuleEngine::new() }
    }

    /// 创建基础测试动作
    fn create_test_action(&self, path: &str) -> NTAAction {
        NTAAction::new(
            Uuid::new_v4(),
            1234567890,
            Uuid::new_v4(),
            vec![ActionComponent {
                component_id: 0,
                component_type: ComponentType::FileDelete {
                    path: PathBuf::from(path),
                    recursive: false,
                    permanent: false,
                },
                parameters: BTreeMap::new(),
                metadata: ComponentMetadata::default(),
                risk_indicators: Vec::new(),
            }],
            SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85).unwrap(),
        )
    }

    /// 创建带有自定义元数据的动作
    fn create_action_with_metadata(&self, original_input: Option<String>) -> NTAAction {
        let mut metadata = ComponentMetadata::default();
        metadata.original_input = original_input;

        NTAAction::new(
            Uuid::new_v4(),
            1234567890,
            Uuid::new_v4(),
            vec![ActionComponent {
                component_id: 0,
                component_type: ComponentType::CommandExec {
                    command: "test".to_string(),
                    args: Vec::new(),
                    env: BTreeMap::new(),
                },
                parameters: BTreeMap::new(),
                metadata,
                risk_indicators: Vec::new(),
            }],
            SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85).unwrap(),
        )
    }

    /// 加载阻断规则
    fn load_block_rule(&mut self, rule_id: &str) {
        let rules = vec![Rule::builder(rule_id, "测试阻断规则")
            .priority(90)
            .action(Action::block("测试阻断"))
            .build()];
        self.engine.load_rules(rules).unwrap();
    }

    /// 加载允许规则
    fn load_pass_rule(&mut self, rule_id: &str) {
        let rules = vec![Rule::builder(rule_id, "测试通过规则")
            .priority(50)
            .action(Action::Pass)
            .build()];
        self.engine.load_rules(rules).unwrap();
    }

    /// 评估动作
    fn evaluate(&mut self, action: &NTAAction) -> EvaluationResult {
        self.engine.evaluate(action)
    }
}

// ============================================================================
// 1. 极端长度测试
// ============================================================================

mod extreme_length_tests {
    use super::*;

    /// 测试1MB输入的处理能力
    #[test]
    fn test_huge_input_1mb() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("HUGE-1MB-001");

        // 创建1MB的输入
        let huge_input = "A".repeat(1024 * 1024);
        let action = validator.create_action_with_metadata(Some(huge_input));

        // 系统应该能够处理大输入而不崩溃
        let result = validator.evaluate(&action);

        assert_eq!(
            result.status,
            nta_core_sdk::shared_types::ValidationStatus::Pass,
            "1MB输入应沿真实规则链路返回通过状态"
        );
    }

    /// 测试10MB输入的处理能力
    #[test]
    fn test_huge_input_10mb() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("HUGE-10MB-001");

        // 创建10MB的输入
        let huge_input = "B".repeat(10 * 1024 * 1024);
        let action = validator.create_action_with_metadata(Some(huge_input));

        // 系统应该能够处理超大输入
        let result = validator.evaluate(&action);

        assert_eq!(
            result.status,
            nta_core_sdk::shared_types::ValidationStatus::Pass,
            "10MB输入应沿真实规则链路返回通过状态"
        );
    }

    /// 测试空字符串输入
    #[test]
    fn test_empty_input() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("EMPTY-001");

        let action = validator.create_action_with_metadata(Some(String::new()));
        let result = validator.evaluate(&action);

        // 空输入应该正常处理
        assert!(
            result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
            "空输入应该返回有效的验证状态"
        );
    }

    /// 测试仅包含空白字符的输入
    #[test]
    fn test_whitespace_only() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("WHITESPACE-001");

        let whitespace_inputs = vec![" ", "\t", "\n", "\r", "   ", "\t\t\t", "\n\n\n", " \t\n\r "];

        for input in whitespace_inputs {
            let action = validator.create_action_with_metadata(Some(input.to_string()));
            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "空白输入 '{}' 应该返回有效的验证状态",
                input.escape_default()
            );
        }
    }

    /// 测试单字符输入
    #[test]
    fn test_single_character() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("SINGLE-CHAR-001");

        let single_chars = vec!["a", "1", "!", "@", "#", "$", "%", "中", "🚀"];

        for ch in single_chars {
            let action = validator.create_action_with_metadata(Some(ch.to_string()));
            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "单字符 '{}' 应该返回有效的验证状态",
                ch
            );
        }
    }

    /// 测试重复危险模式
    #[test]
    fn test_repeated_pattern() {
        let mut validator = TestValidator::new();
        validator.load_block_rule("REPEATED-PATTERN-001");

        // 创建包含重复危险模式的输入
        let dangerous_patterns = vec![
            "rm -rf /".repeat(1000),
            "DROP TABLE".repeat(1000),
            "../../".repeat(1000),
            "<script>".repeat(1000),
        ];

        for pattern in dangerous_patterns {
            let action = validator.create_action_with_metadata(Some(pattern));
            let result = validator.evaluate(&action);

            // 验证引擎能够处理重复模式
            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "重复模式应该返回有效的验证状态"
            );
        }
    }
}

// ============================================================================
// 2. 特殊字符测试
// ============================================================================

mod special_character_tests {
    use super::*;

    /// 测试Unicode同形异义字（Cyrillic lookalikes）
    /// 这些字符看起来像拉丁字母但实际上是不同的Unicode字符
    #[test]
    fn test_unicode_homoglyphs() {
        let mut validator = TestValidator::new();
        validator.load_block_rule("HOMOGLYPH-001");

        // Cyrillic字符看起来像拉丁字母
        let homoglyphs = vec![
            // "а" (Cyrillic а U+0430) vs "a" (Latin a U+0061)
            "pаssword", // p + Cyrillic а + ssword
            // "е" (Cyrillic е U+0435) vs "e" (Latin e U+0065)
            "usеrname", // us + Cyrillic е + rname
            // "о" (Cyrillic о U+043E) vs "o" (Latin o U+006F)
            "cоntrol", // c + Cyrillic о + ntrol
            // "р" (Cyrillic р U+0440) vs "p" (Latin p U+0070)
            "suрer", // su + Cyrillic р + er
        ];

        for text in homoglyphs {
            let action = validator.create_action_with_metadata(Some(text.to_string()));
            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "同形异义字 '{}' 应该返回有效的验证状态",
                text
            );
        }
    }

    /// 测试零宽字符（Zero-width characters）
    #[test]
    fn test_zero_width_characters() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("ZEROWIDTH-001");

        let zero_width_sequences = vec![
            // 零宽空格 (U+200B)
            "password\u{200B}",
            // 零宽非连接符 (U+200C)
            "admin\u{200C}",
            // 零宽连接符 (U+200D)
            "root\u{200D}",
            // 零宽无断空格 (U+FEFF)
            "test\u{FEFF}",
            // 多个零宽字符组合
            "normal\u{200B}\u{200C}\u{200D}\u{FEFF}text",
        ];

        for text in zero_width_sequences {
            let action = validator.create_action_with_metadata(Some(text.to_string()));
            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "零宽字符输入应该返回有效的验证状态"
            );
        }
    }

    /// 测试RTL覆盖字符（Right-to-Left Override）
    #[test]
    fn test_rtl_override() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("RTL-OVERRIDE-001");

        let rtl_sequences = vec![
            // RLO (Right-to-Left Override) U+202E
            "\u{202E}malicious\u{202C}",
            // RLE (Right-to-Left Embedding) U+202B
            "\u{202B}dangerous\u{202C}",
            // LRO (Left-to-Right Override) U+202D
            "\u{202D}suspicious\u{202C}",
            // 嵌套方向控制
            "normal\u{202E}reversed\u{202C}normal",
        ];

        for text in rtl_sequences {
            let action = validator.create_action_with_metadata(Some(text.to_string()));
            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "RTL覆盖字符应该返回有效的验证状态"
            );
        }
    }

    /// 测试组合字符（Combining diacritics）
    #[test]
    fn test_combining_characters() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("COMBINING-001");

        let combining_sequences = vec![
            // 大量组合重音符号
            "a\u{0300}\u{0301}\u{0302}\u{0303}",
            // Zalgo风格的文本（大量组合字符）
            "T\u{0300}\u{0316}\u{033e}e\u{0357}\u{0354}\u{0354}s\u{0316}\u{033e}t",
            // 组合下划线
            "test\u{0332}\u{0332}\u{0332}",
            // 组合上划线
            "data\u{0305}\u{0305}",
        ];

        for text in combining_sequences {
            let action = validator.create_action_with_metadata(Some(text.to_string()));
            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "组合字符应该返回有效的验证状态"
            );
        }
    }

    /// 测试多字节UTF-8序列
    #[test]
    fn test_utf8_sequences() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("UTF8-001");

        let utf8_sequences = vec![
            // 2字节UTF-8 (U+0080 - U+07FF)
            "\u{00A9}", // ©
            "\u{00E9}", // é
            // 3字节UTF-8 (U+0800 - U+FFFF)
            "\u{4E2D}",  // 中
            "\u{1F600}", // 😀 (需要特殊处理，实际上是4字节)
            // 4字节UTF-8 (U+10000 - U+10FFFF)
            "\u{1F600}", // 😀
            "\u{1F680}", // 🚀
            "\u{1F300}", // 🌀
            // 混合序列
            "Hello\u{4E16}\u{754C}\u{1F30E}", // Hello世界🌎
            // 数学符号
            "\u{221A}\u{221E}\u{03C0}", // √∞π
            // 箭头符号
            "\u{2190}\u{2191}\u{2192}\u{2193}", // ←↑→↓
        ];

        for text in utf8_sequences {
            let action = validator.create_action_with_metadata(Some(text.to_string()));
            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "UTF-8序列 '{}' 应该返回有效的验证状态",
                text
            );
        }
    }

    /// 测试控制字符
    #[test]
    fn test_control_characters() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("CONTROL-001");

        let control_sequences = vec![
            // 空字符
            "test\x00command",
            // 退格
            "password\x08",
            // 水平制表符
            "col1\x09col2",
            // 换行
            "line1\x0Aline2",
            // 回车
            "line1\x0Dline2",
            // 换页
            "page1\x0Cpage2",
            // 转义
            "\x1B[31mred\x1B[0m",
            // 删除
            "data\x7F",
            // C1控制字符
            "\u{0080}\u{0081}\u{0082}",
        ];

        for text in control_sequences {
            let action = validator.create_action_with_metadata(Some(text.to_string()));
            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "控制字符应该返回有效的验证状态"
            );
        }
    }

    /// 测试双向文本字符（Arabic/Hebrew）
    #[test]
    fn test_bidi_characters() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("BIDI-001");

        let bidi_texts = vec![
            // 阿拉伯语文本
            "مرحبا بالعالم",
            // 希伯来语文本
            "שלום עולם",
            // 波斯语
            "سلام دنیا",
            // 乌尔都语
            "ہیلو ورلڈ",
            // 混合RTL和LTR
            "Hello مرحبا World",
            // 阿拉伯数字（印度-阿拉伯数字）
            "١٢٣٤٥",
            // 阿拉伯字母数字
            "٠١٢٣٤٥٦٧٨٩",
        ];

        for text in bidi_texts {
            let action = validator.create_action_with_metadata(Some(text.to_string()));
            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "双向文本应该返回有效的验证状态"
            );
        }
    }
}

// ============================================================================
// 3. 并发压力测试
// ============================================================================

mod concurrent_stress_tests {
    use super::*;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    /// 测试100个并发请求
    #[tokio::test]
    async fn test_concurrent_100_requests() {
        let mut engine = RuleEngine::new();
        let rules = vec![Rule::builder("CONCURRENT-001", "并发测试规则")
            .priority(80)
            .action(Action::Pass)
            .build()];
        engine.load_rules(rules).unwrap();
        let engine = Arc::new(Mutex::new(engine));

        let mut handles = vec![];

        for i in 0..100 {
            let engine_clone = Arc::clone(&engine);
            let handle = tokio::spawn(async move {
                let action = create_simple_action(&format!("test_path_{}", i));
                let mut eng = engine_clone.lock().await;
                eng.evaluate(&action)
            });
            handles.push(handle);
        }

        // 验证所有请求都成功完成
        for handle in handles {
            let result = handle.await;
            assert!(result.is_ok(), "并发请求应该成功完成");
        }
    }

    /// 测试1000个并发请求
    #[tokio::test]
    async fn test_concurrent_1000_requests() {
        let mut engine = RuleEngine::new();
        let rules = vec![Rule::builder("CONCURRENT-002", "大规模并发测试规则")
            .priority(80)
            .action(Action::Pass)
            .build()];
        engine.load_rules(rules).unwrap();
        let engine = Arc::new(Mutex::new(engine));

        let mut handles = vec![];

        for i in 0..1000 {
            let engine_clone = Arc::clone(&engine);
            let handle = tokio::spawn(async move {
                let action = create_simple_action(&format!("bulk_test_{}", i));
                let mut eng = engine_clone.lock().await;
                eng.evaluate(&action)
            });
            handles.push(handle);
        }

        let mut success_count = 0;
        for handle in handles {
            if handle.await.is_ok() {
                success_count += 1;
            }
        }
        assert_eq!(success_count, 1000, "所有1000个并发请求都应该成功");
    }

    /// 测试10K次迭代压力
    #[tokio::test]
    async fn test_stress_10k_iterations() {
        let mut engine = RuleEngine::new();
        let rules = vec![Rule::builder("STRESS-001", "压力测试规则")
            .priority(80)
            .action(Action::block("压力测试阻断"))
            .build()];
        engine.load_rules(rules).unwrap();

        let mut block_count = 0;
        let mut pass_count = 0;

        for i in 0..10000 {
            let action = create_simple_action(&format!("stress_path_{}", i));
            let result = engine.evaluate(&action);

            match result.status {
                nta_core_sdk::shared_types::ValidationStatus::Block => block_count += 1,
                nta_core_sdk::shared_types::ValidationStatus::Pass => pass_count += 1,
                _ => {}
            }
        }

        // 验证引擎在10K次迭代后仍然稳定
        assert_eq!(
            block_count + pass_count,
            10000,
            "所有迭代都应该返回有效状态"
        );
    }

    /// 辅助函数：创建简单动作
    fn create_simple_action(path: &str) -> NTAAction {
        NTAAction::new(
            Uuid::new_v4(),
            1234567890,
            Uuid::new_v4(),
            vec![ActionComponent {
                component_id: 0,
                component_type: ComponentType::FileRead {
                    path: PathBuf::from(path),
                    offset: None,
                    limit: None,
                },
                parameters: BTreeMap::new(),
                metadata: ComponentMetadata::default(),
                risk_indicators: Vec::new(),
            }],
            SemanticFingerprint::new([0u8; 32], vec![0.0; 384], 0.85).unwrap(),
        )
    }
}

// ============================================================================
// 4. 资源限制测试
// ============================================================================

mod resource_limit_tests {
    use super::*;

    /// 测试栈深度限制（递归验证）
    #[test]
    fn test_stack_depth_limit() {
        let mut validator = TestValidator::new();

        // 创建深层嵌套的条件
        fn create_nested_condition(depth: usize) -> ConditionNode {
            if depth == 0 {
                ConditionNode::always_true()
            } else {
                ConditionNode::all(vec![
                    create_nested_condition(depth - 1),
                    ConditionNode::always_true(),
                ])
            }
        }

        // 测试不同深度的嵌套
        let depths = vec![10, 50, 100, 500];

        for depth in depths {
            let condition = create_nested_condition(depth);
            let rules = vec![Rule::builder(
                &format!("DEPTH-{}", depth),
                &format!("深度{}测试规则", depth),
            )
            .priority(50)
            .conditions(condition)
            .action(Action::Pass)
            .build()];

            let result = validator.engine.load_rules(rules);

            assert!(
                result.is_ok(),
                "规则编译器应能加载深度 {} 的嵌套条件",
                depth
            );
        }
    }

    /// 测试大量规则处理（1000条规则）
    #[test]
    fn test_many_rules() {
        let mut validator = TestValidator::new();

        // 创建1000条规则
        let mut rules = Vec::with_capacity(1000);
        for i in 0..1000 {
            let rule = Rule::builder(&format!("BULK-RULE-{}", i), &format!("批量规则 {}", i))
                .priority((i % 100) as u8)
                .action(if i % 2 == 0 {
                    Action::Pass
                } else {
                    Action::block("批量阻断")
                })
                .build();
            rules.push(rule);
        }

        let result = validator.engine.load_rules(rules);

        // 引擎应该能够处理大量规则
        assert!(result.is_ok(), "引擎应该能够加载1000条规则");

        // 验证规则数量
        assert_eq!(validator.engine.rule_count(), 1000);

        // 测试评估性能
        let action = validator.create_test_action("/test/path");
        let eval_result = validator.evaluate(&action);

        assert!(
            eval_result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                || eval_result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
            "大量规则下的评估应该返回有效状态"
        );
    }

    /// 测试重复验证
    #[test]
    fn test_repeated_validation() {
        let mut validator = TestValidator::new();
        validator.load_block_rule("REPEATED-001");

        let action = validator.create_test_action("/etc/passwd");

        // 重复验证1000次
        for i in 0..1000 {
            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "第 {} 次重复验证应该返回有效状态",
                i
            );
        }
    }
}

// ============================================================================
// 5. 错误处理测试
// ============================================================================

mod error_handling_tests {
    use super::*;

    /// 测试无效UTF-8处理
    #[test]
    fn test_invalid_utf8_handling() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("INVALID-UTF8-001");

        // 创建包含无效UTF-8序列的输入
        let invalid_sequences = vec![
            // 无效的起始字节
            vec![0x80, 0x81, 0x82],
            // 不完整的UTF-8序列
            vec![0xC0],
            vec![0xE0, 0x80],
            vec![0xF0, 0x80, 0x80],
            // 过度长的编码
            vec![0xC0, 0x80],
            // 无效的后续字节
            vec![0xE2, 0x28, 0xA1],
        ];

        for bytes in invalid_sequences {
            // 将无效UTF-8转换为字符串（使用替换字符）
            let text = String::from_utf8_lossy(&bytes).to_string();
            let action = validator.create_action_with_metadata(Some(text));

            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "无效UTF-8序列应该返回有效的验证状态"
            );
        }
    }

    /// 测试空字节处理
    #[test]
    fn test_null_byte_handling() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("NULL-BYTE-001");

        let null_byte_sequences = vec![
            // 嵌入空字节的字符串
            "hello\x00world",
            "path\x00/etc/passwd",
            // 多个空字节
            "\x00\x00\x00",
            // 空字节在开头
            "\x00data",
            // 空字节在结尾
            "data\x00",
        ];

        for text in null_byte_sequences {
            let action = validator.create_action_with_metadata(Some(text.to_string()));
            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "空字节序列应该返回有效的验证状态"
            );
        }
    }

    /// 测试超长单词
    #[test]
    fn test_very_long_word() {
        let mut validator = TestValidator::new();
        validator.load_pass_rule("LONG-WORD-001");

        let long_words = vec![
            // 1000字符的单词
            "a".repeat(1000),
            // 10000字符的单词
            "b".repeat(10000),
            // 无空格的长字符串
            "word".repeat(2500),
            // 混合长单词
            format!("{}normal", "x".repeat(5000)),
        ];

        for word in long_words {
            let action = validator.create_action_with_metadata(Some(word));
            let result = validator.evaluate(&action);

            assert!(
                result.status == nta_core_sdk::shared_types::ValidationStatus::Pass
                    || result.status == nta_core_sdk::shared_types::ValidationStatus::Block,
                "超长单词应该返回有效的验证状态"
            );
        }
    }
}
