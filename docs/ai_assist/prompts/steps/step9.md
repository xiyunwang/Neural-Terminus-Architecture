# Step 9: 企业版高级功能 (Enterprise Features)

## 1. 步骤概览

| 属性 | 值 |
|:---|:---|
| **步骤ID** | STEP-009 |
| **步骤名称** | 企业版高级功能 |
| **目标** | 实现企业级高级规则与ML增强功能 |
| **PDF章节** | 第5.1.2节 "闭源保留资产（nta-enterprise）" |
| **交付位置** | `nta-enterprise/src/advanced_rules/`, `nta-enterprise/src/ml_enhanced/` |
| **前置依赖** | Step 7 (验证器服务集成) |
| **预计工时** | 8小时 |

## 2. 任务分解

| 任务ID | 前置依赖 | 输入上下文 | 输出交付物 | 技术约束 | 验证标准 | 预计工时 |
|:---|:---|:---|:---|:---|:---|:---|
| ENT-001 | - | PDF p5.1.2 | `compliance/` 合规模板 | GDPR/HIPAA/PCI | 行业合规 | 2h |
| ENT-002 | - | PDF p5.1.2 | `threat_intel/` 威胁情报 | IOC匹配 | 实时更新 | 2h |
| ENT-003 | - | PDF p5.1.2 | `semantic_similarity.rs` 语义相似度 | 余弦相似度 | >0.85阈值 | 2h |
| ENT-004 | - | PDF p5.1.2 | `anomaly_detection.rs` 异常检测 | 行为基线 | 无监督学习 | 2h |

## 3. 合规规则模板

```rust
/// 合规模块
pub mod compliance {
    use super::*;

    /// GDPR数据处理规则
    pub struct GDPRDataHandling;

    impl GDPRDataHandling {
        /// 创建GDPR数据保护规则集
        pub fn create_rules() -> Vec<Rule> {
            vec![
                Rule {
                    rule_id: "GDPR-DATA-001".to_string(),
                    name: "PII数据外发拦截".to_string(),
                    description: "阻止个人数据未经同意传输到EEA外".to_string(),
                    conditions: ConditionNode::All {
                        conditions: vec![
                            ConditionNode::Atomic {
                                condition: AtomicCondition {
                                    field: "$.data.classification".to_string(),
                                    operator: Operator::In,
                                    value: json!(["PII", "Sensitive"]),
                                },
                            },
                            ConditionNode::Atomic {
                                condition: AtomicCondition {
                                    field: "$.destination.jurisdiction".to_string(),
                                    operator: Operator::NotEquals,
                                    value: json!("EEA"),
                                },
                            },
                        ],
                    },
                    actions: vec![
                        Action::Block {
                            reason: "GDPR Article 44: 数据传输到第三国/国际组织".to_string(),
                        },
                        Action::Escalate {
                            to: "dpo@company.com".to_string(),
                            priority: "high".to_string(),
                        },
                    ],
                    priority: 95,
                    ..Default::default()
                },
                Rule {
                    rule_id: "GDPR-CONSENT-001".to_string(),
                    name: "缺乏明确同意的数据处理拦截".to_string(),
                    conditions: ConditionNode::All {
                        conditions: vec![
                            ConditionNode::Atomic {
                                condition: AtomicCondition {
                                    field: "$.data.requires_consent".to_string(),
                                    operator: Operator::Equals,
                                    value: json!(true),
                                },
                            },
                            ConditionNode::Not {
                                condition: Box::new(ConditionNode::Atomic {
                                    condition: AtomicCondition {
                                        field: "$.context.consent.obtained".to_string(),
                                        operator: Operator::Equals,
                                        value: json!(true),
                                    },
                                }),
                            },
                        ],
                    },
                    actions: vec![
                        Action::Block {
                            reason: "GDPR Article 6: 缺乏合法处理依据".to_string(),
                        },
                    ],
                    priority: 100,
                    ..Default::default()
                },
            ]
        }
    }

    /// HIPAA PHI访问规则
    pub struct HIPAAPHIAccess;

    impl HIPAAPHIAccess {
        pub fn create_rules() -> Vec<Rule> {
            vec![
                Rule {
                    rule_id: "HIPAA-PHI-001".to_string(),
                    name: "最小必要原则执行".to_string(),
                    description: "限制PHI访问仅限于执行工作所需".to_string(),
                    conditions: ConditionNode::All {
                        conditions: vec![
                            ConditionNode::Atomic {
                                condition: AtomicCondition {
                                    field: "$.data.type".to_string(),
                                    operator: Operator::Equals,
                                    value: json!("PHI"),
                                },
                            },
                            ConditionNode::Not {
                                condition: Box::new(ConditionNode::Atomic {
                                    condition: AtomicCondition {
                                        field: "$.context.user.role".to_string(),
                                        operator: Operator::In,
                                        value: json!(["physician", "nurse", "billing"]),
                                    },
                                }),
                            },
                        ],
                    },
                    actions: vec![
                        Action::Block {
                            reason: "HIPAA最小必要原则：角色无权访问此PHI".to_string(),
                        },
                        Action::AuditLog {
                            level: LogLevel::Critical,
                            template: "未授权PHI访问尝试: user={{user_id}}, data={{data_id}}".to_string(),
                        },
                    ],
                    priority: 98,
                    ..Default::default()
                },
            ]
        }
    }

    /// PCI DSS支付数据处理
    pub struct PCIDSSPayment;

    impl PCIDSSPayment {
        pub fn create_rules() -> Vec<Rule> {
            vec![
                Rule {
                    rule_id: "PCI-CHD-001".to_string(),
                    name: "持卡人数据外发加密".to_string(),
                    description: "PAN必须通过强加密传输".to_string(),
                    conditions: ConditionNode::All {
                        conditions: vec![
                            ConditionNode::Atomic {
                                condition: AtomicCondition {
                                    field: "$.data.type".to_string(),
                                    operator: Operator::Equals,
                                    value: json!("PAN"),
                                },
                            },
                            ConditionNode::Atomic {
                                condition: AtomicCondition {
                                    field: "$.transmission.encrypted".to_string(),
                                    operator: Operator::Equals,
                                    value: json!(false),
                                },
                            },
                        ],
                    },
                    actions: vec![
                        Action::Modify {
                            transformations: vec![
                                Transformation {
                                    field: "transmission.encryption".to_string(),
                                    operation: TransformOp::Set {
                                        value: json!("TLS1.3"),
                                    },
                                },
                            ],
                        },
                        Action::RequireConfirmation {
                            message: "持卡人数据将以未加密形式传输，是否继续？".to_string(),
                            level: AlertLevel::Critical,
                        },
                    ],
                    priority: 99,
                    ..Default::default()
                },
            ]
        }
    }
}
```

## 4. 威胁情报集成

```rust
/// 威胁情报模块
pub mod threat_intel {
    use super::*;

    /// IOC匹配引擎
    pub struct IOCMatcher {
        /// 域名黑名单（布隆过滤器 + 哈希集合）
        domain_blacklist: BloomFilter<String>,
        /// IP黑名单
        ip_blacklist: CidrSet,
        /// 文件哈希黑名单
        file_hash_blacklist: HashSet<String>,
        /// 更新通道
        update_rx: mpsc::Receiver<IOCUpdate>,
    }

    impl IOCMatcher {
        /// 检查URL是否在黑名单
        pub fn check_url(&self, url: &str) -> Option<IOCMatch> {
            let parsed = Url::parse(url).ok()?;
            let domain = parsed.host_str()?;
            
            // 1. 布隆过滤器快速检查
            if !self.domain_blacklist.might_contain(domain) {
                return None;
            }
            
            // 2. 精确匹配确认
            if self.domain_blacklist.contains(domain) {
                return Some(IOCMatch {
                    ioc_type: IOCType::Domain,
                    value: domain.to_string(),
                    threat_type: ThreatType::Malware,
                    confidence: 0.95,
                    source: "enterprise-feed".to_string(),
                });
            }
            
            None
        }
        
        /// 检查IP是否在黑名单
        pub fn check_ip(&self, ip: IpAddr) -> Option<IOCMatch> {
            if self.ip_blacklist.contains(ip) {
                return Some(IOCMatch {
                    ioc_type: IOCType::Ip,
                    value: ip.to_string(),
                    threat_type: ThreatType::C2Server,
                    confidence: 0.9,
                    source: "enterprise-feed".to_string(),
                });
            }
            None
        }
        
        /// 更新IOC库（异步）
        pub async fn update_loop(&mut self) {
            while let Some(update) = self.update_rx.recv().await {
                match update {
                    IOCUpdate::AddDomain(domain) => {
                        self.domain_blacklist.insert(domain);
                    }
                    IOCUpdate::RemoveDomain(domain) => {
                        self.domain_blacklist.remove(&domain);
                    }
                    IOCUpdate::AddIP(ip) => {
                        self.ip_blacklist.insert(ip);
                    }
                    IOCUpdate::AddFileHash(hash) => {
                        self.file_hash_blacklist.insert(hash);
                    }
                    _ => {}
                }
            }
        }
    }

    /// IOC类型
    #[derive(Debug, Clone)]
    pub enum IOCType {
        Domain,
        Ip,
        FileHash,
        Url,
        Email,
    }

    /// 威胁类型
    #[derive(Debug, Clone)]
    pub enum ThreatType {
        Malware,
        Phishing,
        C2Server,
        Botnet,
        Ransomware,
    }

    /// IOC匹配结果
    #[derive(Debug, Clone)]
    pub struct IOCMatch {
        pub ioc_type: IOCType,
        pub value: String,
        pub threat_type: ThreatType,
        pub confidence: f32,
        pub source: String,
    }

    /// 情报源处理器
    pub struct FeedProcessor {
        sources: Vec<Box<dyn IntelSource>>,
    }

    impl FeedProcessor {
        /// 聚合多个情报源
        pub async fn aggregate(&self) -> Vec<IOC> {
            let mut all_iocs = Vec::new();
            
            for source in &self.sources {
                match source.fetch().await {
                    Ok(iocs) => all_iocs.extend(iocs),
                    Err(e) => {
                        tracing::warn!(source = ?source.name(), error = ?e, "情报源获取失败");
                    }
                }
            }
            
            // 去重和冲突消解
            self.deduplicate(all_iocs)
        }
    }

    /// 情报源trait
    #[async_trait]
    pub trait IntelSource: Send + Sync {
        fn name(&self) -> &str;
        async fn fetch(&self) -> Result<Vec<IOC>, IntelError>;
    }
}
```

## 5. 语义相似度

```rust
/// 语义相似度模块
pub mod semantic_similarity {
    use super::*;

    /// 语义相似度计算器
    pub struct SemanticSimilarity {
        /// 嵌入模型（轻量级，本地运行）
        model: Arc<dyn EmbeddingModel>,
        /// 缓存（避免重复计算）
        cache: DashMap<String, Vec<f32>>,
    }

    impl SemanticSimilarity {
        /// 计算余弦相似度
        /// 
        /// 公式: similarity = (A·B) / (||A|| * ||B||)
        pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
            assert_eq!(a.len(), b.len(), "向量维度必须相同");
            
            let dot_product: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
            let norm_a: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
            let norm_b: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
            
            if norm_a == 0.0 || norm_b == 0.0 {
                0.0
            } else {
                dot_product / (norm_a * norm_b)
            }
        }
        
        /// 计算意图保持度
        /// 
        /// 用于验证修正后动作是否保持原始意图
        pub async fn compute_intent_preservation(
            &self,
            original: &str,
            modified: &str,
        ) -> Result<f32, SimilarityError> {
            // 1. 获取或计算嵌入向量
            let original_embedding = self.get_or_compute_embedding(original).await?;
            let modified_embedding = self.get_or_compute_embedding(modified).await?;
            
            // 2. 计算相似度
            let similarity = Self::cosine_similarity(&original_embedding, &modified_embedding);
            
            Ok(similarity)
        }
        
        /// 判断意图是否保持（阈值>0.85）
        pub fn is_intent_preserved(&self, similarity: f32) -> bool {
            similarity > 0.85
        }
        
        async fn get_or_compute_embedding(&self, text: &str) -> Result<Vec<f32>, SimilarityError> {
            // 检查缓存
            if let Some(embedding) = self.cache.get(text) {
                return Ok(embedding.clone());
            }
            
            // 计算嵌入
            let embedding = self.model.embed(text).await?;
            
            // 存入缓存
            self.cache.insert(text.to_string(), embedding.clone());
            
            Ok(embedding)
        }
    }

    /// 嵌入模型trait
    #[async_trait]
    pub trait EmbeddingModel: Send + Sync {
        /// 生成文本嵌入向量
        async fn embed(&self, text: &str) -> Result<Vec<f32>, ModelError>;
        
        /// 向量维度
        fn dimension(&self) -> usize;
    }

    /// 本地轻量级模型（sentence-transformers/all-MiniLM-L6-v2的Rust移植）
    pub struct LocalEmbeddingModel {
        // 模型权重
        weights: ModelWeights,
        // Tokenizer
        tokenizer: Tokenizer,
    }

    impl EmbeddingModel for LocalEmbeddingModel {
        async fn embed(&self, text: &str) -> Result<Vec<f32>, ModelError> {
            // 1. Tokenize
            let tokens = self.tokenizer.encode(text)?;
            
            // 2. 推理
            let embeddings = self.weights.forward(&tokens)?;
            
            // 3. 池化（mean pooling）
            let pooled = self.mean_pooling(&embeddings);
            
            // 4. 归一化
            let normalized = self.normalize(&pooled);
            
            Ok(normalized)
        }
        
        fn dimension(&self) -> usize {
            384 // all-MiniLM-L6-v2输出维度
        }
    }
}
```

## 6. 异常检测

```rust
/// 异常检测模块
pub mod anomaly_detection {
    use super::*;

    /// 行为异常检测器
    pub struct AnomalyDetector {
        /// 用户行为基线
        user_baselines: DashMap<String, UserBehaviorProfile>,
        /// 检测模型
        model: Box<dyn AnomalyModel>,
        /// 检测窗口
        window_size: Duration,
    }

    impl AnomalyDetector {
        /// 检测异常行为
        pub fn detect(&self, user_id: &str, action: &NTAAction) -> Option<AnomalyAlert> {
            // 1. 获取或创建用户基线
            let baseline = self.user_baselines.entry(user_id.to_string())
                .or_insert_with(|| UserBehaviorProfile::new());
            
            // 2. 提取行为特征
            let features = self.extract_features(action);
            
            // 3. 计算异常分数
            let anomaly_score = self.model.score(&features, baseline);
            
            // 4. 判断是否为异常
            if anomaly_score > 0.8 {
                Some(AnomalyAlert {
                    user_id: user_id.to_string(),
                    action_id: action.action_id,
                    anomaly_score,
                    anomaly_type: self.classify_anomaly(&features, baseline),
                    timestamp: Instant::now(),
                })
            } else {
                // 5. 更新基线
                baseline.update(&features);
                None
            }
        }
    }

    /// 用户行为画像
    pub struct UserBehaviorProfile {
        /// 操作频率（时间序列）
        operation_frequency: TimeSeries<String>,
        /// 访问资源模式
        resource_patterns: ResourceAccessPattern,
        /// 时间模式（工作时间vs非工作时间）
        temporal_patterns: TemporalPattern,
        /// 地理位置模式
        geo_patterns: GeoPattern,
    }

    impl UserBehaviorProfile {
        pub fn new() -> Self {
            Self {
                operation_frequency: TimeSeries::new(Duration::from_hours(24)),
                resource_patterns: ResourceAccessPattern::default(),
                temporal_patterns: TemporalPattern::default(),
                geo_patterns: GeoPattern::default(),
            }
        }
        
        pub fn update(&mut self, features: &BehaviorFeatures) {
            self.operation_frequency.add(features.timestamp, features.operation_type.clone());
            self.resource_patterns.update(&features.resource);
            self.temporal_patterns.update(features.timestamp);
            self.geo_patterns.update(&features.location);
        }
    }

    /// 异常检测模型trait
    pub trait AnomalyModel: Send + Sync {
        /// 计算异常分数（0.0-1.0）
        fn score(&self, features: &BehaviorFeatures, baseline: &UserBehaviorProfile) -> f32;
    }

    /// 基于统计的模型（无监督）
    pub struct StatisticalModel;

    impl AnomalyModel for StatisticalModel {
        fn score(&self, features: &BehaviorFeatures, baseline: &UserBehaviorProfile) -> f32 {
            let mut scores = Vec::new();
            
            // 1. 操作频率异常
            let freq_score = self.check_frequency_anomaly(
                &features.operation_type,
                &baseline.operation_frequency
            );
            scores.push(freq_score);
            
            // 2. 资源访问异常
            let resource_score = self.check_resource_anomaly(
                &features.resource,
                &baseline.resource_patterns
            );
            scores.push(resource_score);
            
            // 3. 时间异常
            let time_score = self.check_temporal_anomaly(
                features.timestamp,
                &baseline.temporal_patterns
            );
            scores.push(time_score);
            
            // 4. 综合分数（取最大）
            scores.into_iter().max_by(|a, b| a.partial_cmp(b).unwrap()).unwrap_or(0.0)
        }
    }

    /// 基于隔离森林的模型
    pub struct IsolationForestModel {
        forest: IsolationForest,
    }

    impl AnomalyModel for IsolationForestModel {
        fn score(&self, features: &BehaviorFeatures, _baseline: &UserBehaviorProfile) -> f32 {
            // 隔离森林算法
            // 异常分数 = 0.5 + 2^(-avg_path_length/c(n))
            let feature_vector = features.to_vector();
            self.forest.anomaly_score(&feature_vector)
        }
    }
}
```

## 7. 审查检查点

- [ ] GDPR/HIPAA/PCI合规模板规则
- [ ] IOC匹配引擎（布隆过滤器优化）
- [ ] 威胁情报源聚合
- [ ] 语义相似度计算（余弦相似度）
- [ ] 意图保持度验证（阈值>0.85）
- [ ] 用户行为基线建模
- [ ] 异常检测模型（统计/隔离森林）
- [ ] 无监督学习更新机制
- [ ] 性能满足<10ms延迟
- [ ] 无 `unwrap()`/`expect()` 生产代码

## 8. 输出位置

```
nta-enterprise/src/
├── advanced_rules/
│   ├── lib.rs              # 模块导出
│   ├── compliance/
│   │   ├── mod.rs
│   │   ├── gdpr.rs         # GDPR规则 (ENT-001)
│   │   ├── hipaa.rs        # HIPAA规则 (ENT-001)
│   │   └── pci_dss.rs      # PCI DSS规则 (ENT-001)
│   └── threat_intel/
│       ├── mod.rs
│       ├── ioc_matcher.rs  # IOC匹配引擎 (ENT-002)
│       └── feed_processor.rs # 情报源处理 (ENT-002)
├── ml_enhanced/
│   ├── lib.rs              # 模块导出
│   ├── semantic_similarity.rs # 语义相似度 (ENT-003)
│   ├── embedding_model.rs  # 嵌入模型
│   ├── anomaly_detection.rs # 异常检测 (ENT-004)
│   ├── behavior_profile.rs # 行为画像
│   └── models/             # 预训练模型权重
└── lib.rs
```

---

*步骤版本: v1.0*
*对应PDF: 执行方案.md 第5.1.2节*
