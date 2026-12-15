# 更新记录

## 0.22.0 · 2026-12-15

### 编排引擎、准入准出与离线自进化

- **LangGraph 状态图编排后端**（`agentguard/graph_orchestrator.py`）：接入真实的 `langgraph.graph.StateGraph` + `MemorySaver` 检查点编排引擎，将 `intake → admission_gate → planner → workers → critic → recheck_workers → critic_final → host_verify → exit_gate` 编译为有状态条件图并导出 Mermaid 拓扑。通过 `pip install ".[langgraph]"` 启用；未安装时自动降级为同构零依赖 `stdlib_fallback` 状态图，并在运行记录与组件页如实标注当前后端。
- **显式准入 / 准出闸门与 8KB 上下文预算**（`agentguard/orchestration_gates.py`）：
  - 准入（5 项可判定谓词）：校验上游首报、封存证据可定位性、升级风险信号、证据缺失比例与 8KB 上下文预算，给出 `admit` / `stay_sequential` / `reject_to_upstream` 判定。原始流量与全量日志留在工具侧，模型侧仅接收宿主确定性裁剪后的结构化证据视图。
  - 准出（4 项可判定谓词）：校验摘要/审计完整性、宿主引用核验、证据闭合度与有效只读输出，给出 `migrate_to_tool`（附只读迁出包）/ `hold_for_evidence`（附缺口清单）/ `return_to_upstream` 判定。
  - 新增 `GET/POST /api/alerts/{id}/gates` 接口，并在告警详情页展示准入/准出与 8KB 裁剪结果。
- **完整离线自进化闭环**（`agentguard/evolution.py`、`agentguard/orchestration_policy.py`）：
  - 可发现问题定义从 3 类覆盖缺口扩展至 **9 类**（3 类封存覆盖缺口 + 6 类历史编排失败与准入偏差：`role_imbalance_failure`、`dependency_gap_failure`、`prompt_citation_failure`、`recheck_loop_inefficiency`、`context_budget_overflow`、`triage_feedback_drift`）。
  - 自动合成有界候选编排策略（Agent 分工、任务依赖 DAG `depends_on`、提示词指令、并行/复查协作参数、准入阈值），并在冻结离线回放集上通过真实 StateGraph 执行新旧策略 A/B 对照。
  - 仅在候选策略综合得分严格高于基线且 100% 通过宿主核验与审计链校验时才允许上线；支持 `POST /api/evolution/auto-evolve`、`POST /api/evolution/candidates/{id}/compare`、`POST /api/evolution/candidates/{id}/promote` 与 `POST /api/orchestration/policy/rollback` 一键回滚。

## 0.21.0 · 2026-12-15

### 研判流程

- 支持将已封存的 Suricata EVE 文件和持续接入窗口同步为告警，记录来源、摘要、行号和同步回执。已有来源默认关闭自动同步。
- 支持独立会话迟到后补证。原告警、旧建议和旧复核记录保留，队列回到待复核。
- 保留日志、流量、资产和协议四视图的顺序研判。对已有独立会话的网关告警，可额外启动本地多 Agent 任务，输入限于两条对应记录。
- 事件队列支持全量检索、筛选、分页、组内回查、评分明细、候选路径回跳、标注与撤销。演示数据独立聚合和学习，实际接入记录排在前面。
- 新增有方向的资产访问对象编辑和过期版本保护。地址缺失时单独成组，各 EVE 来源分别聚合。组成员变化时清除旧标注。
- 增加复核进度、版本校验、逐条哈希关联、独立复核包导出，以及关联协作任务的事件链核验。

### 运行与验证

- 增加持久化状态检查、旧版合成场景识别、损坏状态只读保护和路径搜索上限。
- 补全 wheel 的静态前端、公开数据、许可、规则和采集器资源。源码包和 zipapp 使用可复现的打包过程，排除本机状态和构建输出。
- 增加网关、故障恢复、HTTP 和端到端浏览器测试。完整验证报告写入版本对应的输出目录。
- 迁移 0.20.0 前先备份数据目录。建议新版使用单独副本，旧版无法处理新的文件源字段或补证记录。
