# v0.4 本机 API 契约

> **阅读位置：** 本文只约定 v0.4 的批量日志接口，这些路径仍然有效。工作台、接入、流量和对照实验的其余接口见 [当前系统.md](当前系统.md)。

所有接口仅监听回环地址，保留 Host/Origin 和 JSON 内容类型检查。API Key 不由任何 GET/导出返回。UTF-8 JSON；错误返回 error；新增批次接口不调用模型。

| 方法与路径 | 输入 / 返回 |
|---|---|
| GET /api/components | components、own_contributions、limitations；固定来源/版本/许可/改动 |
| GET /api/analyses | 最近批次摘要数组 |
| POST /api/analyses | filename、text、format(syslog/jsonl)、window_seconds(1..86400)、threshold(2..1000)；202 返回 id |
| GET /api/analyses/{id} | 完整当前快照，包括进度、覆盖、模板、命中、关联、原文及审计 |
| GET /api/analyses/{id}/export | 完整可验证 JSON；未结束包不冒充有效封存 |
| POST /api/analyses/{id}/cancel | 空对象；202 请求协作取消；终态或非活动任务409 |
| POST /api/analyses/{id}/handoff | evidence_ids 1..200 不重复有效认证记录；返回 custom_data、selected_ids、limitations；只允许完成且校验有效批次 |
| POST /api/verify | 输入 {"bundle": 审计对象}；按 artifact_type 分派验证，不修改输入 |

原工作台 /api/runs、导入预览、模型设置、场景、对照实验接口继续保留；新日志页不会把大批次自动送进模型。转交结果需用户启动工作台任务。

批次创建 HTTP body 上限6MiB（JSON转义余量），解析后的 text 仍限1MiB、10,000行、每行4,096字符；审计上传32MiB；其余旧POST128KiB。磁盘单批次读取上限25MiB，最多一个活动批次，启动加载最近20条。批次阶段快照原子保存；进程中断显示 interrupted，主动取消/失败可封存但不表示检测完成。

批次 `artifact_type=batch_analysis, schema_version=1`。结果主要字段：id、app_version、status、created_at、finished_at、request(不含text)、input_text、progress、overview、templates、detections、correlations、coverage、records、provenance、events、audit、limitations。事件链绑定输入/组件摘要及完整结果摘要；行号、原始行哈希、结构化投影、发现引用和权限标签可重算。整包重新计算替换仍需外部锚点检测。

规则字段缺失结果为unknown；coverage分别统计eligible/decidable/unknown，不以“未命中”掩盖未知。来源标签只能由宿主生成；展示用capabilities JSON不可反序列化为授权对象。源作者/许可证在Sigma每条命中结果保留。
