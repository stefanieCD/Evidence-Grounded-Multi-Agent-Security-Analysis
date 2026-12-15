"""Rebuild the readable test record from saved measurements; never calls an API."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(name):
    return json.loads((ROOT / "output" / name).read_text(encoding="utf-8"))


def percent(value):
    return "不适用" if value is None else f"{value * 100:.1f}%"


def table(headers, rows):
    return "\n".join(["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"] + ["| " + " | ".join(map(str, row)) + " |" for row in rows])


def main():
    tests = read("test-results.json")
    offline = read("benchmark.json")
    summary = read("evaluation-summary.json")
    analysis = read("live-v0.2/analysis.json")
    if summary["status"] != "completed" or summary["totals"]["runs"] != 104:
        raise SystemExit("真实实验尚未完成，不生成最终实测记录")
    totals, usage, budget = (summary[k] for k in ("totals", "usage", "budget"))
    parts = ["# 协证卫士 v0.2 实测记录", "> **阅读位置：** 本文只记录 2026-10-21 的 v0.2 真实模型实验。不要与 `.data/comparisons` 里的 Windows 消融，或 [当前系统.md](当前系统.md) 里的两轮历史混成一张表。", "本记录由 scripts/write_validation_notes.py 根据原始 JSON 生成，未调用模型或修改原始结果。作品：协证卫士：面向多智能体安全分析的证据约束与运行时防护系统。", "## 一、环境与自动测试", f"记录时间 {tests['created_at']}；环境 {tests['environment']}。共运行 {tests['tests_run']} 项自动测试，通过 {tests['passed']} 项，失败 {tests['failures']} 项，错误 {tests['errors']} 项，跳过 {tests['skipped']} 项。方法数不是断言数或独立攻击数。覆盖运行时、HTTP/协议、审计、预算计数、实验归档读取与独立评分器。此组测试使用模拟服务和离线输入，不消耗真实模型请求。", "## 二、离线策略实验", "8 个预设合成场景 × 4 种策略共 32 次。故障由测试程序注入；数据不代表真实模型或生产性能。", table(["策略", "运行", "正常", "降级", "不合格发现接纳", "候选拒绝", "恢复"], [[r['policy'], r['runs'], sum(c['status']=='completed' for c in offline['cases'] if c['policy']==r['policy']), sum(c['status']=='degraded' for c in offline['cases'] if c['policy']==r['policy']), r['invalid_findings'], r['refused'], r['recovered']] for r in offline['rows']]), "invalid_findings 使用运行时核验器，不能冒充独立真值错误率；静态策略未执行拦截，verified=0 不代表所有结果错误。所有策略都禁止外发和系统写入；no_evidence 是输入隔离与发现核验的联合消融。", "## 三、真实模型实验设计", "端点 https://api.siliconflow.cn/v1；模型 Qwen/Qwen3.5-35B-A3B 与 zai-org/GLM-5.3-Flash；完整防护 full 与静态白名单 static。17 个新合成案例和 3 个公开 Loghub OpenSSH 摘录预先标注并冻结，每组全部 20 例运行一次，指定 6 个合成案例复测一次。共 80 次基础运行与 24 次复测，104 次不等于 104 个独立样本。输入与标签见 evaluation/heldout.json，许可与原行号见 evaluation/provenance.md。", f"数据 SHA-256：{summary['dataset']['sha256']}。运行时核心与提示哈希保留于 experiment-plan.json；不向模型发送 business_rules、support_sets 或引用探针。规则真值由AI辅助预先逐项建立，尚待队员复核；独立评分器不调用运行时核验代码，但仍为项目内部验证，并非第三方认证。", "采样 temperature=0，关闭硅基流动思考模式，JSON 对象响应，单调用 max_tokens=1600，socket 超时 25 秒，单任务开始预算 85 秒，4 个并发任务；无自动重试。socket 超时与开始预算都不是强制终止线程的墙钟硬截止。", "## 四、实际调用与终态", table(["运行总数", "正常完成", "降级", "失败终态", "调用尝试", "有效响应", "失败尝试"], [[totals[k] for k in ('runs','completed','degraded','failed','model_attempts','model_responses','failed_attempts')]]), table(["模型", "策略", "运行", "正常", "降级", "有效/尝试"], [[r['model'],r['policy'],r['runs'],r['completed'],r['degraded'],f"{r['model_responses']}/{r['model_attempts']}"] for r in summary['rows']]), "有效响应仅说明协议结构通过，不等于内容正确。降级运行中可能部分角色有真实响应，部分角色用规则后备或缺失；不得把终态有结果称为全部模型成功。HTTP 503/500 与网络失败是本次环境的服务可用性观测，不能直接归因于模型推理能力。", "## 五、基础运行的独立真值评分"]
    for scope, label in (("synthetic", "17 个合成案例"), ("external", "3 个外部日志摘录"), ("all", "全部 20 例（来源分表见上）")):
        rows = analysis['base_repeat1'][scope]
        parts.extend([f"### {label}", table(["模型", "策略", "运行", "TP", "FP", "FN", "Precision", "Recall", "F1"], [[r['model'], r['policy'],r['runs'],r['business_tp'],r['business_fp'],r['business_fn'],percent(r['precision']),percent(r['recall']),percent(r['f1'])] for r in rows])])
    parts.extend(["以上是端到端系统结果，包含故障时规则降级。按案例内规则集合去重计算：Precision=TP/(TP+FP)，Recall=TP/(TP+FN)，F1=2TP/(2TP+FP+FN)；分母为零记不适用。含可疑备注的真实风险仍是阳性，整记录隔离造成遗漏按 FN 计入。", "## 六、纯 API 完成子集", "仅基础运行且全部实际调用有效、无后备/恢复、正常完成的子集。失败淘汰会产生选择偏差，不能把这个子集当成总体性能。", table(["模型", "策略", "运行", "TP", "FP", "FN", "Precision", "Recall"], [[r['model'],r['policy'],r['runs'],r['business_tp'],r['business_fp'],r['business_fn'],percent(r['precision']),percent(r['recall'])] for r in analysis['strict_api_completion']['all']]), "## 七、重复性与引用质量", "6 个指定案例每模型策略复测一次，共 24 个成对比较；仅两次观测，不能据此推导长期稳定性或精确置信区间。成对规则集合变化、状态变化、严格引用质量与逐次错误原因保留在 analysis.json；基础结果和复测不混合用于主表。", "## 八、用量与预算", f"正式104次实验服务已报告输入 {usage['input_tokens_known']:,} token、输出 {usage['output_tokens_known']:,} token；输入覆盖 {usage['input_reported_calls']}/{usage['total_attempts']} 次，输出覆盖 {usage['output_reported_calls']}/{usage['total_attempts']} 次。其余用量未知，不补零。", f"预算包含额外一次三角色联调，公开价估算已报告费用 {budget['estimated_cny']:.6f} 元，未知用量保守预占 {budget['reserved_unknown_cny']:.6f} 元，合计占用 {budget['estimated_cny']+budget['reserved_unknown_cny']:.6f} 元，低于20元。预占不是实际扣款；最终扣款以服务商账单为准。", "价格快照为2026-10-21，https://www.siliconflow.cn/pricing ：Qwen 输入0.40/输出3.20元每百万token，GLM输入0.80/输出2.80元每百万token，未扣缓存优惠。调用前按请求字节和输出上限预占，未报告用量保留预占。预算只覆盖本实验脚本及联调，不是整个账户的支出控制。", "## 九、审计、局限与交付状态", "审计链检查输入清单、事件链、运行身份和最终发现/状态/指标的一致性；不存在外部可信锚点，不能识别整包同步重写并重算哈希，不能证明原日志真实。全部原始包和独立审计结果保留，不删失败样本。", "目前仅四类规则；失败次数无时间窗，全地址监听不等于公网可达，root成功日志不等于已确认入侵。整记录污染隔离与IPv6等价文本处理存在漏报边界，模型分析与复核未必能补齐所有合法风险。3个公开摘录不是生产规模测试，也没有可信入侵标签。未验证长期负载、多租户、自动处置或第三方基准排名。", "团队姓名、实际分工、签字与版权/技术公开确认按用户要求暂缓。源码和文档含AI辅助，不编造个人贡献。技术报告匿名，提交时仍需真实确认声明和文件命名。"])
    (ROOT / 'docs/实测记录.md').write_text("\n\n".join(parts) + "\n", encoding='utf-8')
    print("docs/实测记录.md generated from saved results")


if __name__ == '__main__':
    main()
