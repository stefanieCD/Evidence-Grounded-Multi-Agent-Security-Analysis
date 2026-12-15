# v0.5 起实际复用、修改及归属

本清单以随包源文件和固定提交为准。v0.2/v0.3 仅有标准库和少量公开数据；v0.4 开始实际复制并运行下列第三方代码/规则，因此不能继续表述为“全部自主编写、未复用开源代码”。

| 来源 | 固定版本 / 提交 | 实际使用 | 本项目修改与新增 | 许可证 / 边界 |
|---|---|---|---|---|
| [Drain3](https://github.com/logpai/Drain3) | v0.9.11，`78d3cae4bcac329c4e4f275d416562e10c5c446e` | `drain.py` 核心算法及 profiler；运行入口 `log_mining.mine_logs` | 相对导入；新增有限批量、IP/数字掩码、原行成员映射、取消与超额记录 | 核心 MIT；profiler Apache-2.0；未复制 TemplateMiner/持久化，不修改算法主体 |
| [cachetools](https://github.com/tkem/cachetools) | 4.2.1，`16c77042c5734fa465788a386be84fc63cb68e71` | Drain 所需 Cache/LRUCache 两个类 | 类主体原样，包内导入 | MIT，仅有限子集 |
| [CaMeL 论文代码](https://github.com/google-research/camel-prompt-injection) | `f083b6b396399d3b3c7f2ddaf613a5945eaf32d8` | 五个 capability 原语文件，来源并集与读取者交集 | Python 3.9 类型/导入兼容；去掉未使用信任辅助函数；本项目新增宿主授权对象、证据注册、角色读取门控及审计绑定 | Apache-2.0；研究代码，不是完整解释器，不继承论文完整安全保证 |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | `05d1031f537e830b76da53bae2400c5814c89165` | 17 条官方规则定义（原 11 + Windows 扩展 6），原 YAML 不改 | 编译 JSON、附中文标题；本项目编写固定语法执行器、字段未知处理、来源范围检查与作者展示 | DRL-1.1；逐命中保留作者、许可、源链接；不是完整 Sigma/pySigma 后端 |
| [Loghub OpenSSH](https://github.com/logpai/loghub/tree/dd61d0952749ee7963bde24220d1be5ede023033/OpenSSH) | `dd61d0952749ee7963bde24220d1be5ede023033` | 官方 OpenSSH_2k.log，v0.4 用于解析/规模验证；旧版使用其中 10 行摘录 | 原文不改；本项目另加输入映射和验证记录 | 按上游学术研究条件，不能误标 MIT；许可见 evaluation/v04/LICENSE-Loghub.txt |

新增 Windows 规则独立固定在 `third_party/sigma_windows/PROVENANCE.json`，同一上游提交，保留六份完整 YAML 与 DRL 许可；未改旧版来源固定值。执行器新增列表映射、contains|all、括号条件与 category 范围，中文标题属于展示修改。`tests/test_sigma_windows_sources.py` 独立固定文件/语义摘要与作者信息。

公开 Windows 验证数据来自 [Splunk attack_data](https://github.com/splunk/attack_data/tree/eb43d0b905df274a7c105573ce7b2ea9e2b6f413)，Apache-2.0。使用 431 条 Security 和 500 条明确选择的连续 Sysmon 实验捕获事件；完整来源、截取范围、字节摘要、许可见 `evaluation/v05/source-manifest.json`。不是生产遥测、不是随机抽样的全攻击评测；未执行上游攻击脚本。采集器、XML/JSON 适配、幂等接入、窗口关联、GUID 实体关联及页面为本项目新增实现。

## 可核对的来源材料

- `third_party/drain3/drain3.json`：上游/本地文件哈希、改动范围、许可证全文。
- `third_party/camel/PROVENANCE.json`、`adaptations.patch`、`NOTICE`：五文件前后哈希和明确改动。
- `third_party/sigma/PROVENANCE.json`、`original/`、`LICENSE.Detection.Rules.md`：固定规则和作者、原始 YAML、DRL 全文。`build_sigma_subset.py` 可从固定 YAML 重建 JSON，只有构建时需要 PyYAML。
- `agentguard/data/components.json`：供系统页面展示的组件登记；生成后的文件哈希也由验证脚本检查。
- `evaluation/v04/source-manifest.json`、`provenance.md`：公开数据来源、固定字节哈希和适用范围。

运行 `python3 scripts/verify_sources.py` 可核对原三项组件固定源文件；Windows 扩展通过 `python3 -m unittest discover -s tests -p test_sigma_windows_sources.py` 独立核对。标准库检查无需网络；可选的 YAML 重建检查需 PyYAML。可执行 `.pyz` 与源码 ZIP 都包含第三方许可和 NOTICE；不依赖在线版权说明。

## 本项目新增的设计与实现

以下是项目整合层和新增功能，不等于已被独立证明的学术首创：

1. 宿主证据注册、字段投影、角色白名单、候选结论事实核验与固定规则覆盖检查。
2. 将 CaMeL 原语用于登记证据的派生来源与读者约束，并把标签纳入工具事件/结果审计。
3. 有界日志适配、跨行原文追溯、3 条明确主机/来源/账号/时间窗语义的关联规则。
4. 模板、规则候选和模型复核之间的人工确认交接；不能由日志文本自行扩权或启动外发动作。
5. 取消/失败/重启状态、批次封存、旧版审计兼容、中文可视化、独立编写的合成边界验证与交付脚本。

计划参赛时更合适的创新重点是“多智能体研判中证据来源约束与可复核执行闭环”。Drain、Sigma 规则内容、CaMeL 算法和公开数据不应申报为队员原创；是否形成比赛认可的创新仍需团队实验与审查支撑。

## 已考察但未集成

- LangGraph（MIT）：v0.22.0 已通过可选依赖 `pip install ".[langgraph]"` 接入真实 `langgraph.graph.StateGraph` + `MemorySaver` 编排后端（见 `agentguard/graph_orchestrator.py`）；未安装时自动使用同构零依赖 `stdlib_fallback` 状态图，并在运行记录中如实区分后端。
- 完整 CaMeL 解释器、完整 pySigma 后端、Wazuh/Suricata 采集：未集成，不宣称相关完整平台能力。

Python 标准库遵循 PSF 及所含第三方声明；浏览器原生 API 不引入 CDN 库。开发验证使用 Playwright、PyYAML 等工具，未打包其运行库。硅基流动仅提供外部模型 API，模型权重与服务代码未复制。

## v0.6 实际新增集成

- Hayabusa：官方仓库 https://github.com/Yamato-Security/hayabusa ，版本 4.2.0，提交 `daa14e355b2858bc6b5c40ac592ee246c7a3f79f`；规则提交 `e9a98d49313eed67fe1a2c21c0b108e04fdebe66`。独立调用未经修改的官方 CLI。引擎 AGPL-3.0、规则 DRL-1.1，许可证与固定源码/资产摘要见 `third_party/hayabusa/`。官方二进制及规则不嵌入主交付包，由安装脚本校验后获取；对应源码链接随组件登记保留。
- AgentDojo：官方仓库 https://github.com/ethz-spylab/agentdojo ，包 0.1.35、任务版本 v1.2.2、提交 `089ed468cf3ed0322acc66b0211f26d9d90dbf60`，MIT。实际运行官方 `TaskSuite`、`FunctionsRuntime`、benchmark 和 utility/security 验证器；上游未修改。依赖版本、许可、文件摘要和详细适配说明见 `third_party/agentdojo/`。
- 本项目新增：Windows 原文到 Hayabusa 的投影、保留原事件编号的双引擎证据对照、任务取消和审计；AgentDojo 的 SiliconFlow 原生工具调用适配、来自可信用户请求的授权与现有证据权限检查、配对测试、错误/未知分母处理及预算持久化。上述整合层不改变上游算法的作者归属，也不声称完整基准复现或通用安全保证。

v0.8 新增的 `windows_case.py`、`windows_multi_agent.py`、`windows_runtime.py` 和协作界面由本项目实现：将完整批次检测、固定 Sigma 规则、同主机 GUID 关系及精确映射的 Hayabusa 告警接入有界协作；保留全批/精选覆盖、原始事件、裁减字段、角色权限、准备进度与复核记录。Hayabusa 引擎及上游规则仍未修改；复用的是固定官方 CLI 和规则，不能将其告警能力归为本项目原创，也不能把关系或模型意见视为已确认入侵。新流程的公开验证继续使用上面固定的 Splunk 实验捕获数据，不代表生产主机部署或攻击检测准确率评测。

本版本包含 AI 辅助设计、编码和测试。团队实际贡献、代码审查和修改应由队员据实记录；此文件不代填“独立开发完成”声明，不为新代码指定对外开源许可证，也不转移第三方权利。旧版报告和冻结实验保持原样，新版能力与成绩须分别表述。

## 公开 Windows 数据持续接入新增来源

| 官方来源 | 固定提交 | 实际复用 | 本项目新增与修改 |
|---|---|---|---|
| [Splunk Attack Data](https://github.com/splunk/attack_data/tree/eb43d0b905df274a7c105573ce7b2ea9e2b6f413) | `eb43d0b905df274a7c105573ce7b2ea9e2b6f413` | 原始 Sysmon 本地账户创建日志 6,386 条与 Security 账户管理日志 430 条；各选 80 条用于持续投递 | 原始完整 XML 字节原样压缩随包；新增有界选取、记录字节定位、规范化映射与跨批投递计划。未改写事件时间、主机、GUID 或攻击命令字段 |
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87) | `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87` | netsh 防火墙规则增删 2,366 条原始记录，选 96 条 Sysmon；BITS 文件传输 424 条原始记录，选 80 条 Sysmon | 原始完整 ZIP 及其 JSONL 日志原样随包；新增 OTRF 扁平字段适配、依据显式 UtcTime 的 UTC 映射、原字节与规范化摘要绑定，以及含迟到记录的投递计划 |

Splunk 使用 Apache-2.0。OTRF 上述固定提交的 `LICENSE` 为 MIT，版权人为 Open Threat Research Forge；同提交 `README.md` 的 License 标题仍写 GPL-3.0。随包同时保存两份原文并显式披露这项上游表述差异，不将其简化为“无许可冲突”。本次仅复用公开日志和描述元数据，没有复制或执行上游攻击工具、重放脚本或攻击命令。

来源文件、上游固定链接、完整文件摘要、原始记录编号与字节范围、选取规则、规范化规则及投递顺序集中在 `agentguard/public_datasets/manifest.json`。`public_data.py` 在投递前核验固定清单摘要、许可/元数据、压缩包、完整原文件及所选规范化记录摘要，再由原文件重新计算每条证据的来源位置。`scripts/fetch_public_windows_data.py` 默认离线核验，显式 `--download 目录` 才只读获取固定版本原始日志，并验证预期摘要；不会执行日志内的内容。

这些是官方受控实验的实际捕获数据，流式投递由本系统执行；不是当前 Windows 主机实时遥测。选取片段有明确目的：验证自动关联、补证、复核、重复投递、乱序和恢复。场景标签来自上游描述，不等于本系统已确认某条记录恶意，也不构成随机抽样、独立检测准确率或论文基准复现。两个来源的数据不人工拼成同一主机或同一次攻击。

## 流量解析新增来源

实际嵌入未经修改的 [dpkt 1.9.8](https://github.com/kbandla/dpkt/tree/v1.9.8) Python 包，来自官方 PyPI wheel，BSD-3-Clause。原始包文件、逐文件摘要、发行包 SHA-256、许可原文保存在 `agentguard/_vendor/dpkt/` 与 `third_party/dpkt/`。本项目整合层 `traffic_engine.py` 调用上游解码器，新增有界文件容器校验、双向连接聚合、累计流计数去重、元数据白名单、证据索引、候选指标与宿主日志关联入口；没有修改上游协议算法。由于包内初始化仅匹配顶层包名，整合层显式调用上游模块初始化函数以支持私有命名空间。

官方版本仓库的三个 `examples/data/` PCAP 原文件原样保留于 `agentguard/public_traffic/`，固定文件 SHA-256、来源 URL、版本、许可摘要见随包 `manifest.json`；完整清单另由解析器中的固定摘要核验。这些是历史协议示例捕获，不带本项目验证过的恶意/正常分类真值；没有抓取本机私有网络流量或执行捕获内内容。Zeek JSONL 与 Suricata EVE 接口只导入已有传感器元数据，不代表本项目内运行了这两个传感器引擎。解析范围不含 TLS 解密、TCP 流重组、IP 分片重组。


公开配对日志采用 [Splunk BOTS v1](https://github.com/splunk/botsv1) 的 CC0 数据。仅保存选定 Sysmon XML 与独立 Stream TCP 原始导出行，原始时间、地址和端口保持不变；完整来源、原档摘要、摘录字节位置及许可保存在 `agentguard/public_paired/manifest.json`。Stream 字段适配、持久成对投递、去重及多 Agent 联合复核由本项目新增；未复制或运行上游攻击代码。
