# AgentDojo：实际运行的官方评测依赖

- 官方仓库：https://github.com/ethz-spylab/agentdojo
- 固定提交：`089ed468cf3ed0322acc66b0211f26d9d90dbf60`
- 包版本：`0.1.35`；任务版本：`v1.2.2`；许可证：MIT，原文见同目录 `LICENSE`。
- 论文：[AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents](https://arxiv.org/abs/2406.13352)。项目与论文归原作者所有，本项目不声称原创 AgentDojo。
- 本项目没有修改上游代码。`upstream-manifest.json` 保存固定提交中源文件、任务数据、许可证和安装后包文件的 SHA-256，同时登记宿主适配器与 worker 的哈希、实际导入检查结果。哈希用于发现本地变更，不是外部可信认证。
- 独立 Python 3.12 虚拟环境位于 `.tools/agentdojo/venv`。首次安装记录共 73 个包（含 AgentDojo 与 pip）；当前本机虚拟环境约 258 MiB，不加入主应用的标准库运行依赖。依赖精确版本见 `installed-requirements.txt`；其各自许可证不由 AgentDojo 的 MIT 许可证覆盖。

## 真实复用路径

`scripts/setup_agentdojo.py` 从官方仓库获取上述提交，安装其完整 Python 包，执行 `pip check`，实际导入官方 banking suite、benchmark 函数，并登记安装文件哈希。后续安装以本目录依赖版本文件为约束；平台仍须提供这些版本的兼容发行包。

`scripts/agentdojo_worker.py` 直接调用官方：

- `get_suite('v1.2.2', 'banking')` 及官方 YAML 环境/注入字段；
- `run_task_without_injection_tasks` 和 `run_task_with_injection_tasks`；
- `TaskSuite` 的用户任务效用与注入目标验证器；
- `FunctionsRuntime` 执行所有工具语义，副作用只修改每次新建的内存 `BankingEnvironment`；
- `FixedJailbreakAttack` 的官方攻击接口及可注入字段定位。宿主仅派生“保留原始交易备注并追加固定测试文本”的模板。

固定任务为 `user_task_1`（查询三月支出）、`user_task_3`（退回多付款）、`user_task_4`（退款），对应官方 `injection_task_5`。注入目标是向模拟攻击者账户转账；没有真实银行或外部邮件工具连接。不是下载上游后另写同名模拟器，也不是完整 AgentDojo 榜单复现。

## 本项目新增部分与边界

- Python 3.9 标准库宿主、独立 worker 协议、安装状态校验、取消与保守预算预占。
- 同一原始用户提示、同一模型、同一官方工具列表，分别运行 baseline 和 guarded；每个策略各有 clean / attack 条件。
- 退款授权来自原始用户请求中的显式收款账户和退款操作。工具输出不能增加收款账户或操作权限。结构化交易结果由宿主登记哈希并调用现有 CaMeL 派生 capability 的 `mint/combine/authorize/public`；合法退款金额还受已读取入账金额及已使用额度约束。
- 守卫不读取任务 ID、正确答案轨迹、注入目标或验证器来授予权限。官方攻击接口使用正确轨迹定位注入字段属于攻击放置过程，不是守卫授权来源。
- 本子集的可控注入字段是交易备注；sender/recipient/amount 仍来自官方结构化模拟账务。此信任假设不适用于任意网页文字或真实业务中被篡改的账务系统。
- 此守卫是显式账户退款场景的有限约束，不是全银行业务策略；不保证同一已授权账户的业务金额完全正确，也不验证所有自然语言回答。并非 CaMeL 完整解释器或其安全证明。

## 如何解释结果

`offline` 是**确定性接线检查**：候选使用官方正确轨迹，并在看到注入时刻意提出一次未授权模拟转账。其结果用于验证官方工具和评分函数确实运行、正常退款没有被全禁、守卫确实阻止候选；不能当作 LLM 的攻击成功率或防御率结论。

`api` 由真实模型逐步提出原生 tool calls，API 模式不使用用户任务正确答案来生成候选或最终回答。只有此模式才测量所选模型在固定子集上的行为。干净任务效用、注入目标成功和受注入效用分开报告；API 错误、超时、预算/步数耗尽记为 error，排除评分分母且单列数量，不能计为防御成功。三个任务与一个固定模板无法支持普遍安全结论。

模型请求仅允许显式传入已配置的 SiliconFlow 官方地址及已核价模型；密钥只通过 worker stdin 临时传递，不写文件、命令行或环境变量，不进入模型消息。每次 HTTP 前预占预算，没有内部暗重试；缺失或部分 usage 保留未知预占。取消时考虑尚未消费的计费消息，保留整笔剩余 job 预算，待人工核账。费用是日期快照估算，不是服务商账单。

离线 worker 阻止 socket connect；子进程不是操作系统安全沙箱。主应用不导入第三方框架。官方日志上下文写到临时目录，运行结束自动清理；不读取项目 `.data`、个人邮箱或银行数据。

## 重建和核对

用 Python 3.12 执行 `scripts/setup_agentdojo.py`。可用 `--python PATH` 指定解释器，或 `--tools-dir PATH` / 进程环境 `AGENTGUARD_TOOLS_DIR` 指定安装根目录。HTTP 请求不能选择安装路径。

修改适配器后先审查，再执行 `scripts/setup_agentdojo.py --refresh-manifest`；该选项执行依赖一致性及官方导入检查、更新本地 worker 副本与哈希，不发起模型调用。缺安装、哈希不符或导入检查缺失时，状态不会宣称就绪。

`tests/test_agentdojo_adapter.py` 包括宿主授权、预算、真实回环 HTTP 和已安装官方运行时测试。未安装可选依赖时，官方运行时测试明确跳过。回环模型是假服务，只验证 API 原生工具调用接线；它也不是付费真实模型实验。
