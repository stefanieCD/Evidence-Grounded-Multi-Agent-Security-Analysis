# Windows 公开受控实验日志验证

来源：[Splunk attack_data](https://github.com/splunk/attack_data/tree/eb43d0b905df274a7c105573ce7b2ea9e2b6f413)，固定提交 `eb43d0b905df274a7c105573ce7b2ea9e2b6f413`，Apache-2.0（本目录保留完整许可）。上游场景元数据明确为 **Attack Range 受控实验采集**；它们不是本项目合成日志，也不能称为真实企业生产事故数据。本轮只下载、读取日志，没有执行攻击脚本。

| 输入文件 | 原始事件数 | 字节数 | 来源场景与预期 |
|---|---:|---:|---|
| `raw/security-account-manipulation.xml` | 430 | 508,813 | T1098 账号操作；原文含 4720×21、4728×4，其他事件逐类单列 |
| `raw/security-log-cleared.xml` | 1 | 878 | T1070.001 清空日志；1102×1，含不同命名空间的 UserData |
| `raw/sysmon-account-create-4201-4700.xml` | 500 | 935,056 | T1136.001 创建账号场景的连续目的性摘录；Sysmon 1×34、10×452、11×13、22×1 |

三份原生 XML 输入均小于 1 MiB。其中事件内部可能跨物理行，不能按“一行一事件”拆分。

Sysmon 完整源为 11,560,462 字节、6,386 事件，SHA-256 `334fff113e8d15026a7a1a0d3343643ce7e8a73552b1f33ee476eaa7826cbe42`。摘录严格取原文件第 4201—4700 个 Event，对应原始字节 `[7640251,8575307)`，没有重写字段或重新序列化；摘录 SHA-256 为 `cf051c593a7a396ab8ec4d68f2225ef44890a09c2bc87a35b5387de6d5fb9e59`。这是为覆盖账号创建/清理动作选择的连续窗口，**不是随机样本或完整场景**；此窗口没有 EventID 3。完整源保留在 `full_sources/`，分发包可以只包含摘录、完整源哈希及下载地址。

`source-manifest.json` 记录每份源文件、许可证、上游场景 YAML、LFS 对象校验和摘录边界。`expectations.json` 在调用待测 pipeline 前冻结，使用独立标准库 XML 读取建立事件计数、字段探针和一个 ProcessGuid 的七处原始关联；不调用运行时规则生成标签。预存的三项 Security 规则计数只针对其固定 EventID 条件，Sysmon 不设置“全部恶意”的标签。

这些结果只能支持格式接入、原始证据追溯、选定规则和实体关联检查，不能转述为真实攻击检测准确率、人工标注准确率或第三方独立认证。预期与来源的冻结哈希见 `freeze.json`；不得为适配运行输出改写原始数据或预期。
