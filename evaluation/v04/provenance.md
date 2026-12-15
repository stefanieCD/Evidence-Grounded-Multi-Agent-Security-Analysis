# v0.4 公开数据与合成边界验证

本目录用于两项分开的验证：**公开数据解析规模验证**，以及**独立编写的合成边界测试**。
“独立编写”指预期结果由本项目 AI 协作角色根据事先确定的规则语义逐案建立，
没有调用待测关联规则函数，也没有根据运行输出生成标签。真人标注、参赛团队逐条
复核和第三方评估均未完成；不能将结果称为人类标注准确率、第三方独立验证或
真实入侵检测准确率。

## 公开数据

- 原始仓库：[Loghub](https://github.com/logpai/loghub)。
- 固定提交：`dd61d0952749ee7963bde24220d1be5ede023033`。
- 文件：[OpenSSH/OpenSSH_2k.log](https://github.com/logpai/loghub/blob/dd61d0952749ee7963bde24220d1be5ede023033/OpenSSH/OpenSSH_2k.log)。
- 本地保留文件：`OpenSSH_2k.log`，**225,216 字节、2,000 行、2,000 非空行**。
- SHA-256：`1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f`。
- 原始字节完整保留。源文中的转义序列不在数据文件内改写，解析器如进行处理须自行说明。
- 来源说明保存为 `OpenSSH-README-upstream.md`；上游称其来自实验室 OpenSSH
  服务器、采集跨度超过 28 天。因此可称公开实验室系统日志，不能称本项目企业生产日志。

专用数据许可完整保留为 `LICENSE-Loghub.txt`，**允许研究或学术用途，要求注明
仓库地址、适当引用论文并随数据保留许可**。这不是 MIT、CC0 或任意商业用途授权。
来源 URL、逐文件字节数与 SHA-256 保存在 `source-manifest.json`。

引用：Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu.
*Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics*.
IEEE International Symposium on Software Reliability Engineering (ISSRE), 2023.

本轮不借用或自行宣称 Loghub 官方安全/入侵标签。只检查完整输入是否被保留为记录、
模板是否覆盖输入，以及审计包和输出范围是否完整。2,000 条源行的开头均为 classic
syslog 的月日时分秒，没有年份与时区。按本次明确的绝对时间规则，不能补造年份或
时区后计算五分钟关联，因此预期时间窗关联数为零。**这不表示这些日志没有风险。**

## 冻结合成集

`synthetic-boundaries.json` 包含 19 个新边界用例，使用文档保留地址段与明确构造的
账号、主机和时间。数据并非真实观测日志，不能以“外部真实数据”描述。每个 case
分开存放 `request` 和 `truth`，运行时只接收 `request`，不能得到预期规则、解释或
标签。数据 SHA-256 与冻结时间保存在 `synthetic-freeze.json`。

共同规则语义在运行前明确如下：

1. `ag_failed_burst` 按 `host + canonicalIP` 分组，闭区间 `[t-300,t]` 至少五条失败。
2. `ag_password_spray` 使用同一分组与窗口，但阈值是至少五个不同账号的失败。
3. `ag_success_after_failures` 按 `host + canonicalIP + user` 分组，成功之前的闭区间
   `[t-300,t]` 至少五条失败。相同 timestamp 时，只有原始行号更小的失败才算前置。
4. 先按绝对时间、再按原始行号排序，每组每种规则只报告第一个满足的窗口。
5. 仅带明确时区的 ISO 时间参与绝对时间窗口。classic syslog 不补造 year，缺时区
   ISO 不使用本机时区猜测。IPv6 按地址值归一；不同主机、源 IP、账号按规则分组。

| 用例 | 边界 | 预期关联规则 |
|---|---|---|
| B01 | 五次失败首尾恰好 300 秒 | failed_burst |
| B02 | 五次失败首尾 301 秒 | 无 |
| B03 | 同 IP 失败跨两台主机 3+2 | 无 |
| B04 | 同 IP 五个不同账号失败 | failed_burst、password_spray |
| B05 | 成功在首失败之后恰好 300 秒 | failed_burst、success_after_failures |
| B06 | 成功先于全部五次失败 | failed_burst |
| B07 | 成功窗口仅剩四次失败 | failed_burst |
| B08 | classic syslog 缺 year/timezone | 无时间窗关联 |
| B09 | 同 timestamp，五条失败原行在成功前 | failed_burst、success_after_failures |
| B10 | 同 timestamp，成功原行在五条失败前 | failed_burst |
| B11 | IPv6 压缩和展开写法等价 | failed_burst |
| B12 | 输入乱序，按绝对时间恢复顺序 | failed_burst、success_after_failures |
| B13 | 同主机失败跨源 IP 3+2 | 无 |
| B14 | 五次失败只有三个不同账号 | failed_burst |
| B15 | alice 五次失败后 bob 成功 | failed_burst |
| B16 | 显式 +08:00 与 UTC 时间等价 | failed_burst |
| B17 | 四次失败加一次成功 | 无 |
| B18 | 带时区 ISO syslog 恰好 300 秒 | failed_burst |
| B19 | ISO 有 year、无 timezone | 无时间窗关联 |

以上是规则触发预期，不是“真实攻击”标签。即使失败后成功成立，也不能仅凭这项
关联认定账号被攻陷。冻结后不得为了使系统通过而修改案例、标签或阈值；若发现
语义或数据错误，保留原文件与结果，记录理由并建立新版本。

## 验证边界

`run_validation.py` 只调用公开 `AnalysisRunner(...).execute()` 接口，比较预写的
规则集合与关联数；不会调用实现内部的检测、窗口、规范化或标签生成函数。完整
结果与精简汇总分别保存为本目录的 `results.json` 和 `summary.json`。汇总必须分别
呈现合成规则预期符合情况、公开数据解析规模与审计完整性，不混成一个准确率。

该验证不使用模型 API，不读取密钥，也不重写 v0.2/v0.3 的原始实验数据。
