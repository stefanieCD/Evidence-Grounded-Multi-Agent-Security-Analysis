# 运行、验证与发布脚本

从仓库根目录运行。核心程序支持 Python 3.9 及以上版本，建议使用 Python 3.12。命令中的 `python3` 可替换成对应解释器。

## 离线运行

```sh
python3 scripts/launch.py --check
python3 scripts/launch.py --data-dir .data --no-browser
```

启动器锁定所选数据目录并检查是否已有同一实例。默认端口为 8765，冲突时尝试 8767 至 8775。`--check` 仅检查导入和目录可写性。需要新的隔离演示时，给 `--data-dir` 指定空目录。不要把上游输入日志放入应用数据目录。

## 验证

| 命令 | 范围 |
| --- | --- |
| `python3 scripts/verify_sources.py` | 检查固定的第三方源文件与编译规则摘要 |
| `python3 scripts/validate.py` | 运行 `tests/` 和评测目录的 Python 测试，再跑本地合成基准，输出到 `output/v0.21.0/` |
| `python3 -m unittest discover -s tests -p 'test_gateway_workbench.py' -v` | 快速检查 EVE、补证、复核、恢复、标注、排序与导出 |
| `python3 scripts/evaluate_soc.py` | 本地生成评测日、排序、实体抽取和故障结果，默认写入 `output/soc_v1/results.json`，可用 `--out` 指定其他目录 |
| `python3 scripts/fetch_public_windows_data.py` | 默认离线检查 Windows 公开日志 |
| `python3 scripts/fetch_public_traffic.py` | 默认离线检查 PCAP 样本 |
| `python3 scripts/fetch_paired_public_data.py` | 默认查看配对摘录目录，`--verify` 需要预先缓存的完整源文件 |

`evaluation/soc_v1/results.json` 保留历史参考值。耗时取决于机器与负载。`validate.py` 中 8 个固定合成场景的 4 种策略对照与工控日排序评测相互独立。缺少 PowerShell、AgentDojo 或其他可选组件时请查看测试输出中的跳过原因。

## 前端验证

另备 Node.js 20、`playwright-core` 和本地 Chrome 或 Chromium。从项目根目录执行。下面为 macOS 示例，请按实际环境调整浏览器路径。第一行需要联网安装测试依赖，已有依赖时跳过。

```sh
npm install --no-save --package-lock=false playwright-core
export AGENTGUARD_CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
python3 scripts/test_ui.py --only test_alert_workbench_ui
python3 scripts/test_ui.py --replay
```

`test_ui.py` 使用临时数据目录和本机随机端口，清除在线模型环境设置。默认运行离线测试，`--replay` 先准备本地公开 Windows 和配对数据，额外运行 4 个回放界面测试。支持通过 `AGENTGUARD_PLAYWRIGHT` 指定已有模块，`AGENTGUARD_QA` 可为告警工作台测试指定已存在的截图目录。

## 打包

```sh
python3 scripts/package.py
python3 output/AgentGuard-v0.21.0.pyz --no-browser --data-dir .data
```

`package.py` 从允许的源目录收集文件，拒绝链接、未知文件类型、指定的本机配置以及常见密钥格式。打包前仍需检查自定义样本和截图是否适于公开。源码 ZIP 根目录可直接运行。`.pyz` 含程序、静态资源、样本与第三方说明，需要目标机器安装 Python。对应 `.sha256` 与产物在同一目录。`--source-only` 仅构建源码，`--out` 指定输出位置。

`package_windows.py` 与 `smoke_windows_release.py` 适用于另行准备的 Windows 便携包，见 [Windows 运行说明](../WINDOWS_README.md)。`pyproject.toml` 也可用于构建 wheel，构建阶段需要 setuptools 77.0.3 或更新版本。

## 可选工具与历史实验

- `setup_hayabusa.py` 校验并安装固定版本的官方引擎。`setup_agentdojo.py` 需要 Python 3.12、Git 和联网安装环境。`build_sigma_subset.py` 重建规则时需 PyYAML。
- `run_comparison_v019.py`、`run_comparison_v020.py` 和对应 `validate_comparison_*.py` 是两版 Windows 消融实验入口。未附送个人历史或预算状态。
- `run_evaluation.py`、`live_*.py` 和部分实机检查可调用已配置的在线服务，可能发送材料和计费。它们不属于上面给出的离线验证命令。
