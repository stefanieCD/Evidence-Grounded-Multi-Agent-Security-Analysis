# 在 Windows 上运行协证卫士

## 从 GitHub 下载的源码

1. 将整个目录解压到当前用户可写的位置，保留子目录结构。
2. 安装 Python 3.9 或更高版本。推荐 Python 3.12。双击 `启动协证卫士.bat`，或在项目根目录执行下面的命令。

```powershell
py -3 -X utf8 scripts/launch.py --check
py -3 -X utf8 scripts/launch.py --no-browser
```

3. 打开终端显示的本机地址，选择「告警研判」。使用「演示网关告警」体验补证和本地多 Agent 复核。浏览器关闭后本地服务仍在运行，在启动窗口按 Ctrl+C 停止。
4. 如需单独的演示环境，启动时指定 `--data-dir "$env:TEMP\AgentGuard-demo"`。演示记录会写入这个目录。请保留已有数据并在迁移前先备份。

源码包不附带 Python、Hayabusa 二进制、API 密钥、个人运行历史或预先登记的主机。核心演示无需管理员权限、PowerShell 采集、Wireshark 或付费模型。

## 使用本机能读取的 EVE 文件

在「告警研判 → 告警接入」填入本地绝对路径，如 `C:\Logs\eve.json`。确认起始位置和读取间隔。文件须为 UTF-8 JSON Lines，每条完整记录单独一行。程序默认只读新增内容。测试已有文件请选择「从文件开头读」。传感器由环境管理方部署，日志由已有链路送达本机。

## 排查

- 找不到 Python 时，运行 `py -3 --version` 或 `python --version` 检查版本与命令路径。
- 默认端口占用时，以启动器实际打印的网址为准。第二次启动相同数据目录会尝试打开已有实例。
- 资产表、告警、原始材料和配置默认保存在 `.data`。如果提示状态校验异常，请先停止实例并保留原文件，再恢复可信备份。
- 这份源码已在 macOS 上验证。原生 Windows 采集、PowerShell 和 Windows 可执行程序仍需在目标环境单独验证。

## 可选的便携包构建

维护者可运行 `python scripts/package_windows.py`，使用 `output/release-cache` 中预先备好的固定版本 Python 嵌入包、Hayabusa Windows 压缩包及其对应源码。输入名称和摘要见脚本。缺少任一文件会安全退出，脚本不会下载依赖，也不会读取本机历史记录。构建后的验收入口是 `python scripts/smoke_windows_release.py`。
