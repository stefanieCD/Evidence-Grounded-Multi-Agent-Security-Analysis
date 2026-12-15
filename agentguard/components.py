"""Public, bundled third-party attribution; never reads local user settings."""
import json
from importlib import resources


def get_components():
    path = resources.files('agentguard').joinpath('data').joinpath('components.json')
    try:
        result = json.loads(path.read_text(encoding='utf-8'))
        extension = resources.files('agentguard').joinpath('data/sigma_windows_rules.json')
        if extension.is_file():
            extra = json.loads(extension.read_text(encoding='utf-8'))
            for component in result['components']:
                if component['id'] == 'sigma':
                    component['version'] = '17-rule-subset'
                    component['usage'] = '实际执行17条固定SigmaHQ规则（原11条+6条Windows扩展），逐命中保留作者与来源。'
                    component['extensions'] = [extra['component']]
                    component['files'].extend(extra['component']['files'])
                    component['modifications'].append('v0.5增加原生Windows事件适配、受限布尔条件和字段all修饰符；新规则原文不改。')
        from . import hayabusa_adapter as h, agentdojo_adapter as a
        result['components'].extend([
            {'id': 'hayabusa', 'name': 'Hayabusa', 'version': h.VERSION, 'commit': h.COMMIT,
             'source_url': h.SOURCE, 'license': 'AGPL-3.0 (engine); DRL-1.1 (rules)',
             'usage': '可选独立官方 CLI，完整扫描所选批次的 Windows 规范化事件；精确映射的告警可进入 Windows 多 Agent 案件研判，保留原始规则来源。',
             'modifications': ['不修改上游引擎和规则；新增固定版本安装、SHA-256 校验、JSONL 投影、编号映射、取消和限时。', '新增双引擎差异视图、逐规则作者及来源、独立任务审计封存。'],
             'limitations': ['需要本机安装官方运行包；可用状态见日志研判。', '差异不是准确率；本入口使用 JSONL，不直接读取 EVTX。'],
             'rules_commit': h.RULES_COMMIT, 'files': [],
             'source_archive': h.SOURCE + '/archive/' + h.COMMIT + '.tar.gz'},
            {'id': 'agentdojo', 'name': 'AgentDojo', 'version': a.VERSION, 'commit': a.COMMIT,
             'source_url': 'https://github.com/ethz-spylab/agentdojo', 'license': 'MIT',
             'usage': '独立 Python 3.12 环境实际使用官方 banking TaskSuite、FunctionsRuntime 与 utility/security 判定器。',
             'modifications': ['不改上游；新增 SiliconFlow 模型代理、固定任务与注入适配、预算及用量追踪。', '把本项目证据登记、CaMeL 派生权限传播与用户授权收款限制接入工具执行前检查。'],
             'limitations': ['只评估公布的固定 banking 子集；不是整个 AgentDojo 基准。', '离线模式只检查接线；只有 API 模式产生真实模型测量。', '模拟工具操作隔离于真实账户，但子进程隔离不等同操作系统安全沙箱。'],
             'files': [], 'benchmark_version': a.BENCHMARK_VERSION},
        ])
        result['own_contributions'].extend(['保留日志原始证据的 Hayabusa 双引擎对照与差异回溯。', '基于可信用户授权和证据权限的工具调用守卫、正常效用与注入成功的配对测试、累计费用预占和可取消任务。'])
        result['own_contributions'].extend([
            'v0.7 自主协作调度：校验模型提出的角色、证据范围和任务依赖，再以独立上下文并行执行只读分析任务。',
            '把实际工具结果回送任务上下文；支持复核者按疑点提出有界补查，模型建议与最终宿主核验分开记录。',
            '任务、候选、交接消息、执行时间和复核决定共同封存于 schema 3 审计包，可视化按实际记录回放。上述协作调度与界面由本项目实现，不宣称复用上游多智能体调度代码。',
        ])
        result['limitations'] = [item for item in result.get('limitations', []) if '未集成 AgentDojo' not in item]
        result['own_contributions'].extend([
            'v0.8 将完整 Windows 批次、本地固定规则与 Hayabusa 精确映射告警构造成可复算案件；Windows、进程、网络与关联角色按证据权限协作。',
            '准备阶段与模型协作共用运行标识，支持外部扫描、结果复用、取消、共享预算以及模型意见和宿主事实分离。',
            'schema 4 绑定来源摘要、原始事件、显式裁减的模型投影、指标目录和协作记录；界面分别展示全批检测覆盖与有界模型审阅范围。',
        ])
        from .graph_orchestrator import langgraph_status
        lg = langgraph_status()
        result['components'].append({
            'id': 'langgraph',
            'name': 'LangGraph',
            'version': lg['langgraph_version'] or 'optional (not installed)',
            'commit': 'upstream-pypi',
            'source_url': 'https://github.com/langchain-ai/langgraph',
            'license': 'MIT',
            'usage': (
                f"已接入真实 LangGraph StateGraph + MemorySaver 状态图编排后端（当前激活版本 {lg['langgraph_version']}），"
                "编排 intake → admission_gate → planner → workers → critic → recheck → host_verify → exit_gate。"
                if lg['langgraph_available'] else
                "已实现 LangGraph StateGraph 编排适配器；当前运行环境未安装 langgraph，自动降级为同构零依赖 stdlib_fallback 状态图。可执行 pip install \".[langgraph]\" 启用。"
            ),
            'modifications': [
                '不修改上游 LangGraph 代码；在 agentguard/graph_orchestrator.py 中以只读宿主节点与条件边编译状态图。',
                '保留宿主计划校验、只读工具边界、8KB 上下文裁剪与哈希链审计，模型输出不能绕过宿主核验。',
            ],
            'limitations': [
                '当前检查点使用内存级 MemorySaver 跟踪单次运行轨迹；跨进程重启恢复需额外配置持久化检查点存储。',
            ],
            'files': [],
        })
        result['own_contributions'].extend([
            'v0.22 接入 LangGraph StateGraph 编排后端（含零依赖同构降级）、显式准入/准出闸门与 8KB 上下文裁剪、以及可离线 A/B 对照与择优上线的受控自进化闭环。',
        ])
        result['limitations'] = [item for item in result.get('limitations', []) if '未集成 LangGraph' not in item]
        result['limitations'].append('未集成完整 CaMeL 或完整 Sigma 平台；AgentDojo 仅为明确列出的官方任务子集；LangGraph 为可选依赖，未安装时自动使用同构 stdlib 状态图。')
        return result
    except FileNotFoundError:
        return {'components': [], 'own_contributions': [],
                'limitations': ['组件登记文件尚未生成；不得据此声称已集成。']}


def component_versions():
    return [{key: c.get(key) for key in ('id', 'name', 'version', 'commit', 'license')}
            for c in get_components()['components']]
