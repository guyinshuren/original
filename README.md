# Agent Security Config — 第一阶段

本项目仅实现主 Agent 向子 Agent 下发的静态安全配置边界。当前没有 Agent
运行时、WASM、动态安全检查模型、真实文件/网络/Bash/工具执行或 Skill 演化。

实现语言为 Python 3.11+。

## 三态授权

给定 `AgentSecurityConfig` 和一个操作，`query()` 只返回：

| 查询结果 | 含义 | 静态门禁结果 |
| --- | --- | --- |
| `ALLOWED` | 命中 allow 且未命中 deny | `REQUIRE_DYNAMIC_CHECK` |
| `DENIED` | 命中 deny；deny 始终优先 | `REJECT_EXPLICITLY_DENIED` |
| `UNDEFINED` | 没有规则定义该操作 | `REJECT_UNDEFINED` |

`ALLOWED` 不是最终执行许可，只表示可以进入未来的动态检查。本包不会执行操作。

## 配置与加载

[完整示例](examples/security.yaml)覆盖文件、网络、Bash、工具和预算配置。
支持 JSON、YAML、TOML，并严格拒绝：

- 未知或重复字段；
- 未知枚举值；
- 不支持的 schema 版本；
- 空规则、空匹配项、无效 glob；
- 非法端口和负数预算。

```python
from agent_security_config import (
    AgentSecurityConfig,
    FileAction,
    FileOperation,
)

config = AgentSecurityConfig.load("examples/security.yaml")
operation = FileOperation(FileAction.READ, "workspace/src/main.py")

assert config.query(operation).value == "allowed"
assert config.gate(operation).value == "require_dynamic_check"
```

安装并运行测试：

```console
python -m pip install -e .
python -m unittest discover -s tests -v
```
