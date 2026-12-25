# PoolGate

本地 AI 网关与 Web 控制台：把上游模型服务（当前默认接入 Trae / trae2api-hub）统一成 OpenAI / Anthropic 兼容接口，带客户端 Key 管理、额度池、模型列表、用量统计与 Windows 一键打包。

## 功能

- OpenAI 兼容 `/v1/chat/completions`、`/v1/models`，以及 Anthropic 兼容 `/v1/messages`
- 多上游配置（`config.json` 的 `upstreams`），支持上游健康检查、失败熔断与额度池展示
- Web 管理面板（默认 http://127.0.0.1:8790）：总览、模型列表、Key 管理、上游配置、用量、签到代理、WorkBuddy 账号守护（可选）
- 模型上下文长度统一覆盖（`pool.context_window_override`）与模型名来源标注
- 管理接口 `POST /admin/models/probe`：逐模型发最小请求检测连通性
- 可选一体化打包脚本（PyInstaller，目录式 / 单文件）

## 快速开始（Windows）

```powershell
# 1. 安装依赖
python -m pip install -r requirements.txt

# 2. 准备配置：复制示例配置并修改
copy config.example.json config.json
# 编辑 config.json：
#   - admin.token_sha256 设为你的管理令牌 sha256（或使用面板设置用户名密码）
#   - upstreams 中配置上游地址（默认示例为 Trae 上游 http://127.0.0.1:8791）
#   - keys 中配置客户端 Key（只保存 sha256）

# 3. 启动（默认 http://127.0.0.1:8790）
python -B -m poolgate
```

## 目录结构

- `poolgate/`：网关与面板源码（`app.py`、`pool.py`、`upstream.py`、`config.py`、`web/` 等）
- `config.example.json`：示例配置
- `selftest.py`：自测套件（`python -B selftest.py`）
- `packaging_data.py` / `poolgate.spec` / `poolgate-onefile.spec`：PyInstaller 打包配置
- `start-all.cmd`：开发环境一键启动脚本（按本机实际组件调整）

## 说明

- 不要把真实的 `config.json`、账号凭据、日志或 `data/` 目录提交到公开仓库（已在 `.gitignore` 中排除）。
- 仅用于个人学习与本地自用，请遵守上游服务的使用条款。
