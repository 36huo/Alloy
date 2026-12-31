# Alloy

面向小内存 VPS（最低 384MB）的 Xray 多节点管理方案，不使用 Docker。

## 架构

- **节点数据面**：HAProxy 按 SNI 分流到 Xray Reality 与 ShadowTLS；ShadowTLS 落地到 Xray 的 Shadowsocks 2022 inbound，用户统一由 Xray 热管理。
- **节点 Agent**：暴露窄 API（健康、配置、静态文件、用量、节点间同步）；本地维护期望配置、Xray 用户、流量账本和节点流量预算。
- **分布式记账（AP）**：每个节点只记录本机流量，使用 G-Counter（按 origin/epoch/user/cycle/protocol 取 max 合并）并通过节点间全量快照同步最终一致；配额按合并视图在各节点本地近似执行，允许轻微花超。
- **可选 Leader / Controller**：负责面板、配置签发（版本号 + HMAC 签名）、向节点推送配置、拉取用量用于展示和订阅生成。Leader 离线时，节点继续用最后一份配置服务、继续记账并与同伴同步；Leader 恢复后继续下发新配置。

```
                ┌────────────── Leader / Controller（可离线）──────────────┐
                │ 面板/API  SQLite  签名配置 轮询节点健康/用量  订阅生成  │
                └───────────────┬─────────────────────────────────────────┘
                                │ HTTP(node token) 推配置/静态、拉用量
          ┌─────────────────────┼─────────────────────┐
          ▼                     ▼                     ▼
 ┌─────────────────┐   ┌─────────────────┐   ┌─────────────────┐
 │ 节点 A agent     │◄─►│ 节点 B agent     │◄─►│ 节点 C agent     │
 │ Xray+HAProxy+ST │   │ Xray+HAProxy+ST │   │ Xray+HAProxy+ST │
 └─────────────────┘   └─────────────────┘   └─────────────────┘
        节点间 HTTP /v1/sync：交换签名配置 + G-Counter 账本快照
```

## 快速体验（无需 VPS）

```bash
make build

# 终端 1：启动 Controller（Leader）
./bin/alloy-controller --listen 127.0.0.1:8080 --data ./data/alloy.db \
  --admin-user admin --admin-password admin --poll 1s

# 浏览器打开 http://127.0.0.1:8080，登录后添加节点：
#   - 公网地址随意填，管理 API 地址填 http://127.0.0.1:8848
# 创建后点“配置”可以拿到包含 node_id / api_token 的 agent.json。

# 终端 2：启动 mock Agent（模拟 Xray 和流量）
./bin/alloy-agent --config /tmp/agent.json --listen 127.0.0.1:8848 --state-dir ./data/agent \
  --mock --mock-traffic --stats 1s --reconcile 1s --sync 1s
```

也可以在 UI 中添加用户，几秒内 agent 会接收签名配置并把用户推入模拟 Xray；面板展示的用量由 Controller 周期拉取节点账本得到。

## 构建与测试

```bash
make build       # 生成 bin/alloy-controller 与 bin/alloy-agent
make test        # 单元测试 + 分布式端到端测试
```

真实组件联调（可选）：

```bash
XRAY_BIN=/path/to/xray ST_BIN=/path/to/shadow-tls \
HAPROXY_BIN=/path/to/haproxy LD_LIBRARY_PATH=/path/to/liblua \
go test ./internal/xrayapi -v -run TestReal
```

## 目录

- `cmd/controller`、`cmd/agent`
- `internal/model`：数据结构、账期计算、配置签名校验
- `internal/ledger`：G-Counter CRDT 账本
- `internal/configgen`：Xray / HAProxy / shadow-tls 静态配置渲染
- `internal/store`：SQLite 存储
- `internal/xrayapi`：Xray gRPC 客户端与 Mock
- `internal/agent`：节点 API、本地记账、同伴同步、配额近似判断、静态配置应用
- `internal/controller`：面板 API、节点轮询、订阅生成、内嵌 Web 面板
- `deploy/`、`docs/`

## 安装 Controller

在一台新的 Ubuntu VPS（或本机）上以 root 执行：

```bash
curl -fsSL https://github.com/36huo/Alloy/releases/latest/download/deploy-controller.sh | sudo bash
```

脚本会安装最新版 `alloy-controller`、创建 systemd 服务，并在安装完成后输出：

- 面板访问地址（默认端口 8081）
- 管理员用户名和随机密码

首次安装的凭据同时保存到 `/root/alloy-controller-credentials.txt`（0600）。如需 HTTPS，可自行在前面加 Caddy/nginx 反向代理。

## 新 VPS 一句话部署

不需要任何预共享密钥，在新 VPS（Ubuntu、root）执行：

```bash
curl -fsSL https://github.com/36huo/Alloy/releases/latest/download/deploy.sh | sudo bash -s --
```

脚本会安装 haproxy / Xray / shadow-tls / Caddy / alloy-agent，自动检测公网 IPv4 并以 `<ip>.nip.io` 作为控制域名：Caddy 监听 8443 并在该域名上签发 Let's Encrypt 证书，HAProxy 在 443 按控制域名 SNI 透传到 Caddy 的 8443，Agent 只监听 `127.0.0.1:8848`。安装完成后脚本会打印完整的 `API URL`（`https://<ip>.nip.io`）和该 VPS 专属的 `api_token`，写入 `/etc/alloy/agent.json` 后启动 Agent 等待 Controller 连接。

之后在 Controller 面板“节点”中添加这台 VPS：填公网地址、Reality/ShadowTLS SNI、API URL（直接填脚本打印的 `https://<ip>.nip.io`）以及脚本打印的 `api_token`。Controller 用该 token 连接节点、分配 `node_id`、下发 Controller 公钥（Ed25519），后续配置全部由私钥签名、节点公钥验签；节点间账本同步使用每个 Agent 本地生成的独立同步密钥和公钥签名，不再需要共享 `cluster_secret`。安装脚本把静态 `frontend alloy_in`、控制域名列表和 `backend alloy_control` 写入 `/etc/haproxy/conf.d/alloy-control.cfg` 与 `/etc/haproxy/alloy-control-sni.list`；Controller 只生成动态后端 `/etc/haproxy/haproxy.cfg` 和 SNI 路由表 `/etc/haproxy/alloy-routes.map`，不会覆盖静态前端和控制后端。

局域网 / 无公网 443 入口的测试节点可加 `--no-tls`，回退为 HTTP 直连 `0.0.0.0:8848`。需要自定义控制域名可用 `--control-domain node1.example.com`。

如果节点上已经有 nginx + 证书和手工配置的 Xray VLESS+WS inbound，可以使用 Agent-lite 只管理 Xray 用户（不安装/不管理 HAProxy、Caddy、ShadowTLS）：

```bash
curl -fsSL https://github.com/36huo/Alloy/releases/latest/download/deploy-agent-lite.sh | \
  sudo bash -s -- --vless-inbound-tag vless-ws
```

然后在 Controller 添加节点时选择 `Lite / VLESS+WS`，填写 TLS SNI、WebSocket path/Host 和脚本输出的 API Token。

Controller 面板“每日统计”按东八区 CST 自然日展示用户每日流量和各 VPS 每日网卡流量。

节点升级到 `v0.3.3+` 后，可以在 Controller 节点列表点击“升级 Agent”远程升级（Controller 签名指令 + SHA256 校验 + 自动回滚）；旧 Agent 首次仍需手动执行一次部署脚本。

部署说明见 [docs/DEPLOY.md](docs/DEPLOY.md)。
