# 部署说明

## 1. 架构与端口

| 组件 | 位置 | 端口 | 说明 |
|---|---|---|---|
| alloy-controller | 可选 Leader（可离线） | 8080（建议 TLS/内网） | 面板、配置签发、轮询节点、订阅 |
| alloy-agent API | 每个节点 | 127.0.0.1:8848（HTTPS 模式，经 Caddy 暴露） | 节点窄 API + 节点间同步入口 |
| Caddy | 每个节点 | 8443 | 控制面 TLS 终止（Let's Encrypt），反代到 Agent（默认监听所有网卡，便于调测） |
| HAProxy | 每个节点 | 公网 443 | 按 SNI 分流（含控制域名 → Caddy） |
| Xray | 每个节点 | 127.0.0.1:10443 / 10444 后端、10001、10085 | 只监听本机 |
| shadow-tls | 每个节点 | 127.0.0.1:10444 | 由 HAProxy 按 SNI 转发 |

要求 `reality_sni != shadowtls_sni`。Reality 目标需支持 TLS 1.3 + H2；ShadowTLS strict 模式的握手目标需支持 TLS 1.3。

节点编辑页还支持：
- “额外 SNI 分流”：每行填写 `域名 后端地址`（如 `extra.example.com 127.0.0.1:8443`），HAProxy 会按 SNI 做 TCP 透传转发到指定后端（后端自己负责 TLS）；不能与 Reality/ShadowTLS 的 SNI 重复。未匹配任何 SNI 规则的连接会被 HAProxy 直接关闭，不再转发回退目标。
- “Xray 自定义路由规则”：填写 JSON 数组（例如 `[{"type":"field","domain":["domain:example.com"],"outboundTag":"block"}]`），规则会插入在 api 规则之后、内置 block 规则之前，支持 `outboundTag` 为 `direct`/`block`；保存后由 Controller 通过 Agent 自动写入并重启 Xray，无需 SSH 登录节点。

默认部署模式下 Agent 只监听 `127.0.0.1:8848`，外部访问统一经过 HAProxy 443 → 控制域名 SNI → Caddy 8443（HTTPS）。Caddy 默认监听所有网卡的 8443，也方便直接调测。Caddy 自动为 `<公网IP>.nip.io`（或 `--control-domain` 指定的域名）申请 Let's Encrypt 证书，因此节点需要公网 IPv4、该域名能解析到本机，并且 443 可达（80 保持空闲供 HTTP-01 使用）。节点管理 API 使用每节点单独的 `api_token`（Bearer），节点间同步使用每个 Agent 独立生成并上报的同步公钥验签。

HAProxy 使用多配置文件，静态控制面与动态数据面完全分离：
- 安装脚本生成 `/etc/haproxy/conf.d/alloy-control.cfg`（包含 `frontend alloy_in`、control SNI → `alloy_control` 规则以及 `backend alloy_control` → `127.0.0.1:8443`）和 `/etc/haproxy/alloy-control-sni.list`（控制域名），Controller 不会改写这两个文件；
- Controller 只下发 `/etc/haproxy/haproxy.cfg`（只包含 `backend alloy_*`）和 `/etc/haproxy/alloy-routes.map`（动态 SNI → backend 映射表，静态 frontend 通过 `map()` 查询）；
- 其他自定义 HAProxy 配置也可以直接放到 `/etc/haproxy/conf.d/`（`*.cfg`），HAProxy 通过 systemd drop-in 以 `-f /etc/haproxy/haproxy.cfg -f /etc/haproxy/conf.d/` 同时加载。

使用 `--no-tls` 的局域网/测试节点回退为 Agent 直接监听 `0.0.0.0:8848`（明文 HTTP），此时请自行用防火墙或内网隔离保护 8848。

## 2. 安装 Controller（Leader）

在 Ubuntu VPS（或本机）上以 root 执行：

```bash
curl -fsSL https://github.com/36huo/Alloy/releases/latest/download/deploy-controller.sh | sudo bash
```

脚本会：

- 下载并安装最新版 `alloy-controller` 到 `/usr/local/bin/alloy-controller`；
- 创建并启动 `alloy-controller.service`（默认监听 `:8081`，数据库 `/var/lib/alloy/controller.db`）；
- 首次安装时创建管理员账号并生成随机密码；
- 把管理员密码保存到 `/root/alloy-controller-credentials.txt`（0600）。

可选参数：`--listen :8081`、`--admin-user admin`、`--admin-password <密码>`、`--poll 10s`、`--controller-url <下载地址>`。

如果前面需要 Caddy/nginx 做 HTTPS 反向代理，由管理员自行配置即可（面板/API 默认监听 8081）。

## 3. 安装节点

### 一句话部署（推荐）

不需要任何预共享密钥，在新 VPS 上以 root 执行：

```bash
curl -fsSL https://github.com/36huo/Alloy/releases/latest/download/deploy.sh | sudo bash -s --
```

脚本会：

- 安装 haproxy / Xray / shadow-tls / Caddy 基础组件和 `alloy-agent`；
- 通过多个公网 IP 查询服务自动检测公网 IPv4（可用 `--public-ip` 覆盖），生成控制域名 `<ip>.nip.io`（可用 `--control-domain` 覆盖）；
- 写入 Caddy 配置：监听 8443 终止 TLS，反代到 `127.0.0.1:8848`，由 Caddy 自动向 Let's Encrypt 申请证书；
- 生成静态 HAProxy 控制面文件：`/etc/haproxy/alloy-control-sni.list`（控制域名）和 `/etc/haproxy/conf.d/alloy-control.cfg`（静态 `frontend alloy_in` + `backend alloy_control` → `127.0.0.1:8443`），并通过 systemd drop-in 以 `-f /etc/haproxy/haproxy.cfg -f /etc/haproxy/conf.d/` 加载；
- 在节点本地生成该 VPS 独立的 `api_token`，写入 `/etc/alloy/agent.json`，启动 Agent；
- 等待 HTTPS 控制入口就绪（证书签发成功）后，打印 `API URL`（`https://<ip>.nip.io`）和 `api_token`。

之后在 Controller 面板“节点”里添加这台 VPS：填公网地址、端口、Reality/ShadowTLS SNI、API 地址（填脚本打印的 `https://<ip>.nip.io`）以及脚本打印的 `api_token`。Controller 用 `Authorization: Bearer <api_token>` 连接节点，首次连接时带上分配的 `node_id` 和 Controller Ed25519 公钥；节点验证 token 后绑定 `node_id`、固定 Controller 公钥，后续配置由 Controller 私钥签名、节点公钥验签。节点首次启动会生成本地同步密钥对并随健康上报公钥，Controller 将公钥写入签名配置分发；节点间 `/v1/sync` 使用各自的 Ed25519 私钥签名，接收方按配置中的公钥验签，不再使用共享 `cluster_secret`。

重复执行该命令时，如果检测到 `alloy-agent` 服务已经在运行，会跳过 haproxy / Xray / shadow-tls / Caddy 的安装；如果节点已是新版 HAProxy 分文件布局，也不会刷新 HAProxy/Caddy 配置，只下载并重启新版 `alloy-agent` 客户端（保留原 `agent.json` 与 `api_token`）。旧布局节点首次运行会自动补一次 HAProxy/Caddy 布局迁移。

可选参数：`--control-domain <域名>`、`--public-ip <IPv4>`、`--acme-email <邮箱>`、`--listen ADDR`、`--no-tls`（禁用 Caddy/HTTPS，回退 HTTP 直连 `0.0.0.0:8848`，用于局域网测试）、`--skip-base`、`--reinstall-base`（即使 Agent 已在运行也重新安装/刷新基础组件和 HAProxy/Caddy 配置）、`--force`（重新生成 agent.json 与 api_token）。

注意：节点需要公网 IPv4 且 443 可达；`--no-tls` 模式不需要公网证书，但 API 为明文 HTTP。

### 手动部署

节点需要：较新的 `xray`（支持 `HandlerService.GetInboundUsers`，已用 26.11.9 测试）、`haproxy`、`shadow-tls`（已用 v0.2.25 测试）、`caddy`（已用 v2.11.9 测试）、`alloy-agent`。

Ubuntu 上可先执行基础安装脚本，它会安装 haproxy、Xray、shadow-tls、Caddy、systemd unit 和占位配置：

```bash
sudo bash deploy/ubuntu-install-base.sh
```


```bash
install -m 0755 xray /usr/local/bin/xray
install -m 0755 shadow-tls /usr/local/bin/shadow-tls
install -m 0755 alloy-agent /usr/local/bin/alloy-agent
apt install haproxy

cp deploy/systemd/xray.service /etc/systemd/system/
cp deploy/systemd/shadowtls.service /etc/systemd/system/
cp deploy/systemd/alloy-agent.service /etc/systemd/system/
```

在面板“节点”中创建节点，填写：
- 公网地址、Reality/ShadowTLS 参数；
- **节点管理 API 地址**，如 `http://<节点IP>:8848`（Leader 和其他节点通过它访问该节点）；
- 供应商流量配额、重置日/时间、统计口径（进出/仅出/仅入）和 drain 阈值。

保存后点“配置”下载静态文件和完整 `agent.json`（含 `node_id`、`api_token`；不再需要 `cluster_secret`），写入 `/etc/alloy/agent.json`（`chmod 600`），然后启动：

```bash
systemctl daemon-reload
systemctl enable --now xray shadowtls haproxy alloy-agent
```

`manage_static: true` 时，Leader 通过节点 API 推送静态文件（内容变化才重启对应服务）；`manage_static: false` 时节点不会写系统配置，只做用户和记账。

## 4. 分布式记账与节点自保

### 本地账本

每个节点记录自己上报的流量为 G-Counter：
`(origin_id, epoch, user_id, cycle, protocol) -> {uplink, downlink}`，只增不减并持久化到 `/var/lib/alloy/agent-state.json`。

- `cycle` 由配置中的重置日 + 时区确定性计算，账期切换时自动使用新 key；
- 节点状态丢失会生成新 `epoch`，旧 epoch 的账留在同伴那里，汇总时相加；
- 节点间同步会把所有 origin 的条目取 max 合并（幂等、抗丢失/重复/乱序）。

### 节点间同步

每个节点按 `sync_interval`（默认 2m）向配置中其他启用节点的 `POST /v1/sync` 发送**自己 origin 的账本条目**并用本节点同步私钥签名；接收方按签名配置中的发送方公钥验签，拒绝 `OriginID != 发送方 NodeID` 的条目，并将自己 origin 的响应签名后返回。请求与响应都不再包含或转发其他节点的 origin 条目；配置不参与节点间同步，只能从 Controller 的认证 API 下发并由节点用 Controller 公钥验签。

### 配额近似执行

每个节点计算用户当前账期全局用量 = 所有节点/epoch 在该 cycle 下的合并值之和；用户被禁用、到期或 `used >= quota_bytes` 时，本节点不再把该用户加入 Xray（已有用户会被移除）。因为同步有延迟，可能略微超过配额，这是设计允许的；账期切换后自动恢复。

### 节点流量预算（防 VPS 被断网）

节点根据配置中自己的策略（`provider_quota_bytes`、重置日/时间、口径、drain 百分比）独立统计 `/proc/net/dev` 流量。达到阈值时本地进入 `drained` 状态并移除全部用户，但保持 SSH/Agent 可用；账期重置或配额调高后自动恢复。阈值建议留 5–10% 安全余量。

### Leader 离线/恢复

- Leader 离线：节点继续按最后一份签名配置服务、记账、同伴同步和本地配额/流量保护。
- Leader 恢复：轮询节点健康，按版本号推送更新的配置；节点通过版本号只接受更高版本的签名配置。
- Leader 配置版本在用户/节点/设置变更时单调递增，并用 Controller 的 Ed25519 私钥签名，节点保存 Controller 公钥验签。

### 远程升级 Agent

升级到包含远程升级功能的版本（v0.3.3+）后，Controller 面板节点列表提供“升级 Agent”按钮：

- Controller 从自身版本对应的 GitHub Release 获取 `SHA256SUMS` 和目标架构二进制地址（full 节点用 `alloy-agent`，lite 节点用 `alloy-agent-lite`）；
- 使用 Controller Ed25519 私钥签发升级指令（绑定 node_id、目标版本、下载地址、SHA256）；
- Agent 校验 Controller 签名和自身 node_id，只允许 HTTPS GitHub/raw.githubusercontent.com 下载地址，校验 SHA256 并执行 `--version` 验证；
- 下载完成后由独立 systemd transient unit 替换二进制并重启服务，20 秒内服务不存活则自动恢复旧二进制；
- Controller 默认 release base 为 `https://github.com/36huo/Alloy/releases/download`，可通过 Controller 启动参数 `--release-base` 覆盖。

注意：旧 Agent 没有 `/v1/upgrade` 和架构上报，第一次升级到支持远程升级的版本仍需手动执行一次 `deploy.sh` / `deploy-agent-lite.sh`；之后即可在面板远程升级。升级期间节点会短暂离线重启。

### Agent-lite / VLESS+WS 节点（不安装 HAProxy/Caddy）

如果 VPS 上已经有 nginx（HTTPS 证书）和自己配置的 Xray VLESS+WS inbound，不想让 Alloy 管理 HAProxy / Caddy / ShadowTLS，可以使用 `alloy-agent-lite`：

- Agent-lite 只调用本机 Xray API（默认 `127.0.0.1:10085`）管理指定 tag 的 VLESS inbound 用户，并继续做流量统计、账本同步、配额踢人和 drain；
- 不写任何静态配置，不重启 Xray/haproxy/caddy；
- 需要先在 Xray 配置中启用 API inbound（`HandlerService`、`StatsService`、`stats: {}` 以及 api routing rule），并记住 VLESS+WS inbound 的 tag；
- 节点安装：

```bash
curl -fsSL https://github.com/36huo/Alloy/releases/latest/download/deploy-agent-lite.sh | \
  sudo bash -s -- --vless-inbound-tag vless-ws
```

- 用 nginx 把 HTTPS 路径反代到 Agent 的监听端口，例如：

```nginx
location /agent/ {
    proxy_pass http://127.0.0.1:8848/;
}
```

- Controller 面板添加节点时选择类型 `Lite / VLESS+WS`，填入公网地址/端口、TLS SNI、WebSocket path、可选 Host、API URL（如 `https://域名/agent`）以及脚本打印的 `api_token`；后续订阅会生成 VLESS+WS+TLS 配置，用量和配额统计方式与其他节点一致。

## 5. 订阅、用户自助与面板

- 用户自助门户：`/user`。管理员在创建/编辑用户时可设置登录密码（留空自动生成），用户用用户名+密码登录后可查看本人在各节点的流量、获取订阅地址。管理员在用户详情页可查看该用户本账期各节点流量消耗，并可重置订阅地址/UUID/SS2022 密钥。
- 订阅格式（均为 VLESS+Reality，ShadowTLS/SS 暂不开放给用户）：
  - `/api/sub/<token>/clash`：Clash/Mihomo YAML（proxies + proxy-groups + rules）
  - `/api/sub/<token>/surge`：Surge 配置（[General]/[Proxy]/[Proxy Group]/[Rule]）
  - `/api/sub/<token>/v2rayn`：base64 的 `vless://` 链接列表
  - 兼容保留：`/api/sub/<token>/singbox`（仅 VLESS）、`/api/sub/<token>/links`（同 v2rayN）
- 订阅 token 长期有效：只要账号启用且未到期即可拉取，不再有 30 分钟有效期。点击“重新生成订阅地址”（管理员可在用户详情页执行同样操作）会同时生成新的 UUID、SS2022 密钥和订阅 token，旧订阅地址和旧节点凭据立即作废；操作后必须在所有客户端重新更新订阅，否则无法继续使用。
- 订阅 User-Agent 限制：每个用户默认生成 8 位数字验证码，不能为空且长度至少 8 位；用户可在门户“我的订阅”中修改。拉取订阅时请求的完整 User-Agent 必须与该值严格一致（区分大小写），否则直接返回空响应体的 403。
- 模板优先级：用户自定义模板 > 管理员默认模板（面板“模板”页） > 内置默认模板。
- 管理员默认模板：控制台“模板”页可编辑默认 Clash（`{{PROXIES}}`、`{{PROXY_NAMES}}`）和 Surge（`{{MANAGED_CONFIG}}`、`{{PROXY_LINES}}`、`{{PROXY_NAMES}}`）模板，保存后立即对未自定义模板的用户生效；可随时恢复内置默认。
- 用户自定义模板：门户“自定义订阅模板”中覆盖自己的模板，留空即回落到管理员默认模板；保存时校验占位符和 Clash YAML 语法。
- 订阅只过滤禁用节点；离线、自动 drain、手工 drain 节点仍会显示，节点名称后带 `✅`（在线且可用）或 `⛔`（离线 / drain / 超过 60 秒未轮询到），方便客户端通过延迟测试选择可用节点。
- 面板显示的用量来自 Leader 最近从各节点拉取的账本合并视图，节点离线时可能短暂不完整，恢复后自动追平。
- 每日统计（面板“每日统计”页，`GET /api/stats/daily?days=30`）：按东八区 CST 自然日分别记录所有用户计费流量与各节点网卡流量。用户日流量由 Controller 对合并账本按高水位差分计算并写入 SQLite（`daily_user_usage` / `ledger_highwater`）；节点日网卡流量由健康上报的供应商周期 `NodeQuotaRx/Tx` 差分写入（`daily_node_nic` / `node_nic_highwater`）。首次见到的账本条目/节点计数只建立基线，不把历史累计灌进当天；Controller 离线跨天时总量不丢，但离线期间的增量会归属到恢复当天。

## 6. 已知限制

- 配额为最终一致近似值，网络分区期间不同节点可能各自放行导致短暂花超。
- 同步依赖节点之间网络可达；节点可在 `/v1/sync` 列表中通过配置自动获知同伴。
- 节点间 `/v1/sync` 使用 per-node Ed25519 同步密钥签名，接收方只信任当前签名配置中的启用节点公钥；Controller 的 Ed25519 私钥只保存在 Controller 本地，需要做好备份。
- 运行时移除 Xray 用户时，已建立连接是否立即断开取决于 Xray 版本；节点 drain 同样不会强制切断已有连接。
- ShadowTLS 仅承载 TCP，UDP 走内层 SS 的 UDP-over-TCP。
- 实测 Xray 26.11.9 会对 Shadowsocks 输出 deprecated 警告（SS2022 + ShadowTLS 功能正常），升级时需关注。
