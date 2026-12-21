# Alloy 规划（v2 分布式记账）

目标：面向 384MB 小内存 VPS，无 Docker；节点数据面自治，控制面可选在线；近似配额（允许轻微花超）；不引入区块链或多数派共识。

## 数据面

HAProxy(:443, 按 SNI) → Xray VLESS+Reality / shadow-tls → Xray Shadowsocks 2022。
Xray 通过 HandlerService 热增删用户，通过 StatsService 按 email 采集流量。shadow-tls/HAProxy 静态配置由 Leader 渲染后经节点 API 下发。

## 控制面与配置

- Leader（Controller）是唯一配置写入者：面板/SQLite → 生成带单调版本号和 HMAC 签名的 `SignedConfig`。
- Leader 在线时轮询节点 `/v1/health`、推送 `/v1/config` 与 `/v1/static`、拉取 `/v1/usage`。
- 节点暴露窄 API（health/config/static/usage/sync），本地持久化最后一份配置与账本。
- 节点之间周期交换账本快照，仅同步用量账本；配置只从 Controller 通过认证 API 下发并用 Ed25519 验签。
- Leader 离线时节点仍按最后配置运行、记账、同步、本地执行配额和节点流量保护。

## 记账

- CRDT G-Counter：`(origin_id, epoch, user_id, cycle, protocol)` 单调累计，合并取 max。
- 账期 `cycle` 由配置中的重置日+时区确定性生成，切换账期无需协调。
- 配额：节点按合并后的账本视图本地近似判断（允许同步延迟导致的轻微花超）。
- 节点流量预算：Agent 本地按供应商账期/口径统计 NIC 流量，达阈值 drain，周期重置后自动恢复。

## 节点 API

- `GET /v1/health`（node token）
- `PUT /v1/config`（node token，签名配置）
- `PUT /v1/static`（node token）
- `GET /v1/usage`（node token，返回合并账本快照）
- `POST /v1/sync`（cluster secret，节点间交换配置与账本）
