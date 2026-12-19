# TVBox 自动更新订阅

使用上游 [subs-check](https://github.com/beck-8/subs-check) v1.6.6 聚合公开源、测活和测速，生成适用于 Clash Meta / Mihomo 的完整 YAML 配置。

## 订阅

使用 [电视盒子固定 Clash Meta 订阅](https://azurepath749.github.io/tvbox-subscription/tvbox.yaml)。[运行状态](https://azurepath749.github.io/tvbox-subscription/status.json) 记录本轮更新时间和通过的节点数量。GitHub Actions 定时在每天 UTC 00:17、06:17、12:17、18:17 构建订阅并发布到 GitHub Pages，实际触发时间可能有延迟。也可在 [Build TVBox subscription](https://github.com/AzurePath749/tvbox-subscription/actions) 页面手动运行。原始仓库文件保留在 [Raw 订阅](https://raw.githubusercontent.com/AzurePath749/tvbox-subscription/main/dist/tvbox.yaml)。

## 筛选行为

- 从六个公开项目的七个固定地址采集，按来源抽样并去重，最多测试 150 个候选。
- 支持常见的 SS、VMess、VLESS 和 Trojan TCP 传输。过滤代理链、非公网地址、无效端口及无法安全解析的扩展。
- subs-check 在单独的非特权账户下运行，允许连接的范围为本轮明确选中的公网 IPv4 地址和端口，以及本地只读候选文件接口。
- 最低下载速度 512 KiB/s，最多发布 30 个。每个节点仅测量最多 2 MiB，避免占用过多共享计算和传输资源。
- 测速结果为空或构建失败时，保留上一次成功发布的订阅文件。
- 电视盒子每 10 分钟测试已发布节点的延迟并自动选择。规则将 YouTube 及其基础服务通过代理，其余域名默认直连。

海外构建环境的测速结果与电视盒子实际网络环境会有差异。请使用公开资源提供者允许的用途，避免通过共享节点传输敏感信息。
