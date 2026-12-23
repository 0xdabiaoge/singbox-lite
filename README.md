# sing-box + Xray 多协议管理脚本

一套面向 Linux 服务器的 sing-box + Xray 双核心管理脚本，提供节点创建、服务管理、落地/中转、第三方节点导入、端口转发、Argo 隧道和 Clash/Mihomo 配置输出。

当前文档按以下脚本版本整理：`singbox.sh v39`、`advanced_relay.sh`（与主脚本一同维护）、`xray_manager.sh v3.1.8`。

> 脚本需要 root 权限。请仅在拥有管理权或明确授权的服务器和网络中使用。

## 项目组成

| 文件 | 作用 |
| --- | --- |
| `singbox.sh` | 主入口；负责依赖、sing-box、节点、Argo、DNS、服务和子脚本调度 |
| `advanced_relay.sh` | 落地/中转、第三方节点导入、端口转发和规则管理 |
| `parser.sh` | 第三方节点链接的严格解析器，通常由中转脚本调用 |
| `xray_manager.sh` | Xray-core 安装、服务和节点管理，与主脚本共享 `clash.yaml` |

## 主要能力

- sing-box 与 Xray 双核心可独立安装、更新和运行。
- 节点创建、查看、删除、端口修改、批量创建和分享链接输出。
- VLESS、Trojan、Hysteria2、TUIC、AnyTLS、Shadowsocks、SOCKS5 等协议管理。主脚本新增 **VLESS + XHTTP + Reality** 与 **VLESS + XHTTP + TLS**（均需自维护核心 [Biao-Box](https://github.com/0xdabiaoge/sblite-core)）。
- VLESS-WS / Trojan-WS 的 Argo 临时隧道和固定隧道。
- 支持本机节点 Token 与第三方落地节点两种接入流程，并可选择多种中转入口协议。
- nftables 内核转发与 sing-box 用户态转发双引擎，按实际权限自动选择。
- IPv4/IPv6 地址、域名目标、TCP、UDP、TCP+UDP 端口转发。
- 共享状态锁、原子写入、事务快照和失败回滚，降低跨脚本并发修改造成的配置损坏风险。
- 对配置、元数据、私钥、Token 和临时文件采用收紧的权限与清理策略。

## 系统与环境

### 重点支持

- Debian / Ubuntu：systemd
- Alpine Linux：OpenRC
- 无 systemd/OpenRC 的精简环境：使用 direct 后台模式
- CPU：`x86_64/amd64`、`aarch64/arm64`、`armv7l`

脚本也包含 `yum`/`dnf` 依赖安装路径；主要适配系统为 Debian、Ubuntu 和 Alpine。

### 虚拟化与容器

- KVM、具备 `NET_ADMIN` 的 LXC：优先使用 nftables。
- 无特权 LXC、Docker、Podman：nftables 探测失败时自动降级为 sing-box 用户态转发。
- Docker/Podman 如果不是 host 网络，必须在宿主机预先发布对应的 TCP/UDP 端口；容器内创建监听并不等于宿主机端口已经开放。
- 128 MB Podman Alpine/Debian 的核心安装路径已做低内存优化；sing-box 与 Xray 会按物理内存及 cgroup 上限设置 Go 运行时软内存限制，128 MB 档约为 `40MiB`。实际可用内存仍受宿主机、页缓存和同时运行的服务影响。

## 安装与启动

```bash
(curl -LfsS https://raw.githubusercontent.com/0xdabiaoge/singbox-lite/main/singbox.sh -o /usr/local/bin/sb || wget -q https://raw.githubusercontent.com/0xdabiaoge/singbox-lite/main/singbox.sh -O /usr/local/bin/sb) && chmod +x /usr/local/bin/sb && sb
```

以后直接运行：

```bash
sb
```

首次启动会安装基础依赖并初始化状态文件，但不会强制同时安装两个核心。请按需要使用主菜单 `[15]` 安装/更新 sing-box，使用 `[16]` 安装/更新 Xray。

`[15]` 进入「安装/更新核心」后可选择：

1. 安装/更新官方最新稳定版（来自 [SagerNet/sing-box](https://github.com/SagerNet/sing-box) 的 `latest` 稳定发布，当前为 `v1.14.7`）。不写入版本锁，之后仍可通过此选项跟随官方新的稳定版。预发布（例如 `v1.15.0-alpha.x`）不会被当作最新稳定版。
2. 安装官方锁定版 `v1.14.7`（按 SagerNet 发布标签安装）。成功后写入持久官方锁，之后拒绝通过 `[1]` 升级官方核心，但仍可确认后改装 `[3]` 自维护版。
3. 安装自维护版（来自 [Biao-Box](https://github.com/0xdabiaoge/sblite-core) 的最新稳定发布，始终拉取当时仓库中的最新稳定版，不锁定某一产品号）。这不是官方锁定，也不再使用「固定版」称呼 Biao-Box。安装后支持 VLESS + XHTTP + Reality。发现方式会依次尝试 GitHub Releases 列表、`/releases/latest`、稳定标签对应的 `/releases/tags/<tag>`，以及文档约定的资产直链和 `sha256sums.txt`，以便在 Releases 列表 API 为空时仍能安装。

**VLESS + XHTTP + Reality 必须使用 Biao-Box**。官方 sing-box 没有 XHTTP 传输，无法启动该入站。安装自维护版时，脚本会把下载的 `biao-box` 安装为 `/usr/local/bin/sing-box`，并额外创建 `/usr/local/bin/biao-box` 符号链接。改为官方核心时会去掉该符号链接，以免混淆。如果 `config.json` 或 `relay.json` 里已经部署了 XHTTP 入站，`[15] → [1]` 官方最新和 `[15] → [2]` 官方锁定都会在替换官方二进制之前提示并拒绝切换；删除这些入站后才允许切回官方核心。Biao-Box 是基于官方 sing-box v1.14.7 的独立维护衍生作品，产品版本从 `1.0.0` 起算，仓库地址目前仍为 [0xdabiaoge/sblite-core](https://github.com/0xdabiaoge/sblite-core)。

已锁定旧官方核心（例如 `1.13.21` / `1.14.4`）的机器，先通过 `[13]` 更新脚本，确认结果显示「官方锁定目标：v1.14.7」，再按提示重新打开主脚本。进入 `[15]` 后可用 `[2]` 安装并更新官方锁定版；官方升级 `[1]` 仍被拒绝，`[3]` 仍可改装自维护版。较早脚本把 Biao-Box 产品号 `1.0.0` 写入锁文件的情况不会再被当成官方锁。

官方锁定状态会显示在主菜单的核心版本旁（`[官方锁定]`）。官方路径校验 SagerNet 发布标签、`sing-box-*-linux-*.tar.gz` 资产、SHA-256、二进制 `sing-box version` 以及现有 `config.json + relay.json`；自维护路径校验 Biao-Box 最新稳定发布标签、`biao-box-linux-*.tar.gz` 资产、SHA-256、二进制产品名和版本。两条路径都不会交叉使用对方的安装包。任一步失败都不会提交新核心。Biao-Box 的产品版本不能与官方 sing-box 版本号直接比较；Snell v6 等功能门槛按其所基于的上游版本（当前为 1.14.7）判断，因此官方 1.14.7 与基于该上游的 Biao-Box 都可以使用这些功能。

子脚本缺失时，主脚本会从同一仓库下载，并在覆盖或执行前检查 HTTPS 来源、非空内容、Bash shebang 和语法。

主菜单 `[13] 更新脚本` 会先下载并校验四个脚本，再逐个比较内容。四个组件都相同时会提示「四个脚本组件内容均无变化」；存在变化时会列出实际替换的组件，同一脚本版本号下的内容更新也会生效。替换过程中失败时会回滚本次改动。结果会显示主脚本路径、官方锁定目标和自维护版当前发布，按屏幕最后给出的命令重新打开脚本即可。

## 主菜单

| 分类 | 编号 | 功能 |
| --- | ---: | --- |
| 节点管理 | 1 | 添加 sing-box 节点 |
|  | 2 | Argo 隧道节点 |
|  | 3 | 查看节点链接 |
|  | 4 | 删除节点 |
|  | 5 | 修改节点（名称、地址、端口、认证、SNI/证书及协议专属参数） |
| 服务控制 | 6 | 重启 sing-box |
|  | 7 | 停止 sing-box |
|  | 8 | 查看运行状态 |
|  | 9 | 查看实时日志 |
|  | 10 | 定时重启设置 |
|  | 11 | 时间诊断、核心时间补偿及有权限环境的系统校时 |
| 配置与更新 | 12 | 检查配置文件 |
|  | 13 | 更新脚本 |
|  | 14 | DNS 设置 |
| 核心管理 | 15 | 安装/更新核心（官方最新稳定版 / 官方锁定版 / 自维护 Biao-Box） |
|  | 16 | 安装/更新 Xray 核心 |
|  | 17 | 卸载脚本 |
| 进阶功能 | 18 | 落地/中转/第三方节点导入/端口转发 |
|  | 19 | Xray 节点管理 |
| 退出 | 0 | 退出脚本 |

`[5] 修改节点` 会按实际协议显示可用项目。所有主节点均可修改名称、客户端连接地址、端口和认证信息；Reality 可更新伪装域名并轮换密钥，VLESS + XHTTP + Reality 还可修改 XHTTP 路径，VLESS + XHTTP + TLS 可更新 SNI、自签证书或自定义证书并修改 XHTTP 路径，TLS 类节点可更新 SNI、自签证书或自定义证书，WebSocket/gRPC 可修改传输路径，Hysteria2 还可调整混淆、端口跳跃和客户端带宽。保存时会统一校验 sing-box 配置并同步元数据、分享链接与 Clash/Mihomo 配置，失败则自动回滚。

## sing-box 节点协议

| 菜单 | 协议 | 说明 |
| ---: | --- | --- |
| 1 | VLESS + TCP + Reality + Vision | `type=tcp`、`security=reality`、`flow=xtls-rprx-vision` |
| 13 | VLESS + XHTTP + Reality | 需 Biao-Box；服务端 `mode=auto`，客户端链接与 Clash/Mihomo YAML 为 `network: xhttp`、`mode: stream-one`、`alpn: [h2]`、`support-x25519mlkem768: true`；`flow` 必须为空，不要叠加 Vision 或 mux |
| 14 | VLESS + XHTTP + TLS | 需 Biao-Box；自有域名 + 证书直连，或经 Cloudflare/Nginx 做 H2 回源。证书同 VLESS + WS + TLS，可选自签名或自备证书。服务端 `mode=auto`，分享链接 `security=tls`、`type=xhttp`、`mode=stream-one`、`alpn=h2`、`fp=chrome`，自签证书优先写 `pcs` 指纹；Clash/Mihomo YAML 为 `network: xhttp`、`xhttp-opts.mode: stream-one`、`alpn: [h2]`；`flow` 为空。路径以 `/` 开头，不含空白、`?`、`#`，不强制补尾斜杠 |
| 2 | VLESS + WebSocket + TLS | 支持自签名或自备证书，可输出直连/CF 场景配置 |
| 3 | Trojan + WebSocket + TLS | 支持自签名或自备证书，可输出直连/CF 场景配置 |
| 4 | VLESS + gRPC + TLS | 支持 gRPC TLS 节点创建 |
| 5 | AnyTLS / Any-Reality | 可单独创建或同时创建；Any-Reality 不写入 Mihomo `clash.yaml` |
| 6 | Hysteria2 | 支持 Salamander 混淆和端口跳跃 |
| 7 | TUIC v5 | 使用 QUIC/UDP |
| 8 | Shadowsocks | 经典 SS、SS2022、Padding、SS2022 + ShadowTLS v3 |
| 9 | 纯 VLESS + TCP | 无 TLS/Reality；新版 Xray 客户端拒绝公网地址，可改选 sing-box 客户端核心 |
| 10 | SOCKS5 | 本机创建的是用户名/密码认证节点 |
| 11 | 批量创建 | 支持多协议组合、端口规划、冲突检查和整批回滚 |
| 12 | Snell v6 | 直连，需具备 sing-box 1.14.0 或以上能力的核心（Biao-Box 1.0.0 基于 1.14.7，可以使用）；使用 TCP 监听并支持 UDP 转发 |

Snell v6 新建节点采用 `mode: default`，自动生成独立 PSK。通过主菜单查看节点可获取 sing-box／v2rayN 自定义 JSON 和 Surge 配置行，Clash Verge Rev 可使用共享 `clash.yaml`（Mihomo 1.19.34 或以上）。JSON 的本地代理默认监听 `127.0.0.1:10808`，如端口已被占用，可修改导出的本地监听端口。重置 PSK 后需重新导入客户端配置。

sing-box Shadowsocks 可选项：

- `aes-128-gcm`
- `aes-256-gcm`
- `chacha20-ietf-poly1305`
- `xchacha20-ietf-poly1305`
- `2022-blake3-aes-128-gcm`
- `2022-blake3-aes-256-gcm`
- `2022-blake3-chacha20-poly1305`
- `2022-blake3-aes-256-gcm` + Multiplex/Padding
- `2022-blake3-aes-256-gcm` + ShadowTLS v3

SS2022 会按算法生成严格长度的 Base64 密钥：AES-128 使用 16 字节，AES-256 与 ChaCha20 使用 32 字节。批量创建支持前述七种纯 SS 加密方式及 Padding 组合。

ShadowTLS 组合没有通用的单行分享链接，脚本会给出 Mihomo 配置参考，并把完整配置写入 `clash.yaml`。

## 第三方节点导入

入口：主菜单 `[18]` → 进阶转发菜单 `[3]`。

第三方导入采用“先选协议、再输入对应信息”的严格模式，不会猜测协议或静默降级传输方式。

| 选项 | 支持方式 | 约束 |
| --- | --- | --- |
| VLESS + TCP + Reality + Vision | `vless://` 链接 | 必须是原生 TCP、Reality、`xtls-rprx-vision` |
| VLESS + WebSocket + TLS | `vless://` 链接 | 必须是 WebSocket 传输层与 TLS 加密，支持 Cloudflare CDN/Argo 回源 |
| 纯 VLESS + TCP | `vless://` 链接 | 必须是原生 TCP，不能启用 TLS/Reality |
| Shadowsocks `aes-128-gcm` | `ss://` 链接 | 不接受插件或其他加密方法 |
| Shadowsocks `aes-256-gcm` | `ss://` 链接 | 不接受插件或其他加密方法 |
| Shadowsocks `2022-blake3-aes-128-gcm` | `ss://` 链接 | Base64 密钥解码后须为 16 字节；支持单密钥及服务端密钥:用户密钥 |
| Shadowsocks `2022-blake3-aes-256-gcm` | `ss://` 链接 | Base64 密钥解码后须为 32 字节；支持单密钥及服务端密钥:用户密钥 |
| HTTPS / HTTP 代理 | 链接导入 | 支持 `https://`、`http://`、`host:port`（默认 HTTPS）及 `host:port:user:password`（明文 HTTP）；HTTPS 认证代理使用 `https://user:password@host:port`，支持 `?sni=` 及 `?insecure=` 参数；选择后显示输入示例 |
| HTTPS / HTTP 代理 | 手动输入 | 显示 HTTPS/HTTP 示例，再输入服务器地址、端口、TLS (HTTPS) 与可选认证 |
| SOCKS5 无认证 | 手动输入 | 输入服务器地址和端口 |
| SOCKS5 用户名/密码认证 | 手动输入 | 输入服务器地址、端口、用户名和密码 |

手动输入的 HTTP/HTTPS 代理密码、SOCKS5 密码，以及导入 ENC2 Token 时的解密口令，改为可见输入（提示中注明“输入内容会显示在屏幕上”），避免部分手机 SSH 客户端在不回显输入时看起来无法输入或无法粘贴。请注意这些内容会显示在屏幕上并可能留在终端记录中。

Hysteria2、TUIC、VMess、Trojan、AnyTLS 等其余第三方分享链接不属于当前导入白名单；解析器会明确拒绝，而不是生成可能错误的配置。

SS2022 可导入 SIP002 明文用户信息链接；为兼容现有分享工具，也接受非标准的 Base64 编码用户信息及旧式整串 Base64 链接。带插件的链接会被拒绝；普通分享链接无法表达落地节点是否要求 ShadowTLS 或 Multiplex/Padding，因此这些附加设置不会自动启用。中转机与第三方落地机需要保持时间准确；导入成功只表示配置通过检查，仍需确认实际连通。

VLESS 导入结果都会显式写入 `network: "tcp"`。Reality 模式严格检查 SNI、公钥、Short ID、uTLS 指纹和 `flow`；WS+TLS 模式严格校验 SNI、Host、Path 与 uTLS 指纹；HTTP/HTTPS 代理作为落地节点时通过 HTTP CONNECT 转发 TCP 流量。

sing-box 中 HTTPS 代理的出站类型仍为 `http`，通过 `tls.enabled: true` 启用 TLS；中转菜单按 TLS 状态显示为 `https`。使用 `https://IP:端口` 导入域名证书代理时，需在链接中加 `?sni=证书域名`，并确保域名与实际证书匹配；`http://` 则不会启用 TLS。

导入 HTTPS 代理时，中转机先严格校验证书；若连接 IP 时只取得域名证书，脚本读取证书中的 DNS SAN 作为候选，逐个带 SNI 重新握手验证。唯一候选通过校验时自动填写 SNI；多个候选或校验失败时可手动填写 SNI 重试。取得 TLS 证书但仍无法严格验证时，用户可以明确选择仅对当前落地节点跳过证书校验（默认否）。若无法取得 TLS 证书，脚本会拒绝把 `insecure=1` 当成连通性修复。显式导入的 `?insecure=1` 保持原意并给出提示。证书探测不等于代理 CONNECT 可用，创建后仍需测试实际中转链路。

## 落地与中转

### 方式一：本机节点 Token

1. 在落地机进入主菜单 `[18]` → `[1]`，选择可导出的本机节点。
2. 脚本生成 `ENC2` 加密 Token 和独立解密口令。
3. 使用不同渠道传递 Token 与口令。
4. 在中转机进入 `[18]` → `[2]`，导入 Token 并输入口令。
5. 选择中转入口协议、监听端口、SNI 和节点名称。

新版 Token 使用 AES-256-CBC + PBKDF2，并把密文与口令分开显示。旧版 `ENC` 和 Base64 Token 仍可兼容导入，但会给出安全警告。

当前文档化的 Token 兼容范围是：原生 TCP/Reality/WS 类型的 VLESS、Trojan-WS、经典 Shadowsocks、Hysteria2、TUIC 和 AnyTLS。SS2022 会从 Token 列表中隐藏；VLESS gRPC、Any-Reality、ShadowTLS 组合和 SOCKS5 不应视为已保证的 Token 导出类型。

### 方式二：第三方落地节点

1. 在中转机进入 `[18]` → `[3]`。
2. 选择第三方节点类型并输入链接或 SOCKS5 信息。
3. 解析器和中转脚本执行双重 schema 校验。
4. 选择本机中转入口协议。
5. 脚本创建入口、落地 outbound、路由、分享链接和客户端配置。

创建中转入口时可以填写客户端实际连接的 IP 或域名；回车使用自动探测的公网 IP。该地址同时写入分享链接和 Clash/Mihomo 配置，不改变第三方落地节点地址或本机监听地址。NAT 若映射了不同的外部端口，还需按实际端口调整客户端配置并确认端口映射可达。

可选中转入口：

- VLESS + TCP + Reality + Vision（sing-box 或 Xray）
- VLESS + TCP（sing-box 或 Xray；明文入口；新版 Xray 客户端会拒绝公网地址）
- VLESS + XHTTP + Reality（中转入口可选 Xray 或自维护 Biao-Box；官方 sing-box 禁止。服务端 `mode=auto`，分享链接与 Clash/Mihomo YAML 为 `mode=stream-one`，`flow` 为空）
- VLESS + WebSocket + TLS（sing-box 或 Xray；可由 Cloudflare 代理域名回源）
- Hysteria2（可选 Salamander QUIC 混淆和端口跳跃；混淆密码会同步写入分享链接与 Clash/Mihomo 配置）
- TUIC v5
- AnyTLS
- Shadowsocks `aes-128-gcm`、`aes-256-gcm`、`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`（sing-box 或 Xray）

Reality + Vision、纯 VLESS + TCP、VLESS + WebSocket + TLS 和上述四种 Shadowsocks 入口在两种核心均已安装时会询问中转核心；仅安装其中一种时自动使用已安装的核心。XHTTP 入口在已安装 Biao-Box 与 Xray 时会询问引擎；只装其中一种时自动使用该引擎；若当前或所选引擎是官方 sing-box 则提示并拒绝创建。Xray 入口由 Xray 直接完成落地出站和路由。Hysteria2、TUIC、AnyTLS 继续使用 sing-box。Xray 的 SS2022 依赖准确的系统时间。

WS/TLS 中转入口需填写客户端连接地址、Cloudflare 对外 HTTPS 端口、本机监听端口、Cloudflare 代理域名、WebSocket 路径及回源证书。客户端连接地址填写橙云域名；使用优选 IP 时，SNI 和 WS Host 仍填写橙云域名。可将同一域名的 `/ws0`、`/ws1` 等路径通过 Cloudflare Origin Rules 分别回源至本机不同端口；脚本生成的分享链接与 Clash 配置使用 Cloudflare 对外端口，本机入站监听各自的回源端口。脚本可复制现有证书与私钥，或生成自签证书；Cloudflare Full (strict) 需要匹配域名的受信任证书或 Cloudflare Origin CA 证书，自签证书只能配合 Full。复制的证书在续签后不会自动同步，需重新导入更新后的文件。Xray 26.10.31 已对 WebSocket 传输发出弃用提示，因此长期使用 WS/TLS 入口更建议选择 sing-box 核心。

纯 VLESS + TCP 的服务端可以由 sing-box 或 Xray 运行，两者生成相同格式的分享链接。v2rayN 若选择新版 Xray 核心连接公网明文地址，会在加载客户端配置时失败；可在核心类型设置中将 VLESS 改由 sing-box 运行。该方式仍是明文传输；公网使用更建议选 Reality 等带传输加密的协议。通过加密隧道连接时，可以填写隧道内的私有地址。

XHTTP 入口导入设置了 `insecure=1` 的 HTTPS 落地时，会固定当时获取的落地证书 SHA-256 指纹；证书更新后需重新导入该中转。普通 HTTPS 落地继续验证证书和域名。Xray 出站只支持 TCP 的 HTTP/HTTPS 代理转发，无法转发 UDP。

创建、删除和修改中转路由都使用事务快照；配置检查或服务重启失败时会尝试恢复原状态。

## 端口转发

入口：主菜单 `[18]` → 进阶转发菜单 `[8]`。

进入 `[18]` 不要求先安装 sing-box 核心；第三方节点导入时可选择已安装的中转核心。查看、修改、删除 Xray 直连中转也不要求 sing-box。端口转发可在没有核心时使用 nftables 引擎，端口转发元数据继续存放在原路径，不会因此生成 sing-box 主配置。

### 自动选择引擎

脚本不是只根据“LXC/KVM/Podman”名称做判断，而是在独立临时 nftables 表中探测 NAT 规则写入能力，并在探测结束后删除该表：

- 探测成功：使用 nftables DNAT 内核转发。
- 探测失败或缺少权限：若已安装 sing-box，使用 `direct` 用户态转发；否则提示先在主菜单 `[15]` 安装核心，不写入转发规则。

因此，具备权限的 LXC 和 KVM 可以使用 nftables；无权限的 Docker/Podman 在装有 sing-box 时可使用用户态引擎。nftables 写入能力还需配合内核 IP 转发、宿主机端口发布和防火墙设置才能从外部访问。规则创建后也可以在菜单中手动切换引擎；切换涉及 sing-box 时仍要求已安装核心。

### 支持能力

- TCP、UDP、TCP+UDP
- IPv4、IPv6、域名目标
- 规则命名、查看、修改、删除、清空
- 主配置、中转配置、Xray、端口转发和 Hysteria2 跳跃范围的冲突检查
- nftables 域名目标每 1 分钟检查一次解析结果并更新规则
- nftables 规则写入独立的 `inet singboxlite` 表，减少对系统其他防火墙规则的干扰

sing-box 用户态 UDP 转发的性能通常低于 nftables，但适合没有 netfilter 权限的容器环境。

## Xray 节点管理

主菜单 `[19]` 进入 Xray 管理；`[16]` 只负责安装/更新 Xray 核心。

| 添加菜单 | Xray 协议 | 客户端提示 |
| ---: | --- | --- |
| 1 | VLESS + TCP + Reality + Vision | 客户端需支持 Reality/Vision |
| 2 | VLESS + gRPC + Reality | 客户端需支持 gRPC Reality |
| 3 | Trojan + XHTTP + Reality | Mihomo/Clash 不支持 XHTTP |
| 4 | Trojan + gRPC + Reality | 客户端需支持 gRPC Reality |
| 5 | VLESS + XHTTP + Reality | H2、空 Vision flow；生成分享链接，并写入含 `support-x25519mlkem768: true` 的 Mihomo YAML |
| 6 | VLESS + XHTTP + TLS | 可用于 CF H2 回源；生成分享链接，并写入 Mihomo YAML（`network: xhttp`、`alpn: [h2]`、`xhttp-opts.mode: stream-one`、`skip-cert-verify: true`） |
| 7 | VLESS + gRPC + TLS | 使用 CF 时需开启 gRPC 并正确配置 SSL 模式 |
| 8 | Trojan + gRPC + TLS | 使用 CF 时需开启 gRPC 并正确配置 SSL 模式 |
| 9 | VLESS + TCP | 明文传输；新版 Xray 客户端拒绝公网地址，可改选 sing-box 客户端核心 |
| 10 | Shadowsocks | AES-128/256-GCM、ChaCha20、XChaCha20、三种 SS2022 及 SS2022 + Padding |

Xray 与 sing-box 使用独立的服务和 JSON 配置，但共享 `/usr/local/etc/sing-box/clash.yaml`。删除和修改节点时只处理归属于目标节点的 YAML 项，避免误删另一核心的同名或相邻配置。
仅安装 Xray 时，Xray 管理器会先初始化这份共享 YAML；以后安装 sing-box 会复用已有的非空文件，并将新节点追加到同一配置中。

Xray 26 起，freedom 出站默认拉黑来自代理入站的私网目标（RFC1918、回环、链路本地、CGNAT 等）。这是安全默认，公网服务器应保持关闭，以免客户端探测或访问本机内网。Docker、实验室或内网落地（例如 Reality / XHTTP 回源到 `172.17.0.1` 上的源站）需要显式打开：进入 Xray 管理菜单 `[10] 配置私网目标出站`，选择允许。也可在持有状态锁的脚本环境中调用 `_xray_set_allow_private_targets on|off`。开关写入 `/usr/local/etc/xray/outbound-policy.json`，默认 `allow_private_targets` 为 `false`；初始化、启动和重启都会按该文件重放到 freedom 的 `finalRules`，不会因重启丢失，也不会在未开启时放宽默认策略。开启后仅允许上述常见私网网段，不会放开全部保留地址。使用完毕后建议改回禁止。
Mihomo 的 `support-x25519mlkem768` 是客户端配置字段，不写入 Xray 或 Biao-Box 的服务端 JSON。从 v35 / Xray 管理器 v3.1.8 起，主脚本、中转脚本和 Xray 管理器新建的 Reality 节点（包括 Biao-Box 的 VLESS + XHTTP + Reality、VLESS + TCP + Reality，以及 Xray 的 TCP / gRPC / XHTTP Reality）都会在分享链接中附加 `support-x25519mlkem768=true`，并在会写入的 Clash/Mihomo YAML 的 `reality-opts` 中设为 `true`。这是默认导出，不是服务端开关。该字段让 Mihomo 在 ClientHello 中保留 `X25519MLKEM768` 密钥份额：Xray 26.9.8+ 的 Reality 入站要求这一份额，Biao-Box 服务端同样接受。Reality 认证密钥本身仍是 X25519 ECDH（优先独立 X25519 份额，否则用混合份额中的 X25519 部分），与当前 Xray 客户端一致。主脚本修改已有 Reality 节点时会把该字段补进 YAML，并重写分享链接；不会批量改写旧链接或经第三方聚合工具生成的 YAML。不同客户端与转换器对扩展参数的处理可能不同；请以实际转换结果和连通测试为准。Any-Reality 仍不写入 Mihomo YAML。Trojan + XHTTP + Reality 仍不写入 Mihomo YAML，只在分享链接中携带该扩展参数，供支持它的 Xray 客户端使用。

## IPv6

- sing-box 和 Xray 入站默认使用 `::` 监听；是否同时接受 IPv4 取决于系统的双栈设置。
- YAML 中保留 IPv6 原始地址，分享链接中的 IPv6 使用 `[地址]` 格式。
- 端口转发可识别 IPv4/IPv6 字面量和域名解析结果。
- 最终可用性仍取决于 VPS 路由、防火墙、容器端口发布、客户端和具体协议实现；不再承诺“所有客户端完美兼容”。

## 配置与数据位置

| 路径 | 内容 |
| --- | --- |
| `/usr/local/bin/sb` | 主脚本快捷命令 |
| `/usr/local/bin/sing-box` | sing-box 核心 |
| `/usr/local/bin/xray` | Xray 核心 |
| `/usr/local/etc/sing-box/config.json` | sing-box 主节点配置 |
| `/usr/local/etc/sing-box/relay.json` | 中转和用户态端口转发配置 |
| `/usr/local/etc/sing-box/clash.yaml` | sing-box/Xray 共享客户端配置 |
| `/usr/local/etc/sing-box/metadata.json` | 主节点元数据和分享链接 |
| `/usr/local/etc/sing-box/core-version.lock` | 官方锁定版的持久版本锁，记录最近一次成功安装的官方锁定版本（当前目标为 1.14.7） |
| `/usr/local/etc/sing-box/relay_links.json` | 中转链路元数据和分享链接 |
| `/usr/local/etc/sing-box/relay_pf.json` | 端口转发规则、转发引擎和域名解析记录 |
| `/usr/local/etc/xray/config.json` | Xray 服务端配置 |
| `/usr/local/etc/xray/outbound-policy.json` | Xray 私网出站开关（默认禁止） |
| `/usr/local/etc/xray/metadata.json` | Xray 节点元数据和分享链接 |
| `/run/singboxlite/xray.pid` | direct 模式下由主脚本、Xray 管理器和中转脚本共用的 Xray PID 文件 |
| `/var/log/sing-box.log` | sing-box 应用日志（systemd / OpenRC / direct 统一写入此文件） |
| `/var/log/xray.log` | Xray 应用日志（systemd / OpenRC / direct 统一写入此文件） |
| `/var/log/singbox_argo.log` | Argo 主日志 |
| `/var/log/singbox_argo_*.log` | 按端口区分的 Argo 隧道日志 |

状态文件可能包含 UUID、密码、私钥和分享链接，请不要公开上传服务器上的配置目录。

## 安全与可靠性机制

- sing-box 使用每分钟一次的进程内 NTP 时间补偿，不要求 LXC/Podman 修改系统时间。首次部署时探测时间源并保存结果，已有安装复用有效记录，缺少记录的旧版默认配置补做一次探测。日常增删改节点、启动、重启和核心升级沿用已保存的时间源，自定义 NTP 设置和手动关闭项由用户管理。首次探测全部不可达时会提示一次并暂缓启用补偿；网络恢复或原时间源失效后，可通过 `[11] → [2]` 手动重新探测和选源。
- `[11]` 区分时间诊断、核心补偿修复和系统校时；容器不执行系统校时，不新增常驻校时程序。Xray 仍依赖系统时间，不继承 sing-box 的补偿，创建 SS2022 时会明确提示。SS2022 始终保留 30 秒时间窗口，客户端也需时间准确。
- 所有脚本共享同一把状态锁，避免主脚本、中转脚本和 Xray 脚本并发写配置。
- JSON/YAML 使用同目录临时文件、格式校验和原子替换。
- 节点创建、删除、端口修改和核心更新在关键失败时执行回滚。
- sing-box、Xray 和 yq 下载执行来源约束、SHA-256 校验和可执行性检查。
- 新核心替换前后会检查版本；已有配置存在时还会执行组合配置校验。
- 敏感配置默认按 root-only 权限保存，临时文件和运行目录会限制权限并清理。
- 脚本产生的专用日志自动回收：cron 每小时第 17 分钟执行 `cleanup-logs`；单文件达到 10MB 时保留末尾 1000 行，满 48 小时再整文件清空。覆盖 `/var/log/sing-box.log`、`/var/log/xray.log`、`/var/log/singbox_argo.log`、`/var/log/singbox_argo_*.log`、遗留的 `/tmp/singbox_argo_*.log`，以及中转脚本写入的 `/usr/local/etc/sing-box/relay_operations.log`。按大小回收时在原文件上截断并写回末尾 1000 行，不替换文件，因此正在运行、已打开该日志的 sing-box / Xray / cloudflared 之后仍写入同一个可见文件。不清理整份 `/var/log/syslog`、整个 journal 或 `/var/log/messages`；脚本通过 `logger` 写入系统日志的少量守护记录留在那里。
- systemd 下 sing-box / Xray 服务把 stdout/stderr 重定向到上述专用文件（`StandardOutput=append:`）；OpenRC 使用 `output_log`/`error_log`。进入主脚本时会检测并修复仍指向 journal 的旧服务文件。
- 固定 Argo 隧道的 cloudflared 改为以追加方式（`>>`）写 `/var/log/singbox_argo_<端口>.log`，启动前仍会先清空该文件。旧版本用 `>` 启动且一直未重启的固定隧道，回收后它的写入位置仍停在旧偏移，会在日志中留下不占磁盘的空洞，文件大小看起来又变大；重启一次该隧道后恢复正常。
- VLESS/Trojan 等可能由 Xray 核心运行的自签 TLS 分享链接优先输出 `pcs` 固定证书，不再同时输出新版 Xray 已拒绝的 `insecure` 参数。普通 AnyTLS 由 sing-box 核心运行；v2rayN 7.24.9 导入分享链接时虽读取 `pcs`，生成 sing-box 出站时却不应用它，因此默认自签证书的 AnyTLS 链接使用 `insecure=1`，与 Clash YAML 的 `skip-cert-verify: true` 一致。该方式会跳过证书身份验证；需要验证身份时请使用自有域名与受信任证书，或继续使用 Any-Reality。
- 第三方解析器只输出最小允许 schema，中转脚本会再次校验字段和值。

## 更新日志

以下记录保留项目历次主要修改。早期条目描述的是当时实现；如果与当前功能不同，应以前文的当前支持范围为准。

### 2026.12.23

- 脚本 `v39` 修正：按大小回收改为原地截断并写回末尾 1000 行，不再用临时文件 `mv` 替换日志，避免运行中的服务继续写已删除的旧文件、路径上的日志不再增长。清理清单加入 `/usr/local/etc/sing-box/relay_operations.log`，Argo 守护进程的按大小回收与每小时清理、48 小时清空使用同一份清单。固定 Argo 隧道改为以 `>>` 追加写日志。
- 脚本 `v39`：为脚本自身产生的日志补齐自动清理与回收。systemd 下 sing-box / Xray 改为 `StandardOutput/StandardError=append` 写入 `/var/log/sing-box.log` 与 `/var/log/xray.log`；OpenRC 的 Xray 补 `output_log`/`error_log`；进入主脚本时迁移仍输出到 journal 的旧服务文件。`cleanup-logs` 每小时按 10MB 阈值截断（保留末尾 1000 行），满 48 小时清空专用日志文件；覆盖 Argo 与遗留 `/tmp/singbox_argo_*.log`。不整份清空 syslog、整个 journal 或 messages。
- 脚本 `v38`：新建主配置写入 `log.level=warn`；存量机器在进入主脚本或升级/切换核心时，若合并后仍缺少有效级别且未 `disabled`，则仅向主配置补 `warn`，保留已有级别、禁用状态与其它自定义 log 字段；候选配置先与真实 `relay.json` 组合校验再原子替换。
- 目的：避免上游在缺省级别时落到 TRACE，经 journal/syslog 占满系统盘。不改核心、不改 logrotate、不在安装升级流程中清理现场 syslog。

### 2026.12.15

- sing-box 侧 `[1] 添加节点` 新增 `[14] VLESS + XHTTP + TLS`，用于自有域名 + 证书直连，或经 Cloudflare/Nginx 的 H2 回源（Reality 无法过 CDN）。创建前检查必须是 Biao-Box，官方 sing-box 会被拦截；证书沿用 VLESS + WS + TLS 的自签名或自定义证书流程。入站为标准 TLS（`alpn: ["h2"]`）加 `transport: {type: xhttp, mode: auto}`，`flow` 为空；分享链接使用 `security=tls`、`type=xhttp`、`mode=stream-one`，自签证书优先写 `pcs` 指纹；同时写入 Mihomo YAML（`network: xhttp`、`mode: stream-one`、`alpn: [h2]`）。节点识别、查看链接、修改（名称、地址、端口、UUID、SNI/证书、XHTTP 路径）、删除均支持该类型。切回官方核心前的 XHTTP 检查按 `transport.type == "xhttp"` 判断，已覆盖该类型。
- 中转第三方导入中手动输入的 HTTP/HTTPS 代理密码、SOCKS5 密码，以及导入 ENC2 Token 时的解密口令，由不回显输入（`read -s`）改为可见输入。此前在部分手机 SSH 客户端上输入不显示，容易被误认为无法输入。同时修正 SOCKS5 和 HTTP 代理密码输入后的换行：该换行原先被命令替换收集，屏幕上不换行，导致“已解析落地节点”等提示接在密码行后面。
- 主脚本版本号 `36` → `37`。

### 2026.12.03

- 主菜单 `[15] → [3]` 安装自维护 Biao-Box 时改为始终拉取 `0xdabiaoge/sblite-core` 的最新稳定版，不再把某一产品号（例如 `v1.0.0`）当成安装目标。菜单和脚本更新提示也不再展示锁定产品号。发现最新稳定版时，会依次尝试 GitHub Releases 列表中的最高 `vX.Y.Z`、`/releases/latest`、稳定标签对应的 `/releases/tags/<tag>`，以及文档约定的资产直链和 `sha256sums.txt`，以便在 Releases 列表 API 为空时仍能安装。官方锁仍然只阻止 `[1]`，不会挡住 `[3]`。
- 主脚本版本号 `35` → `36`。

- 恢复并拆分主菜单 `[15]`：`[1]` 安装/更新官方最新稳定版（SagerNet/sing-box，跟随 latest，当前 v1.14.7）；`[2]` 安装官方锁定版 v1.14.7；`[3]` 安装自维护版 Biao-Box（`0xdabiaoge/sblite-core` 最新稳定版，不锁定某一产品号），不再称作固定版，也不占用官方锁。`SINGBOX_FIXED_VERSION` 恢复为官方锁定目标 `1.14.7`。
- 官方锁只阻止 `[1]` 官方升级；锁定后仍可确认并改装 `[3]` 自维护版。安装官方核心时校验 SagerNet 资产与 `sing-box version`；安装自维护版时校验 `biao-box-*` 资产与 Biao-Box 产品名，两条路径不交叉使用安装包。
- 主脚本版本号 `31` → `32`。
- 若 `config.json` 或 `relay.json` 已部署 XHTTP 入站，从 Biao-Box 改装回官方最新或官方锁定版会在替换官方二进制之前提示并拒绝；删除这些入站后才允许切换。
- 中转菜单 `[3]` VLESS + XHTTP + Reality 入口对 Xray 和自维护 Biao-Box 开放；官方 sing-box 仍禁止。两种允许的引擎服务端使用 `mode=auto`，分享链接与 Clash YAML 使用 `mode=stream-one`、空 flow。
- 主脚本版本号 `32` → `33`。
- 中转 XHTTP 的 Clash/Mihomo YAML 按引擎读取 UUID 与 Reality short-id：Xray 从 Xray 入站提取，Biao-Box 从 sing-box 入站提取，避免 Biao-Box 节点写出空 short-id 导致 Reality 失败。
- Xray 的 VLESS/Trojan + XHTTP 路径在写入服务端配置、分享链接和 Clash YAML 时统一补齐尾斜杠，与 Xray 26 的路径校验一致，避免客户端请求 404。
- 主脚本版本号 `33` → `34`。
- 默认导出 `support-x25519mlkem768`：主脚本的 VLESS + XHTTP + Reality、VLESS + TCP + Reality 以及 Any-Reality 分享链接，中转里原先漏掉的 Biao-Box / 官方核心 VLESS + Reality 入口，以及 Xray 管理器中 TCP / gRPC Reality（含 Trojan）分享链接，都与已有的 XHTTP 导出对齐。Clash/Mihomo YAML 同步写入该字段；修改主节点时也会补上。Biao-Box 服务端本身已接受带 MLKEM 份额的 ClientHello，无需新的核心产品版本。
- 主脚本版本号 `34` → `35`；Xray 管理器 `3.1.7` → `3.1.8`。

- 主脚本 `start`/`restart` 前若缺失 systemd/OpenRC 服务文件，会先调用 `_ensure_service_files` 补齐，避免全新主机创建节点时因 `Unit sing-box.service not found` 整笔回滚。已有服务文件不重写。
- Argo 固定隧道在确认 Public Hostname 之后改为按回车继续（`_read_continue_key` 读完整行）。原先 `read -n 1` 会把随后的换行留给下一个输入，自定义节点名称被吃掉而落到默认名。其它“按任意键继续”的暂停同样改为按回车，避免回车残留进入后续菜单。
- 主脚本版本号 `30` → `31`。

- `advanced_relay.sh` 的 `_atomic_modify_json` 与主脚本统一契约，支持 `--arg` / `--argjson`。先加载中转库再添加本机节点时，元数据写入不再因 `$tag` 未定义而整笔回滚。
- 修复 Argo 固定隧道 Token 提取正则：原先只接受 base64url 字符，会截掉官方 Token 末尾的 `=` 填充或在 `+` `/` 处提前截断，导致 cloudflared 报 Token 无效。现在同时识别 JWT 与标准 Base64 Token，并仍可从安装命令中抽出 Token。
- Xray 管理器新增 `[10] 配置私网目标出站`：默认保持 Xray 26 禁止私网出站的安全策略；Docker / 内网场景可显式开启，策略写入 `outbound-policy.json` 并在启动、重启时重放。
- 修复 Xray 纯 VLESS + TCP 创建事务在管道或命令替换去掉末尾换行时，把可选输入的 EOF 误当成失败并回滚的问题。
- 自维护核心对外产品名改为 **Biao-Box**，随后产品版本改为从 `v1.0.0` 起算，`version` 输出为 `Biao-Box version 1.0.0`。安装包与二进制名为 `biao-box`，发布标签为 `v1.0.0`。GitHub 仓库名仍为 `sblite-core`。代码基于官方 sing-box v1.14.7，不是官方版本。
- `[15]` 安装/更新菜单与相关校验已切换到 Biao-Box 产品名、`vX.Y.Z` 标签和 `biao-box-*` 资产名。已安装旧版 `1.14.7-sblite.1` 或 `1.14.7-biaobox.1` 的机器需要先更新脚本，再安装新固定版。
- Snell v6 等按核心版本判断的功能改为使用上游能力版本：Biao-Box 1.0.0 视为具备 sing-box 1.14.7 的能力，不会因产品号 1.0.0 被拒绝。

### 2026.12.02

- 主脚本新增 VLESS + XHTTP + Reality（菜单 [13]），服务端 `mode=auto`，分享链接与 Clash/Mihomo YAML 使用 `mode=stream-one`，`flow` 为空。
- 核心安装/更新改为下载自维护核心固定版 `1.14.7-sblite.1`（当时产品名为 sblite-core）。官方 sing-box 不能运行该 XHTTP 入站。
- 修正 Xray 管理器中 VLESS + XHTTP + Reality 分享链接原先写 `mode=auto`、与 YAML 的 `stream-one` 不一致的问题。

### 2026.11.17

- sing-box 固定核心从 `1.13.21` 更新至 `1.14.4`。已锁定旧版的机器可通过 `[15] → [2]` 安装新固定版，核心通过配置检查并成功启动后才会更新版本锁。
- 新增 Snell v6 直连节点，默认使用 `mode: default` 并为每条节点生成独立 PSK。支持 TCP 监听、UDP 转发，以及 Mihomo YAML、sing-box 自定义 JSON 和 Surge 配置行导出。Mihomo 客户端需使用 `1.19.34` 或以上版本。
- `[13] 更新脚本` 现在会逐个比较四个组件的内容。内容相同时提示无变化，有变化时列出实际替换的组件。更新结果会显示主脚本路径和固定核心目标，方便在重新打开脚本前核对。

### 2026.11.04

- 进阶中转与端口转发菜单统一在结果显示后等待一次回车，避免成功或错误提示被下一轮菜单清屏；取消操作和返回上级菜单不增加等待。

### 2026.11.03

- Xray 节点管理新增 `[5] VLESS + XHTTP + Reality`：生成随机路径、Reality 密钥和分享链接，使用空 flow，并通过既有配置校验、服务重启及失败回滚流程提交。
- Xray 管理器生成的 Mihomo Reality 节点配置补充 `support-x25519mlkem768: true`；VLESS + XHTTP + Reality 同时输出 H2 / stream-one 的 YAML 条目，并在分享链接中携带同名扩展参数。分享链接导入流程仍取决于客户端或订阅转换器。
- Xray 添加节点菜单按分组顺序连续编号：Reality `[1-5]`、TLS `[6-8]`、Shadowsocks `[9]`，选项分发与文档同步调整。
- 主菜单 `[18]` 允许在未安装 sing-box 时进入；中转节点操作仍要求核心。端口转发按实际 nftables 写入能力选择引擎，具备能力时可独立使用内核转发，受限环境缺少核心时明确提示安装后再创建用户态规则。

### 2026.10.31

- 修复 Alpine 上 BusyBox 自带 `crontab`/`crond` 导致 Argo 守护误以为开机自启已就绪的问题：实际运行 OpenRC 时按需安装可用的 cron 服务，校验其已加入 `default` 运行级别且处于运行状态；启用失败则拒绝创建没有重启自愈能力的 Argo 节点。已有 Argo 节点在更新后首次打开管理脚本时也会补齐守护；无 OpenRC PID 1 的容器仍需在容器启动流程中运行 cron。

### 2026.10.30

- Argo 守护改为识别 `cron` 和 `crond` 两种进程名，避免服务已启动却被误判为失败；隧道创建只在保存节点后检查一次守护，手动重启时先确认守护可用。
- 脚本管理的 NTP 状态仅在首次探测、可达状态变化或配置变化时提示；普通节点操作仍会进行启动前探测，但不会反复打印相同的成功信息。
- 第三方 HTTP/HTTPS 落地节点导入显示具体链接与手动输入示例；HTTPS 在写配置前探测证书、验证可用 SNI，并仅在取得证书且用户明确确认时允许逐节点跳过校验。

### 2026.10.29

- Hysteria2 中转入口新增可选 Salamander QUIC 混淆，自动生成混淆密码，并同步写入服务端入站、分享链接和 Clash/Mihomo 配置；端口跳跃范围也同步写入客户端 YAML 的 `ports` 字段。

### 2026.10.24

- 中转入口新增客户端连接地址选择，支持 IPv4、IPv6 和域名；解决出口 IP 与入口 IP 不同或有多个入口地址时，分享链接和 Clash/Mihomo 配置写错地址的问题。
- Argo 元数据同步改为逐条 JSON 读取，避免 VLESS 空密码字段造成错位；根据原始 WS 路径识别并重建已有的异常分享链接。
- Alpine 的 cron 启动在 OpenRC 服务不可用时回退直接运行 `crond`，同时保留正常 OpenRC 环境下的开机启用设置。无 init 的容器仍需在容器启动流程中运行 cron，才能保证容器重启后持续守护。

### 2026.10.22

- PR #18 修复 Argo 节点预览在进入子菜单后分享链接被污染的问题：`_sync_argo_early_data()` 改为逐条紧凑 JSON 读取，避免 VLESS 的空 `password` 字段使后续字段错位；异常 `path` 不再参与链接重生成。旧逻辑持久化的是错误的 `share_link`，元数据 `path` 通常仍保留原值。
- PR #18 为 Alpine 容器中不可用的 OpenRC cron 服务加入直接启动 `crond` 的回退路径。

### 2026.09.05

- 修复 SS2022 在漂移时钟及容器中的时间补偿策略：默认 NTP 从 `30m` 调整为 `1m`，取消按 Podman 名称删除默认 NTP，加入有界探测与备用源、旧默认配置迁移、自定义配置保护及时间诊断；系统校时不再在容器中尝试修改宿主机时间。
- 修复 DDNS 端口转发在 cron 精简环境下找不到 `nft`、导致域名 IP 已变化但规则未同步的问题；已有定时任务更新脚本后即可生效，并补充解析、规则更新、回滚与持久化失败日志及失败退出状态。
- sing-box 与 Xray 的 Shadowsocks 创建菜单统一补齐 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`、`xchacha20-ietf-poly1305` 和三种 SS2022 加密方式，并保留原有 Padding、ShadowTLS 组合。
- SS2022 改为按算法生成严格长度的 Base64 密钥：AES-128 使用 16 字节，AES-256 与 ChaCha20 使用 32 字节；sing-box 批量创建同步支持七种纯 SS 加密方式。
- sing-box `[5] 修改节点` 在重新生成 Shadowsocks 认证信息时复用相同的密钥规则，并同步更新服务端配置、元数据、分享链接与 Clash/Mihomo 配置。

### 2026.09.04

- 修复 sing-box 1.14 在部分 Linux/systemd-resolved 环境中使用 local DNS 时查询可能阻塞 10 秒的问题；新配置默认启用 `prefer_go`，旧配置启动时自动迁移并保留原 DNS 地址与解析策略。
- 继续收紧 128 MB 容器安装路径：Debian 依赖改为逐包、无 recommends、无 dpkg PTY 安装；Podman 默认配置不再启用容易因 UDP 123 受限而阻塞启动的 NTP。
- 修复服务启动继承共享锁文件描述符、systemd 失败状态未清理，以及 Argo 临时节点空字段错位导致名称和凭据元数据串位的问题。
- Argo 临时隧道改为结合系统解析与 Cloudflare DoH 确认域名已经完成 DNS 发布后才提交；首个域名未发布时会清理并自动重试一次，避免本机负缓存误判或生成表面成功但无法解析的节点。
- 修复主卸载先删元数据后停 Argo、遗留 sing-box/Xray 服务与定时器、以及误删用户 MOTD 分隔行的问题；卸载现在按进程、规则、服务、状态的依赖顺序清理。
- 批量创建进一步校验单一端口范围和 Shadowsocks 选项，避免畸形范围或 Shell 通配符参与拆词；任何非法输入都会在写配置前拒绝。
- 管理脚本更新改为四个组件全部预下载、校验后再统一提交；任一组件失败会保持整组旧文件，并拒绝把较新的本地版本自动降级。
- 修复 Alpine/BusyBox 下 Xray 原子 JSON 临时文件模板不兼容；自签 TLS 链接优先使用证书指纹，兼容已移除 `allowInsecure` 的新版 Xray。
- 修复 Podman 低内存安装跳过 `cron` 后 Argo 节点缺少自动守护的问题：仅在使用 Argo 时按需安装并启动 cron；守护创建失败会回滚节点，避免留下无法自愈的半成品配置。
- sing-box 与 Xray 统一加入基于物理内存、cgroup `memory.max`/`memory.high` 的 `GOMEMLIMIT`；128 MB 档由 `48MiB` 收紧到约 `40MiB`，并覆盖 systemd、OpenRC、direct 三种启动方式。

### 2026.09.03

- sing-box 核心安装加入二级选择：可跟随最新稳定版，或安装并永久锁定 `1.13.21` 固定版；锁定后拒绝后续核心升级。
- 固定版与最新版统一校验官方发布状态、精确资产名称、SHA-256 和二进制实际版本，并继续保留组合配置检查、服务启动验证及失败回滚。
- 按 sing-box 1.14 移除项复核配置：保留 1.12+ typed DNS 和 `default_domain_resolver`，清理已失效的旧版 DNS 兼容环境变量。

### 2026.09.01

- sing-box 与中转入口统一明确为 `VLESS + TCP + Reality + Vision`，并保留旧内部标签以兼容已有节点。
- 第三方导入收敛为 VLESS Reality Vision、纯 VLESS TCP、SS AES-128/256-GCM 四个链接选项，以及无认证/带认证两类手动 SOCKS5。
- VLESS 解析结果显式写入 `network: "tcp"`；中转 schema 同步拒绝缺少 network、非 TCP 传输及不符合所选类型的节点。

### 2026.08.31

- 修复 128 MB Podman Alpine 安装 sing-box 时可能被 OOM Kill：跳过容器中无效的可选依赖，改为流式下载、校验和解压，并清理中断安装的临时目录。
- 端口转发改为实际写入测试规则的 nftables 能力探测：LXC/KVM 有权限时使用 nftables，Podman 等受限容器自动降级为 sing-box 用户态转发。

### 2026.08

- 增加跨脚本共享锁、原子 JSON/YAML 写入、事务快照和失败回滚；修复 Xray 双栈监听迁移、YAML 精确删除和端口联动更新。
- 加固核心与工具下载校验、候选配置检查、旧核心回滚，以及 PID、日志、证书、Token、元数据、临时文件和运行目录权限。
- 完善主节点、中转、Xray、端口转发和 Hysteria2 跳跃范围之间的冲突识别；nftables 域名目标刷新调整为每分钟执行并支持 IPv4/IPv6。

### 2026.07.27

- 连接日志加入自动清理，避免小磁盘机器日志占满空间；主菜单加入 sing-box DNS 设置。

### 2026.06.11

- Argo 加入 Early Data；sing-box 新增 VLESS + gRPC + TLS；TLS 节点链接加入自签证书 SHA-256 指纹，并分别输出直连与 Cloudflare 场景链接。

### 2026.05.29

- 端口转发由 iptables 迁移到 nftables；受限 Podman 容器继续使用 sing-box 用户态转发；补充主节点、中转和 Hysteria2 跳跃范围的端口冲突检查。

### 2026.05.24

- 依赖改为首次安装和缺失时检查，减少重复执行包管理器；AnyTLS 增加 Any-Reality 创建选项。

### 2026.05.04

- 优化 Docker/Podman Alpine、Debian 安装流程和低内存解压；简化 sing-box/Xray 安装流程；将时间同步拆分为主菜单独立功能。

### 2026.04.26

- 完善当时的 iptables 内核转发与 sing-box 用户态转发组合；修复 LXC 环境的 Hysteria2 端口跳跃遗留问题。

### 2026.04.07

- iptables 转发加入域名目标和定时解析刷新；新增 SS2022 + ShadowTLS v3 组合，并通过 `clash.yaml` 提供客户端配置。

### 2026.03.24

- 当时加入 LXC/KVM 环境识别：LXC 使用 sing-box TCP 转发，KVM 使用 iptables TCP+UDP 转发；同时精简交互流程。该引擎策略后续已被 nftables 能力探测替代。

### 2026.03.08

- 移除快速三节点部署；核心改为按需手动安装；修复 Argo 隧道小概率未触发进程守护的问题。

### 2026.03.04

- 修复 Hysteria2 端口跳跃和中转仅监听 IPv4 的问题；sing-box/Xray 统一补充经典 SS、SS2022、Padding 及 Base64 分享链接处理。

### 2026.03.01

- 适配 sing-box 1.13 DNS 结构并保留逃生环境变量；Alpine 改用 musl 核心；显示 sing-box/Xray 版本；端口转发规则支持命名。

### 2026.02.24

- 中转脚本加入 sing-box 用户态端口转发；修复第三方域名节点因默认 DNS 选择造成的连通问题，解析 DNS 改用 Cloudflare。

### 2026.02.21

- 新增 `xray_manager.sh` 和 Xray-core 双核心管理，支持 8 种 Xray 节点；主菜单加入 Xray 状态；增加 XHTTP/gRPC TLS 等 Cloudflare 回源协议。

### 2026.02.15

- 完成主脚本、中转脚本和解析器的进一步重构；加入批量节点部署、端口数量计算、连续端口输入及冲突检查。

### 2026.02.06

- 项目拆分为 `singbox.sh`、`advanced_relay.sh`、`parser.sh`；扩展落地 Token 和第三方节点中转流程；主菜单加入 Argo 状态，Argo 端口支持自定义。

### 2026.02.02

- 节点创建成功后直接显示分享链接；当时新增 SS2022 AES-128-GCM + Padding；默认伪装域名由微软域名调整为苹果域名。

### 2026.01.27

- 优化测速时的内存回收，降低 sing-box 被杀死的概率；简化 Hysteria2 带宽参数；调整 AnyTLS Padding 以兼顾伪装和性能。

### 2026.01.25

- 加入 Argo 固定隧道，可直接从 Cloudflare 提供的 Windows/Linux 命令中提取完整 Tunnel Token。

### 2026.01.19

- 加入定时重启和时区提示；曾加入快速三节点部署，后续已于 2026.03.08 移除。

### 2026.01.13

- 加入 Hysteria2 端口跳跃和应用层多端口监听，改善 LXC/NAT 环境兼容性；同步优化主脚本与子脚本交互。

### 2026.01.09

- VLESS-WS-TLS、Trojan-WS-TLS 新增自签证书部署；加入 Argo 临时隧道，并针对 128 MB Debian/Alpine 做初步低内存适配。

### 2025.12.14

- 新增 AnyTLS 节点及 AnyTLS 中转入口；修复生成落地 Token 时重新获取 IP，改为保留节点创建时使用的地址。

