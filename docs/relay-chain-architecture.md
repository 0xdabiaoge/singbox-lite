# 中转链路实现说明与改进路线

> 范围：`advanced_relay.sh`（主菜单 `[18]` 进阶转发），对应脚本版本 v34（入口复用与地址选择同步落地后）。
> 行号基准：本分支（`singbox.sh` v136），行号会随改动漂移，检索时以**函数名 + `# ---` 锚点**为准。
> 本文是实现与设计记录，用于改造评审；面向用户的操作说明见 README 的「落地与中转」「端口转发」。

## 1. 一句话结论

链路被实现为「本机入口 `inbound` + 一条 `route` 规则 + 指向落地的 `outbound`」，两跳之间**不做代理嵌套**。跨机只搬运一份加密的 `outbound` 描述（Token）；P0-2 之后落地侧会为该 Token 追加一个专属用户，落地机因此不再是零改动。可靠性由事务快照 + 组合校验 + 单次重启兜住；剩余缺口是**多跳的可表达性**与**两机之间的撤销联动**。

## 2. 现状：两条实现线

| 实现线 | 菜单 | 传输方式 | 适用对象 |
| --- | --- | --- | --- |
| 协议级两跳链路 | `[18]` → `[1]` / `[2]` / `[3]` | 入口协议 → 落地协议，各跳独立加密 | 代理流量（TCP，部分支持 UDP） |
| 内核级端口转发 | `[18]` → `[8]` | nftables DNAT，或 sing-box `direct` + `override_*` | 任意 TCP/UDP 服务（不限代理） |

### 2.1 协议级两跳：数据流

```
客户端 ──(入口协议: VLESS-Reality / Hysteria2 / TUIC / AnyTLS / Shadowsocks)──▶ 中转机 inbound
                                                                                 │
                                           route 规则 {inbound: <in-P>, outbound: relay-out-P}
                                                                                 ▼
                                                                        中转机 outbound（落地凭据）
                                                                                 │
客户端 ◀──────── 落地机原有的 inbound（未被脚本修改）◀───────────────────────────┘
```

- 入口与落地各有一层自己的加密与握手，链路上**没有第二层嵌套代理**；
- 路由是单跳映射，故障域只有两个：入口可达性、中转→落地可达性。

### 2.2 落地机侧：Token 打包（`_landing_config`，约 1728 行起）

1. 枚举 `config.json` 的 `.inbounds[]`（排除 `direct` 标签、隐藏 SS2022）——`inbounds` 即"可导出为落地"的候选集；
2. 推断客户端应连接的地址：优先按监听端口回查 `clash.yaml` 里的 `.server`，否则用自动探测的公网 IP；inbound 监听 `127.0.0.1` 时强制回环（适配层场景）；
3. 按 `type` 分派，把 inbound 的参数**反向**拼成 outbound：VLESS 的 uuid/flow、Reality 的公钥与 shortId（取自 `metadata.json`）、SNI（缺失时兜底）、WS 的 `path`/`Host`、Hysteria2 的 Salamander 混淆；
4. 加密成 `ENC2:<密文>`，口令为独立生成的 32 字节十六进制，AES-256-CBC + PBKDF2，口令经 `fd:3` 传入而不进 argv；旧版 `ENC:` 与裸 Base64 只保留导入兼容。

产物是**一段带 `token_version` 的信封 + 一份口令**。P0-2 之前落地机侧没有任何状态写入；现在生成 Token 会先给目标 inbound 追加专属用户并写 `relay_tokens.json` 台账，见 2.7。

### 2.3 中转机侧：入口生成与路由（`_finalize_relay_setup`，约 2489 行起）

`[2]`（导入 Token，`_relay_config`）与 `[3]`（导入第三方节点，`_import_link_config`）都收敛到这一个函数。入参只有两个：落地 outbound JSON 与落地元信息 JSON（`_relay_landing_meta` 打包的 `token_id`/`token_scope`/`landing_inbound`，第三方导入时为空），`dest_type`/`dest_addr`/`dest_port` 由函数自己从 outbound 派生，调用方不再重复解析：

1. 校验落地地址/端口与 outbound 结构（`type`/`server`/`server_port` 完整性），HTTP 落地额外区分 https 并提示不支持 UDP；
2. 选择入口来源：`[1]` 新建入口走 `_relay_prompt_new_entry`（交互与材料生成），`[2]` 复用主配置已有节点，`[0]` 取消；
3. 新建入口：选择协议（5 种）；UDP 协议连带决定监听网络类型，并做两项互斥检查：
   - 入口端口不得落在已有 Hysteria2 端口跳跃范围内；
   - 该入站 tag 不得已被 WARP 出口绑定（否则两条规则并存、只有先匹配的生效）；
4. 生成入口材料：VLESS-Reality 用 `generate reality-keypair`；Hysteria2/TUIC/AnyTLS 生成**自签 EC 证书**（入口 SNI 默认值）；客户端连接地址由 `_relay_choose_connect_addr` 给出（多 IPv4/IPv6 编号选择，与主面板同源）；
5. 拼三份表示：sing-box `inbound`、分享链接、Clash/Mihomo `proxy`；tag 固定为 `<协议>-in-<监听端口>` 与 `relay-out-<监听端口>`；
6. 事务提交：`relay.json` 追加 inbound（仅新建）/outbound/rule，`relay_links.json` 记录分享链接、落地信息与入口归属，`clash.yaml` 追加节点并挂进分组（仅新建）；随后组合校验 + 单次重启；Hysteria2 端口跳跃在重启后追加 nft 重定向规则。

### 2.4 运行时：双配置装载

服务以 `sing-box run -c config.json -c relay.json` 启动（见 `singbox.sh` 的服务文件与启动路径），两份配置在**同一路由平面**合并，因此一条 `route` 规则即可完成两跳。所有写入都必须通过 `sing-box check -c config.json -c relay.json` 的组合校验（`_check_combined_config`），不能只验主配置。

`relay_links.json` 是附注状态：以入站 tag 为键，存分享链接、落地地址、监听端口、跳跃范围，供「查看/删除/改端口」显示。它不参与路由，但删除和改端口依赖它定位，属于需要与配置同步维护的第二份真相。

### 2.5 内核级端口转发（`[18]` → `[8]`）

- 引擎探测不是按虚拟化名称猜：实际尝试写一条 nft 测试规则，成功才走内核转发，否则降级为 sing-box `direct` 入站 + `direct` 出站 + `override_address`/`override_port` 规则；
- nft 规则集按 `listen_port` 生成带注释的三类规则（prerouting DNAT、forward 双向 accept、postrouting masquerade），并集中落到 `/etc/nftables.d/singboxlite.nft`；刻意**不在 output 链**按目标端口做 DNAT，避免改写本机访问远端同端口连接；
- 目标是域名时先解析并按地址族生成规则，并可用 cron 做 DDNS 刷新；容器环境额外提示宿主机端口发布。

### 2.6 事务与回滚（`# --- 中转持久事务 ---` 块）

- 快照清单：`relay.json`、`relay_links.json`、`clash.yaml`、每个已存在 tag 的 `*.pem`/`*.key`，跳跃端口时还有 nft 规则集；
- 新建流程中尚未落地的证书以"原本不存在"记录，回滚时摘除而不是覆盖；
- 流程：`_state_lock_acquire` → `_txn_begin` → `_txn_snapshot_*` → `_txn_activate` → 写入/校验/重启 → `_txn_finish`；任一步失败走 `_txn_rollback`；
- EXIT/INT/TERM 由 `_relay_exit` 收尾：先清理探测进程，再按 `RELAY_TX_ACTIVE` 回滚未完成事务；恢复失败会置 `RELAY_TX_BLOCKED`，停止后续写入；
- 其他模块存在待恢复事务时（`_relay_assert_no_foreign_pending`），中转写入直接拒绝。

### 2.7 落地侧凭据作用域（`# --- 中转凭据作用域 ---` 块）

- 生成 Token 前给目标 inbound 追加一个 `relay-<12 位十六进制>` 用户；新凭据由 `sing-box generate` 产出，字段形状沿用该 inbound 的 `users[0]`（有 `uuid` 换 uuid、有 `password` 换 password、两者都有就都换），因此新增协议只要 inbound 支持 `users[]` 就自动可用。
- 台账 `relay_tokens.json` 以编号为键，记录协议、inbound tag、用户名与创建时间；`[18]` → `[9]` 列出编号与在册状态，节点或用户已不存在时标为 `stale`。
- 绑定与撤销都在事务内：`_txn_restore_state` 为此新增 `landing` 类型，快照覆盖 `config.json` 与 `relay_tokens.json`，失败回滚到原配置。
- 根密码型 Shadowsocks 与 HTTP/HTTPS 代理入口没有 `users[]`，仍复用节点自身凭据，只能靠改节点密码收回。

### 2.8 跨机撤销闭环（中转侧 `relay_token_refs.json` + `[10]` + `[9]` 批量粘贴）

- 为什么仍然不做自动回调：中转机主动通知落地机需要落地机常驻服务 + 认证，等于给落地机再开一个入口，违背最小攻击面；两台机器之间继续只靠人搬运编号。
- 中转侧台账 `relay_token_refs.json`：`{"<编号>": {state: active|released, label: <链路节点名>, created_at, released_at}}`。`_finalize_relay_setup` 在提交前登记 `active`；`[5]` 删除与 `[7]` 清空在提交前把对应编号改成 `released`，写入失败即回滚整笔事务。快照键 `refs` 已加入 `relay` 类型事务，回滚会一并还原。
- `[10] 中转机：待回收凭据清单`：只列 `released` 项，输出编号、标签与释放时间；`[C]` 在操作者确认已回收后清空清单（中转机无法自行判断落地侧状态）。
- `[9]` 批量粘贴：输入纯数字仍按序号处理；其它输入经 `_relay_scope_parse_ids` 提取所有 12 位十六进制编号（大小写与分隔符不限），确认后逐个调用 `_relay_scope_unbind` 并汇报成功/失败数。批量撤销是逐条事务，每条都可能触发一次服务重启。

### 2.9 多跳：落地节点来源枚举

- `_landing_inbound_candidates` 先列 `config.json` 的 inbounds、再列 `relay.json` 的入口；菜单在同一份列表里用 `[主配置]` / `[中转入口]` 标注来源，中转入口额外显示 `relay_links.json` 里的链路名。
- `_landing_inbound_source <tag>` 按 tag 是否出现在 `relay.json` 判定来源，该结论同时决定凭据写回哪份文件。
- `VLESS+Reality` 的中转入口在 inbound 里只有 `private_key`，公钥与 shortId 由 `_landing_reality_link_params` 从 `relay_links.json` 的分享链接回查；主配置节点仍读 `metadata.json`。
- `_relay_scope_bind` / `_relay_scope_unbind` 增加来源参数（`main|relay`），缺省 `main` 以兼容旧调用；台账新增 `config` 字段，旧记录缺该字段按 `main` 处理。
- `_relay_scope_txn_snapshot <dir> relay` 改为快照 `relay.json` + `relay_tokens.json` 并登记类型 `landing-relay`；`_txn_restore_state` 对应要求 `(relay tokens)`，`relay` 键仍触发恢复后重启。
- 落地仍不支持 Shadowsocks 根密码型入口的专属用户（该 inbound 没有 `users[]`），此时复用节点自身凭据并给出警告——与主配置节点行为一致。

### 2.10 Token 格式：ENC3 与错误分因

- 前缀与结构：`ENC3:<base64 头部>:<base64 密文>`。头部是单行 JSON `{"v":3,"alg":"aes-256-cbc","iter":210000,"digest":"<sha256>"}`，`digest` 是**明文载荷**的 SHA-256。
- 生成：`_relay_token_encrypt` 先算摘要，再用 `openssl enc -aes-256-cbc -pbkdf2 -iter $RELAY_TOKEN_CIPHER_ITER -salt -a -A -pass fd:3` 加密；口令仍走 fd 3，不出现在 `ps`/历史。
- 解码：`_relay_token_decode <token> <pass> <输出变量>`，结果归因写进 `RELAY_TOKEN_REASON`：
  - `format`：分段缺失/多余、头部不是合法 JSON、版本或算法不认识、摘要不是 64 位十六进制；
  - `corrupt`：密文 base64 解不出 `Salted__` 魔数，或去掉 16 字节盐后不是 16 的整数倍——即"复制不全"；
  - `no-pass`：Token 已加密，但调用方没有提供解密口令；
  - `passphrase`：结构完整却解不出，或解出的内容与头部摘要不符；
  - `legacy-expired`：旧格式且已过移除时间点。
- `_relay_token_decrypt` 保留为兼容出口（stdout 明文，失败为空），供既有调用点与测试使用。
- 旧格式移除时间点：`RELAY_TOKEN_LEGACY_REMOVAL_DATE`（默认 `2027-06-30`）。到期后 `ENC:`（口令内嵌）与裸 Base64/明文默认拒绝导入，可用 `SINGBOXLITE_TOKEN_LEGACY=1` 临时放行。`ENC2` 仍被支持，但会提示重新生成（它没有摘要，无法区分口令错与截断）。

### 2.11 UDP 兼容矩阵

- `_relay_udp_entry_capable`：入口是否走 UDP —— Hysteria2、TUIC 为是。
- `_relay_udp_landing_capable`：落地能否透传 UDP —— VLESS、Shadowsocks、Trojan、Hysteria2、TUIC 为是；AnyTLS 与 HTTP/HTTPS 代理为否。
- `_relay_udp_matrix <入口> <落地>` 输出 `warn<TAB>文本` / `info<TAB>文本` 行，`_relay_udp_matrix_print` 负责着色打印，`_finalize_relay_setup` 在选完入口协议后调用。三条结论：
  - 入口 UDP + 落地不支持 UDP → 告警：UDP 流量会在中转处失败，仅 TCP 可用，并给出改法；
  - Hysteria2 → Hysteria2 → 告警：QUIC 套 QUIC，双层拥塞控制与 MTU 开销压低吞吐；
  - 两侧都支持 UDP → 提示 UDP 可直通。
- 矩阵只做提示、不阻断创建：落地不支持 UDP 时 TCP 仍然可用，强行拒绝会挡掉只想跑 TCP 的场景。

### 2.12 协议渲染器（`# --- 协议渲染器 ---` 块）

- 三种表示各有一组渲染器：落地侧 `_relay_render_landing_outbound`（6 种协议）；入口侧 `_relay_render_entry_inbound`（5 种，产出 `{inbound, link, public_key, obfs_password, port_range}` 信封）与 `_relay_render_entry_proxy`（5 种，只读信封推 Clash 节点）。
- 共用查找只留一份：`_relay_clash_lookup <端口> <yq 表达式>` 与 `_relay_resolve_sni <inbound> <端口>`（inbound 自带 → clash.yaml 同端口记录 → `RELAY_DEFAULT_SNI`，默认 `www.amd.com`）。改造前这两段被复制了 6 遍，每处的字段顺序还不一致。
- 入口侧两张表原本各生成一次凭据（inbound 用 `generate uuid/rand`，Clash 侧再回读 inbound JSON），现在 Clash 侧只读信封，密码不会再出现"链接能用、Clash 配置对不上"的情况。
- 交互仍留在调用方：Hysteria2 的 salamander 混淆与端口跳跃要先问、还要做 PF 与跳跃范围冲突检测，`_finalize_relay_setup` 问完后把结果作为参数传给渲染器；证书生成同理。
- 顺带修掉两处：`_landing_config` 里的 `MAIN_CLASH_YAML` 原本硬编码 `/usr/local/etc/sing-box/clash.yaml`，与 `SINGBOX_DIR` 脱钩，改用 `RELAY_CLASH_YAML`；`use_auto_detect` 是只写不读的死变量，已删除。

### 2.13 TLS 材料策略（`# --- TLS 材料策略 ---` 块）

- 策略只有两个取值，按**证书实际来源**推导，而不是按场景拍一个常量：
  - `strict`：证书能被系统 CA 链验出（伪装站 ACME / 用户自带公网证书）→ 生成的配置里**不写** `insecure` / `skip-cert-verify`，客户端真校验身份；
  - `insecure`：自签或读不到证书 → 保留跳过校验，并向操作者说明原因与改法。
- `_relay_tls_cert_trusted <证书>` 用 `openssl verify -CAfile <系统 CA> -untrusted <证书>` 判定。`-untrusted` 不能省：fullchain 里除叶证书以外的中间证书不会自动参与验证，漏掉它会把 ACME 证书误判成不可信、白退回 `insecure`。系统 CA 包按 `/etc/ssl/certs/ca-certificates.crt` → `/etc/pki/tls/certs/ca-bundle.crt` → `/etc/ssl/cert.pem` 顺序查找，找不到就判为不可信（保守方向）。
- 落地侧：`_landing_config` 用节点自己的 `tls.certificate_path` 定策略，作为第 6 个参数传给 `_relay_render_landing_outbound`；5 个带 TLS 的落地渲染器统一经 `_relay_tls_stamp_outbound`（内部用 `_relay_tls_insecure_json` 解释策略）决定写不写 `insecure: true`。Reality 与 Shadowsocks 不参与判定。
- 入口侧：`_relay_entry_trusted_cert <SNI>` 先试伪装站证书（`_camouflage_tls_cert_for`，仅集成运行时可调用），再扫 `config.json` / `relay.json` 里同 `server_name` 且证书公网可信的 TLS 节点；命中就复用，复用后策略为 `strict`。都没命中才自签，且自签证书优先带 `subjectAltName`（`-addext`，openssl < 1.1.1 自动退化成不带 SAN 的旧行为）。
- 三元组解析：`_camouflage_tls_cert_for` 返回「证书/私钥/是否跳过验证」三段，`_relay_entry_trusted_cert` 必须按三段读。只用两个变量读时，bash 会把第三段连同分隔符一起吃进私钥字段，`[ -r "$key" ]` 恒假，复用静默失效、永远退回自签——本地测试用了两段的替身，正好掩盖了这个缺陷，实机验证才发现。测试替身必须与真实签名一致。
- 入口侧两张表示从**同一份信封**取策略：`_relay_render_entry_inbound` 把 `tls_policy` 写进信封，分享链接据此决定带不带 `insecure=1` / `allow_insecure=1`、`pinSHA256` / `pcs`，Clash 节点据此决定带不带 `skip-cert-verify`。指纹只在 `insecure` 时写——可信证书本就不需要 pin，写死 pin 反而会在证书续期后失效。
- 复用证书只读不写：`entry_cert` / `entry_key` 与自签目标路径 `cert_path` / `key_path` 分开，失败清理与事务快照仍只操作自签目标，不会删掉伪装站或别的节点的证书。落地侧节点删除时 `singbox.sh` 的 `_safe_remove_main_credential` 会按引用扫描 `config.json` 与 `relay.json`，被复用的证书不会被提前删掉。
- 未覆盖：策略只描述"证书能不能验"，不替代连通性自检（P0-1）；QUIC 系（Hysteria2 / TUIC / AnyTLS）无法用 `openssl s_client` 探测，入口侧判定只依赖本地证书文件。
- 名字必须同时匹配：`strict` 只在「证书可验 **且** 证书覆盖客户端实际要用的 SNI」时成立。落地侧用 `_relay_resolve_sni` 得出 SNI 后过 `_relay_tls_cert_matches_name`，不覆盖就退回 `insecure` 并提示改 SNI；入口的配置回查分支也加了同一道判断。少了它，证书可信但域名不符会让出站握手直接失败——改造前至少能连。同理，入口自签分支在生成前先 `rm -f` 目标证书：同名 tag 的旧文件残留会让「本次生成失败」被之后的 `-s` 检查当成成功，静默沿用旧证书。
- 重复收敛：5 个落地渲染器共用的 `.tls.insecure` 打点、3 个入口 Clash 节点的 `skip-cert-verify`、「仅自签才写指纹」各抽一个函数（`_relay_tls_stamp_outbound` / `_relay_tls_stamp_proxy` / `_relay_tls_pin_param`），策略解释只留一份。

### 2.14 复用主配置节点作为入口（`# --- 复用已有入站 ---` 块）

- 动机：一台机器常常已经用主面板建好了入口节点，仅为了加一条出口再建同协议入口，会让分享链接、证书与端口都多一份；复用把链路缩成「已有 inbound + 一条 route 规则 + 落地 outbound」。
- 候选（`_relay_reusable_inbounds`）：取 `config.json` 的 inbounds，排除 `direct` / `pf-in-*` / `relay-out-*`、已出现在两份配置任一路由规则里的 tag、已绑定 WARP 的节点、已存在于 `relay.json` 或 `relay_links.json` 的 tag；普通节点必须监听非回环地址，`argo-*` 固定监听回环因而例外（客户端经隧道进入）。没有分享链接的节点也不列，避免选完才发现无法交付客户端。
- 归属（`inbound_owned`）：新建入口记 `true`，复用记 `false` 并同时写 `entry_reused` / `entry_source` / `entry_tag`。`_relay_link_inbound_owned` 对缺该字段的历史记录返回 true，保证旧链路的删除行为不变。
- 清理：`_delete_relay` 与 `_clear_all_relays` 只对 `inbound_owned != false` 的链路删除 `relay.json` 的 inbound、Clash 节点与 `*.pem` / `*.key`；复用链路只摘 route 与 `relay-out-*`。`_clear_all_relays` 的 `relay_tags` 也不再从路由规则取 inbound，否则会把主节点 tag 当成中转资产、连证书一起删掉。
- 端口：复用入口的监听端口归主面板节点，`_modify_relay_port` 只列 `relay.json` 中真实存在的自建入口，其余提示去主面板 `[5]`。
- 未覆盖：复用不校验原节点的证书 / SNI 策略与本链路是否兼容，也不改变原节点的监听地址与凭据；入口侧可用性仍需客户端实测。

## 3. 为何目前这样是成立的

1. **落地侧不被迫改主流程**：Token 仍是"客户端配置 + 凭据"的打包，落地侧的增删改逻辑不为中转单独开口子；P0-2 只在生成 Token 时追加一个专属用户（见 2.7），一台机器可以只当落地、只当中转或兼任。
2. **口令与密文分离**：`-pass fd:3` 避免口令出现在 `ps`/命令历史，是相对旧版 `pass:` 的实质修复。
3. **写入失败可恢复**：三份存储同事务，且"新建资产"与"原有资产"在快照里有区别，回滚不会留下孤儿节点证书。
4. **可枚举、可批量清理**：tag 后缀带监听端口，查看/删除/改端口都靠这一条约定，不依赖另设索引。

## 4. 改进项

### P0-1 生成后缺乏端到端自检（已完成）

- 现状：创建链路只做到"配置能通过 `sing-box check` + 服务重启成功"，不验证"中转机能否真的穿过落地"。WARP 出口已有同类先例（`_warp_selfcheck`：临时配置 + 环回 socks 入口 + 探测端点 + 失败回滚），中转链路没有。
- 影响：落地端口未放行、SNI/公钥不匹配、落地协议不支持 UDP、跳跃范围被防火墙拦截等最常见的失败，都要用户事后自己排查；而事务机制本可以在生成现场整笔回滚。
- 方案：新增 `_relay_selfcheck`（`# --- 中转链路自检 ---` 块）——从 `relay.json` 按 tag 取出刚写入的落地 outbound，生成一份**只含该 outbound、无 direct 兜底**的临时配置（环回 socks 入口 + `route.final` 指向该 tag），短暂拉起独立核心，经 socks 探一次固定端点；失败则回滚并重启回原状态。提供 `SINGBOXLITE_RELAY_PROBE=0` 关闭开关。判定条件是探测请求返回任意合法 HTTP 状态码（`000` 视为失败），不依赖响应正文；默认 2 次尝试、每次 6 秒超时。
- 验收：成功路径返回 0 且不残留子进程/临时目录；失败路径返回非 0、事务回滚、服务重启回原配置；`relay.json` 中不存在该 outbound 时立即失败且不启动核心。

### P0-2 Token 是落地全权凭据且不可吊销（已完成）

- 现状（改造前）：Token 内容就是落地 inbound 的凭据（uuid/password/Reality 私钥派生参数），等于把"直连落地"的能力复制给了中转方；Token 泄露只能靠改落地凭据收回，会连带作废所有直连客户端。
- 方案：落地侧为每次中转**追加一个专属用户**（inbound `users[]`），用户字段形状沿用该 inbound 现有的 `users[0]`（uuid / password / 两者），Token 携带 `token_id`；落地侧在 `relay_tokens.json` 记台账，撤销入口是落地机 `[18]` → `[9]`。吊销粒度变为单条链路。
- 验收：导入 Token 后落地侧 inbound 多出一个 `relay-<编号>` 用户；撤销只摘除该用户，直连客户端不受影响；该节点撤销后不再保留任何用户时拒绝执行。
- 已闭环（v130）：中转侧新增 `relay_token_refs.json` 台账，创建链路记 `active`，删除 / 清空只把状态改为 `released` 并保留编号与链路节点名（该文件与 `relay.json` 同进事务快照）。中转机 `[10]` 随时可回看待回收编号，落地机 `[9]` 支持粘贴编号批量撤销，两机之间仍然不需要任何反向网络通道。残留的语义缺口：中转机无法得知落地机是否已回收，`[10]` 的 `[C]` 由操作者确认后手动清空。详见 2.8。

### P1-1 多跳在 UI 上无法表达（已完成）

- 现状（改造前）：`_landing_config` 只枚举 `config.json` 的 inbounds，而中转入口写在 `relay.json`，因此 A（入口）→ B（中转）→ C（落地）无法从菜单生成 B 段的 Token。
- 方案：把落地节点选择参数化为来源 `main|relay`，两份 inbounds 混排并标注 `[主配置]` / `[中转入口]`；凭据绑定与撤销按来源写回对应文件，事务类型新增 `landing-relay`。详见 2.9。
- 验收：选中 `relay.json` 的入口时专属用户写进 `relay.json` 而非主配置，台账记 `config` 来源，撤销仍只摘该用户；`landing-relay` 快照能恢复 `relay.json`。

### P1-2 链路生成路径零测试覆盖（自检路径已覆盖）

- 现状：`tests/` 覆盖了事务、端口转发、删除、改端口、WARP、Caddy、核心更新，但 `_landing_config` / `_finalize_relay_setup` / `_relay_config` 与新增自检均无自动化覆盖——这是全仓最复杂的生成路径。
- 方案：以替身 `sing-box`/`curl` 驱动自检，断言探针配置结构（入口仅环回 socks、outbound 唯一且为该落地 tag、`route.final` 指向它、无 `direct` 兜底）、成功/失败/关闭开关三条路径，以及 `_finalize_relay_setup` 中"自检先于提交"的结构约束。已落地为 `tests/test_relay_chain.sh` 并接入 CI；`_landing_config` / `_relay_config` 的交互流程仍未覆盖。

### P2-1 协议模型未模板化（已完成）

- 现状（改造前）：5 种入口 × 3 份表示（inbound/分享链接/Clash proxy）+ 6 种落地类型，全部写在 `_finalize_relay_setup` 与 `_landing_config` 的 `case` 里；SNI 兜底与"按端口回查 clash.yaml"的片段被复制 6 遍，新增协议要同时改三处。
- 方案：按 `_relay_render_*` 抽渲染器——落地侧一种协议一个函数，入口侧分「inbound + 分享链接」与「Clash proxy」两组，两者用同一个信封传递凭据；共用的 clash 回查与 SNI 兜底各留一个函数。详见 2.12。
- 验收：`tests/test_relay_scope.sh` 断言 6 种落地 outbound 的关键字段、5 种入口的 inbound/链接/Clash 三者凭据一致、SNI 与 WS Host 的 clash 回退、未知协议返回非零；两处调用点不再出现逐协议的 `select(.port ==` 与 `vless://` 拼接。

### P2-2 中转入口与落地侧 TLS 材料策略不一致（已完成）

- 现状（改造前）：入口侧（Hysteria2/TUIC/AnyTLS）一律自签证书，且证书只有 CN 没有 SAN，客户端只能 `skip-cert-verify`/`insecure`/pin；落地侧的真证书同样被写成 `insecure: true`——即使证书是公网可信的伪装站 ACME 证书。而 HTTPS 代理导入早已有"探测证书 → 严格校验 → 仅当用户明确同意才跳过"的完整实现（`_https_proxy_fetch_cert` / `_review_https_proxy_tls` / `_cert_sha256_hex`）。
- 方案：新增 `# --- TLS 材料策略 ---` 块，把"证书能不能被系统 CA 验出"变成唯一的判定依据（`strict` / `insecure` 两个取值）。落地侧按节点自身证书定策略后传给渲染器；入口侧先复用本机公网可信证书（伪装站 ACME 优先，其次同 SNI 的 TLS 节点），没有才自签并给证书加 SAN；入口的分享链接与 Clash 节点从同一份信封取策略，只有 `insecure` 时才写跳过校验与指纹。详见 2.13。
- 验收：`tests/test_relay_scope.sh` 断言自签证书判为 `insecure`、可信证书判为 `strict`；5 个落地渲染器在 `strict` 下不写 `insecure`、在 `insecure` 下写回 `insecure: true`，缺省参数仍按 `insecure` 兼容旧调用；入口链接/Clash 在两种策略下的参数与 `skip-cert-verify` 差异；`_relay_entry_trusted_cert` 的伪装站优先与配置回查两条路径。
- 未覆盖：复用证书后若用户手工删除该证书文件，入口会启动失败并靠事务回滚恢复；策略不替代连通性自检。

### P2-3 UDP 兼容矩阵（已完成）

- 现状（改造前）：只在落地为 HTTP/HTTPS 代理时提示不支持 UDP；未按"入口传输(UDP) × 落地是否支持 UDP"的组合校验，且 Hysteria2 → Hysteria2 属于 QUIC 套 QUIC。
- 方案：新增 `_relay_udp_matrix`，按入口协议与落地协议组合出结论，`_finalize_relay_setup` 选完入口后即打印。入口走 UDP（Hysteria2/TUIC）而落地不支持 UDP（AnyTLS、HTTP/HTTPS 代理）时告警并给出改法；Hysteria2 → Hysteria2 单独提示双层 QUIC 的吞吐代价；两侧都支持时提示 UDP 可直通。详见 2.11。
- 验收：`tests/test_relay_scope.sh` 断言 8 种组合的级别与文案；矩阵是纯函数，不依赖真实核心与端口。

### P3-1 Token 格式与错误定位（已完成）

- 现状（改造前）：解密失败只报"口令可能不正确"，粘错、截断与口令错误无法区分；`openssl enc -pbkdf2` 的迭代数取默认值。
- 方案：新 Token 前缀 `ENC3`，头部（base64 JSON）带格式版本、算法、显式 PBKDF2 迭代数与明文 SHA-256 摘要；解码先验密文结构（`Salted__` 魔数 + 16 字节块对齐）再解密，最后比对摘要，失败归因为 `format` / `corrupt` / `passphrase` / `no-pass` / `legacy-expired` 并分别提示。旧版 `ENC`（口令内嵌）与裸 Base64/明文设移除时间点。详见 2.10。
- 验收：`tests/test_relay_scope.sh` 覆盖 5 类归因、ENC3 往返、截断、摘要不匹配与截止日期判定；`ENC2` 与旧 `ENC` 在截止日期前仍可导入。

## 5. 落地顺序与分批

| 批次 | 内容 | 涉及 | 验证 | 状态 |
| --- | --- | --- | --- | --- |
| 1 | P0-1 自检 + 失败回滚 | `advanced_relay.sh` 新增 `# --- 中转链路自检 ---` 块，`_finalize_relay_setup` 调用点 | `bash -n`、新增 `tests/test_relay_chain.sh`、现有测试全部通过 | 已完成（v23 / v125） |
| 2 | P1-2 生成路径测试 | `tests/test_relay_chain.sh`、CI 列表 | 本地 + CI | 已完成（自检路径） |
| 3 | P0-2 凭据作用域化 | 落地侧 inbound 多用户、Token 增加 `token_id`、`relay_tokens.json` 台账与 `[9]` 撤销 | `tests/test_relay_scope.sh`、版本一致性断言 | 已完成（v25 / v127） |
| 4 | P1-1 多跳枚举 | `_landing_config` 参数化配置来源 | 双来源枚举 + 生成 Token 的 dry-run | 已完成（v29 / v131） |
| 5 | P2/P3 技术债 | 渲染器、TLS 策略、UDP 矩阵、Token 格式 | 各自独立测试 | 已完成：P2-1、P2-3、P3-1（v31 / v133）、P2-2（v32 / v134）；实机验证后的修复与 CI 门禁补齐见 v33 / v135 |

## 6. 已评估但不采用的替代架构

| 方案 | 收益 | 代价 / 不适用 |
| --- | --- | --- |
| 声明式拓扑（`chain.json` 描述节点与边，渲染每跳配置） | N 跳、幂等、可 diff、可单测 | 需重写"增量写 jq"的菜单流程；宜在 P0/P1 稳定后再做 |
| 反向隧道（落地主动拨出，中转回灌入口流量） | 落地无公网 / CGNAT 场景的唯一解 | 核心没有该原语，需引入第三方组件，与仓库"不引入第三方二进制"的约定冲突 |
| 纯 nftables DNAT 代替代理协议 | 开销最低，对任意服务成立 | 无混淆与抗封锁，NAT 后与跨段受限；已作为受限环境的降级路径存在 |
| outbound `detour` 嵌套 | 复用核心原语 | 等价于代理套代理：多一层嵌套加密、MTU/QUIC 抖动、排障更难；`route` 单跳映射已达成同样效果 |

## 7. 边界

- 本文结论最初来自对 `advanced_relay.sh`、`singbox.sh` 启动与校验路径、`tests/` 的静态阅读；此后在 Debian 13（openssl 3.5.7、sing-box 1.14.6、jq/yq 齐备）上的测试机实跑过一次，覆盖：`tests/test_relay_scope.sh` 全部断言（连跑 3 次）、`_relay_tls_cert_trusted` / `_relay_tls_cert_matches_name` 对真实 Let's Encrypt fullchain 的判定、伪装站证书复用链路（`_camouflage_tls_cert_for` → `_relay_entry_trusted_cert` → 配对校验）、以及用该证书 `sing-box check` + `run` 起一个 Hysteria2 入口。真实客户端过中转、真实落地链路的端到端仍**未**验证，所有"失败/回滚"描述仍是代码路径判断。
- 实机与本地两次对照暴露两类只在特定环境显形的问题，已记入 2.13：三元组解析（本地替身比真实签名少一段，掩盖了缺陷）与 `printf … | grep -q` 在 `set -o pipefail` 下的 SIGPIPE 竞态（200 次复现 2 次失败），后者已把所有大变量断言改成 here-string。
- 自检只覆盖"中转机 → 落地机"一跳：入口侧（客户端 → 中转机）的可用性需要真实客户端与公网路径，无法在本机环回自测；这一层继续由分享链接的客户端验收。
- 自检使用的探测端点是公开可用的 trace 端点，落地出口若被封禁该域名会出现"链路可用但自检失败"的误判；`RELAY_PROBE_URL` 可替换端点，`SINGBOXLITE_RELAY_PROBE=0` 可关闭自检（此时行为回退到本批次之前）。
- `tests/test_runtime_transactions.sh` 与 `tests/test_caddy_deploy_transaction.sh` 已补进 CI 的 `bash -n` 列表与执行列表（v33 / v135），其覆盖的写入路径现在是门禁的一部分；仍未进 CI 门禁的是交互主流程——`_landing_config` / `_relay_config` 的菜单对话与 Token 粘贴导入没有端到端测试，`tests/test_*` 里只有对 `_menu` 的 grep 断言。
- 撤销链路与删除链路是两机两步：中转侧删除只清 `relay.json`、`relay_links.json` 与本地证书，落地侧用户需在落地机 `[9]` 撤销；脚本不会（也无法）跨机通知。
- 多跳枚举只解决"本机既是中转又是落地"的两跳场景：A → B → C 里 B 段入口由本机 `relay.json` 提供，三跳及以上仍需第 5 节的声明式拓扑。
- ENC3 的往返与分因逻辑在 Linux CI 上实跑；本机（Windows + Git Bash）因原生 openssl 读不到 fd 3，加解密用例按 `uname -s` 跳过，只跑结构与归因分支。旧格式截止日期是脚本内常量，到期后不会自动回退，必须重新生成 Token。
- 协议渲染器只收敛"字段拼装"：Hysteria2 的混淆/跳跃与证书生成仍留在 `_finalize_relay_setup`，因为它们需要终端输入与 PF/跳跃冲突检测。`_validate_imported_outbound` 的模式表（`vless-tcp`、`ss-2022-*`、`socks5-*` 等）面向第三方导入格式，与 Token 渲染器的协议集合不是同一维度，本轮未合表。