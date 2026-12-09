#!/usr/bin/env bash
# 中转凭据作用域回归测试
# 覆盖点：专属用户按协议字段形状生成（uuid / password / 两者）；
#         绑定后原用户保留、专属用户可识别、台账可查；
#         失败路径回滚配置并删除本次新建的台账文件；
#         撤销只摘除专属用户，且拒绝把节点用户清空；
#         Token 信封与旧版裸 outbound 双向兼容；
#         生成流程结构：专属凭据先于 Token 加密；landing 快照把两份文件一起恢复。
#         多跳：落地节点来源枚举 main|relay，凭据写回对应配置并随快照恢复；
#         Token 格式：ENC3 头部带迭代数与明文摘要，解不出来时能分因（format/corrupt/passphrase/no-pass）；
#         UDP 矩阵：入口 UDP × 落地是否支持 UDP 的组合告警；
#         TLS 材料策略：按证书能否被系统 CA 验出决定要不要跳过校验，入口侧优先复用可信证书。
# 依赖: bash、jq、sed、grep、awk、mktemp、od
# 用法: bash tests/test_relay_scope.sh
set -uo pipefail
# 任何交互式读取都直接失败而不是挂起 CI
exec < /dev/null

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
# Windows 上的 jq 是原生程序，无法解析 MSYS 的 /tmp/... 路径；
# 转成 C:/... 形式才能让 bash 与原生程序同时读写同一目录。
if command -v cygpath >/dev/null 2>&1; then
    WORK="$(cygpath -m "$WORK")"
fi
trap 'rm -rf "$WORK"' EXIT

for bin in bash jq sed grep awk mktemp od openssl; do
    command -v "$bin" >/dev/null 2>&1 || { echo "缺少依赖: $bin" >&2; exit 1; }
done

fail=0
check() { # 描述 期望 实际
    if [ "$2" = "$3" ]; then
        printf 'ok    %s\n' "$1"
    else
        printf 'FAIL  %s\n      期望: %s\n      实际: %s\n' "$1" "$2" "$3"
        fail=$((fail + 1))
    fi
}
check_rc() { # 描述 期望(0/非0) 实际返回码
    if { [ "$2" -eq 0 ] && [ "$3" -eq 0 ]; } || { [ "$2" -ne 0 ] && [ "$3" -ne 0 ]; }; then
        printf 'ok    %s\n' "$1"
    else
        printf 'FAIL  %s\n      期望返回: %s  实际返回: %s\n' "$1" "$2" "$3"
        fail=$((fail + 1))
    fi
}

# --- 抽取被测代码 -------------------------------------------------------
# 两个脚本都不能整体 source：按注释锚点抽取事务块与凭据作用域块。
awk '/^# --- 中转持久事务 ---$/,/^# --- 中转持久事务结束 ---$/' "$ROOT/advanced_relay.sh" > "$WORK/txn.sh"
awk '/^# --- 中转凭据作用域 ---$/,/^# --- 中转凭据作用域结束 ---$/' "$ROOT/advanced_relay.sh" > "$WORK/scope.sh"
[ -s "$WORK/txn.sh" ] || { echo "抽取中转持久事务块失败" >&2; exit 1; }
[ -s "$WORK/scope.sh" ] || { echo "抽取中转凭据作用域块失败" >&2; exit 1; }

# 原子写入与同目录临时文件在块外，按函数名抽取真实实现，不复制一份。
load() {
    local file="$1" name code
    shift
    for name in "$@"; do
        code=$(awk -v pfx="$name() {" 'index($0, pfx) == 1 {p=1} p {print} p && /^}$/ {exit}' "$ROOT/$file")
        [ -n "$code" ] || { printf 'missing function: %s\n' "$name" >&2; exit 1; }
        eval "$code"
    done
}
load advanced_relay.sh _make_same_dir_tmp _atomic_modify_json _atomic_write_json

SINGBOX_DIR="$WORK/etc"
RELAY_AUX_DIR="$SINGBOX_DIR"
MAIN_CONFIG_FILE="$SINGBOX_DIR/config.json"
RELAY_CONFIG_FILE="$SINGBOX_DIR/relay.json"
STATE_LOCK_FILE="$SINGBOX_DIR/.singboxlite.lock"
STATE_LOCK_FD=""
STATE_LOCK_OWNED="false"
RELAY_TX_ACTIVE=""
RELAY_TX_BLOCKED=0
RELAY_TX_RECOVERING=0
mkdir -p "$SINGBOX_DIR"

# 被测块依赖这些消息函数与颜色变量（测试开启了 set -u）。
RED='' GREEN='' YELLOW='' CYAN='' NC=''
_info() { printf '[信息] %s\n' "$1" >&2; }
_error() { printf '[错误] %s\n' "$1" >&2; }
_success() { printf '[成功] %s\n' "$1" >&2; }
_warn() { printf '[注意] %s\n' "$1" >&2; }
_secure_state_file() { [ -e "$1" ] && chmod 600 "$1" 2>/dev/null || true; }
_log_operation() { printf '%s: %s\n' "$1" "$2" >> "$WORK/operations.log"; }
_state_lock_acquire() { return 0; }
_state_lock_release() { return 0; }
_manage_service() { return 0; }
# 首次失败后放行，避免回滚时因为同一个故障无法恢复。
_restart_checked() {
    if [ -f "${RESTART_FAIL_ONCE:-$WORK/never}" ]; then
        rm -f "$RESTART_FAIL_ONCE"
        return 1
    fi
    return 0
}

# shellcheck disable=SC1090
. "$WORK/txn.sh"
# shellcheck disable=SC1090
. "$WORK/scope.sh"

# --- 替身：不依赖真实核心与真实端口 -------------------------------------
STUB_UUID="11111111-2222-3333-4444-555555555555"
cat > "$WORK/bin-sing-box" <<'EOS'
#!/usr/bin/env bash
case "${1:-}" in
    generate)
        case "${2:-}" in
            uuid) printf '%s\n' "${STUB_UUID}" ;;
            rand) printf 'abcdef0123456789abcdef0123456789\n' ;;
            # Reality 公钥/私钥成对输出，供入口渲染器抽字段，不依赖真实核心。
            reality-keypair) printf 'PrivateKey: PRIVKEY-FIXTURE\nPublicKey: PUBKEY-FIXTURE\n' ;;
            *) exit 1 ;;
        esac
        ;;
    *) exit 1 ;;
esac
EOS
chmod 755 "$WORK/bin-sing-box"
SINGBOX_BIN="$WORK/bin-sing-box"
export STUB_UUID

seed_vless() { # 单个 VLESS+Reality 落地节点，users[0] 是直连客户端
    rm -rf "$SINGBOX_DIR/.transactions"
    RELAY_TX_ACTIVE=""
    RELAY_TX_BLOCKED=0
    jq -n '{inbounds: [{type: "vless", tag: "vless-443", listen: "::", listen_port: 443,
            users: [{name: "direct", uuid: "99999999-8888-7777-6666-555555555555", flow: "xtls-rprx-viprovision"}],
            tls: {enabled: true, server_name: "www.example.com"}}],
        outbounds: [{type: "direct", tag: "direct"}], route: {rules: []}}' > "$MAIN_CONFIG_FILE"
    rm -f "$RELAY_TOKEN_FILE"
}

seed_inbound_users() { # 用给定 users 数组重建单节点配置
    seed_vless
    jq --argjson users "$1" '.inbounds[0].users = $users' "$MAIN_CONFIG_FILE" > "$WORK/t.json" &&
        mv -f "$WORK/t.json" "$MAIN_CONFIG_FILE"
}

inbound_users_len() {
    jq -r '.inbounds[0].users | length' "$MAIN_CONFIG_FILE"
}

# --- 1. 协议能力与凭据形状 ----------------------------------------------
echo '== 专属凭据生成 =='
seed_vless
node=$(jq -c '.inbounds[0]' "$MAIN_CONFIG_FILE")
_relay_scope_supported "$node" && rc=0 || rc=1
check_rc "VLESS 支持专属用户" 0 "$rc"
_relay_scope_supported '{"type":"ss","method":"aes-256-gcm","password":"pw"}' && rc=0 || rc=1
check_rc "根密码型 Shadowsocks 不走专属用户" 1 "$rc"
_relay_scope_supported '{"type":"http","listen_port":8080}' && rc=0 || rc=1
check_rc "HTTP 代理入口不走专属用户" 1 "$rc"
_relay_scope_supported '{"type":"socks","users":[{"name":"u","username":"user1","password":"pw"}]}' && rc=0 || rc=1
check_rc "带用户名认证的 SOCKS5 入口不走专属用户" 1 "$rc"

uuid=$(_relay_scope_credential uuid)
check "专属 UUID 由核心生成" "$STUB_UUID" "$uuid"
pw=$(_relay_scope_credential password)
check "专属密码长度 32 位" "32" "${#pw}"

vless_user=$(_relay_scope_user_json "$node" "relay-abc123" "$STUB_UUID" "")
check "VLESS 专属用户沿用 flow" "$(jq -r '.inbounds[0].users[0].flow' "$MAIN_CONFIG_FILE")" "$(printf '%s' "$vless_user" | jq -r '.flow')"
check "VLESS 专属用户带可识别名字" "relay-abc123" "$(printf '%s' "$vless_user" | jq -r '.name')"
check "VLESS 专属用户不带 password" "false" "$(printf '%s' "$vless_user" | jq -r 'has("password")')"

tuic_user=$(_relay_scope_user_json '{"type":"tuic","users":[{"name":"direct","uuid":"a","password":"b"}]}' "relay-def" "$STUB_UUID" "$pw")
check "TUIC 专属用户同时带 uuid 与 password" "true" "$(printf '%s' "$tuic_user" | jq -r 'has("uuid") and has("password")')"

hy2_user=$(_relay_scope_user_json '{"type":"hysteria2","users":[{"password":"old"}]}' "relay-ghi" "" "$pw")
check "HY2 专属用户只带 password" "true" "$(printf '%s' "$hy2_user" | jq -r 'has("password") and (has("uuid") | not)')"

view=$(_relay_scope_view "$node" "$vless_user")
check "Token 视图只看到专属凭据" "$STUB_UUID" "$(printf '%s' "$view" | jq -r '.users[0].uuid')"
check "Token 视图保留 inbound 其他字段" "www.example.com" "$(printf '%s' "$view" | jq -r '.tls.server_name')"

# --- 2. 绑定：原用户保留、台账可查 --------------------------------------
echo '== 专属凭据绑定 =='
seed_vless
scope_user=$(_relay_scope_user_json "$node" "relay-bind01" "$STUB_UUID" "")
_relay_scope_bind "$node" vless-443 "$scope_user" "bind01" >>"$WORK/errors" 2>&1; rc=$?
check_rc "绑定成功" 0 "$rc"
check "节点用户数 +1" "2" "$(inbound_users_len)"
check "原直连用户未被改动" "99999999-8888-7777-6666-555555555555" \
    "$(jq -r '.inbounds[0].users[0].uuid' "$MAIN_CONFIG_FILE")"
check "专属用户已写入" "$STUB_UUID" \
    "$(jq -r '.inbounds[0].users[1].uuid' "$MAIN_CONFIG_FILE")"
check "专属用户名字可识别" "relay-bind01" \
    "$(jq -r '.inbounds[0].users[1].name' "$MAIN_CONFIG_FILE")"
check "台账记录落地节点" "vless-443" "$(jq -r '."bind01".inbound_tag' "$RELAY_TOKEN_FILE")"
check "台账记录用户" "relay-bind01" "$(jq -r '."bind01".user_name' "$RELAY_TOKEN_FILE")"
check "台账状态为在册" "active" "$(_relay_scope_ledger_rows | awk -F'\t' '{print $6}')"
check "事务目录已清理" "" "$(ls -A "$SINGBOX_DIR/.transactions" 2>/dev/null)"
check "台账文件权限收紧" "600" "$(ls -l "$RELAY_TOKEN_FILE" | awk '{print $1}' | cut -c1-9 | grep -q '^-rw' && echo 600 || echo loose)"

_relay_scope_bind "$node" vless-443 "$scope_user" "bind01" >>"$WORK/errors" 2>&1; rc=$?
check_rc "同名用户重复绑定被拒绝" 1 "$rc"
check "重复绑定不改配置" "2" "$(inbound_users_len)"

# --- 3. 失败回滚 --------------------------------------------------------
echo '== 失败回滚 =='
seed_vless
touch "$WORK/fail-once"
RESTART_FAIL_ONCE="$WORK/fail-once" _relay_scope_bind "$node" vless-443 "$scope_user" "bind02" >>"$WORK/errors" 2>&1; rc=$?
check_rc "重启失败时绑定返回非零" 1 "$rc"
check "配置回滚为用户数不变" "1" "$(inbound_users_len)"
check "回滚删除本次新建的台账" "no" "$([ -e "$RELAY_TOKEN_FILE" ] && echo yes || echo no)"
check "回滚后无残存事务目录" "" "$(ls -A "$SINGBOX_DIR/.transactions" 2>/dev/null)"

# --- 4. 撤销 ------------------------------------------------------------
echo '== 撤销专属凭据 =='
seed_vless
scope_user=$(_relay_scope_user_json "$node" "relay-revoke1" "$STUB_UUID" "")
_relay_scope_bind "$node" vless-443 "$scope_user" "revoke1" >>"$WORK/errors" 2>&1
_relay_scope_unbind "revoke1" >>"$WORK/errors" 2>&1; rc=$?
check_rc "撤销成功" 0 "$rc"
check "撤销只摘掉专属用户" "1" "$(inbound_users_len)"
check "直连用户仍可用" "99999999-8888-7777-6666-555555555555" \
    "$(jq -r '.inbounds[0].users[0].uuid' "$MAIN_CONFIG_FILE")"
check "台账记录已删除" "false" "$(jq -r 'has("revoke1")' "$RELAY_TOKEN_FILE")"
check "撤销后无残存事务目录" "" "$(ls -A "$SINGBOX_DIR/.transactions" 2>/dev/null)"

seed_inbound_users '[{"name":"relay-last01","password":"x"}]'
jq -n '{"last01":{"protocol":"trojan","inbound_tag":"vless-443","user_name":"relay-last01","created_at":"2024-01-01 00:00:00","scope":"user"}}' > "$RELAY_TOKEN_FILE"
_relay_scope_unbind "last01" >>"$WORK/errors" 2>&1; rc=$?
check_rc "最后一个用户不可撤销" 1 "$rc"
check "最后一个用户被保留" "1" "$(inbound_users_len)"

seed_vless
jq -n '{"gone01":{"protocol":"vless","inbound_tag":"vless-404","user_name":"relay-gone01","created_at":"2024-01-01 00:00:00","scope":"user"}}' > "$RELAY_TOKEN_FILE"
_relay_scope_unbind "gone01" >>"$WORK/errors" 2>&1; rc=$?
check_rc "节点已消失时只清台账" 0 "$rc"
check "节点消失时不动现有配置" "1" "$(inbound_users_len)"

# --- 5. Token 信封兼容 --------------------------------------------------
echo '== Token 信封 =='
outbound='{"type":"vless","tag":"TEMP_TAG","server":"192.0.2.10","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}'
tok=$(printf '%s' 'scope-fixture' | od -An -tx1 -N6 | tr -d ' \n')
payload=$(_relay_token_payload "vless-443" "vless" "$outbound" "$tok" "user")
check "信封版本为 2" "2" "$(printf '%s' "$payload" | jq -r '.token_version')"
check "信封带凭据编号" "$tok" "$(printf '%s' "$payload" | jq -r '.token_id')"
check "信封记录落地节点" "vless-443" "$(printf '%s' "$payload" | jq -r '.landing.inbound_tag')"
check "信封可还原出 outbound" "$outbound" "$(_relay_token_outbound "$payload")"
meta_line=$(_relay_token_meta "$payload")
check "信封元信息落地节点" "vless-443" "$(printf '%s' "$meta_line" | awk -F'\t' '{print $1}')"
check "信封元信息作用域" "user" "$(printf '%s' "$meta_line" | awk -F'\t' '{print $2}')"
check "信封元信息凭据编号" "$tok" "$(printf '%s' "$meta_line" | awk -F'\t' '{print $3}')"
check "旧版裸 outbound 原样返回" "$outbound" "$(_relay_token_outbound "$outbound")"
check "旧版裸 outbound 无凭据编号" "" "$(_relay_token_meta "$outbound" | awk -F'\t' '{print $3}')"
check "无编号时信封不带 landing" "false" \
    "$(_relay_token_payload "vless-443" "vless" "$outbound" "" "none" | jq -r 'has("landing")')"
landing_meta=$(_relay_landing_meta "vless-443" "user" "$tok")
check "落地元信息打包凭据编号" "$tok" "$(printf '%s' "$landing_meta" | jq -r '.token_id')"
check "落地元信息打包作用域" "user" "$(printf '%s' "$landing_meta" | jq -r '.token_scope')"
check "落地元信息打包落地节点" "vless-443" "$(printf '%s' "$landing_meta" | jq -r '.landing_inbound')"
check "落地元信息缺省时为空串" "empty" \
    "$(printf '%s' "$(_relay_landing_meta "" "" "")" | jq -r 'if (.token_id == "" and .token_scope == "" and .landing_inbound == "") then "empty" else "leak" end')"

bad_id=$(_relay_token_meta '{"token_version":2,"token_id":"../../etc","scope":"user","landing":{"inbound_tag":"vless-443"},"outbound":{}}')
check "非 12 位十六进制编号被丢弃" "" "$(printf '%s' "$bad_id" | awk -F'\t' '{print $3}')"
bad_tag=$(_relay_token_meta "$(jq -n --arg id "$tok" --arg tag 'a b $(id)' '{token_version:2,token_id:$id,scope:"user",landing:{inbound_tag:$tag},outbound:{}}')")
check "不合法的落地节点名被丢弃" "" "$(printf '%s' "$bad_tag" | awk -F'\t' '{print $1}')"
check "合法作用域仍保留" "user" "$(printf '%s' "$bad_tag" | awk -F'\t' '{print $2}')"
bad_scope=$(_relay_token_meta "$(jq -n --arg id "$tok" '{token_version:2,token_id:$id,scope:"root",landing:{inbound_tag:"vless-443"},outbound:{}}')")
check "未知作用域被清空" "" "$(printf '%s' "$bad_scope" | awk -F'\t' '{print $2}')"
# --- 6. 生成流程结构约束 ------------------------------------------------
echo '== 生成流程结构 =='
landing=$(sed -n '/^_landing_config() {$/,/^}$/p' "$ROOT/advanced_relay.sh")
[ -n "$landing" ] || { echo "抽取 _landing_config 失败" >&2; exit 1; }
bind_line=$(grep -n '_relay_scope_bind "\$selected_node"' <<< "$landing" | head -n 1 | cut -d: -f1)
payload_line=$(grep -n '_relay_token_payload' <<< "$landing" | head -n 1 | cut -d: -f1)
encrypt_line=$(grep -n '_relay_token_encrypt' <<< "$landing" | head -n 1 | cut -d: -f1)
check "生成 Token 前先绑定专属凭据" "yes" \
    "$([ -n "$bind_line" ] && [ -n "$payload_line" ] && [ "${bind_line:-0}" -lt "${payload_line:-0}" ] && echo yes || echo no)"
check "加密的是信封而不是裸 outbound" "yes" \
    "$([ -n "$payload_line" ] && [ -n "$encrypt_line" ] && [ "${payload_line:-0}" -lt "${encrypt_line:-0}" ] && echo yes || echo no)"
check "绑定失败时不生成 Token" "yes" \
    "$(grep -q '本次不生成 Token' <<< "$landing" && echo yes || echo no)"

unbind_rc=$(sed -n '/^_relay_scope_unbind() {/,/^}$/p' "$ROOT/advanced_relay.sh")
check "撤销失败走回滚" "yes" "$(grep -q '_txn_rollback' <<< "$unbind_rc" && echo yes || echo no)"

# landing 类型快照是新增分支，必须真跑一次恢复，而不是断言源码里有这行字。
seed_vless
jq -n '{"keep01":{"protocol":"vless","inbound_tag":"vless-443","user_name":"relay-keep01","created_at":"2024-01-01 00:00:00","scope":"user"}}' > "$RELAY_TOKEN_FILE"
landing_dir=$(_txn_begin) || landing_dir=""
check "landing 事务可开启" "yes" "$([ -n "$landing_dir" ] && echo yes || echo no)"
_relay_scope_txn_snapshot "$landing_dir" >/dev/null 2>&1 || true
jq 'del(.inbounds)' "$MAIN_CONFIG_FILE" > "$WORK/t.json" && mv "$WORK/t.json" "$MAIN_CONFIG_FILE"
printf '{}\n' > "$RELAY_TOKEN_FILE"
_txn_restore_state "$landing_dir" >/dev/null 2>&1; rc=$?
check_rc "landing 快照恢复成功" 0 "$rc"
check "恢复 config.json 的 inbound" "1" "$(jq -r '.inbounds | length' "$MAIN_CONFIG_FILE")"
check "恢复 relay_tokens.json 台账" "1" "$(jq -r 'length' "$RELAY_TOKEN_FILE")"
_txn_finish "$landing_dir" >/dev/null 2>&1 || true
check "菜单提供撤销入口" "yes" \
    "$(grep -q '9) _relay_scope_revoke' "$ROOT/advanced_relay.sh" && echo yes || echo no)"
# 删除与清空都必须走同一个提示函数，否则两条路径的文案会各自漂移。
for fn in _delete_relay _clear_all_relays; do
    check "${fn} 复用待回收提示" "yes" \
        "$(sed -n "/^${fn}() {\$/,/^}\$/p" "$ROOT/advanced_relay.sh" | grep -q '_relay_pending_revoke_notice' && echo yes || echo no)"
done
notice_fn=$(sed -n '/^_relay_pending_revoke_notice() {/,/^}$/p' "$ROOT/advanced_relay.sh")
[ -n "$notice_fn" ] || { echo "抽取 _relay_pending_revoke_notice 失败" >&2; exit 1; }
eval "$notice_fn"
notice_out=$(_relay_pending_revoke_notice "abcdef123456, 987654fedcba" 2>&1)
check "提示列出待回收编号" "yes" \
    "$(printf '%s' "$notice_out" | grep -q 'abcdef123456, 987654fedcba' && echo yes || echo no)"
check "提示给出 [9] 回收路径" "yes" \
    "$(printf '%s' "$notice_out" | grep -q '\[9\]' && echo yes || echo no)"
check "无编号时不输出提示" "" "$(_relay_pending_revoke_notice "" 2>&1)"

# 落地机看不到中转机的台账，回收编号只能由人粘贴过来：解析要吃掉各种分隔符与大小写。
check "解析逗号分隔编号" "2" \
    "$(_relay_scope_parse_ids "abcdef123456, 987654fedcba" | wc -l | tr -d ' ')"
check "解析大写与多余分隔符" "1" \
    "$(_relay_scope_parse_ids "  ABCDEF123456 ;;" | wc -l | tr -d ' ')"
check "解析结果统一小写" "abcdef123456" "$(_relay_scope_parse_ids "ABCDEF123456" | head -n 1)"
check "解析时丢弃非法长度" "" "$(_relay_scope_parse_ids "abc123 deadbeefcafe0011")"

# 中转侧待回收台账：删除链路只改状态，编号不能随链路一起消失。
ref_fn=$(sed -n '/^_relay_ref_upsert() {/,/^}$/p' "$ROOT/advanced_relay.sh")
pending_fn=$(sed -n '/^_relay_refs_pending() {/,/^}$/p' "$ROOT/advanced_relay.sh")
[ -n "$ref_fn" ] && [ -n "$pending_fn" ] || { echo "抽取待回收台账函数失败" >&2; exit 1; }
eval "$ref_fn"
eval "$pending_fn"
RELAY_TOKEN_REF_FILE="$SINGBOX_DIR/relay_token_refs.json"
rm -f "$RELAY_TOKEN_REF_FILE"
_relay_ref_upsert "abcdef123456" "测试链路" active >/dev/null 2>&1
check "创建链路记为 active" "active" "$(jq -r '.abcdef123456.state' "$RELAY_TOKEN_REF_FILE")"
check "active 不在待回收清单" "" "$(_relay_refs_pending)"
_relay_ref_upsert "abcdef123456" "测试链路" released >/dev/null 2>&1
check "删除链路改为 released" "released" "$(jq -r '.abcdef123456.state' "$RELAY_TOKEN_REF_FILE")"
check "待回收记录保留标签" "测试链路" "$(jq -r '.abcdef123456.label' "$RELAY_TOKEN_REF_FILE")"
check "待回收清单列出编号" "abcdef123456" "$(_relay_refs_pending | cut -f1)"
check "待回收清单带释放时间" "yes" \
    "$([ -n "$(_relay_refs_pending | cut -f3)" ] && echo yes || echo no)"
_relay_ref_upsert "../../etc" "x" released >/dev/null 2>&1
check "非法编号不写入台账" "1" "$(jq -r 'length' "$RELAY_TOKEN_REF_FILE")"
check "菜单提供待回收清单入口" "yes" \
    "$(grep -q '10) _relay_refs_menu' "$ROOT/advanced_relay.sh" && echo yes || echo no)"
check "中转事务快照包含 refs" "yes" \
    "$(grep -q '_txn_snapshot_file "\$dir" refs' "$ROOT/advanced_relay.sh" && echo yes || echo no)"
check "导入侧解析 Token 信封" "yes" \
    "$(grep -q '_relay_token_meta "\$decoded_json"' "$ROOT/advanced_relay.sh" && echo yes || echo no)"

# --- 7. Token 解码分支 ---------------------------------------------------
echo '== Token 解码 =='
token_json='{"token_version":2,"token_id":"abcdef123456","scope":"user","landing":{"inbound_tag":"vless-443"},"outbound":{}}'
# 头部只做 base64，不需要真加解密，所以结构类归因在任何平台都能跑。
mk_enc3_head() { # 摘要 -> base64 头部（单行）
    printf '{"v":3,"alg":"aes-256-cbc","iter":210000,"digest":"%s"}' "$1" | base64 | tr -d '\n\r '
}
fake_digest=$(printf 'a%.0s' {1..64})
fake_head=$(mk_enc3_head "$fake_digest")

out=""
_relay_token_decode "ENC3:${fake_head}" "" out || true
check "ENC3 缺密文段归因 format" "format" "$RELAY_TOKEN_REASON"
out=""
_relay_token_decode "ENC3:${fake_head}:AAAA" "" out || true
check "ENC3 缺口令归因 no-pass" "no-pass" "$RELAY_TOKEN_REASON"
out=""
_relay_token_decode "ENC3:${fake_head}:AAAA" "tk-pass" out || true
check "ENC3 密文结构损坏归因 corrupt" "corrupt" "$RELAY_TOKEN_REASON"
bad_head=$(printf '{"v":9,"alg":"aes-256-cbc","iter":210000,"digest":"%s"}' "$fake_digest" | base64 | tr -d '\n\r ')
out=""
_relay_token_decode "ENC3:${bad_head}:AAAA" "tk-pass" out || true
check "ENC3 未知版本归因 format" "format" "$RELAY_TOKEN_REASON"

check "旧格式截止后默认拒绝" "yes" \
    "$(RELAY_TOKEN_LEGACY_REMOVAL_DATE=2000-01-01 _relay_token_legacy_blocked && echo yes || echo no)"
check "旧格式截止前不拦" "no" \
    "$(RELAY_TOKEN_LEGACY_REMOVAL_DATE=2999-01-01 _relay_token_legacy_blocked && echo yes || echo no)"
check "放行开关可绕过截止日期" "no" \
    "$(RELAY_TOKEN_LEGACY_REMOVAL_DATE=2000-01-01 SINGBOXLITE_TOKEN_LEGACY=1 _relay_token_legacy_blocked && echo yes || echo no)"
check "过期 ENC 归因 legacy-expired" "legacy-expired" \
    "$(RELAY_TOKEN_LEGACY_REMOVAL_DATE=2000-01-01; _relay_token_decode 'ENC:abc:AAAA' '' out || true; printf '%s' "$RELAY_TOKEN_REASON")"

# 口令与摘要是真加解密：口令走 -pass fd:3（不落 ps/历史），
# 而原生 Windows 版 openssl 拿不到 MSYS 的 fd 3，这组断言只在 Linux（CI 与目标平台）执行。
case "$(uname -s)" in
    CYGWIN*|MINGW*|MSYS*)
        echo 'skip  ENC3 / ENC2 / ENC 加解密用例（MSYS 下 openssl 读不到 fd 3）'
        ;;
    *)
        enc3=$(_relay_token_encrypt "$token_json" "tk-pass")
        enc3_head=$(printf '%s' "$enc3" | cut -d: -f2)
        enc3_body=$(printf '%s' "$enc3" | cut -d: -f3-)
        check "ENC3 前缀" "ENC3" "${enc3%%:*}"
        check "ENC3 头部版本" "3" "$(printf '%s' "$enc3_head" | base64 -d | jq -r '.v')"
        check "ENC3 头部记录显式迭代数" "$RELAY_TOKEN_CIPHER_ITER" \
            "$(printf '%s' "$enc3_head" | base64 -d | jq -r '.iter')"
        check "ENC3 头部摘要与明文一致" "$(_relay_token_digest "$token_json")" \
            "$(printf '%s' "$enc3_head" | base64 -d | jq -r '.digest')"
        out=""
        _relay_token_decode "$enc3" "tk-pass" out && rc=0 || rc=1
        check_rc "ENC3 正确口令可解出" 0 "$rc"
        check "ENC3 解出信封" "$token_json" "$out"
        check "ENC3 正确口令归因 ok" "ok" "$RELAY_TOKEN_REASON"
        out=""
        _relay_token_decode "$enc3" "wrong-pass" out && rc=0 || rc=1
        check_rc "ENC3 口令错误返回非零" 1 "$rc"
        check "ENC3 口令错误归因 passphrase" "passphrase" "$RELAY_TOKEN_REASON"
        out=""
        _relay_token_decode "ENC3:${enc3_head}:${enc3_body:0:40}" "tk-pass" out || true
        check "ENC3 密文截断归因 corrupt" "corrupt" "$RELAY_TOKEN_REASON"
        check "ENC3 经兼容出口可解出" "$token_json" "$(_relay_token_decrypt "$enc3" "tk-pass")"

        # 旧格式在截止日期前必须继续可用，否则升级本身就会断掉未迁移的链路。
        enc2_body=$(printf '%s' "$token_json" | openssl enc -aes-256-cbc -pbkdf2 -a -A -pass fd:3 3<<<"tk-pass")
        check "ENC2 口令分离可解出信封" "$token_json" "$(_relay_token_decrypt "ENC2:$enc2_body" "tk-pass")"
        # 口令错误时 openssl 会吐出一段乱码而不是空串，生产侧真正判定的是「解出来是不是合法 JSON」。
        check "ENC2 口令错误解不出信封" "yes" \
            "$(printf '%s' "$(_relay_token_decrypt "ENC2:$enc2_body" "wrong-pass")" | jq -e . >/dev/null 2>&1 && echo no || echo yes)"
        check "ENC2 缺口令不输出" "" "$(_relay_token_decrypt "ENC2:$enc2_body" "")"
        check "旧版 ENC 口令内嵌可解出" "$token_json" "$(_relay_token_decrypt "ENC:tk-pass:$enc2_body" "")"
        check "旧版 ENC 口令损坏解不出信封" "yes" \
            "$(printf '%s' "$(_relay_token_decrypt "ENC:bad:$enc2_body" "")" | jq -e . >/dev/null 2>&1 && echo no || echo yes)"
        ;;
esac
b64_body=$(printf '%s' "$token_json" | base64 | tr -d '\n')
check "裸 base64 向后兼容" "$token_json" "$(_relay_token_decrypt "$b64_body" "")"
check "不可解码的输入不是合法 JSON" "yes" \
    "$(printf '%s' "$(_relay_token_decrypt "not-a-token-at-all" "")" | jq -e . >/dev/null 2>&1 && echo no || echo yes)"

# --- 8. 落地三元组派生（_finalize_relay_setup 的新入参） ------------------
echo '== 生成函数入参 =='
load advanced_relay.sh _valid_port _valid_ipv4_literal _valid_ipv6_literal _valid_hostname _valid_server_address
finalize_src=$(sed -n '/^_finalize_relay_setup() {$/,/^}$/p' "$ROOT/advanced_relay.sh")
[ -n "$finalize_src" ] || { echo "抽取 _finalize_relay_setup 失败" >&2; exit 1; }
prompt_src=$(sed -n '/^_relay_prompt_new_entry() {$/,/^}$/p' "$ROOT/advanced_relay.sh")
[ -n "$prompt_src" ] || { echo "抽取 _relay_prompt_new_entry 失败" >&2; exit 1; }
eval "$finalize_src"
bad_out='{"type":"vless","tag":"TEMP_TAG","server":"","server_port":443}'
out=$(_finalize_relay_setup "$bad_out" 2>&1); rc=$?
check_rc "缺少落地地址时被拒绝" 1 "$rc"
check "报出落地地址或端口无效" "yes" \
    "$(printf '%s' "$out" | grep -q '落地节点服务器地址或端口无效' && echo yes || echo no)"
good_out='{"type":"vless","tag":"TEMP_TAG","server":"192.0.2.10","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}'
out=$(_finalize_relay_setup "$good_out" 2>&1)
# 只传 outbound 就能报出落地三元组，说明 dest_* 确实由函数自己派生。
check "三元组由 outbound 自身派生" "yes" \
    "$(printf '%s' "$out" | grep -q '已解析落地节点: vless -> 192.0.2.10:443' && echo yes || echo no)"

# --- 9. 多跳：落地节点来源枚举 -------------------------------------------
echo '== 多跳落地来源 =='
cand_fn=$(sed -n '/^_landing_inbound_candidates() {/,/^}$/p' "$ROOT/advanced_relay.sh")
src_fn=$(sed -n '/^_landing_inbound_source() {/,/^}$/p' "$ROOT/advanced_relay.sh")
link_fn=$(sed -n '/^_landing_reality_link_params() {/,/^}$/p' "$ROOT/advanced_relay.sh")
[ -n "$cand_fn" ] && [ -n "$src_fn" ] && [ -n "$link_fn" ] || { echo "抽取多跳来源函数失败" >&2; exit 1; }
eval "$cand_fn"
eval "$src_fn"
eval "$link_fn"

seed_vless
jq -n '{inbounds: [{type: "vless", tag: "vless-reality-in-20000", listen: "::", listen_port: 20000,
        users: [{name: "default", uuid: "33333333-2222-1111-0000-999999999999", flow: "xtls-rprx-vision"}],
        tls: {enabled: true, server_name: "www.example.com", reality: {enabled: true, private_key: "k", short_id: ["ab"]}}}],
    outbounds: [{type: "direct", tag: "direct"}], route: {rules: []}}' > "$RELAY_CONFIG_FILE"
check "枚举同时列出主配置与中转入口" "2" "$(_landing_inbound_candidates | wc -l | tr -d ' ')"
check "枚举含中转入口 tag" "yes" \
    "$(_landing_inbound_candidates | grep -q 'vless-reality-in-20000' && echo yes || echo no)"
check "主配置节点来源为 main" "main" "$(_landing_inbound_source "vless-443")"
check "中转入口来源为 relay" "relay" "$(_landing_inbound_source "vless-reality-in-20000")"

jq -n '{"vless-reality-in-20000": {link: "vless://33333333-2222-1111-0000-999999999999@192.0.2.10:20000?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=EXAMPLEPUBLICKEY&sid=ab&type=tcp#relay", node_name: "测试中转入口"}}' \
    > "$RELAY_AUX_DIR/relay_links.json"
check "从分享链接回查公钥" "EXAMPLEPUBLICKEY" "$(_landing_reality_link_params "vless-reality-in-20000" | cut -f1)"
check "从分享链接回查 shortId" "ab" "$(_landing_reality_link_params "vless-reality-in-20000" | cut -f2)"
check "无链接时不返回公钥" "" "$(_landing_reality_link_params "vless-443")"

# 兼任中转时落地节点就在 relay.json 里，凭据必须写回同一份文件。
relay_node=$(jq -c '.inbounds[0]' "$RELAY_CONFIG_FILE")
relay_user=$(_relay_scope_user_json "$relay_node" "relay-hop01" "$STUB_UUID" "")
rm -f "$RELAY_TOKEN_FILE"
_relay_scope_bind "$relay_node" "vless-reality-in-20000" "$relay_user" "hop01" relay >>"$WORK/errors" 2>&1; rc=$?
check_rc "中转入口绑定专属凭据成功" 0 "$rc"
check "专属凭据写进 relay.json" "2" "$(jq -r '.inbounds[0].users | length' "$RELAY_CONFIG_FILE")"
check "主配置未被写入" "1" "$(inbound_users_len)"
check "台账记录来源为 relay" "relay" "$(jq -r '."hop01".config' "$RELAY_TOKEN_FILE")"
check "台账按来源判定在册" "active" "$(_relay_scope_ledger_rows | awk -F'\t' '{print $6}')"

_relay_scope_unbind "hop01" >>"$WORK/errors" 2>&1; rc=$?
check_rc "撤销中转入口凭据成功" 0 "$rc"
check "撤销后 relay.json 只剩原用户" "1" "$(jq -r '.inbounds[0].users | length' "$RELAY_CONFIG_FILE")"

# landing-relay 快照必须能真恢复 relay.json，而不是只在源码里出现一行类型名。
rm -rf "$SINGBOX_DIR/.transactions"
RELAY_TX_ACTIVE=""
RELAY_TX_BLOCKED=0
relay_dir=$(_txn_begin) || relay_dir=""
check "landing-relay 事务可开启" "yes" "$([ -n "$relay_dir" ] && echo yes || echo no)"
_relay_scope_txn_snapshot "$relay_dir" relay >/dev/null 2>&1 || true
jq 'del(.inbounds)' "$RELAY_CONFIG_FILE" > "$WORK/t.json" && mv "$WORK/t.json" "$RELAY_CONFIG_FILE"
_txn_restore_state "$relay_dir" >/dev/null 2>&1; rc=$?
check_rc "landing-relay 快照恢复成功" 0 "$rc"
check "恢复 relay.json 的 inbound" "1" "$(jq -r '.inbounds | length' "$RELAY_CONFIG_FILE")"
_txn_finish "$relay_dir" >/dev/null 2>&1 || true

check "生成 Token 时把来源传给绑定" "yes" \
    "$(grep -q '_relay_scope_bind "\$selected_node" "\$tag" "\$scope_user_json" "\$token_id" "\$node_source"' <<< "$landing" && echo yes || echo no)"

# --- 10. UDP 兼容矩阵 ----------------------------------------------------
echo '== UDP 兼容矩阵 =='
for fn in _relay_udp_entry_capable _relay_udp_landing_capable _relay_udp_matrix; do
    fn_src=$(sed -n "/^${fn}() {/,/^}$/p" "$ROOT/advanced_relay.sh")
    [ -n "$fn_src" ] || { echo "抽取 ${fn} 失败" >&2; exit 1; }
    eval "$fn_src"
done

check "HY2 入口 + HTTP 落地首行是 warn" "warn" "$(_relay_udp_matrix hysteria2 http | head -n 1 | cut -f1)"
check "TUIC 入口 + AnyTLS 落地报 UDP 不可用" "yes" \
    "$(_relay_udp_matrix tuic anytls | grep -q '不支持 UDP' && echo yes || echo no)"
check "HY2 落地提示 QUIC 套 QUIC" "yes" \
    "$(_relay_udp_matrix hysteria2 hysteria2 | grep -q 'QUIC 套 QUIC' && echo yes || echo no)"
check "TCP 入口 + UDP 落地不告警" "" "$(_relay_udp_matrix vless-reality hysteria2 | grep '^warn' || true)"
check "TUIC 入口 + VLESS 落地提示可直通" "yes" \
    "$(_relay_udp_matrix tuic vless | grep -q '可直通' && echo yes || echo no)"
check "SS 入口 + SS 落地无输出" "" "$(_relay_udp_matrix shadowsocks shadowsocks)"
check "https 落地同样告警" "warn" "$(_relay_udp_matrix tuic https | head -n 1 | cut -f1)"
check "选择入口后调用矩阵" "yes" \
    "$(grep -q '_relay_udp_matrix_print "\$relay_type" "\$dest_label"' <<< "$prompt_src" && echo yes || echo no)"

# --- 11. 协议渲染器 ------------------------------------------------------
# 三种表示（落地 outbound / 入口 inbound+链接 / Clash proxy）由同一批渲染器产出：
# 这里断言协议字段真的落到对应位置，而不是靠源码里有没有某个字符串。
echo '== 协议渲染器 =='
awk '/^# --- 协议渲染器 ---$/,/^# --- 协议渲染器结束 ---$/' "$ROOT/advanced_relay.sh" > "$WORK/renderers.sh"
[ -s "$WORK/renderers.sh" ] || { echo "抽取协议渲染器块失败" >&2; exit 1; }
# 渲染器用 TLS 策略决定写不写 insecure，策略块必须一起加载。
awk '/^# --- TLS 材料策略 ---$/,/^# --- TLS 材料策略结束 ---$/' "$ROOT/advanced_relay.sh" > "$WORK/tls.sh"
[ -s "$WORK/tls.sh" ] || { echo "抽取 TLS 材料策略块失败" >&2; exit 1; }
load advanced_relay.sh _url_encode
# 指纹只验证「被写进链接」，不依赖 openssl 与真实证书。
_cert_sha256_hex() { printf '%s' 'feedface'; }
# shellcheck disable=SC1090
. "$WORK/tls.sh"
# shellcheck disable=SC1090
. "$WORK/renderers.sh"
# 渲染器把 WS 的 path（形如 /ray）原样交给 jq；MSYS 会把这种以 / 开头的参数
# 当成路径改写成 D:/...，这里关掉转换才能断言真实值（Linux 上本就没有该转换）。
export MSYS_NO_PATHCONV=1

RELAY_CLASH_YAML="$SINGBOX_DIR/clash.yaml"
MAIN_METADATA_FILE="$SINGBOX_DIR/metadata.json"
RELAY_DEFAULT_SNI="www.amd.com"
cat > "$WORK/bin-yq" <<'EOS'
#!/usr/bin/env bash
printf '%s\n' "${STUB_YQ_VALUE:-}"
EOS
chmod 755 "$WORK/bin-yq"
STUB_YQ_VALUE=""
export STUB_YQ_VALUE
rm -f "$RELAY_CLASH_YAML"

# --- 11.1 落地侧出站 ------------------------------------------------------
jq -n '{"vless-443":{publicKey:"PUBKEY-FIXTURE",shortId:"ab12"}}' > "$MAIN_METADATA_FILE"
node_reality=$(jq -cn '{type:"vless",tag:"vless-443",listen_port:443,
    users:[{uuid:"11111111-2222-3333-4444-555555555555",flow:"xtls-rprx-vision"}],
    tls:{enabled:true,server_name:"www.example.com",reality:{enabled:true}}}')
out=$(_relay_render_landing_outbound "$node_reality" "192.0.2.10" 443 main "vless-443")
check "VLESS Reality 出站类型" "vless" "$(printf '%s' "$out" | jq -r '.type')"
check "VLESS Reality 保留 flow" "xtls-rprx-vision" "$(printf '%s' "$out" | jq -r '.flow')"
check "VLESS Reality 从 metadata 取公钥" "PUBKEY-FIXTURE" "$(printf '%s' "$out" | jq -r '.tls.reality.public_key')"
check "VLESS Reality 不写 insecure" "false" "$(printf '%s' "$out" | jq -r '.tls.insecure // false')"
check "出站端口是数字" "number" "$(printf '%s' "$out" | jq -r '.server_port | type')"

node_ws=$(jq -cn '{type:"vless",tag:"vless-ws",listen_port:8443,
    users:[{uuid:"11111111-2222-3333-4444-555555555555"}],
    tls:{enabled:true,server_name:"www.example.com"},transport:{type:"ws",path:"/ray"}}')
out=$(_relay_render_landing_outbound "$node_ws" "192.0.2.10" 8443)
check "WS Host 缺省回落到 SNI" "www.example.com" "$(printf '%s' "$out" | jq -r '.transport.headers.Host')"
check "WS path 保留" "/ray" "$(printf '%s' "$out" | jq -r '.transport.path')"
check "非 Reality 的 TLS 写 insecure" "true" "$(printf '%s' "$out" | jq -r '.tls.insecure')"

# clash.yaml 里只有端口与客户端字段，inbound 没存时按端口回查。
printf 'proxies: []\n' > "$RELAY_CLASH_YAML"
YQ_BINARY="$WORK/bin-yq"
STUB_YQ_VALUE="clash.example.net"
node_bare=$(jq -cn '{type:"vless",tag:"v",listen_port:8444,
    users:[{uuid:"11111111-2222-3333-4444-555555555555"}],tls:{enabled:true},transport:{type:"ws"}}')
out=$(_relay_render_landing_outbound "$node_bare" "192.0.2.10" 8444)
check "clash 记录作为 SNI" "clash.example.net" "$(printf '%s' "$out" | jq -r '.tls.server_name')"
check "clash 记录填入 WS Host" "clash.example.net" "$(printf '%s' "$out" | jq -r '.transport.headers.Host')"
STUB_YQ_VALUE="null"
out=$(_relay_render_landing_outbound "$(printf '%s' "$node_bare" | jq -c '.listen_port = 8445')" "192.0.2.10" 8445)
check "clash 返回 null 时回落默认 SNI" "www.amd.com" "$(printf '%s' "$out" | jq -r '.tls.server_name')"
YQ_BINARY=""
rm -f "$RELAY_CLASH_YAML"

node_ss=$(jq -cn '{type:"shadowsocks",tag:"ss-8388",listen_port:8388,method:"aes-256-gcm",password:"pw-fixture"}')
check "SS 出站取根级 method" "aes-256-gcm" \
    "$(printf '%s' "$(_relay_render_landing_outbound "$node_ss" "192.0.2.10" 8388)" | jq -r '.method')"
check "SS 出站取根级 password" "pw-fixture" \
    "$(printf '%s' "$(_relay_render_landing_outbound "$node_ss" "192.0.2.10" 8388)" | jq -r '.password')"

node_trojan=$(jq -cn '{type:"trojan",tag:"trojan-9443",listen_port:9443,
    users:[{password:"pw-fixture"}],tls:{enabled:true,server_name:"www.example.com"}}')
out=$(_relay_render_landing_outbound "$node_trojan" "192.0.2.10" 9443)
check "Trojan 出站带 TLS" "www.example.com" "$(printf '%s' "$out" | jq -r '.tls.server_name')"
check "Trojan 出站 TLS 为 insecure" "true" "$(printf '%s' "$out" | jq -r '.tls.insecure')"

node_hy2=$(jq -cn '{type:"hysteria2",tag:"hy2-5000",listen_port:5000,
    users:[{password:"pw-fixture"}],tls:{enabled:true,server_name:"www.example.com"},
    obfs:{type:"salamander",password:"obfs-fixture"}}')
out=$(_relay_render_landing_outbound "$node_hy2" "192.0.2.10" 5000)
check "HY2 出站固定 alpn=h3" "h3" "$(printf '%s' "$out" | jq -r '.tls.alpn[0]')"
check "HY2 出站保留 obfs" "salamander" "$(printf '%s' "$out" | jq -r '.obfs.type')"

node_tuic=$(jq -cn '{type:"tuic",tag:"tuic-6000",listen_port:6000,
    users:[{uuid:"11111111-2222-3333-4444-555555555555",password:"pw-fixture"}],
    tls:{enabled:true,server_name:"www.example.com"},congestion_control:"cubic"}')
check "TUIC 出站沿用节点拥塞控制" "cubic" \
    "$(printf '%s' "$(_relay_render_landing_outbound "$node_tuic" "192.0.2.10" 6000)" | jq -r '.congestion_control')"

node_anytls=$(jq -cn '{type:"anytls",tag:"anytls-7000",listen_port:7000,
    users:[{password:"pw-fixture"}],tls:{enabled:true,server_name:"www.example.com"}}')
check "AnyTLS 出站带 TLS 域名" "www.example.com" \
    "$(printf '%s' "$(_relay_render_landing_outbound "$node_anytls" "192.0.2.10" 7000)" | jq -r '.tls.server_name')"

_relay_render_landing_outbound '{"type":"wireguard"}' "192.0.2.10" 1234 >/dev/null 2>&1; rc=$?
check_rc "未支持协议不产出出站" 1 "$rc"

# --- 11.2 入口侧三种表示 --------------------------------------------------
env_vless=$(_relay_render_entry_inbound vless-reality vless-reality-in-20000 20000 \
    www.example.com "$WORK/c.pem" "$WORK/c.key" 192.0.2.10 relay-node)
check "VLESS 入口 inbound 类型" "vless" "$(printf '%s' "$env_vless" | jq -r '.inbound.type')"
check "VLESS 入口监听端口" "20000" "$(printf '%s' "$env_vless" | jq -r '.inbound.listen_port')"
check "VLESS 入口只写私钥" "PRIVKEY-FIXTURE" "$(printf '%s' "$env_vless" | jq -r '.inbound.tls.reality.private_key')"
check "分享链接带公钥" "yes" \
    "$(printf '%s' "$env_vless" | jq -r '.link' | grep -q 'pbk=PUBKEY-FIXTURE' && echo yes || echo no)"
check "信封暴露公钥供 Clash 复用" "PUBKEY-FIXTURE" "$(printf '%s' "$env_vless" | jq -r '.public_key')"
vless_proxy=$(_relay_render_entry_proxy vless-reality "$env_vless" 192.0.2.10 relay-node)
check "Clash 节点公钥与信封一致" "PUBKEY-FIXTURE" "$(printf '%s' "$vless_proxy" | jq -r '."reality-opts"."public-key"')"
check "Clash 节点端口取 inbound" "20000" "$(printf '%s' "$vless_proxy" | jq -r '.port')"
check "Clash 节点 uuid 与 inbound 一致" "$(printf '%s' "$env_vless" | jq -r '.inbound.users[0].uuid')" \
    "$(printf '%s' "$vless_proxy" | jq -r '.uuid')"

env_hy2=$(_relay_render_entry_inbound hysteria2 hy2-in-21000 21000 www.example.com \
    "$WORK/c.pem" "$WORK/c.key" 192.0.2.10 relay-node "obfs-fixture" "40000-41000")
check "HY2 入口 inbound 带 obfs" "obfs-fixture" "$(printf '%s' "$env_hy2" | jq -r '.inbound.obfs.password')"
check "HY2 链接带混淆参数" "yes" \
    "$(printf '%s' "$env_hy2" | jq -r '.link' | grep -q 'obfs=salamander' && echo yes || echo no)"
check "HY2 链接带跳跃范围" "yes" \
    "$(printf '%s' "$env_hy2" | jq -r '.link' | grep -q 'mport=40000-41000' && echo yes || echo no)"
check "HY2 链接带证书指纹" "yes" \
    "$(printf '%s' "$env_hy2" | jq -r '.link' | grep -q 'pinSHA256=feedface' && echo yes || echo no)"
check "HY2 信封记住跳跃范围" "40000-41000" "$(printf '%s' "$env_hy2" | jq -r '.port_range')"
hy2_proxy=$(_relay_render_entry_proxy hysteria2 "$env_hy2" 192.0.2.10 relay-node)
check "HY2 Clash 节点带跳跃端口" "40000-41000" "$(printf '%s' "$hy2_proxy" | jq -r '.ports')"
check "HY2 Clash 节点带混淆密码" "obfs-fixture" "$(printf '%s' "$hy2_proxy" | jq -r '."obfs-password"')"
check "HY2 Clash 密码与 inbound 一致" "$(printf '%s' "$env_hy2" | jq -r '.inbound.users[0].password')" \
    "$(printf '%s' "$hy2_proxy" | jq -r '.password')"

env_tuic=$(_relay_render_entry_inbound tuic tuic-in-22000 22000 www.example.com \
    "$WORK/c.pem" "$WORK/c.key" 192.0.2.10 relay-node)
check "TUIC Clash uuid 与 inbound 一致" "$(printf '%s' "$env_tuic" | jq -r '.inbound.users[0].uuid')" \
    "$(_relay_render_entry_proxy tuic "$env_tuic" 192.0.2.10 relay-node | jq -r '.uuid')"

env_anytls=$(_relay_render_entry_inbound anytls anytls-in-22500 22500 www.example.com \
    "$WORK/c.pem" "$WORK/c.key" 192.0.2.10 relay-node)
check "AnyTLS 入口带填充方案" "true" \
    "$(printf '%s' "$env_anytls" | jq -r '(.inbound.padding_scheme | length) > 0')"
check "AnyTLS 链接带证书指纹" "yes" \
    "$(printf '%s' "$env_anytls" | jq -r '.link' | grep -q 'pcs=feedface' && echo yes || echo no)"

env_ss=$(_relay_render_entry_inbound shadowsocks ss-in-23000 23000 "" "" "" 192.0.2.10 relay-node)
ss_link=$(printf '%s' "$env_ss" | jq -r '.link')
ss_userinfo=${ss_link#ss://}
ss_userinfo=${ss_userinfo%@*}
while [ $(( ${#ss_userinfo} % 4 )) -ne 0 ]; do ss_userinfo="${ss_userinfo}="; done
check "SS 分享链接可解出 method:password" "aes-256-gcm:$(printf '%s' "$env_ss" | jq -r '.inbound.password')" \
    "$(printf '%s' "$ss_userinfo" | tr '_-' '/+' | base64 -d 2>/dev/null)"
check "SS Clash 密码与 inbound 一致" "$(printf '%s' "$env_ss" | jq -r '.inbound.password')" \
    "$(_relay_render_entry_proxy shadowsocks "$env_ss" 192.0.2.10 relay-node | jq -r '.password')"

_relay_render_entry_inbound wireguard wg-in-1 1 s c k 192.0.2.10 n >/dev/null 2>&1; rc=$?
check_rc "未知入口协议不产出信封" 1 "$rc"
_relay_render_entry_proxy wireguard '{"inbound":{"listen_port":1}}' 192.0.2.10 n >/dev/null 2>&1; rc=$?
check_rc "未知入口协议不产出 Clash 节点" 1 "$rc"

# 结构约束：两处调用点都必须走渲染器，不再各自维护一份协议 case。
check "落地机改调渲染器" "yes" \
    "$(grep -q '_relay_render_landing_outbound' <<< "$landing" && echo yes || echo no)"
check "落地机不再逐协议回查 clash" "0" \
    "$(printf '%s\n' "$landing" | grep -c 'select(.port ==' || true)"
check "入口侧改调渲染器" "yes" \
    "$(grep -q '_relay_render_entry_inbound' <<< "$prompt_src" && echo yes || echo no)"
check "入口侧不再逐协议拼分享链接" "0" \
    "$(printf '%s\n' "$prompt_src" | grep -c 'vless://' || true)"

# --- 12. TLS 材料策略 ------------------------------------------------------
# 客户端要不要跳过证书校验，取决于证书本身能不能被系统 CA 验出，而不是场景常量。
echo '== TLS 材料策略 =='
# 第 11 节已经抽好了 tls.sh；这里重新载入一次真实实现，让下面的替身只在本节生效。
# shellcheck disable=SC1090
. "$WORK/tls.sh"

# 系统 CA 库路径各发行版不同；用替身控制判定结论，测试不依赖本机 CA。
_relay_tls_cert_trusted() { [ "${1:-}" = "$WORK/trusted.pem" ]; }
check "无可信证书时判为 insecure" "insecure" "$(_relay_tls_policy_for_cert "$WORK/absent.pem")"
check "可信证书判为 strict" "strict" "$(_relay_tls_policy_for_cert "$WORK/trusted.pem")"
check "空证书路径判为 insecure" "insecure" "$(_relay_tls_policy_for_cert "")"
check "strict 转 jq 布尔" "false" "$(_relay_tls_insecure_json strict)"
check "insecure 转 jq 布尔" "true" "$(_relay_tls_insecure_json insecure)"
check "未知策略按 insecure 处理" "true" "$(_relay_tls_insecure_json bogus)"

# 自签证书走真实 openssl 判定：验不出就必须落到 insecure。
# 证书参数走配置文件而不是 -subj/-addext：MSYS 会改写以 / 开头的参数，而生成失败时
# 「文件不存在 = 不可信」会让后面的断言空过，所以先显式断言文件真的生成出来。
cat > "$WORK/self.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = www.example.com
[v3]
subjectAltName = DNS:www.example.com
EOF
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -config "$WORK/self.cnf" \
    -keyout "$WORK/self.key" -out "$WORK/self.pem" >/dev/null 2>&1
check "测试用自签证书已生成" "yes" \
    "$([ -s "$WORK/self.pem" ] && [ -s "$WORK/self.key" ] && echo yes || echo no)"
# 上面覆盖了 _relay_tls_cert_trusted，这里重新 source 一份真实实现再判定。
check "自签证书判为 insecure" "insecure" \
    "$( ( . "$WORK/tls.sh"; _relay_tls_policy_for_cert "$WORK/self.pem" ) )"

# 落地侧：同一节点在两种策略下只差一个 insecure 键。
out=$(_relay_render_landing_outbound "$node_ws" "192.0.2.10" 8443 main "" strict)
check "strict 时 VLESS TLS 不写 insecure" "null" "$(printf '%s' "$out" | jq -r '.tls.insecure')"
check "strict 时仍保留 SNI" "www.example.com" "$(printf '%s' "$out" | jq -r '.tls.server_name')"
check "缺省策略沿用 insecure" "true" \
    "$(_relay_render_landing_outbound "$node_ws" "192.0.2.10" 8443 | jq -r '.tls.insecure')"
check "strict 时 Trojan 不写 insecure" "null" \
    "$(_relay_render_landing_outbound "$node_trojan" "192.0.2.10" 9443 main "" strict | jq -r '.tls.insecure')"
check "strict 时 Hysteria2 不写 insecure" "null" \
    "$(_relay_render_landing_outbound "$node_hy2" "192.0.2.10" 5000 main "" strict | jq -r '.tls.insecure')"
check "strict 时 TUIC 不写 insecure" "null" \
    "$(_relay_render_landing_outbound "$node_tuic" "192.0.2.10" 6000 main "" strict | jq -r '.tls.insecure')"
check "strict 时 AnyTLS 不写 insecure" "null" \
    "$(_relay_render_landing_outbound "$node_anytls" "192.0.2.10" 7000 main "" strict | jq -r '.tls.insecure')"
check "insecure 策略写回 true" "true" \
    "$(_relay_render_landing_outbound "$node_tuic" "192.0.2.10" 6000 main "" insecure | jq -r '.tls.insecure')"
check "insecure 策略写回 Trojan TLS" "true" \
    "$(_relay_render_landing_outbound "$node_trojan" "192.0.2.10" 9443 main "" insecure | jq -r '.tls.insecure')"
check "insecure 策略写回 Hysteria2 TLS" "true" \
    "$(_relay_render_landing_outbound "$node_hy2" "192.0.2.10" 5000 main "" insecure | jq -r '.tls.insecure')"
check "insecure 策略写回 AnyTLS TLS" "true" \
    "$(_relay_render_landing_outbound "$node_anytls" "192.0.2.10" 7000 main "" insecure | jq -r '.tls.insecure')"
check "insecure 策略写回 VLESS TLS" "true" \
    "$(_relay_render_landing_outbound "$node_ws" "192.0.2.10" 8443 main "" insecure | jq -r '.tls.insecure')"

# 入口侧：链接与 Clash 节点从同一份信封取策略，只有 insecure 才写跳过校验与指纹。
env_hy2_strict=$(_relay_render_entry_inbound hysteria2 hy2-in-24000 24000 www.example.com \
    "$WORK/self.pem" "$WORK/self.key" 192.0.2.10 relay-node "" "" strict)
check "信封记下 TLS 策略" "strict" "$(printf '%s' "$env_hy2_strict" | jq -r '.tls_policy')"
check "strict 链接不带 insecure" "no" \
    "$(printf '%s' "$env_hy2_strict" | jq -r '.link' | grep -q 'insecure' && echo yes || echo no)"
check "strict 链接不带指纹" "no" \
    "$(printf '%s' "$env_hy2_strict" | jq -r '.link' | grep -q 'pinSHA256' && echo yes || echo no)"
check "strict Clash 节点不跳过校验" "null" \
    "$(_relay_render_entry_proxy hysteria2 "$env_hy2_strict" 192.0.2.10 relay-node | jq -r '."skip-cert-verify"')"
check "insecure Clash 节点跳过校验" "true" \
    "$(_relay_render_entry_proxy hysteria2 "$env_hy2" 192.0.2.10 relay-node | jq -r '."skip-cert-verify"')"

env_tuic_strict=$(_relay_render_entry_inbound tuic tuic-in-24100 24100 www.example.com \
    "$WORK/self.pem" "$WORK/self.key" 192.0.2.10 relay-node "" "" strict)
check "TUIC strict 链接不带 allow_insecure" "no" \
    "$(printf '%s' "$env_tuic_strict" | jq -r '.link' | grep -q 'allow_insecure' && echo yes || echo no)"
check "TUIC strict Clash 节点不跳过校验" "null" \
    "$(_relay_render_entry_proxy tuic "$env_tuic_strict" 192.0.2.10 relay-node | jq -r '."skip-cert-verify"')"

env_anytls_strict=$(_relay_render_entry_inbound anytls anytls-in-24200 24200 www.example.com \
    "$WORK/self.pem" "$WORK/self.key" 192.0.2.10 relay-node "" "" strict)
check "AnyTLS strict 链接不带 insecure 与指纹" "no" \
    "$(printf '%s' "$env_anytls_strict" | jq -r '.link' | grep -Eq 'insecure|pcs=' && echo yes || echo no)"
check "AnyTLS strict Clash 节点不跳过校验" "null" \
    "$(_relay_render_entry_proxy anytls "$env_anytls_strict" 192.0.2.10 relay-node | jq -r '."skip-cert-verify"')"

# 入口证书复用：伪装站证书优先，其次配置里同 SNI 的可信证书。
_relay_tls_cert_matches_name() { [ "${2:-}" = "www.example.com" ]; }
# 必须与 singbox.sh 的真实签名一致（证书/私钥/是否跳过验证 三元组）：替身少一段会掩盖
# 「只读两个变量把第三段吃进私钥字段」这种缺陷。
_camouflage_tls_cert_for() { printf '%s\t%s\t%s\n' "$WORK/trusted.pem" "$WORK/camouflage.key" "false"; }
: > "$WORK/camouflage.key"
check "优先复用伪装站证书" "$WORK/trusted.pem" \
    "$(_relay_entry_trusted_cert www.example.com | cut -f1)"
check "同时返回配套私钥" "$WORK/camouflage.key" \
    "$(_relay_entry_trusted_cert www.example.com | cut -f2)"
check "复用结果只有证书与私钥两段" "2" \
    "$(_relay_entry_trusted_cert www.example.com | awk -F'\t' '{print NF}')"

unset -f _camouflage_tls_cert_for
: > "$WORK/node.key"
jq -n --arg cert "$WORK/trusted.pem" --arg key "$WORK/node.key" '{
    inbounds:[{tag:"vless-ws-in-30001",type:"vless",
        tls:{enabled:true,server_name:"www.example.com",certificate_path:$cert,key_path:$key}}]
}' > "$MAIN_CONFIG_FILE"
check "伪装站无证书时回落到配置回查" "$WORK/trusted.pem" \
    "$(_relay_entry_trusted_cert www.example.com | cut -f1)"
check "SNI 不匹配时不复用" "" "$(_relay_entry_trusted_cert no-such.example.org)"

# 证书可信但名字不覆盖 SNI 时同样不能复用：否则会得出「验不过的 strict」。
_relay_tls_cert_matches_name() { return 1; }
check "证书名字对不上时不复用" "" "$(_relay_entry_trusted_cert www.example.com)"
_relay_tls_cert_matches_name() { [ "${2:-}" = "www.example.com" ]; }

check "落地机按证书定策略" "yes" \
    "$(grep -q '_relay_tls_policy_for_cert' <<< "$landing" && echo yes || echo no)"

# 落地侧的结构约束：strict 之前必须确认证书覆盖实际 SNI，否则出站会静默握手失败。
check "落地侧 strict 前校验证书覆盖 SNI" "yes" \
    "$(grep -q '_relay_tls_cert_matches_name' <<< "$landing" && echo yes || echo no)"
check "入口侧复用可信证书" "yes" \
    "$(grep -q '_relay_entry_trusted_cert' <<< "$prompt_src" && echo yes || echo no)"
# --- 13. 复用主配置节点作为中转入口 ---------------------------------------
echo '== 复用已有入站 =='
RELAY_CLASH_YAML="$SINGBOX_DIR/clash.yaml"
RELAY_TOKEN_REF_FILE="$SINGBOX_DIR/relay_token_refs.json"
MAIN_METADATA_FILE="$SINGBOX_DIR/metadata.json"
ARGO_METADATA_FILE="$SINGBOX_DIR/argo_metadata.json"
WARP_NODES_FILE="$SINGBOX_DIR/warp-nodes.json"
printf 'proxies: []\n' > "$RELAY_CLASH_YAML"
printf '{}\n' > "$RELAY_TOKEN_REF_FILE"

for fn in _relay_inbound_used_by_route _relay_inbound_loopback _relay_reusable_inbounds \
          _relay_pick_reusable_inbound _relay_link_inbound_owned _relay_udp_matrix_print \
          _relay_rewrite_share_link _relay_clone_clash_proxy _relay_clone_entry \
          _relay_txn_snapshot _cleanup_pending_relay_assets _remove_node_from_relay_yaml \
          _delete_relay _clear_all_relays; do
    load advanced_relay.sh "$fn"
done
# 被 WARP 绑定的节点同样不能当中转入口，绑定状态由该函数读取。
load advanced_relay.sh _warp_inbound_bound_to_warp
_relay_selfcheck() { return 0; }
_relay_write_boundary() { return 0; }
_relay_pending_revoke_notice() { :; }
# 复用链路若误调这两个函数，会直接报函数不存在，从而暴露越界删除。

seed_reuse_fixture() {
    jq -n '{
        inbounds: [
          {type:"vless", tag:"vless-in-8443", listen:"::", listen_port:8443,
           users:[{uuid:"11111111-2222-3333-4444-555555555555", flow:"xtls-rprx-vision"}],
           tls:{enabled:true, server_name:"www.example.com", reality:{enabled:true, public_key:"PUB"}}}
        ], outbounds:[{type:"direct",tag:"direct"}], route:{rules:[]}}' > "$MAIN_CONFIG_FILE"
    printf '%s\n' '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}' > "$RELAY_CONFIG_FILE"
    jq -n '{"vless-in-8443":{share_link:"vless://11111111-2222-3333-4444-555555555555@192.0.2.10:8443?type=tcp#reuse", name:"复用入口", variant:"vless-reality"}}' > "$MAIN_METADATA_FILE"
    printf '{}\n' > "$ARGO_METADATA_FILE"
    printf '[]\n' > "$WARP_NODES_FILE"
    rm -rf "$SINGBOX_DIR/.transactions"
    RELAY_TX_ACTIVE=""
    RELAY_TX_BLOCKED=0
}

seed_reuse_fixture
check "可克隆节点出现在候选里" "yes" \
    "$(_relay_reusable_inbounds | grep -q '^vless-in-8443' && echo yes || echo no)"
check "候选带名称与分享链接" "复用入口" "$(_relay_reusable_inbounds | cut -f4)"
check "候选记录真实协议类型" "vless" "$(_relay_reusable_inbounds | cut -f2)"

# 回环监听的普通节点由反代送进来，复制到公网端口后没有那一层，直接排除。
jq --argjson n "$(jq -c '.inbounds[0] | .tag="vless-in-9443" | .listen="127.0.0.1" | .listen_port=9443' "$MAIN_CONFIG_FILE")" \
    '.inbounds += [$n]' "$MAIN_CONFIG_FILE" > "$WORK/t.json" && mv "$WORK/t.json" "$MAIN_CONFIG_FILE"
check "回环监听节点被排除" "" "$(_relay_reusable_inbounds | awk -F'\t' '$1=="vless-in-9443"')"

# Argo 节点靠隧道进来，克隆件没有对应隧道，客户端连不上。
jq --argjson n '{"type":"vless","tag":"argo-vless-ws-8080","listen":"127.0.0.1","listen_port":8080,
    "users":[{"uuid":"22222222-3333-4444-5555-666666666666"}],"transport":{"type":"ws","path":"/argo"}}' \
    '.inbounds += [$n]' "$MAIN_CONFIG_FILE" > "$WORK/t.json" && mv "$WORK/t.json" "$MAIN_CONFIG_FILE"
jq --arg l 'vless://22222222-3333-4444-5555-666666666666@argo.example.com:443?type=ws#argo' \
    --arg n 'Argo 节点' \
    '. + {"argo-vless-ws-8080":{share_link:$l, name:$n}}' "$ARGO_METADATA_FILE" > "$WORK/t.json" && mv "$WORK/t.json" "$ARGO_METADATA_FILE"
check "Argo 节点被排除" "" "$(_relay_reusable_inbounds | awk -F'\t' '$1=="argo-vless-ws-8080"')"

# 克隆是复制配置，不动原节点：它被路由占用或绑了 WARP 都照样能当模板。
seed_reuse_fixture
jq '.route.rules += [{"inbound":"vless-in-8443","outbound":"direct"}]' "$MAIN_CONFIG_FILE" > "$WORK/t.json" && mv "$WORK/t.json" "$MAIN_CONFIG_FILE"
check "被路由占用的节点仍可克隆" "yes" \
    "$(_relay_reusable_inbounds | grep -q '^vless-in-8443' && echo yes || echo no)"

seed_reuse_fixture
printf '%s\n' '["vless-in-8443"]' > "$WARP_NODES_FILE"
check "已绑定 WARP 的节点仍可克隆" "yes" \
    "$(_relay_reusable_inbounds | grep -q '^vless-in-8443' && echo yes || echo no)"

seed_reuse_fixture
jq '.inbounds += [{"type":"vless","tag":"vless-in-8443","listen":"::","listen_port":8443}]' "$RELAY_CONFIG_FILE" > "$WORK/t.json" && mv "$WORK/t.json" "$RELAY_CONFIG_FILE"
check "已在中转配置里的节点被排除" "" "$(_relay_reusable_inbounds | awk -F'\t' '$1=="vless-in-8443"')"

seed_reuse_fixture
printf '{}\n' > "$MAIN_METADATA_FILE"
check "没有分享链接的节点被排除" "" "$(_relay_reusable_inbounds | awk -F'\t' '$1=="vless-in-8443"')"

seed_reuse_fixture
jq --arg l 'vmess://eyJhZGQiOiIxOTIuMC4yLjEwIn0=' '.["vless-in-8443"].share_link = $l' "$MAIN_METADATA_FILE" > "$WORK/t.json" && mv "$WORK/t.json" "$MAIN_METADATA_FILE"
check "整段编码的链接无法改写，节点被排除" "" "$(_relay_reusable_inbounds | awk -F'\t' '$1=="vless-in-8443"')"

echo '== 分享链接按新端口改写 =='
load advanced_relay.sh _relay_rewrite_share_link
check "IPv4 链接换端口并重写名称" \
    'vless://11111111-2222-3333-4444-555555555555@192.0.2.10:39001?encryption=none&security=reality&sni=www.example.com#new%20name' \
    "$(_relay_rewrite_share_link 'vless://11111111-2222-3333-4444-555555555555@192.0.2.10:8443?encryption=none&security=reality&sni=www.example.com#old' 39001 'new name')"
check "IPv6 链接换端口" "vless://uuid@[2001:db8::1]:39002?type=tcp#n" \
    "$(_relay_rewrite_share_link 'vless://uuid@[2001:db8::1]:8443?type=tcp#x' 39002 'n')"
check "整段编码的链接拒绝改写" "" "$(_relay_rewrite_share_link 'vmess://eyJhZGQiOiIxOTIuMC4yLjEwIn0=' 39003 'n')"

echo '== 历史复用链路的身份标记 =='
seed_reuse_fixture
printf '{}\n' > "$RELAY_AUX_DIR/relay_links.json"
check "历史链路缺字段按自建处理" "yes" \
    "$(_relay_link_inbound_owned "hysteria2-in-8443" && echo yes || echo no)"
printf '%s\n' '{"hysteria2-in-8443":{"node_name":"旧链路"}}' > "$RELAY_AUX_DIR/relay_links.json"
check "旧记录没有 inbound_owned 仍按自建" "yes" \
    "$(_relay_link_inbound_owned "hysteria2-in-8443" && echo yes || echo no)"
printf '%s\n' '{"vless-in-8443":{"inbound_owned":false}}' > "$RELAY_AUX_DIR/relay_links.json"
check "复用记录标记为非自建" "no" \
    "$(_relay_link_inbound_owned "vless-in-8443" && echo yes || echo no)"

echo '== 克隆链路写入与清理 =='
seed_reuse_fixture
printf '{}\n' > "$RELAY_AUX_DIR/relay_links.json"
YQ_BINARY=""
_network_port_conflict() { return 1; }
reuse_out='{"type":"vless","tag":"TEMP_TAG","server":"192.0.2.20","server_port":20000,"uuid":"33333333-4444-5555-6666-777777777777"}'
printf '\n1\n\n\n' | _finalize_relay_setup "$reuse_out" > "$WORK/reuse.log" 2>&1; rc=$?
[ "$rc" -eq 0 ] || sed -n '1,40p' "$WORK/reuse.log" >&2
check_rc "克隆入口创建成功" 0 "$rc"
clone_tag=$(jq -r '.inbounds[0].tag' "$RELAY_CONFIG_FILE")
clone_port=$(jq -r '.inbounds[0].listen_port' "$RELAY_CONFIG_FILE")
check "克隆入口 tag 带 clone 前缀" "yes" \
    "$([[ "$clone_tag" =~ ^clone-vless-in-[0-9]+$ ]] && echo yes || echo no)"
check "克隆入口换到新端口" "yes" \
    "$([[ -n "$clone_port" && "$clone_port" != "8443" ]] && echo yes || echo no)"
check "克隆沿用原凭据" "11111111-2222-3333-4444-555555555555" \
    "$(jq -r '.inbounds[0].users[0].uuid' "$RELAY_CONFIG_FILE")"
check "克隆沿用原 TLS 设置" "www.example.com" "$(jq -r '.inbounds[0].tls.server_name' "$RELAY_CONFIG_FILE")"
check "落地出口已写入" "relay-out-${clone_port}" "$(jq -r '.outbounds[0].tag' "$RELAY_CONFIG_FILE")"
check "路由指向克隆入口" "$clone_tag" "$(jq -r '.route.rules[0].inbound' "$RELAY_CONFIG_FILE")"
check "链路记录标记自建" "true" "$(jq -r --arg t "$clone_tag" '.[$t].inbound_owned' "$RELAY_AUX_DIR/relay_links.json")"
check "链路记录来源为克隆" "clone" "$(jq -r --arg t "$clone_tag" '.[$t].entry_source' "$RELAY_AUX_DIR/relay_links.json")"
check "链路记录不是整段复用" "false" "$(jq -r --arg t "$clone_tag" '.[$t].entry_reused' "$RELAY_AUX_DIR/relay_links.json")"
check "链路记录克隆来源节点" "vless-in-8443" "$(jq -r --arg t "$clone_tag" '.[$t].source_tag' "$RELAY_AUX_DIR/relay_links.json")"
check "链路名称默认原名加 Relay" "复用入口-Relay" "$(jq -r --arg t "$clone_tag" '.[$t].node_name' "$RELAY_AUX_DIR/relay_links.json")"
check "分享链接改写为新端口" "$clone_port" \
    "$(jq -r --arg t "$clone_tag" '.[$t].link' "$RELAY_AUX_DIR/relay_links.json" | sed -E 's#.*@[^@/]*:([0-9]+).*#\1#')"
check "主配置节点保持不动" "1" "$(jq '.inbounds | length' "$MAIN_CONFIG_FILE")"
check "主配置节点端口未改" "8443" "$(jq -r '.inbounds[0].listen_port' "$MAIN_CONFIG_FILE")"

# 删除克隆链路只摘本链路，主配置节点原样保留。
printf '1\n' | _delete_relay > "$WORK/del.log" 2>&1; rc=$?
check_rc "删除克隆链路成功" 0 "$rc"
check "删除后主配置节点仍在" "1" "$(jq '.inbounds | length' "$MAIN_CONFIG_FILE")"
check "删除后克隆 inbound 已清空" "0" "$(jq '.inbounds | length' "$RELAY_CONFIG_FILE")"
check "删除后路由已清空" "0" "$(jq '.route.rules | length' "$RELAY_CONFIG_FILE")"
check "删除后出口已清空" "0" "$(jq '[.outbounds[] | select(.tag | startswith("relay-out-"))] | length' "$RELAY_CONFIG_FILE")"
check "删除后链路记录消失" "false" "$(jq --arg t "$clone_tag" 'has($t)' "$RELAY_AUX_DIR/relay_links.json")"

# 清空全部同样只删克隆件，主节点与它的证书不动。
seed_reuse_fixture
printf '{}\n' > "$RELAY_AUX_DIR/relay_links.json"
printf 'reuse-cert\n' > "$RELAY_AUX_DIR/vless-in-8443.pem"
printf '\n1\n39005\n自定义链路名\n' | _finalize_relay_setup "$reuse_out" > "$WORK/reuse2.log" 2>&1
check "克隆时可自定义链路名称" "自定义链路名" \
    "$(jq -r '."clone-vless-in-39005".node_name' "$RELAY_AUX_DIR/relay_links.json")"
_clear_all_relays > "$WORK/clear.log" 2>&1; rc=$?
[ "$rc" -eq 0 ] || sed -n '1,30p' "$WORK/clear.log" >&2
check_rc "清空全部成功" 0 "$rc"
check "清空后主配置节点仍在" "1" "$(jq '.inbounds | length' "$MAIN_CONFIG_FILE")"
check "清空后主节点证书未被删除" "reuse-cert" "$(cat "$RELAY_AUX_DIR/vless-in-8443.pem")"
check "清空后中转配置为空" "0" "$(jq '[.inbounds, .outbounds, .route.rules] | map(length) | add' "$RELAY_CONFIG_FILE")"

printf '\n'
if [ "$fail" -eq 0 ]; then
    echo "全部通过"
    exit 0
fi
echo "失败 $fail 项"
exit 1