#!/usr/bin/env bash
# 多 IP 主机客户端连接地址回归测试
# 依赖: bash、awk、sed、grep（不依赖 ip 命令、外网与真实网卡）
# 用法: bash tests/test_multi_ip.sh
set -uo pipefail
# 任何交互式读取都直接失败而不是挂起 CI
exec < /dev/null

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

RED='' GREEN='' YELLOW='' CYAN='' NC=''

# 假 ip：模拟单网卡挂多个 IPv4 与多个 IPv6，并混入私网、CGNAT、链路本地、
# ULA、temporary 与 deprecated 地址，用于验证过滤规则而不是复制实现
mkdir -p "$WORK/bin" "$WORK/bin-single" "$WORK/empty-bin"
cat > "$WORK/bin/ip" <<'FAKE_IP'
#!/usr/bin/env bash
family=""
for a in "$@"; do
    case "$a" in
        -4) family=4 ;;
        -6) family=6 ;;
    esac
done
case "$family" in
    4) cat <<'EOF4'
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP
    inet 127.0.0.1/8 scope host lo
    inet 203.0.113.10/24 brd 203.0.113.255 scope global eth0
       valid_lft forever preferred_lft forever
    inet 203.0.113.11/24 brd 203.0.113.255 scope global secondary eth0
    inet 192.168.7.5/24 brd 192.168.7.255 scope global eth0
    inet 169.254.9.9/16 brd 169.254.255.255 scope global eth0
    inet 100.72.1.1/32 scope global eth0
    inet 172.20.3.4/16 brd 172.20.255.255 scope global eth0
EOF4
    ;;
    6) cat <<'EOF6'
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP
    inet6 ::1/128 scope host
    inet6 2001:db8::10/64 scope global
       valid_lft forever preferred_lft forever
    inet6 2001:db8::11/64 scope global temporary dynamic
       valid_lft 86000sec preferred_lft 86000sec
    inet6 2001:db8::12/64 scope global deprecated dynamic
       valid_lft 100sec preferred_lft 0sec
    inet6 2001:db8::13/64 scope global
    inet6 fe80::1/64 scope link
    inet6 fd00::5/64 scope global
EOF6
    ;;
esac
FAKE_IP
# 只有一个公网地址的主机：不应弹出菜单
cat > "$WORK/bin-single/ip" <<'FAKE_IP1'
#!/usr/bin/env bash
for a in "$@"; do
    [ "$a" = "-6" ] && exit 0
done
cat <<'EOF1'
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP
    inet 203.0.113.99/24 brd 203.0.113.255 scope global eth0
EOF1
FAKE_IP1
chmod +x "$WORK/bin/ip" "$WORK/bin-single/ip"
PATH="$WORK/bin:$PATH"
export PATH

fail=0
check() { # 描述 期望 实际
    if [ "$2" = "$3" ]; then
        printf 'ok    %s\n' "$1"
    else
        printf 'FAIL  %s\n      期望: %s\n      实际: %s\n' "$1" "$2" "$3"
        fail=$((fail + 1))
    fi
}
has() { # 文本 子串 -> ok / missing
    printf '%s\n' "$1" | grep -qF -- "$2" && printf 'ok' || printf 'missing'
}

# singbox.sh 会直接执行主菜单，不能 source 整个文件，只能按注释锚点抽取被测块
sed -n '/^# --- 客户端连接地址/,/^# --- 节点命名规则/{/^# --- 节点命名规则/d;p}' \
    "$ROOT/singbox.sh" > "$WORK/conn.sh"
[ -s "$WORK/conn.sh" ] || { echo "抽取连接地址功能块失败" >&2; exit 1; }
sed -n '/^_camouflage_local_ips() {$/,/^}$/p' "$ROOT/singbox.sh" > "$WORK/camo.sh"
[ -s "$WORK/camo.sh" ] || { echo "抽取 _camouflage_local_ips 失败" >&2; exit 1; }

# shellcheck disable=SC1090
. "$WORK/conn.sh"
# shellcheck disable=SC1090
. "$WORK/camo.sh"

# 打桩外部探测：只返回一个地址，其余候选必须来自本机枚举
_info() { :; }
_warn() { :; }
_error() { :; }
_conn_ipv4() { printf '%s' "${STUB_V4:-}"; }
_conn_ipv6() { printf '%s' "${STUB_V6:-}"; }

echo "== 本机地址枚举与过滤 =="
check "只保留可路由全局地址且 IPv4 在前" \
    "$(printf '%s\n' 203.0.113.10 203.0.113.11 2001:db8::10 2001:db8::13)" \
    "$(_local_global_addrs)"
check "私网 / CGNAT / 链路本地 / ULA / temporary / deprecated 全部排除" \
    "0" \
    "$(_local_global_addrs | grep -cE '^(127\.|10\.|192\.168\.|169\.254\.|100\.(6[4-9]|[7-9][0-9]|1[0-2][0-9])\.|172\.(1[6-9]|2[0-9]|3[01])\.|fe80|fd|::1$|2001:db8::1[12]$)' || true)"
check "没有 ip 命令时枚举为空" "" \
    "$(PATH="$WORK/empty-bin" _local_global_addrs 2>/dev/null)"

echo "== 候选列表与出网标记 =="
STUB_V4="203.0.113.10"; STUB_V6="2001:db8::10"
check "探测地址标记 primary，其余不标记" \
    "$(printf '%s\t%s\n%s\t\n%s\t%s\n%s\t' \
        '203.0.113.10' 'primary' '203.0.113.11' '2001:db8::10' 'primary' '2001:db8::13')" \
    "$(_local_public_addrs)"
STUB_V4=""; STUB_V6=""
check "探测失败时仍保留本机全部地址" "4" \
    "$(_local_public_addrs | awk 'NF' | wc -l | tr -d ' ')"

echo "== 多地址选择菜单 =="
STUB_V4="203.0.113.10"; STUB_V6="2001:db8::10"
menu=$(printf '' | _choose_connect_addr 203.0.113.10 2>&1 >/dev/null)
check "菜单按 IPv4 到 IPv6 连续编号" "ok" "$(has "$menu" '  4) IPv6  2001:db8::13')"
check "已出网地址带标记" "ok" "$(has "$menu" '  1) IPv4  203.0.113.10（已出网）')"
check "未验证地址不带标记" "ok" "$(has "$menu" '  2) IPv4  203.0.113.11')"
check "手动输入排在最后一项" "ok" "$(has "$menu" '  5) 手动输入 IP 或域名')"
check "回车默认使用已出网 IPv4" "203.0.113.10" "$(printf '\n' | _choose_connect_addr 2>/dev/null)"
check "选择第 2 项得到第二个 IPv4" "203.0.113.11" "$(printf '2\n' | _choose_connect_addr 2>/dev/null)"
check "选择第 4 项得到第二个 IPv6" "2001:db8::13" "$(printf '4\n' | _choose_connect_addr 2>/dev/null)"
check "最后一项手动输入域名" "vpn.example.org" "$(printf '5\nvpn.example.org\n' | _choose_connect_addr 2>/dev/null)"
check "编号无效时回落默认地址" "203.0.113.10" "$(printf '99\n' | _choose_connect_addr 2>/dev/null)"
check "NODE_CONNECT_ADDR 在多地址下仍优先" "my.domain" \
    "$(NODE_CONNECT_ADDR=my.domain _choose_connect_addr 2>/dev/null)"
STUB_V4=""; STUB_V6=""
check "无已出网标记时默认取第一个地址" "203.0.113.10" "$(printf '\n' | _choose_connect_addr 2>/dev/null)"

echo "== 单地址主机不打断 =="
STUB_V4=""; STUB_V6=""
single_err=$(printf '' | PATH="$WORK/bin-single:$PATH" _choose_connect_addr 2>&1 >/dev/null)
check "唯一地址自动使用" "203.0.113.99" \
    "$(printf '' | PATH="$WORK/bin-single:$PATH" _choose_connect_addr)"
check "唯一地址不弹菜单" "missing" "$(has "$single_err" '请选择客户端连接地址')"

echo "== 伪装域名校验认可全部本机地址 =="
STUB_V4="203.0.113.10"; STUB_V6="2001:db8::10"
check "附加 IPv4 与第二个 IPv6 都算本机地址" \
    "$(printf '%s\n' 2001:db8::10 2001:db8::13 203.0.113.10 203.0.113.11)" \
    "$(_camouflage_local_ips)"
check "_local_public_addrs 缺失时回退探测结果" \
    "$(printf '%s\n' 198.51.100.7 2001:db8::10 203.0.113.10)" \
    "$( ( unset -f _local_public_addrs; server_ip="198.51.100.7"; _camouflage_local_ips ) )"

echo "== 中转面板地址选择与主面板一致 =="
sed -n '/^# --- 中转连接地址选择 ---$/,/^# --- 中转连接地址选择结束 ---$/p' "$ROOT/advanced_relay.sh" > "$WORK/relay-conn.sh"
[ -s "$WORK/relay-conn.sh" ] || { echo "抽取中转连接地址块失败" >&2; exit 1; }
# shellcheck disable=SC1090
. "$WORK/relay-conn.sh"
load_relay_fn() { # 地址校验函数在块外，按函数名抽取真实实现
    local name="$1" code
    code=$(awk -v name="$name" '$0 == name "() {" {p=1} p {print} p && /^}/ {exit}' "$ROOT/advanced_relay.sh")
    [ -n "$code" ] || { echo "抽取 $name 失败" >&2; exit 1; }
    eval "$code"
}
for fn in _valid_port _valid_ipv4_literal _ipv6_side_count _valid_ipv6_literal _valid_hostname _valid_server_address; do
    load_relay_fn "$fn"
done
# 与主面板用例共用同一份替身，避免中转块访问外网。
_relay_conn_ipv4() { printf '%s' "${STUB_V4:-}"; }
_relay_conn_ipv6() { printf '%s' "${STUB_V6:-}"; }

STUB_V4="203.0.113.10"; STUB_V6="2001:db8::10"
check "中转块枚举本机地址与主面板一致" "$(_local_global_addrs)" "$(_relay_local_global_addrs)"
relay_menu=$(printf '' | _relay_choose_connect_addr 203.0.113.10 2>&1 >/dev/null)
check "中转菜单按 IPv4 到 IPv6 连续编号" "ok" "$(has "$relay_menu" '  4) IPv6  2001:db8::13')"
check "中转菜单标注当前节点使用地址" "ok" "$(has "$relay_menu" '  1) IPv4  203.0.113.10（当前节点使用）')"
check "中转菜单最后一项手动输入" "ok" "$(has "$relay_menu" '  5) 手动输入 IP 或域名')"
check "中转回车默认当前节点地址" "203.0.113.10" "$(printf '\n' | _relay_choose_connect_addr 203.0.113.10 2>/dev/null)"
check "中转选择第二个 IPv4" "203.0.113.11" "$(printf '2\n' | _relay_choose_connect_addr 203.0.113.10 2>/dev/null)"
check "中转选择第二个 IPv6" "2001:db8::13" "$(printf '4\n' | _relay_choose_connect_addr 203.0.113.10 2>/dev/null)"
check "中转手动输入域名" "vpn.example.org" "$(printf '5\nvpn.example.org\n' | _relay_choose_connect_addr 203.0.113.10 2>/dev/null)"
check "中转编号无效回落默认" "203.0.113.10" "$(printf '99\n' | _relay_choose_connect_addr 203.0.113.10 2>/dev/null)"
check "已是域名的地址直接沿用" "keep.example.org" "$(_relay_choose_connect_addr keep.example.org 2>/dev/null)"
check "NODE_CONNECT_ADDR 对中转块同样生效" "my.domain" \
    "$(NODE_CONNECT_ADDR=my.domain _relay_choose_connect_addr 2>/dev/null)"

echo "== 脚本装配 =="
check "新函数已加入 export -f" "4" \
    "$(grep '^export -f ' "$ROOT/singbox.sh" | grep -oE '_local_addr_ipv4_usable|_local_addr_ipv6_usable|_local_global_addrs|_local_public_addrs' | sort -u | wc -l | tr -d ' ')"
check "修改节点复用候选选择" "ok" \
    "$(grep -q 'value=$(_choose_connect_addr "$current")' "$ROOT/singbox.sh" && printf 'ok' || printf 'missing')"

if [ "$fail" -ne 0 ]; then
    echo ""
    echo "失败 ${fail} 项"
    exit 1
fi
echo ""
echo "多 IP 连接地址回归全部通过"
