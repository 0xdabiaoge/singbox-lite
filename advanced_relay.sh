#!/bin/bash

# cron 的用户任务通常不包含 sbin；必须在任何外部命令及依赖检查前补全路径。
# 同时覆盖已有 cron 入口，无需用户删除并重建 DDNS 转发规则。
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}"

# 本脚本会写入节点密码、私钥和分享链接；禁止新文件继承宽松权限。
umask 077

# 核心环境定义
SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
SINGBOX_DIR="/usr/local/etc/sing-box"
SINGBOX_BIN="/usr/local/bin/sing-box"
GITHUB_RAW_BASE="https://raw.githubusercontent.com/G1oow/singbox-lite/main"

# [整合方案] 检测父进程导出的工具函数
# 如果独立运行且函数缺失，可在此定义最简兜底逻辑 (可选)
# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# 核心工具函数
_url_encode() {
    # [修复] 使用 jq 内建 @uri 过滤器，完美处理 UTF-8 多字节字符
    printf '%s' "$1" | jq -sRr @uri
}

if ! declare -f _cert_sha256_hex >/dev/null 2>&1; then
    _cert_sha256_hex() {
        local cert_path="$1"
        [ -f "$cert_path" ] || return 1
        openssl x509 -in "$cert_path" -noout -fingerprint -sha256 2>/dev/null | \
            awk -F= 'NR==1 { gsub(":", "", $2); print tolower($2) }'
    }
fi

# 打印消息函数 (强制重定向到 stderr，防止干扰变量捕获)
if ! declare -f _info >/dev/null; then
    _info() { echo -e "${CYAN}[信息] $1${NC}" >&2; }
    _error() { echo -e "${RED}[错误] $1${NC}" >&2; }
    _success() { echo -e "${GREEN}[成功] $1${NC}" >&2; }
    _warn() { echo -e "${YELLOW}[注意] $1${NC}" >&2; }
fi

# --- 全局变量 ---
# 工具路径
YQ_BINARY="/usr/local/bin/yq"

# 配置文件路径
MAIN_CONFIG_FILE="${SINGBOX_DIR}/config.json"
MAIN_METADATA_FILE="${SINGBOX_DIR}/metadata.json"
ARGO_METADATA_FILE="${SINGBOX_DIR}/argo_metadata.json"
RELAY_AUX_DIR="${SINGBOX_DIR}"
RELAY_CLASH_YAML="${RELAY_AUX_DIR}/clash.yaml"
RELAY_CONFIG_FILE="${RELAY_AUX_DIR}/relay.json"
# 落地侧凭据台账（[9] 撤销用），随 config.json 一起进 landing 事务快照。
RELAY_TOKEN_FILE="${RELAY_AUX_DIR}/relay_tokens.json"
# 中转侧待回收台账（[10] 用）：删除链路只把编号标记为 released，不随链路一起消失。
RELAY_TOKEN_REF_FILE="${RELAY_AUX_DIR}/relay_token_refs.json"
# ENC3 把 PBKDF2 迭代数写进 Token 头部；显式指定才能避免不同 openssl 默认值不一致。
RELAY_TOKEN_CIPHER_ITER="${RELAY_TOKEN_CIPHER_ITER:-210000}"
# 旧版 ENC（口令内嵌）与裸 Base64/明文的移除时间点；到期后需重新生成 ENC3。
RELAY_TOKEN_LEGACY_REMOVAL_DATE="${RELAY_TOKEN_LEGACY_REMOVAL_DATE:-2027-06-30}"
# _relay_token_decode 的归因结果：ok|no-pass|format|corrupt|passphrase|legacy-expired
RELAY_TOKEN_REASON=""
STATE_LOCK_FILE="${SINGBOX_DIR}/.singboxlite.lock"
RUN_DIR="/run/singboxlite"
SINGBOX_PID_FILE="${RUN_DIR}/sing-box.pid"
STATE_LOCK_FD=""
STATE_LOCK_OWNED="false"
RELAY_TX_ACTIVE=""
RELAY_TX_BLOCKED=0
RELAY_TX_RECOVERING=0

# 探针（自检）状态与默认值：中转链路自检与 WARP 出口自检共用同一个运行器。
# 一次只允许一个探针在跑，退出收尾靠这几个变量定位残留进程与目录。
PROBE_DIR=""
PROBE_PID=""
PROBE_PAYLOAD=""
PROBE_MSG=""
PROBE_FAIL_MSG=""
RELAY_PROBE_URL="${RELAY_PROBE_URL:-https://www.cloudflare.com/cdn-cgi/trace}"
RELAY_PROBE_TRIES="${RELAY_PROBE_TRIES:-2}"
RELAY_PROBE_MAX_TIME="${RELAY_PROBE_MAX_TIME:-6}"
WARP_PROBE_TRIES="${WARP_PROBE_TRIES:-12}"
WARP_PROBE_MAX_TIME="${WARP_PROBE_MAX_TIME:-4}"
WARP_PROBE_VERBOSE=""

_valid_port() {
    [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

_valid_ipv4_literal() {
    local addr="$1" octet
    local -a octets
    IFS='.' read -r -a octets <<< "$addr"
    [ "${#octets[@]}" -eq 4 ] || return 1
    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^[0-9]+$ ]] || return 1
        [ "${#octet}" -eq 1 ] || [[ "$octet" != 0* ]] || return 1
        [ "$octet" -le 255 ] || return 1
    done
}

_ipv6_side_count() {
    local side="$1" group count=0 index=0
    local -a groups
    [ -z "$side" ] && { echo 0; return 0; }
    IFS=':' read -r -a groups <<< "$side"
    for group in "${groups[@]}"; do
        [ -n "$group" ] || return 1
        if [[ "$group" == *.* ]]; then
            [ "$index" -eq $((${#groups[@]} - 1)) ] || return 1
            _valid_ipv4_literal "$group" || return 1
            count=$((count + 2))
        else
            [[ "$group" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
            count=$((count + 1))
        fi
        index=$((index + 1))
    done
    echo "$count"
}

_valid_ipv6_literal() {
    local addr="$1" prefix suffix prefix_count suffix_count total
    [[ "$addr" == *:* && "$addr" =~ ^[0-9A-Fa-f:.]+$ ]] || return 1
    if [[ "$addr" == *::* ]]; then
        prefix="${addr%%::*}"
        suffix="${addr#*::}"
        [[ "$suffix" != *::* ]] || return 1
        [[ "$prefix" != *.* ]] || return 1
        prefix_count=$(_ipv6_side_count "$prefix") || return 1
        suffix_count=$(_ipv6_side_count "$suffix") || return 1
        total=$((prefix_count + suffix_count))
        [ "$total" -lt 8 ]
    else
        total=$(_ipv6_side_count "$addr") || return 1
        [ "$total" -eq 8 ]
    fi
}

_valid_hostname() {
    local host="$1" label
    local -a labels
    host="${host%.}"
    [ -n "$host" ] && [ "${#host}" -le 253 ] || return 1
    [[ "$host" =~ ^[A-Za-z0-9.-]+$ ]] || return 1
    IFS='.' read -r -a labels <<< "$host"
    for label in "${labels[@]}"; do
        [ -n "$label" ] && [ "${#label}" -le 63 ] || return 1
        [[ "$label" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$ ]] || return 1
    done
}

_valid_server_address() {
    if [[ "$1" =~ ^[0-9.]+$ ]]; then
        _valid_ipv4_literal "$1"
    elif [[ "$1" == *:* ]]; then
        _valid_ipv6_literal "$1"
    else
        _valid_hostname "$1"
    fi
}

if ! declare -f _flock_wait >/dev/null 2>&1; then
    _flock_wait() {
        local fd="$1" timeout="${2:-30}" attempts i
        [[ "$fd" =~ ^[0-9]+$ && "$timeout" =~ ^[0-9]+$ ]] || return 1
        attempts=$((timeout * 10))
        for ((i = 0; i <= attempts; i++)); do
            flock -n "$fd" 2>/dev/null && return 0
            ((i < attempts)) && sleep 0.1
        done
        return 1
    }
fi

# 所有脚本共用同一把状态锁。父脚本持锁调用时通过环境变量避免二次加锁。
_state_lock_acquire() {
    [ "${RELAY_TX_BLOCKED:-0}" = 0 ] || {
        _error "中转状态尚未恢复，请先运行 recover-pending"
        return 1
    }
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" = "1" ]; then
        _relay_recover_pending_locked
        return $?
    fi
    if ! command -v flock >/dev/null 2>&1; then
        _error "缺少 flock，无法安全修改共享配置"
        return 1
    fi
    mkdir -p "$SINGBOX_DIR" || return 1
    chmod 700 "$SINGBOX_DIR" 2>/dev/null || true
    exec {STATE_LOCK_FD}>"$STATE_LOCK_FILE" || return 1
    if ! _flock_wait "$STATE_LOCK_FD" 30; then
        exec {STATE_LOCK_FD}>&-
        STATE_LOCK_FD=""
        _error "等待共享配置锁超时（30 秒），请稍后重试"
        return 1
    fi
    export SINGBOXLITE_LOCK_HELD=1
    STATE_LOCK_OWNED="true"
    if ! _relay_recover_pending_locked; then
        _state_lock_release
        return 1
    fi
}

_state_lock_release() {
    [ "$STATE_LOCK_OWNED" = "true" ] || return 0
    flock -u "$STATE_LOCK_FD" 2>/dev/null || true
    exec {STATE_LOCK_FD}>&-
    STATE_LOCK_FD=""
    STATE_LOCK_OWNED="false"
    unset SINGBOXLITE_LOCK_HELD
}

trap '_relay_exit "$?"' EXIT
trap '_relay_exit 130' INT
trap '_relay_exit 143' TERM

_secure_state_file() {
    [ -e "$1" ] && chmod 600 "$1" 2>/dev/null || true
}

_make_same_dir_tmp() {
    local file="$1"
    mktemp "${file}.tmp.XXXXXX"
}

_prepare_run_dir() {
    if [ -L "$RUN_DIR" ]; then
        _error "运行目录不能是符号链接: $RUN_DIR"
        return 1
    fi
    mkdir -p "$RUN_DIR" || return 1
    chmod 700 "$RUN_DIR" || return 1
}

# [修复] 独立定义 _install_yq，确保子脚本可独立运行
_install_yq() {
    if [ ! -x "$YQ_BINARY" ] || ! "$YQ_BINARY" --version >/dev/null 2>&1; then
        _info "安装 yq..."
        local arch tmp checksums_tmp order_tmp release_json release_tag asset expected_sha actual_sha sha_line sha_field
        arch=$(uname -m)
        case $arch in
            x86_64|amd64) arch='amd64' ;;
            aarch64|arm64) arch='arm64' ;;
            armv7l|armv7|armhf) arch='arm' ;;
            *) _error "yq 不支持当前架构: $arch"; return 1 ;;
        esac
        asset="yq_linux_${arch}"
        tmp=$(mktemp /tmp/singboxlite-yq.XXXXXX) || return 1
        checksums_tmp=$(mktemp /tmp/singboxlite-yq-checksums.XXXXXX) || { rm -f -- "$tmp"; return 1; }
        order_tmp=$(mktemp /tmp/singboxlite-yq-order.XXXXXX) || { rm -f -- "$tmp" "$checksums_tmp"; return 1; }
        release_json=$(curl -fsSL --max-time 15 https://api.github.com/repos/mikefarah/yq/releases/latest 2>/dev/null) || true
        release_tag=$(printf '%s' "$release_json" | jq -r '.tag_name // empty' 2>/dev/null)
        if [[ ! "$release_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            rm -f -- "$tmp" "$checksums_tmp" "$order_tmp"
            _error "无法解析 yq 官方 release tag"
            return 1
        fi
        local release_base="https://github.com/mikefarah/yq/releases/download/${release_tag}"
        if ! wget -qO "$tmp" "${release_base}/${asset}" \
            || ! wget -qO "$checksums_tmp" "${release_base}/checksums" \
            || ! wget -qO "$order_tmp" "${release_base}/checksums_hashes_order"; then
            rm -f -- "$tmp" "$checksums_tmp" "$order_tmp"
            _error "yq 或官方校验文件下载失败"
            return 1
        fi
        sha_line=$(grep -n -x -m 1 'SHA-256' "$order_tmp" | cut -d: -f1)
        if ! [[ "$sha_line" =~ ^[0-9]+$ ]]; then
            rm -f -- "$tmp" "$checksums_tmp" "$order_tmp"
            _error "yq 官方校验文件缺少 SHA-256 定义"
            return 1
        fi
        sha_field=$((sha_line + 1))
        expected_sha=$(awk -v name="$asset" -v field="$sha_field" '
            $1 == name { count++; value=$field }
            END { if (count == 1) print tolower(value) }
        ' "$checksums_tmp")
        actual_sha=$(openssl dgst -sha256 "$tmp" 2>/dev/null | awk '{print tolower($NF)}')
        if [[ ! "$expected_sha" =~ ^[0-9a-f]{64}$ ]] || [ "$actual_sha" != "$expected_sha" ]; then
            rm -f -- "$tmp" "$checksums_tmp" "$order_tmp"
            _error "yq SHA-256 校验失败，拒绝安装"
            return 1
        fi
        rm -f -- "$checksums_tmp" "$order_tmp"
        if ! chmod 755 "$tmp" || ! "$tmp" --version >/dev/null 2>&1 \
            || ! mv -f "$tmp" "$YQ_BINARY"; then
            rm -f -- "$tmp"
            _error "yq 下载或完整性自检失败"
            return 1
        fi
    fi
}

# 核心环境检测 (与主脚本 singbox.sh 保持一致)
_detect_init_system() {
    if [ -f /sbin/openrc-run ] || command -v rc-service &>/dev/null; then
        INIT_SYSTEM="openrc"
    elif command -v systemctl &>/dev/null && [ -d /run/systemd/system ]; then
        INIT_SYSTEM="systemd"
    else
        INIT_SYSTEM="direct"
    fi
}
[ -z "$INIT_SYSTEM" ] && _detect_init_system

# 公网 IP 获取 (带全局缓存)
server_ip=""
_get_public_ip() {
    [ -n "$server_ip" ] && [ "$server_ip" != "null" ] && { echo "$server_ip"; return; }
    local ip=$(timeout 5 curl -fsS4 --max-time 2 https://icanhazip.com 2>/dev/null || timeout 5 curl -fsS4 --max-time 2 https://ipinfo.io/ip 2>/dev/null)
    [ -z "$ip" ] && ip=$(timeout 5 curl -fsS6 --max-time 2 https://icanhazip.com 2>/dev/null || timeout 5 curl -fsS6 --max-time 2 https://ipinfo.io/ip 2>/dev/null)
    ip="${ip//$'\r'/}"
    ip="${ip//$'\n'/}"
    if [[ ! "$ip" =~ ^[0-9]+(\.[0-9]+){3}$ && ! "$ip" =~ ^[0-9A-Fa-f:]+$ ]]; then
        ip=""
    fi
    server_ip="$ip"
    echo "$ip"
}

# --- 中转连接地址选择 ---
# 与主面板 _choose_connect_addr 同源：多 IP 主机必须给出 IPv4/IPv6 编号菜单，
# 不能只探测一个出网地址；当前节点已经使用过的地址要作为默认项保留。
_relay_conn_ipv4() {
    local ip
    ip=$(timeout 5 curl -fsS4 --max-time 3 https://icanhazip.com 2>/dev/null || timeout 5 curl -fsS4 --max-time 3 https://ipinfo.io/ip 2>/dev/null)
    ip=$(printf '%s' "$ip" | tr -d '[:space:]')
    [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && printf '%s' "$ip"
    return 0
}

_relay_conn_ipv6() {
    local ip
    ip=$(timeout 5 curl -fsS6 --max-time 3 https://icanhazip.com 2>/dev/null || timeout 5 curl -fsS6 --max-time 3 https://ipinfo.io/ip 2>/dev/null)
    ip=$(printf '%s' "$ip" | tr -d '[:space:]')
    if [[ "$ip" == *:* ]] && [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]]; then printf '%s' "$ip"; fi
    return 0
}

_relay_local_addr_ipv4_usable() {
    local a b c d
    [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    a=${BASH_REMATCH[1]}; b=${BASH_REMATCH[2]}; c=${BASH_REMATCH[3]}; d=${BASH_REMATCH[4]}
    (( a <= 255 && b <= 255 && c <= 255 && d <= 255 )) || return 1
    (( a == 0 || a == 10 || a == 127 )) && return 1
    (( a == 169 && b == 254 )) && return 1
    (( a == 172 && b >= 16 && b <= 31 )) && return 1
    (( a == 192 && b == 168 )) && return 1
    (( a == 100 && b >= 64 && b <= 127 )) && return 1
    return 0
}

_relay_local_addr_ipv6_usable() {
    local ip="${1,,}"
    [[ "$ip" == *:* ]] || return 1
    [[ "$ip" =~ ^[0-9a-f:]+$ ]] || return 1
    [[ "$ip" == "::" || "$ip" == "::1" ]] && return 1
    [[ "$ip" == fe80:* ]] && return 1
    [[ "$ip" == fc* || "$ip" == fd* ]] && return 1
    return 0
}

_relay_local_global_addrs() {
    command -v ip >/dev/null 2>&1 || return 0
    local v4 v6 addr
    v4=$(ip -4 addr show up scope global 2>/dev/null \
        | awk '/^[ \t]*inet /{sub(/^[ \t]*inet /,""); sub(/\/.*/,""); print}')
    v6=$(ip -6 addr show up scope global 2>/dev/null \
        | awk '/^[ \t]*inet6 /{
                   if ($0 ~ /deprecated/ || $0 ~ /temporary/) next
                   sub(/^[ \t]*inet6 /,""); sub(/\/.*/,""); print
               }')
    while IFS= read -r addr; do
        [ -n "$addr" ] || continue
        _relay_local_addr_ipv4_usable "$addr" || continue
        printf '%s\n' "$addr"
    done <<< "$v4"
    while IFS= read -r addr; do
        [ -n "$addr" ] || continue
        _relay_local_addr_ipv6_usable "$addr" || continue
        printf '%s\n' "$addr"
    done <<< "$v6"
}

_relay_local_public_addrs() {
    local v4 v6
    v4=$(_relay_conn_ipv4 2>/dev/null || true)
    v6=$(_relay_conn_ipv6 2>/dev/null || true)
    {
        printf '%s\n' "$v4"
        _relay_local_global_addrs 2>/dev/null || true
        printf '%s\n' "$v6"
    } | awk -v v4="$v4" -v v6="$v6" '
        NF == 0 { next }
        ($0 in seen) { next }
        { seen[$0] = 1; order[++n] = $0 }
        END {
            for (i = 1; i <= n; i++)
                if (order[i] !~ /:/) print order[i] "\t" ((order[i] == v4) ? "primary" : "")
            for (i = 1; i <= n; i++)
                if (order[i] ~ /:/) print order[i] "\t" ((order[i] == v6) ? "primary" : "")
        }
    '
}

# stdout 只输出地址本身，菜单与提示走 stderr，便于 command substitution 取值。
_relay_choose_connect_addr() {
    local preferred="${1:-}"
    local list total i addr mark family choice manual default_addr
    if [ -n "${NODE_CONNECT_ADDR:-}" ]; then
        printf '%s' "$NODE_CONNECT_ADDR"
        return 0
    fi
    preferred="${preferred#[}"; preferred="${preferred%]}"
    # 域名等非 IP 的既有地址不参与本机地址菜单，调用方直接沿用。
    if [ -n "$preferred" ] && ! _valid_ipv4_literal "$preferred" && ! _valid_ipv6_literal "$preferred"; then
        printf '%s' "$preferred"
        return 0
    fi
    list=$(_relay_local_public_addrs 2>/dev/null || true)
    if [ -n "$preferred" ]; then
        if printf '%s\n' "$list" | cut -f1 | grep -qxF -- "$preferred"; then
            list=$(printf '%s\n' "$list" | awk -F'\t' -v p="$preferred" 'BEGIN{OFS="\t"} NF { if ($1 == p) print $1, "current"; else print }')
        elif [ -n "$list" ]; then
            list="${list}"$'\n'"${preferred}"$'\t'current
        else
            list="${preferred}"$'\t'current
        fi
    fi
    total=$(printf '%s\n' "$list" | awk 'NF' | wc -l)
    total=$((total + 0))
    if [ "$total" -eq 1 ]; then
        addr=$(printf '%s\n' "$list" | awk 'NF {print $1; exit}')
        family=IPv4
        [[ "$addr" == *:* ]] && family=IPv6
        _info "检测到本机公网 ${family}: ${addr}（唯一地址，已自动使用）"
        printf '%s' "$addr"
        return 0
    fi
    if [ "$total" -gt 1 ]; then
        _info "检测到本机公网地址 ${total} 个"
        echo "请选择客户端连接地址:" >&2
        i=0
        while IFS=$'\t' read -r addr mark; do
            [ -n "$addr" ] || continue
            i=$((i + 1))
            family=IPv4
            [[ "$addr" == *:* ]] && family=IPv6
            case "$mark" in
                current) echo "  ${i}) ${family}  ${addr}（当前节点使用）" >&2 ;;
                primary) echo "  ${i}) ${family}  ${addr}（已出网）" >&2 ;;
                *) echo "  ${i}) ${family}  ${addr}" >&2 ;;
            esac
        done <<< "$list"
        echo "  $((i + 1))) 手动输入 IP 或域名" >&2
        default_addr=$(printf '%s\n' "$list" | awk -F'\t' '$2 == "current" {print $1; exit}')
        [ -n "$default_addr" ] || default_addr=$(printf '%s\n' "$list" | awk -F'\t' '$2 == "primary" {print $1; exit}')
        [ -n "$default_addr" ] || default_addr=$(printf '%s\n' "$list" | awk 'NF {print $1; exit}')
        read -r -p "请选择 [1-$((i + 1))] (回车默认: ${default_addr}): " choice || return 1
        choice=$(printf '%s' "$choice" | tr -d '[:space:]')
        if [ -z "$choice" ]; then
            printf '%s' "$default_addr"
            return 0
        fi
        if [ "$choice" = "$((i + 1))" ]; then
            while true; do
                read -r -p "请输入连接地址: " manual || return 1
                manual="${manual:-$default_addr}"
                manual="${manual#[}"; manual="${manual%]}"
                if [ -n "$manual" ] && _valid_server_address "$manual"; then
                    printf '%s' "$manual"
                    return 0
                fi
                _error "连接地址无效，请输入 IPv4、IPv6 或域名。"
            done
        fi
        if [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "$i" ]; then
            addr=$(printf '%s\n' "$list" | awk 'NF' | sed -n "${choice}p" | cut -f1)
            printf '%s' "$addr"
            return 0
        fi
        _warn "编号无效，使用默认地址: ${default_addr}"
        printf '%s' "$default_addr"
        return 0
    fi
    _warn "未能自动检测公网 IPv4 / IPv6。"
    while true; do
        read -r -p "请输入连接地址: " manual || return 1
        manual="${manual#[}"; manual="${manual%]}"
        if [ -n "$manual" ] && _valid_server_address "$manual"; then
            printf '%s' "$manual"
            return 0
        fi
        _error "连接地址无效，请输入 IPv4、IPv6 或域名。"
    done
}
# --- 中转连接地址选择结束 ---

# 端口冲突检测 (与主脚本 singbox.sh 保持一致，区分 TCP/UDP)
_check_port_occupied() {
    local port=$1
    local proto=${2:-tcp}
    _valid_port "$port" || return 1
    if [[ "$proto" == "tcp" ]]; then
        if command -v ss &>/dev/null; then
            ss -lnpt | grep -q ":${port} " && return 0
        elif command -v netstat &>/dev/null; then
            netstat -lnpt | grep -q ":${port} " && return 0
        fi
    else
        if command -v ss &>/dev/null; then
            ss -lnpu | grep -q ":${port} " && return 0
        elif command -v netstat &>/dev/null; then
            netstat -lnpu | grep -q ":${port} " && return 0
        fi
    fi
    return 1
}

_json_config_port_conflict() {
    local file="$1" port="$2" proto="$3" exclude_tag="${4:-}"
    [ -s "$file" ] || return 1
    jq -e --argjson port "$port" --arg proto "$proto" --arg exclude "$exclude_tag" '
        def uses_tcp:
            if (.network? == "udp" or .type == "hysteria2" or .type == "tuic") then false else true end;
        def uses_udp:
            if .network? == "tcp" then false
            elif (.type == "hysteria2" or .type == "tuic" or .type == "shadowsocks" or .type == "socks" or .type == "direct") then true
            else false end;
        any(.inbounds[]?;
            (.tag // "") != $exclude
            and (.listen_port? == $port)
            and (if $proto == "tcp" then uses_tcp else uses_udp end)
        )
    ' "$file" >/dev/null 2>&1
}

_metadata_port_conflict() {
    local port="$1" proto="$2"
    local pf_meta="${RELAY_AUX_DIR}/relay_pf.json"
    [ -s "$pf_meta" ] || return 1
    jq -e --arg p "$port" --arg proto "$proto" '
        .[$p] as $rule
        | $rule != null
        and ($rule.network == $proto or $rule.network == "tcp+udp")
    ' "$pf_meta" >/dev/null 2>&1
}

_port_conflict() {
    local port="$1" proto="$2" exclude_tag="${3:-}"
    _valid_port "$port" || return 0
    _check_port_occupied "$port" "$proto" && return 0
    _json_config_port_conflict "$MAIN_CONFIG_FILE" "$port" "$proto" "$exclude_tag" && return 0
    _json_config_port_conflict "$RELAY_CONFIG_FILE" "$port" "$proto" "$exclude_tag" && return 0
    _json_config_port_conflict "/usr/local/etc/xray/config.json" "$port" "$proto" "$exclude_tag" && return 0
    _metadata_port_conflict "$port" "$proto" && return 0
    return 1
}

_network_port_conflict() {
    local port="$1" network="$2" exclude_tag="${3:-}"
    case "$network" in
        tcp) _port_conflict "$port" tcp "$exclude_tag" ;;
        udp) _port_conflict "$port" udp "$exclude_tag" ;;
        tcp+udp)
            _port_conflict "$port" tcp "$exclude_tag" || _port_conflict "$port" udp "$exclude_tag"
            ;;
        *) return 0 ;;
    esac
}

_is_pid_running_cmd() {
    local pid="$1"
    local pattern="$2"
    [ -n "$pid" ] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    if [ -r "/proc/${pid}/cmdline" ]; then
        tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null | grep -Fq "$pattern"
    else
        ps -p "$pid" -o args= 2>/dev/null | grep -Fq "$pattern"
    fi
}

_is_pid_file_running_cmd() {
    local pid_file="$1"
    local pattern="$2"
    local pid
    [ -s "$pid_file" ] || return 1
    pid=$(cat "$pid_file" 2>/dev/null)
    _is_pid_running_cmd "$pid" "$pattern"
}

# nftables 规则管理 (独立表，避免污染系统其他防火墙规则)
NFT_TABLE="${NFT_TABLE:-singboxlite}"
NFT_PERSIST_FILE="${NFT_PERSIST_FILE:-/etc/nftables.d/singboxlite.nft}"

_nft_ensure_base() {
    command -v nft &>/dev/null || return 1
    nft list table inet "$NFT_TABLE" >/dev/null 2>&1 || nft add table inet "$NFT_TABLE" >/dev/null 2>&1 || return 1
    nft list chain inet "$NFT_TABLE" prerouting >/dev/null 2>&1 || nft add chain inet "$NFT_TABLE" prerouting '{ type nat hook prerouting priority -100; policy accept; }' >/dev/null 2>&1 || return 1
    nft list chain inet "$NFT_TABLE" output >/dev/null 2>&1 || nft add chain inet "$NFT_TABLE" output '{ type nat hook output priority -100; policy accept; }' >/dev/null 2>&1 || return 1
    nft list chain inet "$NFT_TABLE" postrouting >/dev/null 2>&1 || nft add chain inet "$NFT_TABLE" postrouting '{ type nat hook postrouting priority 100; policy accept; }' >/dev/null 2>&1 || return 1
    nft list chain inet "$NFT_TABLE" forward >/dev/null 2>&1 || nft add chain inet "$NFT_TABLE" forward '{ type filter hook forward priority 0; policy accept; }' >/dev/null 2>&1 || return 1
}

_nft_delete_rules_by_comment() {
    local comment="$1"
    local entries listing chain handle delete_failed=0
    command -v nft &>/dev/null || return 1
    listing=$(nft -a list table inet "$NFT_TABLE" 2>/dev/null) || return 1
    entries=$(awk -v c="comment \"$comment\"" '
        /^[[:space:]]*chain / { chain=$2 }
        index($0, c) && /# handle / { print chain, $NF }
    ' <<< "$listing") || return 1
    [ -z "$entries" ] && return 0
    while read -r chain handle; do
        [ -n "$chain" ] && [ -n "$handle" ] || continue
        nft delete rule inet "$NFT_TABLE" "$chain" handle "$handle" >/dev/null 2>&1 || delete_failed=1
    done <<< "$entries"
    [ "$delete_failed" -eq 0 ]
}

_nft_port_expr() {
    local start="$1" end="$2"
    if [ "$start" = "$end" ]; then
        echo "$start"
    else
        echo "${start}-${end}"
    fi
}

_nft_apply_redirect_rule() {
    local action="$1" start_port="$2" end_port="$3" target_port="$4" comment="$5"
    if [ "$action" = "delete" ]; then
        _nft_delete_rules_by_comment "$comment"
        return $?
    fi
    _nft_ensure_base || return 1
    _nft_delete_rules_by_comment "$comment" || return 1
    nft add rule inet "$NFT_TABLE" prerouting udp dport "$(_nft_port_expr "$start_port" "$end_port")" redirect to ":${target_port}" comment "$comment" >/dev/null 2>&1
}

_nft_can_redirect() {
    local test_port="${1:-65530}" target_port="${2:-65531}" comment="singboxlite-test-redirect-$$"
    _nft_apply_redirect_rule add "$test_port" "$test_port" "$target_port" "$comment" || return 1
    _nft_apply_redirect_rule delete "$test_port" "$test_port" "$target_port" "$comment" || return 1
    return 0
}

_find_pf_udp_conflict_in_range() {
    local start="$1" end="$2"
    local pf_meta="${RELAY_AUX_DIR}/relay_pf.json"
    [ -f "$pf_meta" ] || return 1
    jq -r --argjson start "$start" --argjson end "$end" '
        to_entries[]
        | (.key | tonumber?) as $port
        | select($port != null and $port >= $start and $port <= $end)
        | select(.value.network == "udp" or .value.network == "tcp+udp")
        | [
            .key,
            (.value.name // "端口转发"),
            (.value.network_display // .value.network // "UDP"),
            ((.value.target_addr // "") + ":" + ((.value.target_port // "") | tostring))
          ]
        | @tsv
    ' "$pf_meta" 2>/dev/null | head -n 1
}

_find_udp_hop_conflict_in_range() {
    local start="$1" end="$2" exclude_tag="${3:-}"
    local conflict=""
    if [ -f "$MAIN_METADATA_FILE" ]; then
        conflict=$(jq -r --argjson start "$start" --argjson end "$end" --arg exclude "$exclude_tag" '
            to_entries[]
            | select(.key != $exclude)
            | select(.value.portHopping)
            | (.value.portHopping | capture("^(?<start>[0-9]+)-(?<end>[0-9]+)$")?) as $range
            | select($range != null)
            | ($range.start | tonumber) as $other_start
            | ($range.end | tonumber) as $other_end
            | select($start <= $other_end and $end >= $other_start)
            | [
                .key,
                (.value.name // .key),
                .value.portHopping,
                ("主HY2/" + (.value.portHoppingMode // "unknown"))
              ]
            | @tsv
        ' "$MAIN_METADATA_FILE" 2>/dev/null | head -n 1)
        [ -n "$conflict" ] && { echo "$conflict"; return 0; }
    fi

    local relay_links="${RELAY_AUX_DIR}/relay_links.json"
    if [ -f "$relay_links" ]; then
        conflict=$(jq -r --argjson start "$start" --argjson end "$end" --arg exclude "$exclude_tag" '
            to_entries[]
            | select(.key != $exclude)
            | select(.value.port_hopping)
            | (.value.port_hopping | capture("^(?<start>[0-9]+)-(?<end>[0-9]+)$")?) as $range
            | select($range != null)
            | ($range.start | tonumber) as $other_start
            | ($range.end | tonumber) as $other_end
            | select($start <= $other_end and $end >= $other_start)
            | [
                .key,
                (.value.node_name // .key),
                .value.port_hopping,
                "中转HY2/nftables"
              ]
            | @tsv
        ' "$relay_links" 2>/dev/null | head -n 1)
        [ -n "$conflict" ] && { echo "$conflict"; return 0; }
    fi

    return 1
}

_save_nftables_rules() {
    command -v nft &>/dev/null || return 0
    mkdir -p "$(dirname "$NFT_PERSIST_FILE")" || return 1
    local nft_tmp nft_config="${NFT_CONFIG_FILE:-/etc/nftables.conf}"
    nft_tmp=$(mktemp "${NFT_PERSIST_FILE}.tmp.XXXXXX") || return 1
    if nft list table inet "$NFT_TABLE" > "$nft_tmp" 2>/dev/null \
        && chmod 600 "$nft_tmp" && mv -f "$nft_tmp" "$NFT_PERSIST_FILE"; then
        if [ ! -f "$nft_config" ]; then
            {
                echo '#!/usr/sbin/nft -f'
                echo 'include "/etc/nftables.d/*.nft"'
            } > "$nft_config" || return 1
        elif ! grep -q 'singboxlite\.nft\|/etc/nftables\.d/\*\.nft' "$nft_config" 2>/dev/null; then
            echo 'include "/etc/nftables.d/singboxlite.nft"' >> "$nft_config" || return 1
        fi
        if command -v systemctl &>/dev/null; then
            systemctl enable nftables >/dev/null 2>&1 || true
        fi
        if command -v rc-update &>/dev/null; then
            rc-update add nftables default >/dev/null 2>&1 || true
        fi
    else
        rm -f -- "$nft_tmp"
        return 1
    fi
}

# 原子修改 JSON (与主脚本 singbox.sh 保持一致，不静默吞掉 jq 错误)
_atomic_modify_json() {
    local file="$1" filter="$2"
    shift 2
    [ "${RELAY_TX_BLOCKED:-0}" = 0 ] || return 1
    [ ! -f "$file" ] && return 1
    local acquired="false" tmp rc=0
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != "1" ]; then
        _state_lock_acquire || return 1
        acquired="true"
    fi
    tmp=$(_make_same_dir_tmp "$file") || rc=1
    if [ "$rc" -eq 0 ] && jq "$filter" "$@" "$file" > "$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$file"; then
        :
    else
        _error "修改JSON失败: $file"
        [ -n "$tmp" ] && rm -f -- "$tmp"
        rc=1
    fi
    [ "$acquired" = "true" ] && _state_lock_release
    return "$rc"
}

_atomic_write_json() {
    local file="$1" payload="$2"
    [ "${RELAY_TX_BLOCKED:-0}" = 0 ] || return 1
    local acquired="false" tmp rc=0
    printf '%s' "$payload" | jq -e . >/dev/null 2>&1 || return 1
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != "1" ]; then
        _state_lock_acquire || return 1
        acquired="true"
    fi
    tmp=$(_make_same_dir_tmp "$file") || rc=1
    if [ "$rc" -eq 0 ] && printf '%s\n' "$payload" > "$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$file"; then
        :
    else
        [ -n "$tmp" ] && rm -f -- "$tmp"
        rc=1
    fi
    [ "$acquired" = "true" ] && _state_lock_release
    return "$rc"
}

# 单个原子修改 YAML
_atomic_modify_yaml() {
    local file="$1" filter="$2"
    [ "${RELAY_TX_BLOCKED:-0}" = 0 ] || return 1
    [ ! -f "$file" ] && return 1
    local acquired="false" tmp rc=0
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != "1" ]; then
        _state_lock_acquire || return 1
        acquired="true"
    fi
    tmp=$(_make_same_dir_tmp "$file") || rc=1
    if [ "$rc" -eq 0 ] && cp -p "$file" "$tmp" && "$YQ_BINARY" eval "$filter" -i "$tmp" 2>/dev/null \
        && chmod 600 "$tmp" && mv -f "$tmp" "$file"; then
        :
    else
        _error "修改 YAML 失败: $file"
        [ -n "$tmp" ] && rm -f -- "$tmp"
        rc=1
    fi
    [ "$acquired" = "true" ] && _state_lock_release
    return "$rc"
}

_check_combined_config() {
    if [ ! -x "$SINGBOX_BIN" ]; then
        _error "sing-box 不存在或不可执行: $SINGBOX_BIN"
        return 1
    fi
    if [ ! -s "$MAIN_CONFIG_FILE" ] || [ ! -s "$RELAY_CONFIG_FILE" ]; then
        _error "主配置或中转配置不存在，无法执行组合校验"
        return 1
    fi
    "$SINGBOX_BIN" check -c "$MAIN_CONFIG_FILE" -c "$RELAY_CONFIG_FILE" >/dev/null
}

# --- 中转持久事务 ---
_txn_begin() {
    local root="${SINGBOX_DIR}/.transactions"
    [ "${RELAY_TX_BLOCKED:-0}" = 0 ] && [ -z "${RELAY_TX_ACTIVE:-}" ] || return 1
    _relay_recover_pending_locked || return 1
    _relay_assert_no_foreign_pending || return 1
    [ ! -L "$root" ] || return 1
    mkdir -p "$root" && chmod 700 "$root" || return 1
    mktemp -d "$root/relay-XXXXXX"
}

_relay_assert_no_foreign_pending() {
    local dir
    for dir in "${SINGBOX_DIR}/.transactions"/*; do
        [ -d "$dir" ] || continue
        case "${dir##*/}" in relay-*) continue ;; esac
        if [ -f "$dir/complete" ] && [ ! -f "$dir/committed" ]; then
            _error "其他模块仍有待恢复事务，已拒绝中转写入: $dir"
            return 1
        fi
    done
    return 0
}

_txn_snapshot_file() {
    local dir="$1" key="$2" file="$3"
    if [ -e "$file" ]; then
        cp -p "$file" "$dir/$key" || return 1
    else
        : > "$dir/${key}.absent" || return 1
    fi
    printf '%s\n' "$file" > "$dir/${key}.path"
}

_txn_restore_file() {
    local dir="$1" key="$2" file="$3" tmp
    if [ -e "$dir/${key}.absent" ]; then
        rm -f -- "$file"
    elif [ -e "$dir/$key" ]; then
        mkdir -p "$(dirname "$file")" || return 1
        tmp=$(mktemp "${file}.restore.XXXXXX") || return 1
        if ! cp -p "$dir/$key" "$tmp" || ! chmod 600 "$tmp" || ! mv -f "$tmp" "$file"; then
            rm -f -- "$tmp"
            return 1
        fi
    else
        return 1
    fi
}

_txn_cleanup() {
    local dir="$1" file
    case "$dir" in
        "${SINGBOX_DIR}/.transactions"/relay-*) ;;
        *) return 1 ;;
    esac
    [ ! -L "$dir" ] || return 1
    [ -d "$dir" ] || return 0
    # 只清理私有事务目录中的普通文件；未知目录项保留并报告失败。
    for file in "$dir"/*; do
        [ -e "$file" ] || continue
        case "${file##*/}" in complete|committed) continue ;; esac
        [ -f "$file" ] && [ ! -L "$file" ] && rm -f -- "$file" || return 1
    done
    rm -f -- "$dir/complete" && rm -f -- "$dir/committed" || return 1
    rmdir -- "$dir"
}

_txn_activate() {
    local dir="$1" type="$2"
    printf '%s\n' "$type" > "$dir/type" || return 1
    if _manage_service status >/dev/null 2>&1; then
        printf 'running\n' > "$dir/service.state" || return 1
    else
        printf 'stopped\n' > "$dir/service.state" || return 1
    fi
    RELAY_TX_ACTIVE="$dir"
    : > "$dir/complete" || { RELAY_TX_ACTIVE=""; return 1; }
}

_txn_snapshot_nft() {
    local dir="$1" tables
    _txn_snapshot_file "$dir" nft-persist "$NFT_PERSIST_FILE" &&
        _txn_snapshot_file "$dir" nft-config "${NFT_CONFIG_FILE:-/etc/nftables.conf}" || return 1
    tables=$(nft list tables 2>/dev/null) || return 1
    if grep -Fxq "table inet $NFT_TABLE" <<< "$tables"; then
        nft list table inet "$NFT_TABLE" > "$dir/nft-table" || return 1
    else
        : > "$dir/nft-table.absent" || return 1
    fi
    printf '%s\n' "$NFT_TABLE" > "$dir/nft-table-name" &&
        : > "$dir/with-nft"
}

_txn_restore_nft() {
    local dir="$1" tables table_name
    [ -f "$dir/with-nft" ] || return 0
    table_name=$(cat "$dir/nft-table-name") || return 1
    [[ "$table_name" =~ ^[A-Za-z_][A-Za-z0-9_-]*$ ]] || return 1
    tables=$(nft list tables 2>/dev/null) || return 1
    : > "$dir/nft-restore" || return 1
    if grep -Fxq "table inet $table_name" <<< "$tables"; then
        printf 'delete table inet %s\n' "$table_name" >> "$dir/nft-restore" || return 1
    fi
    if [ -f "$dir/nft-table" ]; then
        cat "$dir/nft-table" >> "$dir/nft-restore" || return 1
    elif [ ! -f "$dir/nft-table.absent" ]; then
        return 1
    fi
    [ ! -s "$dir/nft-restore" ] || nft -f "$dir/nft-restore"
}

_txn_restore_state() {
    local dir="$1" type path key file original_service_state rc=0 config_rc=0 count=0
    [ -f "$dir/complete" ] && [ ! -f "$dir/committed" ] || return 1
    type=$(cat "$dir/type") || return 1
    original_service_state=$(cat "$dir/service.state") || return 1
    case "$original_service_state" in running|stopped) ;; *) return 1 ;; esac
    local -a required
    case "$type" in
        relay) required=(relay links refs clash) ;;
        pf) required=(relay pf) ;;
        warp) required=(relay warp-reg warp-rules warp-nodes) ;;
        landing) required=(config tokens) ;;
        landing-relay) required=(relay tokens) ;;
        *) return 1 ;;
    esac
    if [ -f "$dir/with-nft" ]; then
        required+=(nft-persist nft-config)
        [ -f "$dir/nft-table-name" ] &&
            { [ -f "$dir/nft-table" ] || [ -f "$dir/nft-table.absent" ]; } || return 1
    fi
    for key in "${required[@]}"; do
        [ -s "$dir/$key.path" ] || return 1
    done
    # 先检查快照完整性，不能把缺少副本误解释成“原文件不存在”。
    for path in "$dir"/*.path; do
        [ -f "$path" ] || continue
        key="${path##*/}"; key="${key%.path}"
        [ -f "$dir/$key" ] || [ -f "$dir/$key.absent" ] || return 1
        count=$((count + 1))
    done
    [ "$count" -gt 0 ] || return 1
    for path in "$dir"/*.path; do
        key="${path##*/}"; key="${key%.path}"
        IFS= read -r file < "$path" || { rc=1; continue; }
        if ! _txn_restore_file "$dir" "$key" "$file"; then
            rc=1
            case "$key" in relay|config|asset-*) config_rc=1 ;; esac
        fi
    done
    _txn_restore_nft "$dir" || rc=1
    case "$original_service_state" in
        running)
            if [ "$config_rc" -eq 0 ]; then _restart_checked || rc=1; fi
            ;;
        stopped)
            if _manage_service status >/dev/null 2>&1; then
                _manage_service stop || rc=1
            fi
            if _manage_service status >/dev/null 2>&1; then
                _error "原核心处于停止状态，但恢复后仍在运行"
                rc=1
            fi
            ;;
    esac
    return "$rc"
}

_txn_commit() {
    local dir="$1"
    : > "$dir/committed" || return 1
    [ "${RELAY_TX_ACTIVE:-}" != "$dir" ] || RELAY_TX_ACTIVE=""
    _txn_cleanup "$dir"
}

_txn_rollback() {
    local dir="$1"
    if [ -f "$dir/committed" ]; then
        _txn_cleanup "$dir"
        return $?
    fi
    RELAY_TX_ACTIVE="$dir"
    if ! _txn_restore_state "$dir" || ! _txn_commit "$dir"; then
        RELAY_TX_BLOCKED=1
        RELAY_TX_ACTIVE="$dir"
        _error "中转状态恢复失败，快照保留在: $dir；停止后续写入，请运行 recover-pending"
        return 1
    fi
    RELAY_TX_BLOCKED=0
}

_txn_finish() {
    local dir="$1"
    _txn_commit "$dir" && return 0
    [ -f "$dir/committed" ] || _txn_rollback "$dir"
    return 1
}

_relay_recover_pending_locked() {
    local dir rc=0
    [ -z "${RELAY_TX_ACTIVE:-}" ] && [ "${RELAY_TX_RECOVERING:-0}" = 0 ] || {
        [ "${RELAY_TX_BLOCKED:-0}" = 0 ]
        return $?
    }
    RELAY_TX_RECOVERING=1
    for dir in "${SINGBOX_DIR}/.transactions"/relay-*; do
        [ -d "$dir" ] || continue
        if [ -L "$dir" ]; then
            rc=1
        elif [ -f "$dir/committed" ]; then
            _txn_cleanup "$dir" || rc=1
        elif [ -f "$dir/complete" ]; then
            _txn_rollback "$dir" || rc=1
        fi
        [ "$rc" -eq 0 ] || break
    done
    RELAY_TX_RECOVERING=0
    RELAY_TX_BLOCKED="$rc"
    return "$rc"
}

_relay_exit() {
    local rc="${1:-0}"
    trap - EXIT
    trap '' INT TERM
    # 探针运行器只有一个清理入口，避免 WARP 与中转各自维护一份。
    _probe_cleanup || rc=1
    if [ -n "${RELAY_TX_ACTIVE:-}" ] && [ "${RELAY_TX_BLOCKED:-0}" = 0 ]; then
        [ "$rc" -ne 0 ] || rc=1
        if [ -f "$RELAY_TX_ACTIVE/complete" ]; then
            _txn_rollback "$RELAY_TX_ACTIVE" || rc=1
        else
            _txn_cleanup "$RELAY_TX_ACTIVE" || rc=1
        fi
    elif [ "${RELAY_TX_BLOCKED:-0}" != 0 ]; then
        rc=1
    fi
    _state_lock_release
    exit "$rc"
}

_relay_recover_pending() {
    local rc=0
    _state_lock_acquire || return 1
    _relay_recover_pending_locked || rc=1
    _state_lock_release
    return "$rc"
}

_relay_write_boundary() {
    local rc=0
    _state_lock_acquire || return 1
    _relay_assert_no_foreign_pending || rc=1
    _state_lock_release
    return "$rc"
}
# --- 中转持久事务结束 ---

_relay_txn_snapshot() {
    local dir="$1" with_nft="${2:-false}" tag suffix index=0 tags file
    shift 2
    _txn_snapshot_file "$dir" relay "$RELAY_CONFIG_FILE" &&
        _txn_snapshot_file "$dir" links "${RELAY_AUX_DIR}/relay_links.json" &&
        _txn_snapshot_file "$dir" refs "${RELAY_TOKEN_REF_FILE:-${RELAY_AUX_DIR}/relay_token_refs.json}" &&
        _txn_snapshot_file "$dir" clash "$RELAY_CLASH_YAML" || return 1
    tags=$(jq -r '.inbounds[]? | .tag // empty | select(test("^(clone-[a-z0-9-]+|vless-reality|hysteria2|tuic|anytls|shadowsocks)-in-[0-9]+$"))' "$RELAY_CONFIG_FILE") || return 1
    while IFS= read -r tag; do
        [ -n "$tag" ] || continue
        for suffix in pem key; do
            index=$((index + 1))
            _txn_snapshot_file "$dir" "asset-$index" "${RELAY_AUX_DIR}/${tag}.${suffix}" || return 1
        done
    done <<< "$tags"
    # 创建流程的证书尚未提交；恢复时应摘除，而不是把它当作原有资产保留。
    for file in "$@"; do
        [ -n "$file" ] || continue
        index=$((index + 1))
        : > "$dir/asset-$index.absent" &&
            printf '%s\n' "$file" > "$dir/asset-$index.path" || return 1
    done
    [ "$with_nft" != true ] || _txn_snapshot_nft "$dir" || return 1
    _txn_activate "$dir" relay
}

_restart_checked() {
    if ! _check_combined_config; then
        _error "sing-box 组合配置校验失败"
        return 1
    fi
    if ! _manage_service restart; then
        _error "sing-box 服务重启失败"
        return 1
    fi
}

# --- 探针运行器 ---
# 自检的公共骨架：临时配置 + 独立核心 + 轮询探测 + 清理。
# 配置体与判定条件由调用方以函数名传入，WARP 出口与中转链路不再各写一份实现。
# 造配置函数签名: fn <配置文件> <端口> <载荷>；判定函数签名: fn <端口>。
# 判定函数返回 0 表示通过，并用 PROBE_MSG / PROBE_FAIL_MSG 回传说明。

_probe_cleanup() {
    local pid="${PROBE_PID:-}" dir="${PROBE_DIR:-}"
    if [[ "$pid" =~ ^[0-9]+$ ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    PROBE_PID=""
    if [ -n "$dir" ]; then
        # 目录由运行器用 mktemp 创建，只含本次探测的配置与日志。
        rm -rf -- "$dir" || return 1
    fi
    PROBE_DIR=""
}

_probe_run() { # 造配置函数 判定函数 尝试次数 失败标题
    local build_fn="$1" probe_fn="$2" tries="${3:-2}" label="${4:-自检}"
    local dir conf errtxt port pid i rc=1

    [ -x "$SINGBOX_BIN" ] || { _error "${label}失败：找不到可执行的 sing-box"; return 1; }
    port=$(_warp_pick_free_port) || { _error "${label}失败：无法取得空闲探测端口"; return 1; }
    dir=$(mktemp -d "${TMPDIR:-/tmp}/singboxlite-probe.XXXXXX") || return 1
    PROBE_DIR="$dir"
    conf="${dir}/probe.json"
    errtxt="${dir}/probe.err"
    PROBE_MSG=""
    PROBE_FAIL_MSG=""

    if ! "$build_fn" "$conf" "$port" "${PROBE_PAYLOAD:-}"; then
        _error "${label}失败：无法生成探测配置"
        _probe_cleanup
        return 1
    fi
    if ! "$SINGBOX_BIN" check -c "$conf" >/dev/null 2>"$errtxt"; then
        _error "${label}配置校验失败: $(head -n 2 "$errtxt" 2>/dev/null | tr '\n' ' ')"
        _probe_cleanup
        return 1
    fi

    # 服务由 systemd/OpenRC 拉起时本进程持有状态锁；探针核心必须关闭该 FD，
    # 否则锁被子进程继承，后续写入会一直等到超时。
    if [ "${STATE_LOCK_OWNED:-false}" = true ] && [[ "${STATE_LOCK_FD:-}" =~ ^[0-9]+$ ]]; then
        "$SINGBOX_BIN" run -c "$conf" >>"$errtxt" 2>&1 8>&- 9>&- 219>&- {STATE_LOCK_FD}>&- &
    else
        "$SINGBOX_BIN" run -c "$conf" >>"$errtxt" 2>&1 8>&- 9>&- 219>&- &
    fi
    pid=$!
    PROBE_PID="$pid"

    for i in $(seq 1 "$tries"); do
        sleep 1
        if "$probe_fn" "$port"; then
            rc=0
            break
        fi
        kill -0 "$pid" 2>/dev/null || break
    done
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    PROBE_PID=""

    if [ "$rc" -eq 0 ]; then
        [ -z "${PROBE_MSG:-}" ] || _success "$PROBE_MSG"
    else
        _error "${PROBE_FAIL_MSG:-${label}失败}"
        if [ -s "$errtxt" ]; then
            _warn "sing-box 输出: $(grep -iE 'error|fatal' "$errtxt" 2>/dev/null | head -n 2 | tr '\n' ' ')"
        fi
    fi
    _probe_cleanup || rc=1
    return "$rc"
}
# --- 探针运行器结束 ---

# --- 中转链路自检 ---
# 自检只回答一个问题：这台中转机拿着刚写入的落地 outbound，能不能真的穿过落地。
# 入口侧（客户端 → 本机）需要真实公网路径，本机环回无法代替，因此不在自检范围内。

_relay_probe_config() { # 配置文件 端口 落地 outbound JSON
    # 只带落地 outbound、不留 direct 兜底，否则路由写错也会"自检通过"。
    jq -n --argjson ob "$3" --argjson port "$2" '{
        log: {level: "warn"},
        inbounds: [{type: "socks", tag: "relay-probe-in", listen: "127.0.0.1", listen_port: $port}],
        outbounds: [$ob],
        route: {rules: [], final: $ob.tag}
    }' > "$1"
}

_relay_probe_verdict() { # 端口
    local port="$1" code
    code=$(curl -s --max-time "${RELAY_PROBE_MAX_TIME:-6}" --socks5-hostname "127.0.0.1:${port}" \
        -o /dev/null -w '%{http_code}' "$RELAY_PROBE_URL" 2>/dev/null)
    # 任意合法 HTTP 状态码都算通过：探测端点回 4xx/5xx 也说明链路已经打通。
    if [[ "$code" =~ ^[1-9][0-9]{2}$ ]]; then
        PROBE_MSG="中转链路自检通过：经落地 outbound 完成一次 HTTP 请求（${code}）"
        return 0
    fi
    PROBE_FAIL_MSG="中转链路自检失败：无法经落地 outbound 访问探测端点"
    return 1
}

_relay_selfcheck() { # 落地 outbound tag
    local out_tag="$1" outbound_json=""
    if [ "${SINGBOXLITE_RELAY_PROBE:-1}" = "0" ]; then
        _warn "已按 SINGBOXLITE_RELAY_PROBE=0 跳过中转链路自检"
        return 0
    fi
    if [ -z "$out_tag" ] || [ ! -s "$RELAY_CONFIG_FILE" ]; then
        _error "自检失败：缺少落地 outbound 或 relay.json 不可读"
        return 1
    fi
    if [ -z "${RELAY_PROBE_URL:-}" ]; then
        _error "自检失败：探测端点未配置（RELAY_PROBE_URL）"
        return 1
    fi
    outbound_json=$(jq -c --arg t "$out_tag" '[.outbounds[]? | select(.tag == $t)][0] // empty' "$RELAY_CONFIG_FILE" 2>/dev/null)
    if [ -z "$outbound_json" ]; then
        _error "自检失败：relay.json 中找不到落地 outbound $out_tag"
        return 1
    fi
    PROBE_PAYLOAD="$outbound_json"
    _probe_run _relay_probe_config _relay_probe_verdict "${RELAY_PROBE_TRIES:-2}" "中转链路自检"
}
# --- 中转链路自检结束 ---
# 服务管理
_manage_service() {
    local action="$1"
    # 中转脚本可能使用独立服务或主服务，此处保持与主脚本一致的逻辑
    local service_pkg="sing-box"
    # 如果检测到中转专用服务文件，则使用单机中转模式
    [ -f "/etc/systemd/system/sing-box-relay.service" ] && service_pkg="sing-box-relay"

    _info "执行服务操作: $action ($service_pkg)..."
    case "$INIT_SYSTEM" in
        systemd)
            if [ "$action" = status ]; then
                systemctl is-active --quiet "$service_pkg"
                return $?
            fi
            if [ "$action" = "start" ] || [ "$action" = "restart" ]; then
                systemctl reset-failed "$service_pkg" >/dev/null 2>&1 || true
            fi
            if [ "$STATE_LOCK_OWNED" = "true" ] && [[ "$STATE_LOCK_FD" =~ ^[0-9]+$ ]]; then
                systemctl "$action" "$service_pkg" 8>&- 9>&- 219>&- {STATE_LOCK_FD}>&- || return 1
            else
                systemctl "$action" "$service_pkg" 8>&- 9>&- 219>&- || return 1
            fi
            case "$action" in
                start|restart)
                    sleep 1
                    systemctl is-active --quiet "$service_pkg" || return 1
                    ;;
                stop)
                    sleep 1
                    if systemctl is-active --quiet "$service_pkg"; then return 1; fi
                    ;;
            esac
            ;;
        openrc)
            if [ "$STATE_LOCK_OWNED" = "true" ] && [[ "$STATE_LOCK_FD" =~ ^[0-9]+$ ]]; then
                rc-service "$service_pkg" "$action" 8>&- 9>&- 219>&- {STATE_LOCK_FD}>&- || return 1
            else
                rc-service "$service_pkg" "$action" 8>&- 9>&- 219>&- || return 1
            fi
            case "$action" in
                start|restart)
                    sleep 1
                    rc-service "$service_pkg" status || return 1
                    ;;
                stop)
                    sleep 1
                    if rc-service "$service_pkg" status; then return 1; fi
                    ;;
            esac
            ;;
        direct)
            local pid_file="$SINGBOX_PID_FILE"
            local log_file="/var/log/sing-box.log"
            case "$action" in
                start)
                    _prepare_run_dir || return 1
                    if _is_pid_file_running_cmd "$pid_file" "$SINGBOX_BIN"; then
                        return 0
                    fi
                    rm -f -- "$pid_file"
                    if [ ! -s "$RELAY_CONFIG_FILE" ]; then
                        _atomic_write_json "$RELAY_CONFIG_FILE" '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}' || return 1
                    fi
                    if [ "$STATE_LOCK_OWNED" = "true" ] && [[ "$STATE_LOCK_FD" =~ ^[0-9]+$ ]]; then
                        nohup "$SINGBOX_BIN" run -c "$MAIN_CONFIG_FILE" -c "$RELAY_CONFIG_FILE" \
                            >> "$log_file" 2>&1 8>&- 9>&- 219>&- {STATE_LOCK_FD}>&- &
                    else
                        nohup "$SINGBOX_BIN" run -c "$MAIN_CONFIG_FILE" -c "$RELAY_CONFIG_FILE" \
                            >> "$log_file" 2>&1 8>&- 9>&- 219>&- &
                    fi
                    printf '%s\n' "$!" > "$pid_file"
                    chmod 600 "$pid_file" 2>/dev/null || true
                    sleep 1
                    _is_pid_file_running_cmd "$pid_file" "$SINGBOX_BIN"
                    ;;
                stop)
                    if [ -s "$pid_file" ]; then
                        local pid
                        pid=$(cat "$pid_file" 2>/dev/null)
                        if _is_pid_running_cmd "$pid" "$SINGBOX_BIN"; then
                            kill "$pid" 2>/dev/null || return 1
                            sleep 1
                            if _is_pid_running_cmd "$pid" "$SINGBOX_BIN"; then
                                _error "sing-box 进程尚未停止，保留 PID 文件"
                                return 1
                            fi
                        fi
                    fi
                    rm -f -- "$pid_file"
                    ;;
                restart)
                    _manage_service stop || return 1
                    sleep 1
                    _manage_service start
                    ;;
                status)
                    _is_pid_file_running_cmd "$pid_file" "$SINGBOX_BIN"
                    ;;
            esac
            ;;
        *) _warn "不支持的服务管理系统: ${INIT_SYSTEM}"; return 1 ;;
    esac
}

# 日志记录函数
_log_operation() {
    local operation="$1"
    local details="$2"
    local LOG_FILE="${RELAY_AUX_DIR}/relay_operations.log"
    if [ -d "$RELAY_AUX_DIR" ]; then
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] $operation: $details" >> "$LOG_FILE"
        chmod 600 "$LOG_FILE" 2>/dev/null || true
    fi
}

# YAML 操作辅助函数
_ensure_relay_yaml_groups() {
    [ -x "$YQ_BINARY" ] || return 1
    [ -s "$RELAY_CLASH_YAML" ] || return 1

    _atomic_modify_yaml "$RELAY_CLASH_YAML" \
        '.proxies = (.proxies // []) | .proxy-groups = (.proxy-groups // []) | .rules = (.rules // [])' || return 1

    if ! "$YQ_BINARY" eval -e '.proxy-groups[] | select(.name == "中转节点")' "$RELAY_CLASH_YAML" >/dev/null 2>&1; then
        export RELAY_GROUP_JSON='{"name":"中转节点","type":"select","proxies":["DIRECT"]}'
        _atomic_modify_yaml "$RELAY_CLASH_YAML" '.proxy-groups += [env(RELAY_GROUP_JSON)]' || return 1
    fi
    _atomic_modify_yaml "$RELAY_CLASH_YAML" \
        '(.proxy-groups[] | select(.name == "中转节点") | .proxies) |= (. // [])' || return 1
    if ! "$YQ_BINARY" eval -e '.proxy-groups[] | select(.name == "中转节点") | .proxies[] | select(. == "DIRECT")' "$RELAY_CLASH_YAML" >/dev/null 2>&1; then
        _atomic_modify_yaml "$RELAY_CLASH_YAML" \
            '(.proxy-groups[] | select(.name == "中转节点") | .proxies) += ["DIRECT"]' || return 1
    fi

    if ! "$YQ_BINARY" eval -e '.proxy-groups[] | select(.name == "节点选择")' "$RELAY_CLASH_YAML" >/dev/null 2>&1; then
        export MAIN_GROUP_JSON='{"name":"节点选择","type":"select","proxies":["中转节点","DIRECT"]}'
        _atomic_modify_yaml "$RELAY_CLASH_YAML" '.proxy-groups += [env(MAIN_GROUP_JSON)]' || return 1
    else
        _atomic_modify_yaml "$RELAY_CLASH_YAML" \
            '(.proxy-groups[] | select(.name == "节点选择") | .proxies) |= (. // [])' || return 1
        if ! "$YQ_BINARY" eval -e '.proxy-groups[] | select(.name == "节点选择") | .proxies[] | select(. == "中转节点")' "$RELAY_CLASH_YAML" >/dev/null 2>&1; then
            _atomic_modify_yaml "$RELAY_CLASH_YAML" \
                '(.proxy-groups[] | select(.name == "节点选择") | .proxies) += ["中转节点"]' || return 1
        fi
    fi
    _secure_state_file "$RELAY_CLASH_YAML"
}

_add_node_to_relay_yaml() {
    local proxy_json="$1"
    local proxy_name
    proxy_name=$(echo "$proxy_json" | jq -r .name)
    
    # 使用本地定义的全局 YQ_BINARY
    if [ ! -f "$YQ_BINARY" ]; then
        _warn "未找到 yq 工具，跳过 YAML 配置生成"
        return
    fi
    
    # 检查 YAML 文件是否存在
    if [ ! -f "$RELAY_CLASH_YAML" ]; then
        _warn "YAML 配置文件不存在，跳过添加"
        return
    fi
    
    _ensure_relay_yaml_groups || return 1

    # 不允许使用名称覆盖主节点或 Xray 节点；名称是 Clash 分组的引用键。
    export PROXY_NAME="$proxy_name"
    if "$YQ_BINARY" eval -e '.proxies[] | select(.name == strenv(PROXY_NAME))' "$RELAY_CLASH_YAML" >/dev/null 2>&1; then
        _error "Clash 节点名称已存在: ${proxy_name}"
        return 1
    fi

    # 使用环境变量传递 JSON 字符串，确保安全性
    export NODE_JSON="$proxy_json"
    _atomic_modify_yaml "$RELAY_CLASH_YAML" '.proxies += [env(NODE_JSON)]' || return 1
    
    # 使用环境变量避免名称中特殊字符问题
    export PROXY_NAME="$proxy_name"
    _atomic_modify_yaml "$RELAY_CLASH_YAML" '(.proxy-groups[] | select(.name == "中转节点") | .proxies) += [strenv(PROXY_NAME)]' || return 1
    
    _info "已添加节点到 YAML 配置: ${proxy_name}"
}

_remove_node_from_relay_yaml() {
    local proxy_name="$1"
    local proxy_port="${2:-}"
    # 使用本地定义的全局 YQ_BINARY
    
    if [ ! -f "$YQ_BINARY" ]; then
        return
    fi
    
    if [ ! -f "$RELAY_CLASH_YAML" ]; then
        return
    fi
    
    # 只删除 metadata 指向的中转节点；同名但不同端口的主/Xray 节点不受影响。
    export PROXY_NAME="$proxy_name"
    export RELAY_PROXY_PORT="$proxy_port"
    _atomic_modify_yaml "$RELAY_CLASH_YAML" '(.proxy-groups[] | select(.name == "中转节点") | .proxies) |= map(select(. != strenv(PROXY_NAME)))' || return 1
    if _valid_port "$proxy_port"; then
        _atomic_modify_yaml "$RELAY_CLASH_YAML" 'del(.proxies[] | select(.name == strenv(PROXY_NAME) and .port == (env(RELAY_PROXY_PORT) | tonumber)))' || return 1
    else
        _warn "缺少中转节点端口，已保留 Clash proxy 以避免误删同名的其他模块节点"
    fi
    
    _info "已从 YAML 配置中删除节点: ${proxy_name}"
}


# 初始化辅助目录
_init_relay_dirs() {
    local acquired="false"
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != "1" ]; then
        _state_lock_acquire || return 1
        acquired="true"
    fi
    if ! _relay_assert_no_foreign_pending; then
        [ "$acquired" != true ] || _state_lock_release
        return 1
    fi
    # 确保辅助目录存在
    if [ ! -d "$RELAY_AUX_DIR" ]; then
        mkdir -p "$RELAY_AUX_DIR" || { [ "$acquired" = "true" ] && _state_lock_release; return 1; }
        _info "已创建辅助目录: $RELAY_AUX_DIR"
    fi
    chmod 700 "$RELAY_AUX_DIR" 2>/dev/null || true
    
    # 确保 relay_links.json 存在
    local LINKS_FILE="${RELAY_AUX_DIR}/relay_links.json"
    if [ ! -f "$LINKS_FILE" ]; then
        echo '{}' > "$LINKS_FILE"
        _info "已初始化链接存储文件: $LINKS_FILE"
    fi
    
    # 确保 clash.yaml 存在
    if [ ! -f "$RELAY_CLASH_YAML" ]; then
        cat > "$RELAY_CLASH_YAML" << 'EOF'
proxies: []
proxy-groups:
  - name: 节点选择
    type: select
    proxies:
      - 中转节点
      - DIRECT
  - name: 中转节点
    type: select
    proxies:
      - DIRECT
rules:
  - GEOIP,PRIVATE,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,节点选择
EOF
        _info "已初始化 YAML 配置文件: $RELAY_CLASH_YAML"
    fi

    # 确保 relay.json 存在
    if [ ! -f "$RELAY_CONFIG_FILE" ]; then
        echo '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}' > "$RELAY_CONFIG_FILE"
        _info "已初始化中转配置文件: $RELAY_CONFIG_FILE"
    fi

    # 确保主配置文件 config.json 存在（用于 check 组合校验）
    if [ ! -s "$MAIN_CONFIG_FILE" ]; then
        cat > "$MAIN_CONFIG_FILE" << 'EOF'
{
  "dns": {
    "servers": [
      {
        "type": "local",
        "tag": "dns-local",
        "prefer_go": true
      }
    ],
    "final": "dns-local",
    "strategy": "prefer_ipv4"
  },
  "inbounds": [],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "rules": [],
    "final": "direct",
    "default_domain_resolver": {
      "server": "dns-local",
      "strategy": "prefer_ipv4"
    }
  }
}
EOF
        chmod 600 "$MAIN_CONFIG_FILE" 2>/dev/null || true
        _info "已自愈初始化主配置文件: $MAIN_CONFIG_FILE"
    fi
    _ensure_relay_yaml_groups || { [ "$acquired" = "true" ] && _state_lock_release; return 1; }
    _secure_state_file "$LINKS_FILE"
    _secure_state_file "$RELAY_CLASH_YAML"
    _secure_state_file "$RELAY_CONFIG_FILE"
    [ -e "${RELAY_AUX_DIR}/relay_pf.json" ] && _secure_state_file "${RELAY_AUX_DIR}/relay_pf.json"
    [ "$acquired" = "true" ] && _state_lock_release
}

# 检查并下载解析脚本
_check_parser() {
    local PARSER_NAME="parser.sh"
    local local_parser="${SCRIPT_DIR}/${PARSER_NAME}"
    local prod_parser="${SINGBOX_DIR}/${PARSER_NAME}"
    local PARSER_BIN=""

    if [ -f "$local_parser" ]; then
        PARSER_BIN="$local_parser"
    elif [ -f "$prod_parser" ]; then
        PARSER_BIN="$prod_parser"
    else
        _info "正在下载解析脚本 (${PARSER_NAME})..."
        local PARSER_URL="${GITHUB_RAW_BASE}/${PARSER_NAME}"
        local parser_tmp
        parser_tmp=$(_make_same_dir_tmp "$prod_parser") || return 1
        if ! timeout 10 wget -qO "$parser_tmp" "$PARSER_URL" \
            || [ ! -s "$parser_tmp" ] || ! bash -n "$parser_tmp" \
            || ! chmod 700 "$parser_tmp" || ! mv -f "$parser_tmp" "$prod_parser"; then
             rm -f -- "$parser_tmp"
             _error "解析脚本下载失败，请检查网络！"
             return 1
        fi
        PARSER_BIN="$prod_parser"
        _success "解析脚本下载成功。"
    fi
    
    if [ ! -s "$PARSER_BIN" ] || ! bash -n "$PARSER_BIN"; then
        _error "解析脚本为空或语法校验失败: $PARSER_BIN"
        return 1
    fi
    # 确保有执行权限
    chmod +x "$PARSER_BIN"
    # 更新全局或局部变量以便后续使用
    _PARSER_PATH="$PARSER_BIN"
}

# 第三方导入只接受明确约定的最小 schema，禁止解析器静默降级传输方式。
_validate_imported_outbound() {
    local mode="$1" payload="$2"
    printf '%s' "$payload" | jq -e --arg mode "$mode" '
        def only_keys($allowed): ((keys_unsorted - $allowed) | length) == 0;
        def base:
            type == "object"
            and (.error? == null)
            and (.server | type == "string" and length > 0)
            and (.server | test("[[:space:]]") | not)
            and (.server_port | type == "number" and floor == . and . >= 1 and . <= 65535)
            and (.tag? == null or (.tag | type == "string"));
        base and
        if $mode == "vless-reality-vision" then
            only_keys(["type","tag","server","server_port","uuid","network","flow","tls"])
            and .type == "vless"
            and (.uuid | type == "string" and test("^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$"))
            and .network == "tcp"
            and .flow == "xtls-rprx-vision"
            and (.tls | only_keys(["enabled","server_name","reality","utls"]))
            and (.tls.enabled == true)
            and (.tls.reality.enabled == true)
            and (.tls.reality | only_keys(["enabled","public_key","short_id"]))
            and (.tls.utls | only_keys(["enabled","fingerprint"]))
            and (.tls.utls.enabled == true)
            and (.tls.utls.fingerprint as $fp | ($fp | type == "string") and (["chrome","firefox","edge","safari","360","qq","ios","android","random","randomized"] | index($fp) != null))
            and (.tls.server_name | type == "string" and length > 0)
            and (.tls.reality.public_key | type == "string" and test("^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"))
            and (.tls.reality.short_id | type == "string" and test("^([0-9A-Fa-f]{2}){0,8}$"))
            and (.transport? == null)
        elif $mode == "vless-tcp" then
            only_keys(["type","tag","server","server_port","uuid","network"])
            and .type == "vless"
            and (.uuid | type == "string" and test("^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$"))
            and .network == "tcp"
            and ((.flow? // "") == "")
            and ((.tls.enabled? // false) == false)
            and (.transport? == null)
        elif $mode == "vless-ws-tls" then
            only_keys(["type","tag","server","server_port","uuid","network","tls","transport"])
            and .type == "vless"
            and (.uuid | type == "string" and test("^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$"))
            and .network == "tcp"
            and ((.flow? // "") == "")
            and (.tls | only_keys(["enabled","server_name","insecure","utls"]))
            and (.tls.enabled == true)
            and (.tls.insecure | type == "boolean")
            and (.tls.server_name | type == "string" and length > 0)
            and (.tls.utls | only_keys(["enabled","fingerprint"]))
            and (.tls.utls.enabled == true)
            and (.tls.utls.fingerprint as $fp | ($fp | type == "string") and (["chrome","firefox","edge","safari","360","qq","ios","android","random","randomized"] | index($fp) != null))
            and (.transport | only_keys(["type","path","headers"]))
            and .transport.type == "ws"
            and (.transport.path | type == "string" and startswith("/"))
            and (.transport.headers | only_keys(["Host"]))
            and (.transport.headers.Host | type == "string" and length > 0)
        elif $mode == "https-proxy" then
            (only_keys(["type","tag","server","server_port","tls"]) or only_keys(["type","tag","server","server_port","username","password","tls"]))
            and .type == "http"
            and (.tls | only_keys(["enabled","server_name","insecure"]))
            and (.tls.enabled == true)
            and (.tls.server_name | type == "string" and length > 0)
            and (.tls.insecure | type == "boolean")
            and ((.username? == null and .password? == null) or (.username | type == "string" and length > 0 and (.password | type == "string")))
        elif $mode == "http-proxy" then
            (only_keys(["type","tag","server","server_port"]) or only_keys(["type","tag","server","server_port","username","password"]))
            and .type == "http"
            and ((.username? == null and .password? == null) or (.username | type == "string" and length > 0 and (.password | type == "string")))
        elif $mode == "ss-aes-128-gcm" then
            only_keys(["type","tag","server","server_port","method","password"])
            and .type == "shadowsocks"
            and .method == "aes-128-gcm"
            and (.password | type == "string" and length > 0)
        elif $mode == "ss-aes-256-gcm" then
            only_keys(["type","tag","server","server_port","method","password"])
            and .type == "shadowsocks"
            and .method == "aes-256-gcm"
            and (.password | type == "string" and length > 0)
        elif $mode == "ss-2022-aes-128-gcm" then
            only_keys(["type","tag","server","server_port","method","password"])
            and .type == "shadowsocks"
            and .method == "2022-blake3-aes-128-gcm"
            and (.password | type == "string" and test("^[A-Za-z0-9+/]{22}==(:[A-Za-z0-9+/]{22}==)?$"))
        elif $mode == "ss-2022-aes-256-gcm" then
            only_keys(["type","tag","server","server_port","method","password"])
            and .type == "shadowsocks"
            and .method == "2022-blake3-aes-256-gcm"
            and (.password | type == "string" and test("^[A-Za-z0-9+/]{43}=(:[A-Za-z0-9+/]{43}=)?$"))
        elif $mode == "socks5-none" then
            only_keys(["type","tag","server","server_port","version"])
            and .type == "socks" and .version == "5" and (.username? == null) and (.password? == null)
        elif $mode == "socks5-auth" then
            only_keys(["type","tag","server","server_port","version","username","password"])
            and .type == "socks" and .version == "5"
            and (.username | type == "string" and length > 0)
            and (.password | type == "string" and length > 0)
        else false end
    ' >/dev/null 2>&1
}

_manual_http_outbound() {
    local server port tls_choice sni username password
    echo "  示例（HTTPS）：地址 203.0.113.10，端口 443，启用 TLS，证书域名 proxy.example.com。" >&2
    echo "  示例（HTTP）：地址 203.0.113.10，端口 8080，不启用 TLS。" >&2
    read -r -p "  HTTP/HTTPS 代理服务器地址（IP 或域名，可带端口如 host:443）: " server
    if [[ "$server" =~ ^\[(.*)\]:([0-9]+)$ ]]; then
        server="${BASH_REMATCH[1]}"
        port="${BASH_REMATCH[2]}"
    elif [[ "$server" =~ ^([^:]+):([0-9]+)$ ]]; then
        server="${BASH_REMATCH[1]}"
        port="${BASH_REMATCH[2]}"
    elif [[ "$server" =~ ^\[(.*)\]$ ]]; then
        server="${BASH_REMATCH[1]}"
    fi

    if [ -z "$server" ] || [[ "$server" =~ [[:space:]/?\#@] ]] || ! _valid_server_address "$server"; then
        _error "服务器地址无效"
        return 1
    fi

    if [ -z "$port" ]; then
        read -r -p "  服务器端口 [默认: 443]: " port
        port="${port:-443}"
    fi
    if ! _valid_port "$port"; then
        _error "服务器端口无效"
        return 1
    fi

    read -r -p "  是否启用 TLS (HTTPS)? [Y/n]: " tls_choice
    local enable_tls=true
    if [[ "$tls_choice" =~ ^[Nn]$ ]]; then
        enable_tls=false
    fi

    if [ "$enable_tls" = true ]; then
        if _valid_hostname "$server"; then
            sni="$server"
            read -r -p "  TLS 证书域名 (SNI) [默认: $sni, 直接回车即可]: " input_sni
            [ -n "$input_sni" ] && sni="$input_sni"
        else
            read -r -p "  TLS 证书域名 (SNI) [若落地机使用域名证书请填写，无则回车]: " input_sni
            sni="$input_sni"
            [ -z "$sni" ] && sni="$server"
        fi
    fi

    read -r -p "  是否配置用户名密码认证? (y/N): " auth_choice
    username=""
    password=""
    if [[ "$auth_choice" =~ ^[Yy]$ ]]; then
        read -r -p "  用户名: " username
        read -r -s -p "  密码: " password
        echo ""
        if [ -z "$username" ] || [ -z "$password" ]; then
            _error "用户名和密码不能为空"
            return 1
        fi
    fi

    if [ "$enable_tls" = true ]; then
        if [ -n "$username" ]; then
            jq -n --arg server "$server" --argjson port "$port" --arg sni "$sni" --arg username "$username" --arg password "$password" \
                '{type:"http",tag:"TEMP_TAG",server:$server,server_port:$port,username:$username,password:$password,tls:{enabled:true,server_name:$sni,insecure:false}}'
        else
            jq -n --arg server "$server" --argjson port "$port" --arg sni "$sni" \
                '{type:"http",tag:"TEMP_TAG",server:$server,server_port:$port,tls:{enabled:true,server_name:$sni,insecure:false}}'
        fi
    else
        if [ -n "$username" ]; then
            jq -n --arg server "$server" --argjson port "$port" --arg username "$username" --arg password "$password" \
                '{type:"http",tag:"TEMP_TAG",server:$server,server_port:$port,username:$username,password:$password}'
        else
            jq -n --arg server "$server" --argjson port "$port" \
                '{type:"http",tag:"TEMP_TAG",server:$server,server_port:$port}'
        fi
    fi
}

_https_proxy_tls_args() {
    local server="$1" port="$2" sni="$3" endpoint="$1:$2"
    _HTTPS_TLS_ARGS=()
    [[ "$server" == *:* ]] && endpoint="[$server]:$port"
    _HTTPS_TLS_ARGS=(-connect "$endpoint")
    if [ -n "$sni" ] && ! _valid_ipv4_literal "$sni" && ! _valid_ipv6_literal "$sni"; then
        _HTTPS_TLS_ARGS+=(-servername "$sni")
    fi
}

_https_proxy_fetch_cert() {
    local server="$1" port="$2" sni="$3" cert
    _https_proxy_tls_args "$server" "$port" "$sni"
    cert=$(timeout 8 openssl s_client "${_HTTPS_TLS_ARGS[@]}" -showcerts </dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null) || return 1
    [ -n "$cert" ] || return 1
    printf '%s\n' "$cert"
}

_https_proxy_strict_check() {
    local server="$1" port="$2" sni="$3"
    _https_proxy_tls_args "$server" "$port" "$sni"
    if _valid_ipv4_literal "$sni" || _valid_ipv6_literal "$sni"; then
        _HTTPS_TLS_ARGS+=(-verify_ip "$sni")
    else
        _HTTPS_TLS_ARGS+=(-verify_hostname "$sni")
    fi
    timeout 8 openssl s_client "${_HTTPS_TLS_ARGS[@]}" -verify_return_error </dev/null >/dev/null 2>&1
}

_review_https_proxy_tls() {
    local outbound="$1" server port sni cert candidate verified_count=0 verified_sni="" input_sni confirm
    local -a candidates=()
    if ! printf '%s' "$outbound" | jq -e '.type == "http" and .tls.enabled == true' >/dev/null 2>&1; then
        printf '%s\n' "$outbound"
        return 0
    fi
    IFS=$'\t' read -r server port sni <<< "$(printf '%s' "$outbound" | jq -r '[.server,(.server_port|tostring),.tls.server_name] | @tsv')"
    if printf '%s' "$outbound" | jq -e '.tls.insecure == true' >/dev/null 2>&1; then
        _warn "此链接已显式设置 insecure=1；将跳过落地 HTTPS 证书身份校验。" >&2
        printf '%s\n' "$outbound"
        return 0
    fi
    if _https_proxy_strict_check "$server" "$port" "$sni"; then
        _info "落地 HTTPS 证书已通过严格校验：$sni" >&2
        printf '%s\n' "$outbound"
        return 0
    fi
    cert=$(_https_proxy_fetch_cert "$server" "$port" "$sni") || {
        _error "未能从落地地址取得 TLS 证书；请检查地址、端口和网络，不能用 insecure=1 代替连接检查。" >&2
        return 1
    }
    while IFS= read -r candidate; do
        candidate="${candidate#DNS:}"
        [[ "$candidate" == *\** ]] && continue
        _valid_hostname "$candidate" || continue
        candidates+=("$candidate")
    done < <(printf '%s\n' "$cert" | grep -oE 'DNS:[A-Za-z0-9._*-]+' | sort -u | head -n 8)
    if [ "${#candidates[@]}" -gt 0 ]; then
        _info "证书列出的域名候选：${candidates[*]}；仍需重新握手并验证，不能仅凭列表认定可用。" >&2
        for candidate in "${candidates[@]}"; do
            if _https_proxy_strict_check "$server" "$port" "$candidate"; then
                verified_count=$((verified_count + 1))
                verified_sni="$candidate"
            fi
        done
    fi
    if [ "$verified_count" -eq 1 ]; then
        _info "已找到唯一通过严格校验的证书域名：$verified_sni" >&2
        printf '%s\n' "$outbound" | jq --arg sni "$verified_sni" '.tls.server_name = $sni'
        return
    fi
    if [ "$verified_count" -gt 1 ]; then
        _warn "多个域名通过证书校验，无法自动确定代理所需的 SNI。" >&2
    else
        _warn "当前 SNI 未通过严格证书校验；证书域名候选也未通过。" >&2
    fi
    read -r -p "  可手动输入落地 HTTPS 的证书域名重试 (回车跳过): " input_sni || return 1
    if [ -n "$input_sni" ]; then
        _valid_hostname "$input_sni" || { _error "证书域名格式无效" >&2; return 1; }
        if _https_proxy_strict_check "$server" "$port" "$input_sni"; then
            _info "手动填写的证书域名已通过严格校验：$input_sni" >&2
            printf '%s\n' "$outbound" | jq --arg sni "$input_sni" '.tls.server_name = $sni'
            return
        fi
        sni="$input_sni"
        cert=$(_https_proxy_fetch_cert "$server" "$port" "$sni") || {
            _error "使用该域名无法取得 TLS 证书，请检查 SNI 与代理地址。" >&2
            return 1
        }
    fi
    _warn "关闭校验后无法确认落地代理的身份，且不能修复代理认证、CONNECT 或转发错误。" >&2
    read -r -p "  仅对此落地节点跳过 HTTPS 证书校验？(y/N): " confirm || return 1
    if [[ "$confirm" =~ ^[Yy]$ ]]; then
        printf '%s\n' "$outbound" | jq --arg sni "$sni" '.tls.server_name = $sni | .tls.insecure = true'
    else
        _info "已取消导入；请核对证书域名或取得可信证书。" >&2
        return 1
    fi
}

_manual_socks_outbound() {
    local auth_mode="$1" server port username password
    read -r -p "  SOCKS5 服务器地址（IP 或域名）: " server
    if [[ "$server" =~ ^\[(.*)\]$ ]]; then
        server="${BASH_REMATCH[1]}"
    fi
    if [ -z "$server" ] || [[ "$server" =~ [[:space:]/?\#@] ]] || ! _valid_server_address "$server"; then
        _error "服务器地址无效"
        return 1
    fi
    read -r -p "  SOCKS5 服务器端口 [1-65535]: " port
    if ! _valid_port "$port"; then
        _error "服务器端口无效"
        return 1
    fi
    if [ "$auth_mode" = "auth" ]; then
        read -r -p "  SOCKS5 用户名: " username
        read -r -s -p "  SOCKS5 密码: " password
        echo ""
        if [ -z "$username" ] || [ -z "$password" ]; then
            _error "用户名和密码不能为空"
            return 1
        fi
        jq -n --arg server "$server" --argjson port "$port" --arg username "$username" --arg password "$password" \
            '{type:"socks",tag:"TEMP_TAG",server:$server,server_port:$port,version:"5",username:$username,password:$password}'
    else
        jq -n --arg server "$server" --argjson port "$port" \
            '{type:"socks",tag:"TEMP_TAG",server:$server,server_port:$port,version:"5"}'
    fi
}

# --- 2.1 导入第三方节点 ---
_import_link_config() {
    local choice parser_mode validation_mode outbound_json parser_status share_link
    while true; do
        parser_mode=""
        validation_mode=""
        outbound_json=""
        echo -e "${CYAN}"
        echo '  ╔═══════════════════════════════════════╗'
        echo '  ║     中转机：导入第三方落地节点        ║'
        echo '  ╚═══════════════════════════════════════╝'
        echo -e "${NC}"
        echo -e "    ${YELLOW}[0]${NC} 返回"
        echo -e "    ${GREEN}[1]${NC} VLESS + TCP + Reality + Vision（链接）"
        echo -e "    ${GREEN}[2]${NC} VLESS + WebSocket + TLS（链接，如 CF CDN / Argo）"
        echo -e "    ${GREEN}[3]${NC} 纯 VLESS + TCP（链接）"
        echo -e "    ${GREEN}[4]${NC} Shadowsocks aes-128-gcm（链接）"
        echo -e "    ${GREEN}[5]${NC} Shadowsocks aes-256-gcm（链接）"
        echo -e "    ${GREEN}[6]${NC} HTTPS / HTTP 代理（链接导入，支持 https:// 或 http://）"
        echo -e "    ${GREEN}[7]${NC} HTTPS / HTTP 代理（手动输入）"
        echo -e "    ${GREEN}[8]${NC} SOCKS5 无认证（手动输入）"
        echo -e "    ${GREEN}[9]${NC} SOCKS5 用户名密码认证（手动输入）"
        echo -e "    ${GREEN}[10]${NC} Shadowsocks 2022-blake3-aes-128-gcm（链接）"
        echo -e "    ${GREEN}[11]${NC} Shadowsocks 2022-blake3-aes-256-gcm（链接）"
        echo ""

        read -r -p "  请选择第三方节点类型 [0-11]: " choice || return 1
        choice=$(printf '%s' "$choice" | tr -d '[:space:]')
        case "$choice" in
            0) return ;;
            1) parser_mode="vless-reality-vision" ;;
            2) parser_mode="vless-ws-tls" ;;
            3) parser_mode="vless-tcp" ;;
            4) parser_mode="ss-aes-128-gcm" ;;
            5) parser_mode="ss-aes-256-gcm" ;;
            6) parser_mode="https-proxy" ;;
            7)
                outbound_json=$(_manual_http_outbound) || { read -r -p "  按回车键返回..."; return; }
                if echo "$outbound_json" | jq -e '.tls.enabled == true' >/dev/null 2>&1; then
                    validation_mode="https-proxy"
                else
                    validation_mode="http-proxy"
                fi
                ;;
            8)
                validation_mode="socks5-none"
                outbound_json=$(_manual_socks_outbound none) || { read -r -p "  按回车键返回..."; return; }
                ;;
            9)
                validation_mode="socks5-auth"
                outbound_json=$(_manual_socks_outbound auth) || { read -r -p "  按回车键返回..."; return; }
                ;;
            10) parser_mode="ss-2022-aes-128-gcm" ;;
            11) parser_mode="ss-2022-aes-256-gcm" ;;
            *) _error "无效选项"; continue ;;
        esac
        break
    done

    if [ -n "$parser_mode" ]; then
        if [[ "$parser_mode" == ss-2022-* ]]; then
            _info "SS2022 需要 Base64 密钥和准确时间；分享链接无法表达的 Multiplex/Padding 设置不会自动启用。"
        fi
        _check_parser || { read -r -p "  按回车键返回..."; return; }
        local PARSER_BIN="$_PARSER_PATH"
        if [ "$parser_mode" = "https-proxy" ]; then
            echo "  HTTPS 示例：https://203.0.113.10:443?sni=proxy.example.com" >&2
            echo "  HTTP  示例：http://203.0.113.10:8080" >&2
            _info "IP 连接域名证书请加 ?sni=证书域名；仅输入 host:port 目前按 HTTPS 处理。"
        fi
        read -r -p "  请输入对应类型的节点分享链接: " share_link
        [ -n "$share_link" ] || { _error "节点链接不能为空"; read -r -p "  按回车键返回..."; return; }
        _info "正在按 ${parser_mode} 严格解析链接..."
        outbound_json=$(printf '%s\n' "$share_link" | bash "$PARSER_BIN" "$parser_mode")
        parser_status=$?
        if [ "$parser_status" -ne 0 ]; then
            local parser_error
            parser_error=$(printf '%s' "$outbound_json" | jq -r '.error // empty' 2>/dev/null)
            _error "链接解析失败（解析器退出码: ${parser_status}）"
            [ -n "$parser_error" ] && _error "$parser_error"
            read -r -p "  按回车键返回..."
            return
        fi
        validation_mode="$parser_mode"
    fi

    # 若导入的是明文 http:// 链接，parser.sh 生成无 tls 对象的 http outbound，此时自动切换校验模式
    if [ "$validation_mode" = "https-proxy" ]; then
        if ! echo "$outbound_json" | jq -e '.tls.enabled == true' >/dev/null 2>&1; then
            validation_mode="http-proxy"
        fi
    fi

    if ! _validate_imported_outbound "$validation_mode" "$outbound_json"; then
        _error "解析结果不符合所选协议的严格 schema，已拒绝导入"
        read -r -p "  按回车键返回..."
        return
    fi

    if [ "$validation_mode" = "https-proxy" ]; then
        outbound_json=$(_review_https_proxy_tls "$outbound_json") || {
            read -r -p "  按回车键返回..."
            return 1
        }
        if ! _validate_imported_outbound "$validation_mode" "$outbound_json"; then
            _error "HTTPS 证书探测结果未通过配置校验"
            read -r -p "  按回车键返回..."
            return 1
        fi
    fi

    outbound_json=$(printf '%s' "$outbound_json" | jq -c '.tag = "TEMP_TAG"') || {
        _error "解析结果不是有效 JSON"
        read -r -p "  按回车键返回..."
        return
    }
    # 地址与端口由 _finalize_relay_setup 从 outbound 自身派生并校验，这里不再重复解析一遍。
    _finalize_relay_setup "$outbound_json" || { read -r -p "  按回车键返回..."; return 1; }
}

# 检查依赖 (主脚本已预装绝大部分，此处仅做快速校验)
_check_deps() {
    # [修复] 移除 Bash 数组语法，防止在部分环境（如 Ash/Dash）下闪退
    for cmd in jq openssl wget curl flock timeout; do
        if ! command -v "$cmd" &>/dev/null; then
            _error "缺少关键依赖: $cmd"
            _warn "请先运行主脚本 [1) 安装环境]。"
            return 1
        fi
    done
}

_check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        _error "此脚本必须使用 root 权限运行"
        return 1
    fi
}

# --- 中转凭据作用域 ---
# 落地侧不再把节点自身凭据塞进 Token：生成 Token 时给目标 inbound 追加一个专属用户，
# Token 只携带这个用户的凭据。撤销一条链路只摘掉对应用户，直连客户端凭据不受影响。
# 协议无关：专属用户的字段形状直接沿用该 inbound 现有 users[0]（uuid / password / 两者），
# 因此后续新增协议只要 inbound 支持 users[] 就自动可用，无需在这里再写一份协议分支。
# 已在全局变量段声明；这里保留兜底，便于该块被测试单独抽取。
RELAY_TOKEN_FILE="${RELAY_TOKEN_FILE:-${RELAY_AUX_DIR}/relay_tokens.json}"

_relay_scope_supported() { # inbound JSON
    printf '%s' "$1" | jq -e '
        (.users | type) == "array" and (.users | length) > 0
        and ((.users[0] | has("uuid")) or (.users[0] | has("password")))
        and ((.users[0] | has("username")) | not)' >/dev/null 2>&1
}

_relay_scope_token_id() {
    local id
    id=$(od -An -tx1 -N6 /dev/urandom 2>/dev/null | tr -d ' \n')
    [[ "$id" =~ ^[0-9a-f]{12}$ ]] || return 1
    printf '%s' "$id"
}

_relay_scope_user_name() { printf 'relay-%s' "$1"; }

_relay_token_type_supported() { # 协议类型
    # 与 _landing_config 的出站构造器共用同一份清单：先判类型，绑定才不会白做。
    case "${1:-}" in
        vless|shadowsocks|trojan|hysteria2|tuic|anytls) return 0 ;;
        *) return 1 ;;
    esac
}

_relay_scope_discard() { # 凭据编号
    # 绑定成功但 Token 没能签发出去时必须立刻回收：否则落地侧会留下一条永远用不上、
    # 却仍然有效的凭据，用户只能自己去 [9] 里翻出来撤销。
    local id="${1:-}"
    [ -n "$id" ] || return 0
    [ -s "$RELAY_TOKEN_FILE" ] || return 0
    jq -e --arg id "$id" 'has($id)' "$RELAY_TOKEN_FILE" >/dev/null 2>&1 || return 0
    if ! _relay_scope_unbind "$id"; then
        _error "专属凭据 ${id} 回收失败，请在本机【进阶功能】-> [9] 手动撤销"
        return 1
    fi
    _warn "已回收本次未签发 Token 的专属凭据 ${id}"
}

_relay_scope_credential() { # uuid|password
    local out=""
    case "$1" in
        uuid)
            out=$("$SINGBOX_BIN" generate uuid 2>/dev/null) || return 1
            [[ "$out" =~ ^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$ ]] || return 1
            ;;
        password)
            out=$("$SINGBOX_BIN" generate rand --hex 16 2>/dev/null) || return 1
            [[ "$out" =~ ^[0-9A-Fa-f]{32}$ ]] || return 1
            ;;
        *) return 1 ;;
    esac
    printf '%s' "$out"
}

_relay_scope_user_json() { # inbound JSON 用户名称 专属UUID 专属密码
    printf '%s' "$1" | jq -c --arg n "$2" --arg u "$3" --arg pw "$4" '
        (.users[0] // {}) as $t
        | if ($t | has("uuid")) and ($t | has("password")) then $t + {name: $n, uuid: $u, password: $pw}
          elif ($t | has("uuid")) then $t + {name: $n, uuid: $u}
          elif ($t | has("password")) then $t + {name: $n, password: $pw}
          else empty end'
}

_relay_scope_view() { # inbound JSON 专属用户 JSON
    printf '%s' "$1" | jq -c --argjson u "$2" '.users[0] = $u'
}

_relay_token_payload() { # 落地节点 tag 协议 outbound JSON 凭据编号 作用域
    jq -n --arg tag "$1" --arg proto "$2" --argjson ob "$3" --arg id "$4" --arg scope "$5" '
        {token_version: 2, outbound: $ob}
        | if $id != "" then .token_id = $id | .landing = {inbound_tag: $tag, protocol: $proto} else . end
        | if $scope != "" then .scope = $scope else . end'
}

# 兼容旧版 Token：旧版解密后就是 outbound 本体，没有信封。
_relay_token_outbound() {
    printf '%s' "$1" | jq -c 'if (.token_version? // 0) == 2 and ((.outbound | type) == "object") then .outbound else . end'
}

_relay_token_meta() { # 解密后的 Token JSON -> 落地节点<TAB>作用域<TAB>凭据编号
    # Token 由对端生成：只有形状合法的值才继续往下走，避免把任意文本带进台账与终端。
    local raw="" tag="" scope="" id=""
    raw=$(printf '%s' "$1" | jq -r '
        if (.token_version? // 0) == 2
        then [(.landing.inbound_tag // ""), (.scope // ""), (.token_id // "")] | @tsv
        else ["", "", ""] | @tsv end') || raw=""
    IFS=$'\t' read -r tag scope id <<< "$raw"
    [[ "${id:-}" =~ ^[0-9a-f]{12}$ ]] || id=""
    [[ "${tag:-}" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || tag=""
    case "${scope:-}" in user|none) ;; *) scope="" ;; esac
    printf '%s\t%s\t%s' "$tag" "$scope" "$id"
}

# 落地元信息一路走来始终是同一组三个值，打包成一个参数即可，
# 免得共享函数为了传编号/作用域/节点 tag 长出三个并列参数。
_relay_landing_meta() { # 落地节点 tag 作用域 凭据编号 -> JSON
    jq -cn --arg tag "${1:-}" --arg scope "${2:-}" --arg id "${3:-}" \
        '{landing_inbound: $tag, token_scope: $scope, token_id: $id}'
}

_relay_scope_ledger_rows() { # 编号<TAB>用户<TAB>节点<TAB>协议<TAB>创建时间<TAB>active|stale
    local tokens="${RELAY_TOKEN_FILE:-}" cfg_main='{}' cfg_relay='{}'
    [ -s "$tokens" ] || return 0
    [ -s "$MAIN_CONFIG_FILE" ] && cfg_main=$(jq -c '.' "$MAIN_CONFIG_FILE" 2>/dev/null)
    [ -n "$cfg_main" ] || cfg_main='{}'
    [ -s "$RELAY_CONFIG_FILE" ] && cfg_relay=$(jq -c '.' "$RELAY_CONFIG_FILE" 2>/dev/null)
    [ -n "$cfg_relay" ] || cfg_relay='{}'
    jq -r --argjson cfg_main "$cfg_main" --argjson cfg_relay "$cfg_relay" '
        to_entries[]
        | .key as $id
        | (.value // {}) as $v
        | (if ($v.config // "main") == "relay" then $cfg_relay else $cfg_main end) as $config
        | [$id,
           ($v.user_name // ""),
           ($v.inbound_tag // ""),
           ($v.protocol // ""),
           ($v.created_at // ""),
           (([$config.inbounds // [] | .[]? | select(.tag == ($v.inbound_tag // "")) | .users[]?
              | select((.name // "") == ($v.user_name // ""))] | length)
            | if . > 0 then "active" else "stale" end)]
        | @tsv' "$tokens" 2>/dev/null
}

_relay_scope_txn_snapshot() { # 事务目录 [落地配置来源 main|relay]
    local dir="$1" source="${2:-main}"
    # 落地侧写的是中转入口时，要恢复的是 relay.json；类型名让 _txn_restore_state 走另一组必需项。
    if [ "$source" == "relay" ]; then
        _txn_snapshot_file "$dir" relay "$RELAY_CONFIG_FILE" &&
            _txn_snapshot_file "$dir" tokens "$RELAY_TOKEN_FILE" || return 1
        _txn_activate "$dir" landing-relay
        return
    fi
    _txn_snapshot_file "$dir" config "$MAIN_CONFIG_FILE" &&
        _txn_snapshot_file "$dir" tokens "$RELAY_TOKEN_FILE" || return 1
    _txn_activate "$dir" landing
}

_relay_scope_bind() { # inbound JSON 落地 tag 专属用户 JSON 凭据编号 [落地配置来源 main|relay]
    local inbound="$1" tag="$2" user_json="$3" token_id="$4" source="${5:-main}"
    # 兼任中转时，落地节点本身就在 relay.json 里，凭据必须写回同一份文件。
    local config_file="$MAIN_CONFIG_FILE"
    [ "$source" == "relay" ] && config_file="$RELAY_CONFIG_FILE"
    local user_name="" proto="" record="" txn_dir="" commit_rc=0
    printf '%s' "$inbound" | jq -e '(.type | type) == "string"' >/dev/null 2>&1 || return 1
    printf '%s' "$user_json" | jq -e '(.name | type) == "string" and (.name | length) > 0' >/dev/null 2>&1 || return 1
    user_name=$(printf '%s' "$user_json" | jq -r '.name')
    proto=$(printf '%s' "$inbound" | jq -r '.type')
    if ! jq -e --arg tag "$tag" '.inbounds[]? | select(.tag == $tag)' "$config_file" >/dev/null 2>&1; then
        _error "落地节点不存在: $tag"
        return 1
    fi
    if jq -e --arg tag "$tag" --arg n "$user_name" '
        [.inbounds[]? | select(.tag == $tag) | .users[]? | select((.name // "") == $n)] | length > 0
    ' "$config_file" >/dev/null 2>&1; then
        _error "落地节点 ${tag} 已存在同名用户: ${user_name}"
        return 1
    fi

    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _relay_scope_txn_snapshot "$txn_dir" "$source"; then
        _error "无法创建落地凭据快照"
        _txn_cleanup "$txn_dir"
        _state_lock_release
        return 1
    fi
    record=$(jq -n --arg proto "$proto" --arg tag "$tag" --arg name "$user_name" --arg cfg "$source" \
        --arg created "$(date '+%Y-%m-%d %H:%M:%S')" \
        '{protocol: $proto, inbound_tag: $tag, user_name: $name, created_at: $created, scope: "user", config: $cfg}') || record=""
    if [ -z "$record" ]; then
        _error "无法构造凭据台账记录"
        _txn_rollback "$txn_dir" || true
        _state_lock_release
        return 1
    fi
    if [ ! -f "$RELAY_TOKEN_FILE" ] && ! _atomic_write_json "$RELAY_TOKEN_FILE" '{}'; then
        _error "无法初始化凭据台账"
        _txn_rollback "$txn_dir" || true
        _state_lock_release
        return 1
    fi
    if ! _atomic_modify_json "$config_file" \
            '.inbounds |= map(if .tag == $tag then .users = ((.users // []) + [$user]) else . end)' \
            --arg tag "$tag" --argjson user "$user_json" ||
        ! _atomic_modify_json "$RELAY_TOKEN_FILE" '.[$id] = $record' \
            --arg id "$token_id" --argjson record "$record" ||
        ! _restart_checked; then
        if _txn_rollback "$txn_dir"; then
            _error "写入中转专属凭据失败，已恢复原配置"
        fi
        _state_lock_release
        return 1
    fi
    _secure_state_file "$config_file"
    _secure_state_file "$RELAY_TOKEN_FILE"
    _txn_finish "$txn_dir" || commit_rc=1
    _state_lock_release
    [ "$commit_rc" -eq 0 ] || return 1
    _log_operation "SCOPE_RELAY_TOKEN" "Inbound: $tag, Protocol: $proto, User: $user_name, Token: $token_id"
    _success "已为落地节点 ${tag} 追加专属凭据 ${user_name}"
    return 0
}

_relay_scope_unbind() { # 凭据编号
    local id="$1" record="" tag="" name="" source="main" remain="" txn_dir="" commit_rc=0
    local config_file="$MAIN_CONFIG_FILE" config_changed="false"
    if [ ! -s "$RELAY_TOKEN_FILE" ]; then
        _error "凭据台账不存在"
        return 1
    fi
    record=$(jq -c --arg id "$id" '.[$id] // empty' "$RELAY_TOKEN_FILE" 2>/dev/null) || return 1
    if [ -z "$record" ]; then
        _error "未找到凭据编号: $id"
        return 1
    fi
    tag=$(printf '%s' "$record" | jq -r '.inbound_tag // ""')
    name=$(printf '%s' "$record" | jq -r '.user_name // ""')
    # 早期台账没有 config 字段，那时的落地节点只可能写进主配置。
    source=$(printf '%s' "$record" | jq -r '.config // "main"')
    [ "$source" == "relay" ] && config_file="$RELAY_CONFIG_FILE"

    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _relay_scope_txn_snapshot "$txn_dir" "$source"; then
        _error "无法创建撤销前快照"
        _txn_cleanup "$txn_dir"
        _state_lock_release
        return 1
    fi

    if jq -e --arg tag "$tag" '.inbounds[]? | select(.tag == $tag)' "$config_file" >/dev/null 2>&1; then
        remain=$(jq -r --arg tag "$tag" --arg n "$name" '
            [.inbounds[]? | select(.tag == $tag) | .users[]? | select((.name // "") != $n)] | length' "$config_file" 2>/dev/null)
        if [ "${remain:-0}" -le 0 ]; then
            _error "节点 ${tag} 撤销后不再保留任何用户，会让该节点整体失效；已取消。"
            _txn_rollback "$txn_dir" || true
            _state_lock_release
            return 1
        fi
        if ! _atomic_modify_json "$config_file" '
                .inbounds |= map(if .tag == $tag then .users = [(.users // [])[] | select((.name // "") != $n)] else . end)
            ' --arg tag "$tag" --arg n "$name"; then
            _txn_rollback "$txn_dir" || true
            _state_lock_release
            return 1
        fi
        config_changed="true"
    else
        _warn "节点 ${tag} 已不存在，仅清理凭据台账记录。"
    fi

    if ! _atomic_modify_json "$RELAY_TOKEN_FILE" 'del(.[$id])' --arg id "$id"; then
        _txn_rollback "$txn_dir" || true
        _state_lock_release
        return 1
    fi
    if [ "$config_changed" = "true" ] && ! _restart_checked; then
        if _txn_rollback "$txn_dir"; then
            _error "撤销中转专属凭据失败，已恢复原配置"
        fi
        _state_lock_release
        return 1
    fi
    _secure_state_file "$config_file"
    _secure_state_file "$RELAY_TOKEN_FILE"
    _txn_finish "$txn_dir" || commit_rc=1
    _state_lock_release
    [ "$commit_rc" -eq 0 ] || return 1
    _log_operation "REVOKE_RELAY_TOKEN" "Inbound: $tag, User: $name, Token: $id"
    _success "已撤销中转专属凭据 ${name}（编号 ${id}）"
    return 0
}

# Token 的来路按解码方式分：ENC3（本版，头部带迭代数与明文摘要）、ENC2（口令分离）、
# 旧版 ENC（口令内嵌）、裸 base64、明文 JSON。抽成一个函数，测试才能覆盖真实分支，
# 而不是比对源码字符串。ENC3 的明文摘要正是为了把「口令错」与「Token 被截断」分开报：
# 结构完整却解不出、或解出的内容与摘要不符，才归因于口令；结构本身坏了就是复制不全。
RELAY_TOKEN_CIPHER_ITER="${RELAY_TOKEN_CIPHER_ITER:-210000}"
RELAY_TOKEN_LEGACY_REMOVAL_DATE="${RELAY_TOKEN_LEGACY_REMOVAL_DATE:-2027-06-30}"
RELAY_TOKEN_REASON=""

# openssl 的 -a 输出解出来必然以 "Salted__" 开头，其后密文是 16 字节的整数倍。
# 先验结构再解密，密文被截断时才能提示"重新复制"而不是去怀疑口令。
_relay_token_cipher_intact() { # base64 密文
    local hex bytes
    [ -n "${1:-}" ] || return 1
    # -v 必须加：od 默认会把重复行折叠成 *，长度就算不出来了。
    hex=$(printf '%s' "$1" | base64 -d 2>/dev/null | od -An -v -tx1 | tr -d ' \n') || return 1
    [ -n "$hex" ] || return 1
    case "$hex" in 53616c7465645f5f*) ;; *) return 1 ;; esac
    bytes=$(( ${#hex} / 2 ))
    [ "$bytes" -gt 16 ] && [ $(( (bytes - 16) % 16 )) -eq 0 ]
}

_relay_token_digest() { # 明文 -> 小写十六进制 SHA-256
    printf '%s' "${1:-}" | openssl dgst -sha256 2>/dev/null | awk '{print tolower($NF)}'
}

# 旧格式移除时间点：到期后默认拒绝，管理机可用 SINGBOXLITE_TOKEN_LEGACY=1 临时放行。
# 返回 0 表示应当拒绝。ISO 日期按字典序比较即可，不需要 date -d。
_relay_token_legacy_blocked() {
    local deadline="${RELAY_TOKEN_LEGACY_REMOVAL_DATE:-2027-06-30}"
    [ "${SINGBOXLITE_TOKEN_LEGACY:-0}" = "1" ] && return 1
    [[ "$(date +%Y-%m-%d 2>/dev/null)" > "$deadline" ]]
}

_relay_token_decode() { # Token 口令 输出变量名 -> 明文写进变量，RELAY_TOKEN_REASON 说明结果
    local token="${1:-}" pass="${2:-}" outvar="${3:-RELAY_TOKEN_PLAIN}"
    local body="" head="" rest="" decoded="" digest="" iter="" meta=""
    RELAY_TOKEN_REASON=""
    printf -v "$outvar" '%s' ""
    case "$token" in
        ENC3:*)
            rest="${token#ENC3:}"
            # 分段必须用模式匹配：cut 在缺分隔符时会把整串当第 2 段，截断的 Token 会被误判成密文损坏。
            case "$rest" in
                *:*) ;;
                *) RELAY_TOKEN_REASON="format"; return 1 ;;
            esac
            head="${rest%%:*}"
            body="${rest#*:}"
            case "$body" in
                *:*) RELAY_TOKEN_REASON="format"; return 1 ;;
            esac
            if [ -z "$head" ] || [ -z "$body" ]; then
                RELAY_TOKEN_REASON="format"
                return 1
            fi
            meta=$(printf '%s' "$head" | base64 -d 2>/dev/null)
            # 头部字段全部来自对端，宁可当不可信输入校验，也不要直接拼进 openssl 参数。
            if ! printf '%s' "$meta" | jq -e '
                (.v == 3)
                and (.alg == "aes-256-cbc")
                and (.iter | type == "number" and . >= 1000 and . <= 5000000 and floor == .)
                and (.digest | type == "string" and test("^[0-9a-f]{64}$"))
            ' >/dev/null 2>&1; then
                RELAY_TOKEN_REASON="format"
                return 1
            fi
            iter=$(printf '%s' "$meta" | jq -r '.iter')
            digest=$(printf '%s' "$meta" | jq -r '.digest')
            if [ -z "$pass" ]; then
                RELAY_TOKEN_REASON="no-pass"
                return 1
            fi
            if ! _relay_token_cipher_intact "$body"; then
                RELAY_TOKEN_REASON="corrupt"
                return 1
            fi
            decoded=$(printf '%s' "$body" |
                openssl enc -aes-256-cbc -pbkdf2 -iter "$iter" -d -a -A -pass fd:3 3<<<"$pass" 2>/dev/null)
            if [ -z "$decoded" ] || [ "$(_relay_token_digest "$decoded")" != "$digest" ]; then
                RELAY_TOKEN_REASON="passphrase"
                return 1
            fi
            RELAY_TOKEN_REASON="ok"
            printf -v "$outvar" '%s' "$decoded"
            ;;
        ENC2:*)
            # ENC2 没有摘要也没有显式迭代数，只能尽力而为：结构坏了归 corrupt，解不出归 passphrase。
            if [ -z "$pass" ]; then
                RELAY_TOKEN_REASON="no-pass"
                return 1
            fi
            body="${token#ENC2:}"
            if ! _relay_token_cipher_intact "$body"; then
                RELAY_TOKEN_REASON="corrupt"
                return 1
            fi
            decoded=$(printf '%s' "$body" |
                openssl enc -aes-256-cbc -pbkdf2 -d -a -A -pass fd:3 3<<<"$pass" 2>/dev/null)
            if [ -z "$decoded" ]; then
                RELAY_TOKEN_REASON="passphrase"
                return 1
            fi
            RELAY_TOKEN_REASON="ok"
            printf -v "$outvar" '%s' "$decoded"
            ;;
        ENC:*)
            if _relay_token_legacy_blocked; then
                RELAY_TOKEN_REASON="legacy-expired"
                return 1
            fi
            # 旧版把口令和密文一起塞在 Token 里，只能拆开用。
            pass=$(printf '%s' "$token" | cut -d':' -f2)
            body=$(printf '%s' "$token" | cut -d':' -f3-)
            if ! _relay_token_cipher_intact "$body"; then
                RELAY_TOKEN_REASON="corrupt"
                return 1
            fi
            decoded=$(printf '%s' "$body" |
                openssl enc -aes-256-cbc -pbkdf2 -d -a -A -pass fd:3 3<<<"$pass" 2>/dev/null)
            if [ -z "$decoded" ]; then
                RELAY_TOKEN_REASON="passphrase"
                return 1
            fi
            RELAY_TOKEN_REASON="ok"
            printf -v "$outvar" '%s' "$decoded"
            ;;
        *)
            if _relay_token_legacy_blocked; then
                RELAY_TOKEN_REASON="legacy-expired"
                return 1
            fi
            # 明文 JSON 是更早的历史 Token（裸 outbound），直接放行。
            if printf '%s' "$token" | jq -e . >/dev/null 2>&1; then
                RELAY_TOKEN_REASON="ok"
                printf -v "$outvar" '%s' "$token"
                return 0
            fi
            decoded=$(printf '%s' "$token" | base64 -d 2>/dev/null)
            if [ -n "$decoded" ] && printf '%s' "$decoded" | jq -e . >/dev/null 2>&1; then
                RELAY_TOKEN_REASON="ok"
                printf -v "$outvar" '%s' "$decoded"
                return 0
            fi
            RELAY_TOKEN_REASON="format"
            return 1
            ;;
    esac
}

_relay_token_encrypt() { # 载荷 口令 -> ENC3:<头部>:<密文>；失败时输出为空
    local payload="${1:-}" pass="${2:-}" iter="${RELAY_TOKEN_CIPHER_ITER:-210000}"
    local digest="" body="" head=""
    [ -n "$payload" ] && [ -n "$pass" ] || return 1
    digest=$(_relay_token_digest "$payload")
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
    body=$(printf '%s' "$payload" |
        openssl enc -aes-256-cbc -pbkdf2 -iter "$iter" -salt -a -A -pass fd:3 3<<<"$pass" 2>/dev/null)
    [ -n "$body" ] || return 1
    # base64 默认按 76 列折行，头部要单行才能塞进 Token。
    head=$(printf '{"v":3,"alg":"aes-256-cbc","iter":%s,"digest":"%s"}' "$iter" "$digest" |
        base64 | tr -d '\n\r ')
    [ -n "$head" ] || return 1
    printf 'ENC3:%s:%s' "$head" "$body"
}

_relay_token_decrypt() { # Token 文本 口令 -> stdout 明文；解不出来时输出为空
    local plain=""
    _relay_token_decode "${1:-}" "${2:-}" plain || true
    if [ -n "$plain" ]; then
        printf '%s' "$plain"
    fi
    return 0
}

# 落地机看不到中转机的台账，跨机回收只能由人把编号粘过来。
# 这里只做「从任意文本里挑出 12 位十六进制编号」，大小写与分隔符都不要求。
_relay_scope_parse_ids() { # 粘贴文本 -> 每行一个合法编号
    printf '%s' "$1" | tr 'A-F' 'a-f' | tr -c 'a-f0-9' '\n' | grep -Ex '[0-9a-f]{12}' || true
}

_relay_scope_revoke() {
    echo -e "\n  ${CYAN}【落地机：撤销中转专属凭据】${NC}"
    local rows="" id="" user="" tag="" proto="" created="" state="" choice="" confirm=""
    local i=1
    local ids=()
    rows=$(_relay_scope_ledger_rows)
    if [ -z "$rows" ]; then
        _info "本机没有已签发的中转专属凭据。"
        read -p "  按回车键返回..." || true
        return 0
    fi
    while IFS=$'\t' read -r id user tag proto created state; do
        [ -n "$id" ] || continue
        local state_label="在册"
        [ "$state" = "active" ] || state_label="节点或用户已不存在"
        echo -e "  ${GREEN}[$i]${NC} ${YELLOW}${user}${NC} (${proto})"
        echo -e "      落地节点: ${tag}  创建: ${created}"
        echo -e "      状态: ${state_label}"
        ids+=("$id")
        ((i++))
    done <<< "$rows"
    echo ""
    echo -e "    ${YELLOW}[0]${NC} 取消"
    echo ""
    read -p "  请选择序号，或粘贴编号批量撤销: " choice || return 0
    if [ -z "$choice" ] || [ "$choice" = "0" ]; then return 0; fi
    if [[ "$choice" =~ ^[1-9][0-9]*$ ]]; then
        if [ "$choice" -ge "$i" ]; then
            _error "无效序号"
            return 0
        fi
        id="${ids[$((choice-1))]}"
        read -r -p "  撤销后使用该凭据的中转链路会立即断流，确认撤销? (y/N): " confirm || return 0
        [[ "$confirm" == "y" || "$confirm" == "Y" ]] || return 0
        _relay_scope_unbind "$id"
        read -p "  按回车键返回..." || true
        return 0
    fi
    local pasted="" ok=0 bad=0 one=""
    pasted=$(_relay_scope_parse_ids "$choice")
    if [ -z "$pasted" ]; then
        _error "没有识别到合法凭据编号（12 位十六进制）。"
        read -p "  按回车键返回..." || true
        return 0
    fi
    _warn "将撤销以下凭据，使用它们的中转链路会立即断流："
    while IFS= read -r one; do printf '    %s\n' "$one"; done <<< "$pasted"
    read -r -p "  确认撤销以上凭据? (y/N): " confirm || return 0
    [[ "$confirm" == "y" || "$confirm" == "Y" ]] || return 0
    while IFS= read -r one; do
        [ -n "$one" ] || continue
        if _relay_scope_unbind "$one"; then ok=$((ok + 1)); else bad=$((bad + 1)); fi
    done <<< "$pasted"
    if [ "$bad" -eq 0 ]; then
        _success "已撤销 ${ok} 个凭据。"
    else
        _warn "批量撤销结束：成功 ${ok} 个，失败 ${bad} 个（失败项通常是编号不存在）。"
    fi
    read -p "  按回车键返回..." || true
}
# --- 中转凭据作用域结束 ---
# --- 1. 落地机配置 (生成 Token) ---
# 落地节点可以来自主配置的直连节点，也可以来自本机兼任中转时 relay.json 里的入口。
# 后者让 A(入口) → B(中转) → C(落地) 能在 B 上直接生成 A 段 Token。
_landing_inbound_candidates() { # -> 一行一个 inbound JSON（主配置在前、中转入口在后）
    local file
    for file in "$MAIN_CONFIG_FILE" "$RELAY_CONFIG_FILE"; do
        [ -s "$file" ] || continue
        jq -c '.inbounds[]? | select((.tag // "") != "direct")' "$file" 2>/dev/null
    done
}

_landing_inbound_source() { # inbound tag -> main|relay
    local tag="${1:-}"
    [ -n "$tag" ] || return 1
    if [ -s "$RELAY_CONFIG_FILE" ] && jq -e --arg t "$tag" '.inbounds[]? | select(.tag == $t)' "$RELAY_CONFIG_FILE" >/dev/null 2>&1; then
        printf 'relay'
    else
        printf 'main'
    fi
}

_landing_config() {
    echo -e "\n  ${CYAN}【落地机：生成全协议 Token】${NC}"
    _info "正在加载本地落地节点..."
    
    if [ ! -f "$MAIN_CONFIG_FILE" ]; then
        _error "配置文件不存在: $MAIN_CONFIG_FILE"
        _warn "请先在主菜单中添加节点。"
        return
    fi
    
    # 获取本机IP，作为备选
    local server_ip=$(_get_public_ip)
    # 使用主脚本中定义的全局 YQ_BINARY 和路径常量
    local METADATA_FILE="/usr/local/etc/sing-box/metadata.json"

    # 落地节点来源：主配置的直连节点 + 本机兼任中转时的 relay.json 入口。
    local LINKS_FILE="${RELAY_AUX_DIR}/relay_links.json"
    local nodes
    nodes=$(_landing_inbound_candidates)

    if [ -z "$nodes" ]; then
        _error "未找到任何落地节点。"
        _warn "请先去主菜单 [1) 添加节点] 创建节点。"
        return
    fi

    echo -e "  ─────────────────────────────────────────"
    local i=1
    local node_list=()
    local has_ss2022=false
    
    while IFS= read -r node; do
        [ -z "$node" ] && continue
        # [资源优化] 合并3次jq为1次
        local _node_fields
        _node_fields=$(echo "$node" | jq -r '[.tag, .type, (.listen_port|tostring), (.method // "")] | @tsv')
        local tag type port method
        IFS=$'\t' read -r tag type port method <<< "$_node_fields"

        # 同一份列表混排两种来源，不标出来无法判断这条链路会不会绕回本机。
        local node_source source_label="[主配置]"
        node_source=$(_landing_inbound_source "$tag")
        [ "$node_source" == "relay" ] && source_label="[中转入口]"
        
        # [屏蔽逻辑] 屏蔽 SS-2022 节点
        if [ "$type" == "shadowsocks" ] && [[ "$method" == *"2022"* ]]; then
            has_ss2022=true
            continue
        fi
        
        # 尝试从 metadata 中获取自定义名称
        local display_name="$tag"
        if [ -f "$METADATA_FILE" ]; then
            # [资源优化] 合并3次meta jq为1次
            local _meta_fields
            _meta_fields=$(jq -r --arg t "$tag" '.[$t] // {} | [(.type // ""), (.adapter_name // ""), (.adapter_type // "")] | @tsv' "$METADATA_FILE" 2>/dev/null)
            local node_type adapter_name adapter_type
            IFS=$'\t' read -r node_type adapter_name adapter_type <<< "$_meta_fields"
            if [ "$node_type" == "third-party-adapter" ] && [ -n "$adapter_name" ]; then
                display_name="${adapter_name} [${adapter_type}适配层]"
            fi
        fi

        if [ "$node_source" == "relay" ]; then
            local link_name
            link_name=$(jq -r --arg t "$tag" '.[$t].node_name // ""' "$LINKS_FILE" 2>/dev/null)
            [ -n "$link_name" ] && [ "$link_name" != "null" ] && display_name="$link_name"
        fi
        echo -e "    ${GREEN}[$i]${NC} ${source_label} ${display_name} (${type}:${port})"
        node_list+=("$node")
        ((i++))
    done <<< "$nodes"
    echo -e "  ─────────────────────────────────────────"
    
    if [ "$has_ss2022" == "true" ]; then
        echo -e "${YELLOW}[注意] 已自动隐藏 Shadowsocks-2022 节点 (因需要同步时间，屏蔽SS2022加密)${NC}"
    fi
    
    echo -e "    ${YELLOW}[0]${NC} 返回"
    while true; do
        read -r -p "  请选择落地节点编号 [0-$((i-1))]: " choice || return 1
        choice=$(printf '%s' "$choice" | tr -d '[:space:]')
        [ -z "$choice" ] && continue
        [ "$choice" = "0" ] && return 0
        if [[ "$choice" =~ ^[1-9][0-9]*$ ]] && [ "$choice" -lt "$i" ]; then
            break
        fi
        _error "编号超出范围。"
    done
    
    local selected_node=${node_list[$((choice-1))]}
    # [资源优化] 合并3次jq为1次 (重复提取tag/type/port)
    local _sel_fields
    _sel_fields=$(echo "$selected_node" | jq -r '[.tag, .type, (.listen_port|tostring)] | @tsv')
    IFS=$'\t' read -r tag type port <<< "$_sel_fields"

    # tag 唯一决定节点落在哪份配置里：中转入口只出现在 relay.json。
    node_source=$(_landing_inbound_source "$tag")
    if [ "$node_source" == "relay" ]; then
        _info "已选择本机中转入口 ${tag}：Token 将指向本机，用于 入口 → 本机中转 → 落地。"
    fi
    
    # 连接地址：clash.yaml 记录的是节点创建时用的客户端地址，域名直接沿用；
    # IP 则交给地址菜单，多 IP 主机可以改选本机其他 IPv4/IPv6。
    local token_addr="" detected_addr="" listen_addr
    detected_addr=$(_relay_clash_lookup "$port" '.server')
    listen_addr=$(echo "$selected_node" | jq -r '.listen // "::"')
    if [[ "$listen_addr" == "127.0.0.1" || "$listen_addr" == "localhost" ]]; then
        token_addr="127.0.0.1"
        _info "该节点仅监听回环地址（适配层），Token 连接地址固定为 127.0.0.1。"
    else
        [ -n "$detected_addr" ] || detected_addr="$server_ip"
        token_addr=$(_relay_choose_connect_addr "$detected_addr") || return 1
    fi
    if ! _valid_server_address "$token_addr"; then
        _error "无法获取有效的落地连接地址"
        return 1
    fi

    # 凭据作用域：只把该链路专属用户的凭据放进 Token，直连客户端凭据不外流。
    # 协议必须先能构造 outbound 再谈绑定，否则绑定成功后才会落进 case 的兜底分支。
    local token_id="" token_scope="none" scope_user_json=""
    if ! _relay_token_type_supported "$type"; then
        _error "暂不支持对协议 [$type] 自动生成 Token。"
        return
    fi
    if _relay_scope_supported "$selected_node"; then
        local scope_uuid="" scope_pw=""
        token_id=$(_relay_scope_token_id) || { _error "生成凭据编号失败"; return 1; }
        if printf '%s' "$selected_node" | jq -e '.users[0] | has("uuid")' >/dev/null 2>&1; then
            scope_uuid=$(_relay_scope_credential uuid) || { _error "生成专属 UUID 失败"; return 1; }
        fi
        if printf '%s' "$selected_node" | jq -e '.users[0] | has("password")' >/dev/null 2>&1; then
            scope_pw=$(_relay_scope_credential password) || { _error "生成专属密码失败"; return 1; }
        fi
        scope_user_json=$(_relay_scope_user_json "$selected_node" "$(_relay_scope_user_name "$token_id")" "$scope_uuid" "$scope_pw")
        if [ -z "$scope_user_json" ]; then
            _error "无法构造专属凭据"
            return 1
        fi
        _info "正在为落地节点 ${tag} 追加只属于本链路的专属凭据..."
        if ! _relay_scope_bind "$selected_node" "$tag" "$scope_user_json" "$token_id" "$node_source"; then
            _error "专属凭据写入失败；为避免留下无法吊销的凭据，本次不生成 Token。"
            return 1
        fi
        selected_node=$(_relay_scope_view "$selected_node" "$scope_user_json")
        token_scope="user"
    else
        _warn "该协议不支持追加专属用户，本次 Token 仍复用节点自身凭据；撤销只能靠修改节点密码。"
    fi

    # --- 全协议出站(Outbound) 构造：协议差异全部收敛在 _relay_render_landing_* ---
    # TLS 身份校验按落地证书的真实来源决定：公网可信就真校验，自签才跳过并说明原因。
    local tls_policy="insecure" landing_cert="" landing_sni="" policy_noted=""
    landing_cert=$(printf '%s' "$selected_node" | jq -r '.tls.certificate_path // ""' 2>/dev/null | tr -d '\r')
    if printf '%s' "$selected_node" | jq -e '.tls.enabled == true' >/dev/null 2>&1 \
        && ! printf '%s' "$selected_node" | jq -e '.tls.reality.enabled == true' >/dev/null 2>&1; then
        tls_policy=$(_relay_tls_policy_for_cert "$landing_cert")
        # 证书可信但名字不覆盖客户端实际要用的 SNI 时，strict 会让握手直接失败；
        # 只有真能验过才收紧，否则退回跳过校验并把改法说清楚。
        if [ "$tls_policy" = "strict" ]; then
            landing_sni=$(_relay_resolve_sni "$selected_node" "$port")
            if [ -n "$landing_sni" ] && ! _relay_tls_cert_matches_name "$landing_cert" "$landing_sni"; then
                tls_policy="insecure"
                policy_noted=1
                _warn "落地节点 ${tag} 的证书不覆盖 ${landing_sni}：本次仍跳过证书校验；把 SNI 改成证书域名才能启用严格校验。"
            fi
        fi
        [ -n "$policy_noted" ] || _relay_tls_policy_notice "$tls_policy" "落地节点 ${tag} "
    fi
    _info "正在构造全协议中转 Token..."
    local outbound_json=""
    outbound_json=$(_relay_render_landing_outbound "$selected_node" "$token_addr" "$port" "$node_source" "$tag" "$tls_policy") || outbound_json=""
    
    if [ -n "$outbound_json" ]; then
        # 密文与解密口令分开展示，避免旧版 ENC:<口令>:<密文> 的伪加密。
        local passphrase encrypted_token token_payload
        token_payload=$(_relay_token_payload "$tag" "$type" "$outbound_json" "$token_id" "$token_scope") || token_payload=""
        if [ -z "$token_payload" ]; then
            _error "Token 载荷构造失败"
            _relay_scope_discard "$token_id"
            return
        fi
        passphrase=$(openssl rand -hex 32) || { _error "生成 Token 口令失败"; _relay_scope_discard "$token_id"; return; }
        encrypted_token=$(_relay_token_encrypt "$token_payload" "$passphrase")
        if [ -n "$encrypted_token" ]; then
            local token_final="$encrypted_token"
            echo -e "\n  ${GREEN}成功！全协议加密 Token 已生成:${NC}"
            echo -e "  Token: ${YELLOW}${token_final}${NC}"
            echo -e "  解密口令: ${YELLOW}${passphrase}${NC}\n"
            _warn "请通过不同渠道传递 Token 与解密口令；二者同时泄露等同于该链路凭据泄露。"
            _info "格式 ENC3：头部记录 PBKDF2 迭代数与明文摘要，导入时口令错误与 Token 被截断会分别报错。"
            if [ "$token_scope" = "user" ]; then
                _info "该 Token 只携带链路专属凭据（编号 ${token_id}）；回收权限请在本机【进阶功能】-> [9] 撤销。"
            else
                _warn "本次未使用专属凭据：撤销只能靠修改节点密码，会同时影响直连客户端。"
            fi
        else
            _error "Token 加密失败；为避免明文泄露，本次不再回退到 Base64"
            _relay_scope_discard "$token_id"
            return
        fi
        _info "使用说明: 请在中转机上使用 [2] 导入此 Token。"
    else
        _error "Token 生成失败：协议 [$type] 缺少必要字段，请检查节点配置。"
        _relay_scope_discard "$token_id"
    fi
    
    read -p "  按回车继续..."
}

# 清理由尚未提交的中转创建流程产生的精确资产，不触碰其他模块证书或 PF。
_cleanup_pending_relay_assets() {
    local inbound_tag="$1" listen_port="$2" port_range="$3" cert_path="${4:-}" key_path="${5:-}"
    # 克隆入口不生成证书，路径为空时不能把空串交给 rm。
    [ -n "$cert_path" ] && rm -f -- "$cert_path"
    [ -n "$key_path" ] && rm -f -- "$key_path"
    return 0
}

# --- TLS 材料策略 ---
# 落地侧与入口侧原先把 insecure / skip-cert-verify 写成常量：证书本就是公网可信的伪装站
# ACME 证书时，客户端照样跳过校验，等于把这一跳的身份校验整段关掉。这里按「证书能不能被
# 系统 CA 验出」推导策略，而不是按场景拍一个值：
#   strict   系统 CA 可验证（伪装站 ACME / 用户自带公网证书）→ 配置里不写 insecure
#   insecure 自签或读不到证书 → 保留跳过校验，并向用户说明原因
_relay_tls_ca_bundle() {
    local candidate
    for candidate in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
        if [ -r "$candidate" ]; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    return 1
}

# fullchain 里除叶证书以外的中间证书不会自动参与验证，必须同时作为 -untrusted 传入，
# 否则 ACME 证书会被误判成不可信、白白退回 insecure。
_relay_tls_cert_trusted() { # 证书文件 -> 0 表示系统 CA 可验证
    local cert="${1:-}" bundle=""
    [ -n "$cert" ] && [ -r "$cert" ] || return 1
    bundle=$(_relay_tls_ca_bundle) || return 1
    openssl verify -CAfile "$bundle" -untrusted "$cert" "$cert" >/dev/null 2>&1
}

# 只有名字匹配的证书才能让客户端真正验得过；域名单靠 SNI 相同并不够。
_relay_tls_cert_matches_name() { # 证书文件 域名/IP -> 0 表示证书覆盖该名字
    local cert="${1:-}" name="${2:-}"
    [ -n "$cert" ] && [ -r "$cert" ] && [ -n "$name" ] || return 1
    openssl x509 -in "$cert" -noout -checkhost "$name" >/dev/null 2>&1 \
        || openssl x509 -in "$cert" -noout -checkip "$name" >/dev/null 2>&1
}

_relay_tls_policy_for_cert() { # 证书文件（可空）-> strict|insecure
    if _relay_tls_cert_trusted "${1:-}"; then
        printf 'strict'
    else
        printf 'insecure'
    fi
}

_relay_tls_insecure_json() { # 策略 -> true|false（供 jq --argjson 使用）
    if [ "${1:-insecure}" = "strict" ]; then
        printf 'false'
    else
        printf 'true'
    fi
}

# 5 个带 TLS 的落地渲染器只差一个 insecure 键：策略解释留在这里，不让同一段 jq 复制 5 份。
_relay_tls_stamp_outbound() { # outbound JSON 策略 -> strict 原样返回，insecure 补 .tls.insecure
    local out="${1:-}" policy="${2:-insecure}"
    [ -n "$out" ] || return 1
    if [ "$(_relay_tls_insecure_json "$policy")" = "false" ]; then
        printf '%s' "$out"
        return 0
    fi
    printf '%s' "$out" | jq '.tls.insecure = true'
}

# 入口 Clash 节点同理：信封给出 true 才写 skip-cert-verify。
_relay_tls_stamp_proxy() { # clash proxy JSON true|false
    local out="${1:-}" insecure="${2:-true}"
    [ -n "$out" ] || return 1
    if [ "$insecure" = "true" ]; then
        printf '%s' "$out" | jq '.["skip-cert-verify"] = true'
    else
        printf '%s' "$out"
    fi
}

# 只有自签证书才写指纹：可信证书写死 pin 会在续期后失效。
_relay_tls_pin_param() { # 证书 参数名 -> "&<名>=<指纹>"；取不到指纹时输出空
    local cert="${1:-}" name="${2:-pinSHA256}" pcs=""
    pcs=$(_cert_sha256_hex "$cert" 2>/dev/null) || return 0
    [ -n "$pcs" ] || return 0
    printf '&%s=%s' "$name" "$pcs"
}

_relay_tls_policy_notice() { # 策略 对象描述
    if [ "${1:-insecure}" = "strict" ]; then
        _info "${2:-}证书公网可信，客户端会校验证书身份（不再跳过验证）。"
    else
        _warn "${2:-}证书自签或无法读取，客户端需跳过证书校验；换成可信证书可消除该风险。"
    fi
}

# 入口证书优先复用本机已有的公网可信证书：伪装站的 ACME 证书最省事，其次是同一个 SNI
# 上已有的 TLS 节点。复用失败才自签——自签只能让客户端跳过校验。
_relay_entry_trusted_cert() { # SNI -> "<cert>\t<key>"（仅返回系统 CA 可验证且覆盖该名字的证书）
    local sni="${1:-}" pair="" cert="" key="" rest="" cfg="" path="" keypath=""
    [ -n "$sni" ] || return 1
    if declare -f _camouflage_tls_cert_for >/dev/null 2>&1; then
        pair=$(_camouflage_tls_cert_for "$sni" 2>/dev/null) || pair=""
        if [ -n "$pair" ]; then
            # _camouflage_tls_cert_for 返回「证书/私钥/是否跳过验证」三元组；只读两个变量会把
            # 私钥字段连上第三段，[-r] 必然失败，复用永远落空并静默退回自签。
            IFS=$'\t' read -r cert key rest <<< "$pair"
            if [ -n "$cert" ] && [ -n "$key" ] && [ -r "$key" ] \
                && _relay_tls_cert_trusted "$cert" && _relay_tls_cert_matches_name "$cert" "$sni"; then
                printf '%s\t%s\n' "$cert" "$key"
                return 0
            fi
        fi
    fi
    for cfg in "${MAIN_CONFIG_FILE:-}" "${RELAY_CONFIG_FILE:-}"; do
        [ -s "$cfg" ] || continue
        # Windows 上的原生 jq 会带 \r，路径末尾多一个控制字符会让 -r 判断失败；
        # 统一在管道上清掉，与仓库其他回查点的处理一致。
        while IFS=$'\t' read -r path keypath; do
            [ -n "$path" ] && [ -n "$keypath" ] && [ -r "$keypath" ] || continue
            _relay_tls_cert_trusted "$path" || continue
            # 证书可信但名字对不上，strict 照样握手失败；复用必须同时满足两条。
            _relay_tls_cert_matches_name "$path" "$sni" || continue
            printf '%s\t%s\n' "$path" "$keypath"
            return 0
        done < <(jq -r --arg sni "$sni" '
            .inbounds[]?
            | select((.tls.enabled // false) == true)
            | select((.tls.reality.enabled // false) != true)
            | select(.tls.server_name == $sni)
            | [(.tls.certificate_path // ""), (.tls.key_path // "")] | @tsv' "$cfg" 2>/dev/null | tr -d '\r')
    done
    return 1
}
# --- TLS 材料策略结束 ---

# --- 协议渲染器 ---
# 同一条链路有三种表示：落地侧 outbound、中转入口 inbound + 分享链接、Clash proxy。
# 原本三处各写一串 case，6 处 SNI 兜底与 3 处「按端口回查 clash.yaml」逐字复制，
# 加一个协议要同时改三处，且极易漏改其中一处。这里把协议差异收进渲染器：
# 调用方只负责取参数与交互，渲染器本身不做 IO、不读全局状态之外的东西，可以直接断言输出。

# clash.yaml 是按端口记录客户端连接信息（server / sni / ws Host）的唯一来源。
_relay_clash_lookup() { # 端口 yq 表达式 -> 首个非空结果
    local port="${1:-}" expr="${2:-}" value=""
    [[ "$port" =~ ^[0-9]+$ ]] || return 0
    [ -f "${RELAY_CLASH_YAML:-}" ] || return 0
    [ -f "${YQ_BINARY:-}" ] || return 0
    value=$("$YQ_BINARY" eval ".proxies[] | select(.port == ${port}) | ${expr}" "$RELAY_CLASH_YAML" 2>/dev/null | head -n 1)
    [ "$value" = "null" ] && value=""
    printf '%s' "$value"
}

# SNI 兜底链只留一处：inbound 自带的 server_name → clash.yaml 同端口记录 → 默认值。
_relay_resolve_sni() { # inbound JSON 端口 -> SNI
    local sni=""
    sni=$(printf '%s' "${1:-}" | jq -r '.tls.server_name // ""' 2>/dev/null)
    [ "$sni" = "null" ] && sni=""
    [ -n "$sni" ] || sni=$(_relay_clash_lookup "${2:-}" '.servername // .sni')
    [ -n "$sni" ] || sni="${RELAY_DEFAULT_SNI:-www.amd.com}"
    printf '%s' "$sni"
}

# 落地侧 6 种协议统一从这里出站：调用方只给「节点 + 连接地址 + 端口」。
_relay_render_landing_outbound() { # inbound JSON 连接地址 端口 [来源 main|relay] [节点 tag] [TLS 策略 strict|insecure]
    local node="${1:-}" addr="${2:-}" port="${3:-}" source="${4:-main}" tag="${5:-}" tls_policy="${6:-insecure}"
    local type=""
    type=$(printf '%s' "$node" | jq -r '.type // ""' 2>/dev/null)
    case "$type" in
        vless) _relay_render_landing_vless "$node" "$addr" "$port" "$source" "$tag" "$tls_policy" ;;
        shadowsocks) _relay_render_landing_shadowsocks "$node" "$addr" "$port" ;;
        trojan) _relay_render_landing_trojan "$node" "$addr" "$port" "$tls_policy" ;;
        hysteria2) _relay_render_landing_hysteria2 "$node" "$addr" "$port" "$tls_policy" ;;
        tuic) _relay_render_landing_tuic "$node" "$addr" "$port" "$tls_policy" ;;
        anytls) _relay_render_landing_anytls "$node" "$addr" "$port" "$tls_policy" ;;
        *) return 1 ;;
    esac
}

# WS 的 Host 与 TLS 的 SNI 都可能只存在于 clash.yaml；inbound 里没存时按端口回查。
_relay_render_landing_ws() { # outbound JSON inbound JSON 端口 当前 SNI
    local out="${1:-}" node="${2:-}" port="${3:-}" sni="${4:-}"
    local trans_type="" path="" host=""
    IFS=$'\t' read -r trans_type path host <<< \
        "$(printf '%s' "$node" | jq -r '[(.transport.type // ""), (.transport.path // "/"), (.transport.headers.Host // "")] | @tsv' 2>/dev/null)"
    [ "$trans_type" = "ws" ] || { printf '%s' "$out"; return 0; }
    [ -n "$host" ] || host=$(_relay_clash_lookup "$port" '."ws-opts".headers.Host')
    [ -n "$host" ] || host="$sni"
    printf '%s' "$out" | jq --arg path "$path" --arg host "$host" \
        '.transport = {type:"ws", path:$path, headers:{Host:$host}}'
}

# relay.json 的 VLESS+Reality 入口只存私钥，公钥与 shortId 只出现在分享链接里，
# 回查链接是不引入新核心调用的唯一来源。
_landing_reality_link_params() { # inbound tag -> 公钥<TAB>shortId
    local tag="${1:-}" link params
    [ -n "$tag" ] || return 1
    link=$(jq -r --arg t "$tag" '.[$t].link // ""' "${RELAY_AUX_DIR}/relay_links.json" 2>/dev/null)
    [ -n "$link" ] && [ "$link" != "null" ] || return 1
    params="${link#*\?}"
    params="${params%%#*}"
    printf '%s' "$params" | tr '&' '\n' | awk '
        /^pbk=/ { pbk = substr($0, 5) }
        /^sid=/ { sid = substr($0, 5) }
        END { if (pbk == "") exit 1; printf "%s\t%s\n", pbk, sid }'
}

_relay_render_landing_vless() { # inbound JSON 连接地址 端口 来源 tag [TLS 策略]
    local node="${1:-}" addr="${2:-}" port="${3:-}" source="${4:-main}" tag="${5:-}" tls_policy="${6:-insecure}"
    local uuid="" flow="" out="" sni="" pbk="" sid=""
    local utls='{"enabled":true,"fingerprint":"chrome"}'
    IFS=$'\t' read -r uuid flow <<< \
        "$(printf '%s' "$node" | jq -r '[.users[0].uuid // "", (.users[0].flow // "")] | @tsv' 2>/dev/null)"
    [ -n "$uuid" ] || return 1
    out=$(jq -n --arg ip "$addr" --arg p "$port" --arg u "$uuid" --arg f "$flow" \
        '{"type":"vless","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"uuid":$u,"flow":$f}') || return 1
    if printf '%s' "$node" | jq -e '.tls.enabled == true' >/dev/null 2>&1; then
        sni=$(_relay_resolve_sni "$node" "$port")
        if printf '%s' "$node" | jq -e '.tls.reality.enabled == true' >/dev/null 2>&1; then
            if [ "$source" = "relay" ]; then
                IFS=$'\t' read -r pbk sid < <(_landing_reality_link_params "$tag")
            elif [ -f "${MAIN_METADATA_FILE:-}" ]; then
                IFS=$'\t' read -r pbk sid <<< \
                    "$(jq -r --arg t "$tag" '.[$t] | [(.publicKey // ""), (.shortId // "")] | @tsv' "$MAIN_METADATA_FILE" 2>/dev/null)"
            fi
            [ -n "$pbk" ] || _warn "Reality 节点未找到公钥，Token 可能无法连接。"
            out=$(printf '%s' "$out" | jq --arg sni "$sni" --arg pbk "$pbk" --arg sid "$sid" --argjson utls "$utls" \
                '.tls = {enabled:true, server_name:$sni, utls:$utls, reality:{enabled:true, public_key:$pbk, short_id:$sid}}') || return 1
        else
            out=$(printf '%s' "$out" | jq --arg sni "$sni" --argjson utls "$utls" \
                '.tls = {enabled:true, server_name:$sni, utls:$utls}') || return 1
            out=$(_relay_tls_stamp_outbound "$out" "$tls_policy") || return 1
        fi
    fi
    _relay_render_landing_ws "$out" "$node" "$port" "$sni"
}

_relay_render_landing_shadowsocks() { # inbound JSON 连接地址 端口
    local node="${1:-}" addr="${2:-}" port="${3:-}" method="" password=""
    # 根密码型 inbound 没有 users[]，method/password 直接挂在 inbound 上。
    method=$(printf '%s' "$node" | jq -r '.method // ""' 2>/dev/null)
    password=$(printf '%s' "$node" | jq -r '.password // ""' 2>/dev/null)
    [ -n "$method" ] || return 1
    jq -n --arg ip "$addr" --arg p "$port" --arg m "$method" --arg pw "$password" \
        '{"type":"shadowsocks","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"method":$m,"password":$pw}'
}

_relay_render_landing_trojan() { # inbound JSON 连接地址 端口 [TLS 策略]
    local node="${1:-}" addr="${2:-}" port="${3:-}" tls_policy="${4:-insecure}" password="" out="" sni=""
    password=$(printf '%s' "$node" | jq -r '.users[0].password // ""' 2>/dev/null)
    [ -n "$password" ] || return 1
    out=$(jq -n --arg ip "$addr" --arg p "$port" --arg pw "$password" \
        '{"type":"trojan","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"password":$pw}') || return 1
    if printf '%s' "$node" | jq -e '.tls.enabled == true' >/dev/null 2>&1; then
        sni=$(_relay_resolve_sni "$node" "$port")
        out=$(printf '%s' "$out" | jq --arg sni "$sni" '.tls = {enabled:true, server_name:$sni}') || return 1
        out=$(_relay_tls_stamp_outbound "$out" "$tls_policy") || return 1
    fi
    _relay_render_landing_ws "$out" "$node" "$port" "$sni"
}

_relay_render_landing_hysteria2() { # inbound JSON 连接地址 端口 [TLS 策略]
    local node="${1:-}" addr="${2:-}" port="${3:-}" tls_policy="${4:-insecure}"
    local password="" sni="" obfs_type="" obfs_pw="" out=""
    password=$(printf '%s' "$node" | jq -r '.users[0].password // ""' 2>/dev/null)
    [ -n "$password" ] || return 1
    sni=$(_relay_resolve_sni "$node" "$port")
    obfs_type=$(printf '%s' "$node" | jq -r '.obfs.type // ""' 2>/dev/null)
    obfs_pw=$(printf '%s' "$node" | jq -r '.obfs.password // ""' 2>/dev/null)
    out=$(jq -n --arg ip "$addr" --arg p "$port" --arg pw "$password" --arg sni "$sni" \
        '{"type":"hysteria2","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"password":$pw,"tls":{"enabled":true,"server_name":$sni,"alpn":["h3"]}}') || return 1
    out=$(_relay_tls_stamp_outbound "$out" "$tls_policy") || return 1
    if [ -n "$obfs_type" ] && [ -n "$obfs_pw" ]; then
        out=$(printf '%s' "$out" | jq --arg ot "$obfs_type" --arg op "$obfs_pw" '.obfs = {type:$ot, password:$op}') || return 1
    fi
    printf '%s' "$out"
}

_relay_render_landing_tuic() { # inbound JSON 连接地址 端口 [TLS 策略]
    local node="${1:-}" addr="${2:-}" port="${3:-}" tls_policy="${4:-insecure}" uuid="" password="" sni="" cc="" out=""
    uuid=$(printf '%s' "$node" | jq -r '.users[0].uuid // ""' 2>/dev/null)
    password=$(printf '%s' "$node" | jq -r '.users[0].password // ""' 2>/dev/null)
    [ -n "$uuid" ] || return 1
    sni=$(_relay_resolve_sni "$node" "$port")
    cc=$(printf '%s' "$node" | jq -r '.congestion_control // "bbr"' 2>/dev/null)
    out=$(jq -n --arg ip "$addr" --arg p "$port" --arg u "$uuid" --arg pw "$password" --arg sni "$sni" --arg cc "$cc" \
        '{"type":"tuic","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"uuid":$u,"password":$pw,"congestion_control":$cc,"tls":{"enabled":true,"server_name":$sni,"alpn":["h3"]}}') || return 1
    _relay_tls_stamp_outbound "$out" "$tls_policy"
}

_relay_render_landing_anytls() { # inbound JSON 连接地址 端口 [TLS 策略]
    local node="${1:-}" addr="${2:-}" port="${3:-}" tls_policy="${4:-insecure}" password="" sni="" out=""
    password=$(printf '%s' "$node" | jq -r '.users[0].password // ""' 2>/dev/null)
    [ -n "$password" ] || return 1
    sni=$(_relay_resolve_sni "$node" "$port")
    out=$(jq -n --arg ip "$addr" --arg p "$port" --arg pw "$password" --arg sni "$sni" \
        '{"type":"anytls","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"password":$pw,"tls":{"enabled":true,"server_name":$sni}}') || return 1
    _relay_tls_stamp_outbound "$out" "$tls_policy"
}

# 入口侧两种表示共用同一份凭据：先出 inbound 与分享链接，再由同一份信封推 Clash proxy，
# 密码因此只生成一次，不会出现「链接能用、Clash 配置对不上」。
_relay_render_entry_inbound() { # 入口协议 tag 端口 SNI 证书 私钥 连接地址 节点名 [obfs口令] [跳跃范围] [TLS 策略]
    local proto="${1:-}" tag="${2:-}" port="${3:-}" sni="${4:-}" cert="${5:-}" key="${6:-}"
    local link_ip="${7:-}" name="${8:-}" obfs="${9:-}" hop="${10:-}" tls_policy="${11:-insecure}"
    # pin_param 由 Hysteria2 与 AnyTLS 共用，必须在这里统一声明为 local，
    # 否则从 AnyTLS 分支赋值时会漏成全局变量。
    local inbound="" link="" extra='{}' pin_param=""
    case "$proto" in
        vless-reality)
            local uuid="" pk="" pbk="" sid="" keypair="" flow="xtls-rprx-vision"
            uuid=$("$SINGBOX_BIN" generate uuid) || return 1
            keypair=$("$SINGBOX_BIN" generate reality-keypair) || return 1
            pk=$(printf '%s\n' "$keypair" | awk '/PrivateKey/ {print $2}')
            pbk=$(printf '%s\n' "$keypair" | awk '/PublicKey/ {print $2}')
            sid=$("$SINGBOX_BIN" generate rand --hex 8) || return 1
            inbound=$(jq -n --arg t "$tag" --arg p "$port" --arg u "$uuid" --arg f "$flow" \
                --arg sn "$sni" --arg pk "$pk" --arg sid "$sid" \
                '{"type":"vless","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"uuid":$u,"flow":$f}],"tls":{"enabled":true,"server_name":$sn,"reality":{"enabled":true,"handshake":{"server":$sn,"server_port":443},"private_key":$pk,"short_id":[$sid]}}}') || return 1
            link="vless://${uuid}@${link_ip}:${port}?encryption=none&flow=${flow}&security=reality&sni=${sni}&fp=chrome&pbk=${pbk}&sid=${sid}&type=tcp#$(_url_encode "$name")"
            extra=$(jq -cn --arg pbk "$pbk" '{public_key:$pbk}')
            ;;
        hysteria2)
            local password="" obfs_param="" hop_param="" pin_param="" insecure_param=""
            password=$("$SINGBOX_BIN" generate rand --hex 16) || return 1
            [ -n "$obfs" ] && obfs_param="&obfs=salamander&obfs-password=$(_url_encode "$obfs")"
            [ -n "$hop" ] && hop_param="&mport=${hop}"
            if [ "$tls_policy" = "insecure" ]; then
                insecure_param="&insecure=1"
                pin_param=$(_relay_tls_pin_param "$cert" pinSHA256)
            fi
            inbound=$(jq -n --arg t "$tag" --arg p "$port" --arg pw "$password" --arg op "$obfs" \
                --arg sn "$sni" --arg cert "$cert" --arg key "$key" \
                '{"type":"hysteria2","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"password":$pw}],"tls":{"enabled":true,"server_name":$sn,"alpn":["h3"],"certificate_path":$cert,"key_path":$key}} | if $op != "" then .obfs={type:"salamander",password:$op} else . end') || return 1
            link="hysteria2://${password}@${link_ip}:${port}?sni=${sni}${insecure_param}&up=10000&down=10000${obfs_param}${hop_param}${pin_param}#$(_url_encode "$name")"
            extra=$(jq -cn --arg op "$obfs" --arg hop "$hop" '{obfs_password:$op, port_range:$hop}')
            ;;
        tuic)
            local uuid="" password=""
            uuid=$("$SINGBOX_BIN" generate uuid) || return 1
            password=$("$SINGBOX_BIN" generate rand --hex 16) || return 1
            inbound=$(jq -n --arg t "$tag" --arg p "$port" --arg u "$uuid" --arg pw "$password" \
                --arg sn "$sni" --arg cert "$cert" --arg key "$key" \
                '{"type":"tuic","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"uuid":$u,"password":$pw}],"congestion_control":"bbr","tls":{"enabled":true,"server_name":$sn,"alpn":["h3"],"certificate_path":$cert,"key_path":$key}}') || return 1
            local insecure_param=""
            [ "$tls_policy" = "insecure" ] && insecure_param="&allow_insecure=1"
            link="tuic://${uuid}:${password}@${link_ip}:${port}?sni=${sni}&alpn=h3&congestion_control=bbr&udp_relay_mode=native${insecure_param}#$(_url_encode "$name")"
            ;;
        anytls)
            # 沿用既有约定：AnyTLS 的密码取核心生成的 UUID 形态，长度足够且便于复制。
            local password=""
            password=$("$SINGBOX_BIN" generate uuid) || return 1
            inbound=$(jq -n --arg t "$tag" --arg p "$port" --arg pw "$password" \
                --arg sn "$sni" --arg cert "$cert" --arg key "$key" \
                '{"type":"anytls","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"name":"default","password":$pw}],"padding_scheme":["stop=2","0=100-200","1=100-200"],"tls":{"enabled":true,"server_name":$sn,"certificate_path":$cert,"key_path":$key}}') || return 1
            local insecure_param=""
            if [ "$tls_policy" = "insecure" ]; then
                insecure_param="&insecure=1"
                pin_param=$(_relay_tls_pin_param "$cert" pcs)
            fi
            link="anytls://${password}@${link_ip}:${port}?security=tls&sni=${sni}${insecure_param}&type=tcp${pin_param}#$(_url_encode "$name")"
            ;;
        shadowsocks)
            local method="aes-256-gcm" password="" userinfo=""
            password=$("$SINGBOX_BIN" generate rand --hex 16) || return 1
            inbound=$(jq -n --arg t "$tag" --arg p "$port" --arg m "$method" --arg pw "$password" \
                '{"type":"shadowsocks","tag":$t,"listen":"::","listen_port":($p|tonumber),"method":$m,"password":$pw}') || return 1
            userinfo=$(printf '%s' "${method}:${password}" | base64 | tr -d '\n\r ' | tr '+/' '-_' | tr -d '=')
            link="ss://${userinfo}@${link_ip}:${port}#$(_url_encode "$name")"
            ;;
        *) return 1 ;;
    esac
    [ -n "$inbound" ] && [ -n "$link" ] || return 1
    jq -cn --argjson inbound "$inbound" --arg link "$link" --argjson extra "$extra" \
        --arg policy "$tls_policy" \
        '{inbound:$inbound, link:$link, tls_policy:$policy} + $extra'
}

_relay_render_entry_proxy() { # 入口协议 入口信封 JSON 连接地址 节点名 -> Clash proxy JSON
    local proto="${1:-}" envelope="${2:-}" server="${3:-}" name="${4:-}"
    local inbound="" port="" uuid="" password="" sn="" flow="" sid="" pbk="" obfs="" hop="" method="" insecure="" out=""
    inbound=$(printf '%s' "$envelope" | jq -c '.inbound // empty' 2>/dev/null)
    [ -n "$inbound" ] || return 1
    port=$(printf '%s' "$inbound" | jq -r '.listen_port // ""')
    # 信封里的策略决定客户端要不要跳过校验：可信证书必须真校验，自签才跳过。
    insecure=$(printf '%s' "$envelope" | jq -r 'if (.tls_policy // "insecure") == "insecure" then "true" else "false" end' 2>/dev/null)
    case "$proto" in
        vless-reality)
            uuid=$(printf '%s' "$inbound" | jq -r '.users[0].uuid // ""')
            flow=$(printf '%s' "$inbound" | jq -r '.users[0].flow // ""')
            sn=$(printf '%s' "$inbound" | jq -r '.tls.server_name // ""')
            sid=$(printf '%s' "$inbound" | jq -r '.tls.reality.short_id[0] // ""')
            pbk=$(printf '%s' "$envelope" | jq -r '.public_key // ""')
            jq -n --arg n "$name" --arg s "$server" --arg p "$port" --arg u "$uuid" --arg sn "$sn" \
                --arg pbk "$pbk" --arg sid "$sid" --arg flow "$flow" \
                '{name:$n,type:"vless",server:$s,port:($p|tonumber),uuid:$u,tls:true,udp:true,network:"tcp",flow:$flow,servername:$sn,"client-fingerprint":"chrome","reality-opts":{"public-key":$pbk,"short-id":$sid}}'
            ;;
        hysteria2)
            password=$(printf '%s' "$inbound" | jq -r '.users[0].password // ""')
            sn=$(printf '%s' "$inbound" | jq -r '.tls.server_name // ""')
            obfs=$(printf '%s' "$envelope" | jq -r '.obfs_password // ""')
            hop=$(printf '%s' "$envelope" | jq -r '.port_range // ""')
            out=$(jq -n --arg n "$name" --arg s "$server" --arg p "$port" --arg pw "$password" --arg sn "$sn" \
                --arg op "$obfs" --arg hop "$hop" \
                '{name:$n,type:"hysteria2",server:$s,port:($p|tonumber),password:$pw,sni:$sn,alpn:["h3"]} | if $op != "" then .obfs="salamander" | .["obfs-password"]=$op else . end | if $hop != "" then .ports=$hop else . end') || return 1
            _relay_tls_stamp_proxy "$out" "$insecure"
            ;;
        tuic)
            uuid=$(printf '%s' "$inbound" | jq -r '.users[0].uuid // ""')
            password=$(printf '%s' "$inbound" | jq -r '.users[0].password // ""')
            sn=$(printf '%s' "$inbound" | jq -r '.tls.server_name // ""')
            out=$(jq -n --arg n "$name" --arg s "$server" --arg p "$port" --arg u "$uuid" --arg pw "$password" --arg sn "$sn" \
                '{name:$n,type:"tuic",server:$s,port:($p|tonumber),uuid:$u,password:$pw,sni:$sn,alpn:["h3"],"udp-relay-mode":"native","congestion-controller":"bbr"}') || return 1
            _relay_tls_stamp_proxy "$out" "$insecure"
            ;;
        anytls)
            password=$(printf '%s' "$inbound" | jq -r '.users[0].password // ""')
            sn=$(printf '%s' "$inbound" | jq -r '.tls.server_name // ""')
            out=$(jq -n --arg n "$name" --arg s "$server" --arg p "$port" --arg pw "$password" --arg sn "$sn" \
                '{name:$n,type:"anytls",server:$s,port:($p|tonumber),password:$pw,"client-fingerprint":"chrome",udp:true,sni:$sn,alpn:["h2","http/1.1"]}') || return 1
            _relay_tls_stamp_proxy "$out" "$insecure"
            ;;
        shadowsocks)
            password=$(printf '%s' "$inbound" | jq -r '.password // ""')
            method=$(printf '%s' "$inbound" | jq -r '.method // ""')
            jq -n --arg n "$name" --arg s "$server" --arg p "$port" --arg m "$method" --arg pw "$password" \
                '{name:$n,type:"ss",server:$s,port:($p|tonumber),cipher:$m,password:$pw,udp:true}'
            ;;
        *) return 1 ;;
    esac
}
# --- 协议渲染器结束 ---

# --- UDP 兼容矩阵 ---
# 入口决定链路封装走 TCP 还是 QUIC，落地决定 UDP 能不能透传出去；
# 只有两侧都支持时，QUIC/DNS/游戏这类 UDP 流量才过得去，否则只有 TCP 可用。
_relay_udp_entry_capable() { # 入口协议
    case "${1:-}" in
        hysteria2|tuic) return 0 ;;
        *) return 1 ;;
    esac
}

_relay_udp_landing_capable() { # 落地协议（http 覆盖 http/https 代理）
    case "${1:-}" in
        vless|shadowsocks|trojan|hysteria2|tuic) return 0 ;;
        *) return 1 ;;
    esac
}

_relay_udp_matrix() { # 入口协议 落地协议 -> 一行一条「级别<TAB>文本」
    local entry="${1:-}" landing="${2:-}"
    if _relay_udp_entry_capable "$entry" && ! _relay_udp_landing_capable "$landing"; then
        printf 'warn\t入口 %s 走 UDP，但落地 %s 不支持 UDP：QUIC/DNS/游戏等 UDP 流量会在中转处失败，仅 TCP 可用。\n' \
            "$entry" "$landing"
        printf 'info\t如需 UDP 直通，可换支持 UDP 的落地，或把入口改为 VLESS+Reality / AnyTLS / Shadowsocks。\n'
    fi
    if [ "$entry" = "hysteria2" ] && [ "$landing" = "hysteria2" ]; then
        printf 'warn\t入口与落地都是 Hysteria2：QUIC 套 QUIC，双层拥塞控制与 MTU 开销会压低吞吐并放大抖动。\n'
    fi
    if _relay_udp_entry_capable "$entry" && _relay_udp_landing_capable "$landing"; then
        printf 'info\t入口与落地均支持 UDP，UDP 流量可直通。\n'
    fi
    return 0
}

_relay_udp_matrix_print() { # 入口协议 落地协议
    local level text
    while IFS=$'\t' read -r level text; do
        [ -n "$text" ] || continue
        if [ "$level" = "warn" ]; then
            _warn "$text"
        else
            _info "$text"
        fi
    done < <(_relay_udp_matrix "${1:-}" "${2:-}")
}
# --- UDP 兼容矩阵结束 ---

# --- 克隆已有入站 ---
# 克隆入口把主面板节点的配置整份复制到新端口：协议、凭据、TLS/Reality 与传输都沿用，
# 只换 tag、监听端口与名称。原节点不产生任何改动，因此被克隆节点即使已被路由占用或绑了
# WARP 也照样能用；克隆件写在 relay.json 里，删除与清空只收拾它自己的 inbound 与证书。

_relay_inbound_used_by_route() { # tag
    local tag="${1:-}" file
    [ -n "$tag" ] || return 1
    for file in "$MAIN_CONFIG_FILE" "$RELAY_CONFIG_FILE"; do
        [ -s "$file" ] || continue
        jq -e --arg t "$tag" '
            any((.route.rules // [])[];
                ((.inbound // null) as $i
                 | if $i == null then false
                   elif ($i | type) == "array" then ($i | index($t)) != null
                   else $i == $t end))
        ' "$file" >/dev/null 2>&1 && return 0
    done
    return 1
}

_relay_inbound_loopback() { # inbound JSON
    local listen=""
    listen=$(printf '%s' "${1:-}" | jq -r '(.listen // "") | tostring' 2>/dev/null)
    [ "$listen" = "127.0.0.1" ] || [ "$listen" = "::1" ] || [ "$listen" = "localhost" ]
}

# 输出一行一个候选：tag<TAB>type<TAB>port<TAB>name<TAB>link<TAB>variant
# 只列「客户端能直连、且能整份复制」的主配置节点：克隆件是独立 inbound，原节点被路由
# 占用或绑了 WARP 都不影响复制，因此这里不再排除这两种情况。
_relay_reusable_inbounds() {
    local main_meta="${MAIN_METADATA_FILE:-${SINGBOX_DIR}/metadata.json}"
    local links="${RELAY_AUX_DIR}/relay_links.json"
    [ -s "$MAIN_CONFIG_FILE" ] || return 0
    jq -c '.inbounds[]? | select(((.tag // "") != "") and ((.tag // "") != "direct"))' \
        "$MAIN_CONFIG_FILE" 2>/dev/null | while IFS= read -r inbound; do
        [ -n "$inbound" ] || continue
        local tag type port name link variant
        IFS=$'\t' read -r tag type port <<< \
            "$(printf '%s' "$inbound" | jq -r '[.tag, (.type // ""), ((.listen_port // 0) | tostring)] | @tsv' 2>/dev/null)"
        [ -n "$tag" ] || continue
        _valid_port "$port" || continue
        case "$tag" in
            pf-in-*|relay-out-*|direct) continue ;;
            # Argo 节点靠隧道进来，克隆件没有对应隧道，客户端连不上。
            argo-*) continue ;;
        esac
        # 本模块自建的入口与已建链路的 tag 不再作为模板，避免复制出链路套链路。
        if [ -s "$RELAY_CONFIG_FILE" ] &&
            jq -e --arg t "$tag" '[.inbounds[]? | select(.tag == $t)] | length > 0' "$RELAY_CONFIG_FILE" >/dev/null 2>&1; then
            continue
        fi
        if [ -s "$links" ] && jq -e --arg t "$tag" 'has($t)' "$links" >/dev/null 2>&1; then
            continue
        fi
        # 监听回环的节点由反代或隧道送进来，复制到公网端口后没有那一层，客户端连不上。
        _relay_inbound_loopback "$inbound" && continue
        # 字段逐个取值：@tsv 的连续制表符会被 read 当成空白合并，空字段会串位。
        link=$(jq -r --arg t "$tag" '.[$t].share_link // ""' "$main_meta" 2>/dev/null)
        name=$(jq -r --arg t "$tag" '.[$t].name // ""' "$main_meta" 2>/dev/null)
        variant=$(jq -r --arg t "$tag" '.[$t].variant // ""' "$main_meta" 2>/dev/null)
        [ -n "$link" ] || continue
        # vmess 链接是整段 base64，端口不在可定位的明文位置上，克隆后拿不到可用链接。
        case "$link" in vmess://*) continue ;; esac
        [ -n "$name" ] || name="$tag"
        [ -n "$variant" ] || variant="$type"
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$tag" "$type" "$port" "$name" "$link" "$variant"
    done
}

# 菜单一律走 stderr，stdout 只留选中那一行，调用方才能直接按 TSV 解析。
_relay_pick_reusable_inbound() { # -> 一行候选 TSV；取消返回 1
    local rows i tag type port name link variant choice
    rows=$(_relay_reusable_inbounds)
    if [ -z "$rows" ]; then
        _warn "没有可克隆的已有节点：需要非回环监听、带可改写分享链接、且不是本模块自建入口的主配置节点。"
        return 1
    fi
    i=0
    {
        echo -e "\n  ${CYAN}【选择要克隆的节点】${NC}"
        while IFS=$'\t' read -r tag type port name link variant; do
            [ -n "$tag" ] || continue
            i=$((i + 1))
            echo -e "    ${GREEN}[$i]${NC} ${name} (${variant}:${port})"
        done <<< "$rows"
        echo -e "    ${YELLOW}[0]${NC} 返回"
    } >&2
    while true; do
        read -r -p "  请选择入口节点编号 [0-$i]: " choice || return 1
        choice=$(printf '%s' "$choice" | tr -d '[:space:]')
        [ -n "$choice" ] || continue
        [ "$choice" = "0" ] && return 1
        if [[ "$choice" =~ ^[0-9]+$ ]] && [ "$choice" -ge 1 ] && [ "$choice" -le "$i" ]; then
            printf '%s\n' "$rows" | sed -n "${choice}p"
            return 0
        fi
        _error "编号超出范围。"
    done
}

# 历史链路由中转模块自建入口，缺少该字段时必须按「自有」处理，否则会漏删入口。
_relay_link_inbound_owned() { # 入口 tag -> 0 表示入口由中转模块自建
    local tag="${1:-}" links="${RELAY_AUX_DIR}/relay_links.json" owned=""
    [ -n "$tag" ] || return 1
    [ -s "$links" ] || return 0
    # jq 的 // 会把 false 当成缺失，这里必须显式比较，否则复用链路会被误判成自建。
    owned=$(jq -r --arg t "$tag" 'if has($t) and (.[$t].inbound_owned == false) then "false" else "true" end' "$links" 2>/dev/null)
    [ "$owned" != "false" ]
}
# --- 克隆已有入站结束 ---

# 新建中转入口的交互与材料生成：协议、连接地址、端口、SNI、混淆/跳跃、证书。
# 结果打包成一份信封交回 _finalize_relay_setup，写入与回滚仍只有一份实现。
# 参数: $1=落地协议标签（用于默认节点名）
_relay_prompt_new_entry() {
    local dest_label="${1:-relay}"
    local relay_choice="" relay_type="" listen_network="tcp"
    local listen_port="" entrance_sni="" node_name="" default_name
    local inbound_tag="" outbound_tag="" inbound_json="" link="" proxy_json="" envelope=""
    local obfs_password="" port_range="" hop_start="" hop_end="" hop_conflict=""
    local detected_relay_ip="" relay_server_ip="" input_relay_ip="" link_ip=""

    # --- 选择中转入口协议 ---
    while true; do
        echo -e "\n  ${CYAN}【请选择本机的 [中转入口] 协议】${NC}"
        echo -e "    ${GREEN}[1]${NC} VLESS + TCP + Reality + Vision"
        echo -e "    ${GREEN}[2]${NC} Hysteria2"
        echo -e "    ${GREEN}[3]${NC} TUICv5"
        echo -e "    ${GREEN}[4]${NC} AnyTLS"
        echo -e "    ${GREEN}[5]${NC} Shadowsocks aes-256-gcm"
        echo -e "    ${YELLOW}[0]${NC} 取消返回"
        read -r -p "  请输入选项 [0-5]: " relay_choice || return 1
        relay_choice=$(printf '%s' "$relay_choice" | tr -d '[:space:]')
        case "$relay_choice" in
            1) relay_type="vless-reality"; listen_network="tcp"; break ;;
            2) relay_type="hysteria2"; listen_network="udp"; break ;;
            3) relay_type="tuic"; listen_network="udp"; break ;;
            4) relay_type="anytls"; listen_network="tcp"; break ;;
            5) relay_type="shadowsocks"; listen_network="tcp"; break ;;
            0) return 1 ;;
            *) _error "无效选项" ;;
        esac
    done

    # 入口定 UDP/QUIC 之后才能判组合：两类协议两侧都要支持，UDP 才真的能过。
    _relay_udp_matrix_print "$relay_type" "$dest_label"

    # 分享链接和 Clash 使用客户端连接中转入口的地址，不能假定出口 IP 就是入口 IP。
    detected_relay_ip=$(_get_public_ip)
    relay_server_ip=$(_relay_choose_connect_addr "$detected_relay_ip") || return 1
    if ! _valid_server_address "$relay_server_ip"; then
        _error "连接地址无效，请输入 IPv4、IPv6 或域名。"
        return 1
    fi

    # --- 配置入口详细信息 ---
    while true; do
        read -r -p "  请输入本机监听端口 (回车随机): " listen_port || return 1
        [[ -z "$listen_port" ]] && listen_port=$(( $(od -An -tu2 -N2 /dev/urandom | tr -d ' ') % 40001 + 10000 ))

        if ! _valid_port "$listen_port"; then
            _error "端口必须是 1-65535 之间的整数"
            continue
        fi
        if _network_port_conflict "$listen_port" "$listen_network"; then
            _error "${listen_network^^} 端口 $listen_port 已被系统或已有配置占用，请重新输入！"
        elif [ "$listen_network" = "udp" ]; then
            hop_conflict=$(_pf_find_hy2_hop_conflict "$listen_port")
            if [ -n "$hop_conflict" ]; then
                local c_tag c_name c_range c_mode
                IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                _error "UDP 入口端口 ${listen_port} 落在已有 HY2 端口跳跃范围 ${c_range} 内。"
                _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。请换端口。"
                continue
            fi
            _info "端口 $listen_port 可用。"
            break
        else
            _info "端口 $listen_port 可用。"
            break
        fi
    done

    if [ "$relay_type" != "shadowsocks" ]; then
        read -r -p "  请输入中转机入口 SNI (回车默认 www.amd.com): " entrance_sni || return 1
        [[ -z "$entrance_sni" ]] && entrance_sni="www.amd.com"
    fi

    # 节点名重复时重试，而不是直接结束整个链路创建。
    default_name="${dest_label}-Relay-${listen_port}"
    while true; do
        read -r -p "  请输入节点名称 (回车: ${default_name}): " node_name || return 1
        node_name="${node_name:-$default_name}"
        if [ -s "$RELAY_CLASH_YAML" ] && [ -x "$YQ_BINARY" ]; then
            export PROXY_NAME="$node_name"
            if "$YQ_BINARY" eval -e '.proxies[] | select(.name == strenv(PROXY_NAME))' "$RELAY_CLASH_YAML" >/dev/null 2>&1; then
                _error "节点名称已存在，请使用唯一名称: $node_name"
                continue
            fi
        fi
        break
    done

    # --- 生成配置 ---
    inbound_tag="${relay_type}-in-${listen_port}"
    outbound_tag="relay-out-${listen_port}"

    # 反向冲突检测：该入站已被 WARP 节点分流占用时不再创建中转入口，
    # 否则两条规则会并存且只有先匹配的一条生效，菜单看不出静默失效。
    if _warp_inbound_bound_to_warp "$inbound_tag"; then
        _error "入站 ${inbound_tag} 已绑定 WARP 出口，不能再作为中转入口"
        _warn "请先在主菜单【进阶功能】-> [22] WARP 出口 -> [3] 解除该节点绑定"
        return 1
    fi

    # 证书处理 (仅中转入口使用)：先找本机有没有覆盖该 SNI 的公网可信证书，复用后客户端
    # 可以真校验身份；找不到才自签——自签只能让客户端跳过校验。
    local cert_path="${RELAY_AUX_DIR}/${inbound_tag}.pem"
    local key_path="${RELAY_AUX_DIR}/${inbound_tag}.key"
    local entry_cert="$cert_path" entry_key="$key_path" tls_policy="insecure" shared_cert=""
    if [[ "$relay_type" == "hysteria2" || "$relay_type" == "tuic" || "$relay_type" == "anytls" ]]; then
        shared_cert=$(_relay_entry_trusted_cert "$entrance_sni") || shared_cert=""
        if [ -n "$shared_cert" ]; then
            IFS=$'\t' read -r entry_cert entry_key <<< "$shared_cert"
            tls_policy="strict"
            _info "已复用本机公网可信证书 ${entry_cert}（匹配 ${entrance_sni}），客户端将校验证书身份。"
        else
            # 同名 tag 的旧证书必须先清掉：本次生成失败时，下面的 -s 检查会静默沿用旧证书，
            # 客户端 SNI 与旧证书 CN 不符却看不出原因。
            rm -f -- "$cert_path" "$key_path"
            local san_type="DNS"
            if _valid_ipv4_literal "$entrance_sni" || _valid_ipv6_literal "$entrance_sni"; then
                san_type="IP"
            fi
            if openssl ecparam -genkey -name prime256v1 -out "$key_path" >/dev/null 2>&1; then
                # -addext 需要 openssl 1.1.1+；老版本退化成不带 SAN 的证书，与旧行为一致。
                if ! openssl req -new -x509 -days 3650 -key "$key_path" -out "$cert_path" \
                    -subj "/CN=${entrance_sni}" -addext "subjectAltName=${san_type}:${entrance_sni}" >/dev/null 2>&1; then
                    openssl req -new -x509 -days 3650 -key "$key_path" -out "$cert_path" \
                        -subj "/CN=${entrance_sni}" >/dev/null 2>&1
                fi
            fi
            if [ ! -s "$cert_path" ] || [ ! -s "$key_path" ]; then
                rm -f -- "$cert_path" "$key_path"
                _error "生成中转入口证书失败"
                return 1
            fi
            chmod 600 "$cert_path" "$key_path" 2>/dev/null || true
            _relay_tls_policy_notice "$tls_policy" "中转入口 "
        fi
    fi

    # 客户端连接地址已在生成配置前确认；IPv6 分享链接需要加方括号。
    link_ip="$relay_server_ip"; [[ "$relay_server_ip" == *":"* ]] && link_ip="[$relay_server_ip]"

    # Hysteria2 的混淆与跳跃端口必须先问清再渲染：渲染器只做拼装，不读终端也不做冲突检测。
    if [ "$relay_type" = "hysteria2" ]; then
        local obfs_choice="" hop_choice=""
        if ! read -r -p "是否为本 Hysteria2 中转入口开启 QUIC 流量混淆 (salamander)? (y/N): " obfs_choice; then
            _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "" "$cert_path" "$key_path"
            return 1
        fi
        if [[ "$obfs_choice" == "y" || "$obfs_choice" == "Y" ]]; then
            obfs_password=$("$SINGBOX_BIN" generate rand --hex 16)
            if [[ ! "$obfs_password" =~ ^[0-9a-fA-F]{32}$ ]]; then
                _error "生成 Hysteria2 QUIC 混淆密码失败"
                _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "" "$cert_path" "$key_path"
                return 1
            fi
        fi

        read -r -p "是否为本 Hysteria2 中转入口开启跳跃端口? (y/N): " hop_choice || hop_choice=""
        if [[ "$hop_choice" == "y" || "$hop_choice" == "Y" ]]; then
            read -r -p "请输入接收跳转端口范围 (例如 40000-45000): " port_range || port_range=""
            if [[ "$port_range" =~ ^([0-9]+)-([0-9]+)$ ]]; then
                hop_start="${BASH_REMATCH[1]}"
                hop_end="${BASH_REMATCH[2]}"
                if [ "$hop_start" -lt 1 ] || [ "$hop_end" -gt 65535 ] || [ "$hop_start" -gt "$hop_end" ]; then
                    _warn "跳跃端口范围无效，已取消该功能。"
                    port_range=""
                else
                    local pf_conflict
                    pf_conflict=$(_find_pf_udp_conflict_in_range "$hop_start" "$hop_end")
                    if [ -n "$pf_conflict" ]; then
                        local c_port c_name c_net c_target
                        IFS=$'\t' read -r c_port c_name c_net c_target <<< "$pf_conflict"
                        _warn "跳跃端口范围 ${port_range} 覆盖已有 ${c_net} 端口转发入口 ${c_port}（${c_name} -> ${c_target}），已取消该功能。"
                        port_range=""
                    fi
                    if [ -n "$port_range" ]; then
                        local hop_conflict
                        hop_conflict=$(_find_udp_hop_conflict_in_range "$hop_start" "$hop_end" "$inbound_tag")
                        if [ -n "$hop_conflict" ]; then
                            local c_tag c_name c_range c_mode
                            IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                            _warn "跳跃端口范围 ${port_range} 与已有跳跃范围 ${c_range} 重叠（${c_name}, ${c_tag}, ${c_mode}），已取消该功能。"
                            port_range=""
                        fi
                    fi
                fi
            else
                _warn "跳跃端口格式错误，已取消该功能。"
                port_range=""
            fi
        fi
    fi

    # 入站、分享链接、Clash 节点由渲染器一次算出：三者共用同一份凭据，不会各生成一次而对不上。
    envelope=$(_relay_render_entry_inbound "$relay_type" "$inbound_tag" "$listen_port" "$entrance_sni" \
        "$entry_cert" "$entry_key" "$link_ip" "$node_name" "$obfs_password" "$port_range" "$tls_policy") || envelope=""
    if [ -z "$envelope" ]; then
        _error "无法生成中转入口配置"
        _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"
        return 1
    fi
    inbound_json=$(printf '%s' "$envelope" | jq -c '.inbound')
    link=$(printf '%s' "$envelope" | jq -r '.link')
    proxy_json=$(_relay_render_entry_proxy "$relay_type" "$envelope" "$relay_server_ip" "$node_name") || proxy_json=""
    if [ -z "$proxy_json" ]; then
        _error "无法生成中转客户端配置"
        _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"
        return 1
    fi

    jq -n --arg it "$inbound_tag" --arg rt "$relay_type" --argjson lp "$listen_port" \
        --arg nn "$node_name" --arg lk "$link" --arg cp "$cert_path" --arg kp "$key_path" \
        --arg hr "${port_range:-}" --arg hs "${hop_start:-}" --arg he "${hop_end:-}" \
        --argjson inb "$inbound_json" --argjson px "$proxy_json" \
        '{inbound_tag:$it, relay_type:$rt, listen_port:$lp, node_name:$nn, link:$lk,
          cert_path:$cp, key_path:$kp, port_range:$hr, hop_start:$hs, hop_end:$he,
          inbound:$inb, proxy:$px}'
}

# 分享链接里只有端口与名称随克隆变化；host 可能是域名、IPv4 或 [IPv6]。
# vmess 是整段 base64，端口不在可定位的明文位置上，直接拒绝。
_relay_rewrite_share_link() { # 链接 新端口 新名称
    local link="${1:-}" port="${2:-}" name="${3:-}" encoded=""
    [ -n "$link" ] && _valid_port "$port" || return 1
    case "$link" in vmess://*) return 1 ;; esac
    if [[ "$link" =~ ^([^:]+://[^@]*@(\[[0-9A-Fa-f:]+\]|[^:/?#]+)):[0-9]+(.*)$ ]]; then
        link="${BASH_REMATCH[1]}:${port}${BASH_REMATCH[3]}"
    else
        return 1
    fi
    encoded=$(_url_encode "$name")
    # 名称放在链接末尾的 fragment 里，客户端用它做显示名。
    if [[ "$link" == *"#"* ]]; then
        link="${link%%#*}#${encoded}"
    else
        link="${link}#${encoded}"
    fi
    printf '%s\n' "$link"
}

# 从主 Clash 配置复制该节点的 proxy 条目：名称与端口换成克隆件的，其余字段原样沿用。
_relay_clone_clash_proxy() { # 原节点名 新端口 新名称
    local src_name="${1:-}" port="${2:-}" new_name="${3:-}"
    [ -n "$src_name" ] && _valid_port "$port" || return 1
    [ -f "$RELAY_CLASH_YAML" ] && [ -x "$YQ_BINARY" ] || return 1
    export SRC_PROXY_NAME="$src_name"
    "$YQ_BINARY" eval -o=json '.proxies[]? | select(.name == strenv(SRC_PROXY_NAME))' "$RELAY_CLASH_YAML" 2>/dev/null |
        jq -c --arg n "$new_name" --argjson p "$port" \
            'if type == "object" then .name = $n | .port = $p else empty end' 2>/dev/null |
        head -n 1
}

# 克隆已有节点作为中转入口：协议、凭据、TLS/Reality 与传输整体沿用，只换 tag、监听端口与名称。
# 与被克隆节点完全解耦：原 inbound、路由与 WARP 绑定都不动，删除本链路也不会波及它。
_relay_clone_entry() { # $1=落地协议标签
    local dest_label="${1:-relay}"
    local picked tag type port name link variant
    local listen_network="tcp" new_port="" node_name="" default_name=""
    local inbound_tag="" new_inbound="" new_link="" proxy_json="" src_inbound=""

    picked=$(_relay_pick_reusable_inbound) || return 1
    IFS=$'\t' read -r tag type port name link variant <<< "$picked"
    [ -n "$tag" ] && _valid_port "$port" || return 1

    # 派生对象要在原 inbound 基础上改 tag 与端口，所以必须拿到它本身而不是元数据摘要。
    src_inbound=$(jq -c --arg t "$tag" '.inbounds[]? | select(.tag == $t)' "$MAIN_CONFIG_FILE" 2>/dev/null | head -n 1)
    if [ -z "$src_inbound" ]; then
        _error "主配置中已找不到节点 ${tag}"
        return 1
    fi

    _relay_udp_matrix_print "$type" "$dest_label"

    case "$type" in hysteria2|tuic) listen_network="udp" ;; esac
    while true; do
        read -r -p "  请输入新入口监听端口 (回车随机): " new_port || return 1
        [[ -z "$new_port" ]] && new_port=$(( $(od -An -tu2 -N2 /dev/urandom | tr -d ' ') % 40001 + 10000 ))
        if ! _valid_port "$new_port"; then
            _error "端口必须是 1-65535 之间的整数"
            continue
        fi
        if [ "$new_port" = "$port" ]; then
            _error "端口 ${new_port} 正是原节点 ${name} 的监听端口，请换一个"
            continue
        fi
        if _network_port_conflict "$new_port" "$listen_network"; then
            _error "${listen_network^^} 端口 ${new_port} 已被系统或已有配置占用，请重新输入！"
            continue
        fi
        if [ "$listen_network" = "udp" ]; then
            local hop_conflict
            hop_conflict=$(_pf_find_hy2_hop_conflict "$new_port")
            if [ -n "$hop_conflict" ]; then
                local c_tag c_name c_range c_mode
                IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                _error "UDP 端口 ${new_port} 落在已有 HY2 跳跃范围 ${c_range} 内（${c_name}），请换端口"
                continue
            fi
        fi
        break
    done

    default_name="${name}-Relay"
    while true; do
        read -r -p "  请输入链路节点名称 (回车: ${default_name}): " node_name || return 1
        node_name="${node_name:-$default_name}"
        if [ -s "$RELAY_CLASH_YAML" ] && [ -x "$YQ_BINARY" ]; then
            export PROXY_NAME="$node_name"
            if "$YQ_BINARY" eval -e '.proxies[] | select(.name == strenv(PROXY_NAME))' "$RELAY_CLASH_YAML" >/dev/null 2>&1; then
                _error "节点名称已存在，请使用唯一名称: $node_name"
                continue
            fi
        fi
        break
    done

    # tag 加 clone 前缀：清空/删除时靠它与本模块自建入口一起识别，同时不与主配置节点混淆。
    inbound_tag="clone-${type}-in-${new_port}"
    new_inbound=$(printf '%s' "$src_inbound" | jq -c --arg t "$inbound_tag" --argjson p "$new_port" \
        '.tag = $t | .listen_port = $p') || return 1
    new_link=$(_relay_rewrite_share_link "$link" "$new_port" "$node_name") || new_link=""
    if [ -z "$new_link" ]; then
        _error "无法按新端口重写分享链接，已取消"
        _warn "vmess 等整段编码的链接无法改写，请改用新建中转入口。"
        return 1
    fi

    proxy_json=$(_relay_clone_clash_proxy "$name" "$new_port" "$node_name") || proxy_json=""
    if [ -z "$proxy_json" ]; then
        _warn "主 Clash 配置里没有该节点的条目，本次只输出分享链接，不写入中转 Clash 节点。"
    fi

    jq -n --arg it "$inbound_tag" --arg rt "$type" --argjson lp "$new_port" \
        --arg nn "$node_name" --arg lk "$new_link" --arg cs "$tag" \
        --argjson inb "$new_inbound" --argjson px "${proxy_json:-null}" \
        '{inbound_tag:$it, relay_type:$rt, listen_port:$lp, node_name:$nn, link:$lk,
          cert_path:"", key_path:"", port_range:"", hop_start:"", hop_end:"", clone_source:$cs,
          inbound:$inb, proxy:$px}'
}

# --- 通用：完成中转配置 (Inbound + Outbound写入) ---
# 参数: $1=落地 outbound JSON, $2=落地元信息 JSON（token_id/token_scope/landing_inbound，可省略）
_finalize_relay_setup() {
    local outbound_json="${1:-}"
    local landing_meta="${2:-}"
    [ -n "$landing_meta" ] || landing_meta='{}'
    # dest 三元组在两个调用点都只能从 outbound 自身拿到，没必要让调用方再解析一遍、再校验一遍。
    local dest_type="" dest_addr="" dest_port=""
    IFS=$'\t' read -r dest_type dest_addr dest_port <<< \
        "$(printf '%s' "$outbound_json" | jq -r '[.type // "", (.server // .addr // ""), ((.server_port // .port // "") | tostring)] | @tsv' 2>/dev/null)"
    local token_id="" token_scope="" landing_inbound=""
    IFS=$'\t' read -r token_id token_scope landing_inbound <<< \
        "$(printf '%s' "$landing_meta" | jq -r '[.token_id // "", .token_scope // "", .landing_inbound // ""] | @tsv' 2>/dev/null)"
    _relay_write_boundary || return 1
    
    if ! _valid_port "$dest_port" || ! _valid_server_address "$dest_addr"; then
        _error "落地节点服务器地址或端口无效"
        return 1
    fi
    if ! printf '%s' "$outbound_json" | jq -e '
        type == "object"
        and (.type | type == "string" and length > 0)
        and (.server | type == "string" and length > 0)
        and (.server_port | type == "number" and floor == . and . >= 1 and . <= 65535)
    ' >/dev/null 2>&1; then
        _error "落地 outbound JSON 不完整或端口越界"
        return 1
    fi

    # sing-box 的 HTTPS 代理仍使用 http outbound，以 tls.enabled 区分明文和 TLS。
    local dest_label="$dest_type"
    if [ "$dest_type" == "http" ] && printf '%s' "$outbound_json" | jq -e '.tls.enabled == true' >/dev/null 2>&1; then
        dest_label="https"
    fi
    _success "已解析落地节点: ${dest_label} -> ${dest_addr}:${dest_port}"
    if [ "$dest_type" == "http" ]; then
        if [ "$dest_label" == "https" ] && { _valid_ipv4_literal "$dest_addr" || _valid_ipv6_literal "$dest_addr"; }; then
            _info "若 HTTPS 代理使用域名证书，连接 IP 时需填写证书域名：链接导入可加 ?sni=证书域名，手动输入可填写 TLS 证书域名。"
        fi
        _warn "【提示】HTTP/HTTPS 代理落地节点通常仅支持 TCP (HTTP CONNECT)，不支持 UDP 转发。"
        _info "建议中转入口优先选择 VLESS+TCP+Reality、AnyTLS 或 Shadowsocks。"
    fi
    
    # --- 选择入口来源 ---
    # 克隆：把原节点的配置复制到新端口，原节点完全不动；新建：从零渲染一份入口。
    local entry_mode="clone" entry_choice="" entry_type="" entry_variant=""
    local inbound_tag="" outbound_tag="" inbound_json="" link="" proxy_json=""
    local relay_type="" listen_network="tcp" listen_port=""
    local node_name="" cert_path="" key_path="" port_range="" hop_start="" hop_end=""
    local inbound_owned="true" entry_source="relay" entry_reused="false" entry_json="" clone_source=""
    while true; do
        echo -e "\n  ${CYAN}【中转入口来源】${NC}"
        echo -e "    ${GREEN}[1]${NC} 克隆主面板已有节点作为入口 ${YELLOW}(默认，原节点不受影响)${NC}"
        echo -e "    ${GREEN}[2]${NC} 新建中转入口节点"
        echo -e "    ${YELLOW}[0]${NC} 取消返回"
        read -r -p "  请选择 [0-2] (回车默认: 1): " entry_choice || return 1
        entry_choice=$(printf '%s' "$entry_choice" | tr -d '[:space:]')
        case "$entry_choice" in
            ""|1) entry_mode="clone" ;;
            2) entry_mode="new" ;;
            0) return 1 ;;
            *) _error "无效选项"; continue ;;
        esac

        # 两条路径都产出同一份信封：入口 inbound、分享链接与 Clash 节点，写入与回滚仍只有一份实现。
        if [ "$entry_mode" = "clone" ]; then
            entry_json=$(_relay_clone_entry "$dest_label")
            if [ -n "$entry_json" ]; then
                entry_source="clone"
                break
            fi
            # 没有可克隆的节点或用户取消：回到来源菜单，让用户自己改选新建。
            _warn "本次未克隆，请重新选择入口来源。"
        else
            entry_json=$(_relay_prompt_new_entry "$dest_label") || return 1
            entry_source="relay"
            break
        fi
    done
    inbound_tag=$(printf '%s' "$entry_json" | jq -r '.inbound_tag')
    relay_type=$(printf '%s' "$entry_json" | jq -r '.relay_type')
    listen_port=$(printf '%s' "$entry_json" | jq -r '.listen_port')
    node_name=$(printf '%s' "$entry_json" | jq -r '.node_name')
    link=$(printf '%s' "$entry_json" | jq -r '.link')
    cert_path=$(printf '%s' "$entry_json" | jq -r '.cert_path')
    key_path=$(printf '%s' "$entry_json" | jq -r '.key_path')
    port_range=$(printf '%s' "$entry_json" | jq -r '.port_range')
    hop_start=$(printf '%s' "$entry_json" | jq -r '.hop_start')
    hop_end=$(printf '%s' "$entry_json" | jq -r '.hop_end')
    inbound_json=$(printf '%s' "$entry_json" | jq -c '.inbound')
    proxy_json=$(printf '%s' "$entry_json" | jq -c '.proxy')
    [[ "$relay_type" == "hysteria2" || "$relay_type" == "tuic" ]] && listen_network="udp"
    clone_source=$(printf '%s' "$entry_json" | jq -r '.clone_source // ""')
    # 克隆件的 inbound 写进 relay.json，与本模块自建的入口同属一份配置，删链路时一起收拾。
    inbound_owned="true"; entry_reused="false"

    outbound_tag="relay-out-${listen_port}"
    if jq -e --arg tag "$outbound_tag" '.outbounds[]? | select(.tag == $tag)' "$RELAY_CONFIG_FILE" >/dev/null 2>&1; then
        _error "落地出口 tag 已存在: $outbound_tag，请先检查 relay.json 中的残留记录"
        return 1
    fi
    # 更新 outbound_json 中的 tag
    outbound_json=$(echo "$outbound_json" | jq --arg t "$outbound_tag" '.tag = $t')
    local rule_json
    rule_json=$(jq -n --arg it "$inbound_tag" --arg ot "$outbound_tag" '{"inbound": $it, "outbound": $ot}')

    _info "正在事务写入中转配置..."
    local CONFIG_FILE="$RELAY_CONFIG_FILE"
    local LINKS_FILE="${RELAY_AUX_DIR}/relay_links.json"
    local txn_dir tmp metadata combined_filter with_nft=false
    [[ "${port_range:-}" =~ ^[0-9]+-[0-9]+$ ]] && with_nft=true
    _state_lock_acquire || { _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"; return 1; }
    txn_dir=$(_txn_begin) || { _state_lock_release; _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"; return 1; }
    if ! _relay_txn_snapshot "$txn_dir" "$with_nft" "$cert_path" "$key_path"; then
        _error "无法创建中转状态快照"
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"
        return 1
    fi

    # 入口都是新监听，提交前按当前系统状态再查一次，避免选择后被其他操作占用。
    if _network_port_conflict "$listen_port" "$listen_network"; then
        _error "提交前发现 ${listen_network^^} 端口 ${listen_port} 已被占用"
        _txn_rollback "$txn_dir"
        _state_lock_release
        return 1
    fi
    if jq -e --arg tag "$inbound_tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" >/dev/null 2>&1; then
        _error "中转入口 tag 已存在: $inbound_tag"
        _txn_rollback "$txn_dir"
        _state_lock_release
        return 1
    fi
    # 克隆件在主 Clash 里没有对应条目时不写中转 Clash 节点，名称唯一性也就不必校验。
    if [ "$proxy_json" != "null" ]; then
        export PROXY_NAME="$node_name"
        if "$YQ_BINARY" eval -e '.proxies[] | select(.name == strenv(PROXY_NAME))' "$RELAY_CLASH_YAML" >/dev/null 2>&1; then
            _error "提交前发现 Clash 节点名称已存在: $node_name"
            _txn_rollback "$txn_dir"
            _state_lock_release
            return 1
        fi
    fi

    combined_filter=".inbounds = (.inbounds // []) + [$inbound_json] | .outbounds = [$outbound_json] + (.outbounds // []) | .route = (.route // {\"rules\":[]}) | .route.rules = (.route.rules // []) + [$rule_json]"
    if ! _atomic_modify_json "$CONFIG_FILE" "$combined_filter"; then
        _txn_rollback "$txn_dir"
        _state_lock_release
        return 1
    fi

    metadata=$(jq -n --arg link "$link" --arg created "$(date '+%Y-%m-%d %H:%M:%S')" --arg relay_type "$relay_type" \
        --arg landing_type "$dest_label" --arg landing_addr "${dest_addr}:${dest_port}" --arg node_name "$node_name" \
        --argjson listen_port "$listen_port" --arg hop "${port_range:-}" --arg token_id "${token_id:-}" \
        --arg token_scope "${token_scope:-}" --arg landing_inbound "${landing_inbound:-}" \
        --argjson inbound_owned "$inbound_owned" --arg entry_source "$entry_source" \
        --argjson entry_reused "$entry_reused" --arg entry_tag "$inbound_tag" --arg source_tag "$clone_source" \
        '{link:$link,created_at:$created,relay_type:$relay_type,landing_type:$landing_type,landing_addr:$landing_addr,node_name:$node_name,listen_port:$listen_port,
          inbound_owned:$inbound_owned,entry_source:$entry_source,entry_reused:$entry_reused,entry_tag:$entry_tag}
         | if $hop != "" then .port_hopping=$hop else . end
         | if $token_id != "" then .token_id=$token_id else . end
         | if $token_scope != "" then .token_scope=$token_scope else . end
         | if $landing_inbound != "" then .landing_inbound=$landing_inbound else . end
         | if $source_tag != "" then .source_tag=$source_tag else . end') || true
    tmp=$(_make_same_dir_tmp "$LINKS_FILE") || true
    if [ -z "$metadata" ] || [ -z "$tmp" ] || ! jq --arg tag "$inbound_tag" --argjson meta "$metadata" '.[$tag] = $meta' "$LINKS_FILE" > "$tmp" \
        || ! chmod 600 "$tmp" || ! mv -f "$tmp" "$LINKS_FILE"; then
        [ -n "$tmp" ] && rm -f -- "$tmp"
        if _txn_rollback "$txn_dir"; then
            _error "中转配置提交失败，已恢复原配置"
        fi
        _state_lock_release
        return 1
    fi
    if [ "$proxy_json" != "null" ] && ! _add_node_to_relay_yaml "$proxy_json"; then
        if _txn_rollback "$txn_dir"; then
            _error "中转客户端配置写入失败，已恢复原配置"
        fi
        _state_lock_release
        return 1
    fi
    if ! _restart_checked; then
        if _txn_rollback "$txn_dir"; then
            _error "中转配置提交失败，已恢复原配置"
        fi
        _state_lock_release
        return 1
    fi
    _secure_state_file "$CONFIG_FILE"
    _secure_state_file "$LINKS_FILE"
    _secure_state_file "$RELAY_CLASH_YAML"
    _secure_state_file "$cert_path"
    _secure_state_file "$key_path"
    if [ "$with_nft" = true ] &&
        { ! _nft_apply_redirect_rule add "$hop_start" "$hop_end" "$listen_port" "singboxlite-relay-hop-${inbound_tag}" ||
          ! _save_nftables_rules; }; then
        if _txn_rollback "$txn_dir"; then
            _error "中转端口跳跃提交失败，已恢复原配置"
        fi
        _state_lock_release
        return 1
    fi
    # 自检只回滚文件不够：进程仍持有未通过的配置，必须再重启回原状态。
    if ! _relay_selfcheck "$outbound_tag"; then
        if _txn_rollback "$txn_dir"; then
            _error "中转链路自检未通过，已恢复原配置"
        fi
        _manage_service restart >/dev/null 2>&1 || _warn "回滚后重启失败，请手动重启 sing-box"
        _state_lock_release
        return 1
    fi
    # 落地侧凭据不会随链路删除失效，先把编号记进本机台账，供 [10] 事后回收。
    if [ -n "$token_id" ] && ! _relay_ref_upsert "$token_id" "$node_name" active; then
        if _txn_rollback "$txn_dir"; then
            _error "待回收凭据台账写入失败，已恢复原配置"
        fi
        _manage_service restart >/dev/null 2>&1 || _warn "回滚后重启失败，请手动重启 sing-box"
        _state_lock_release
        return 1
    fi
    local commit_rc=0
    _txn_finish "$txn_dir" || commit_rc=1
    _state_lock_release
    [ "$commit_rc" -eq 0 ] || return 1
    _log_operation "CREATE_RELAY" "Type: $relay_type, Port: $listen_port, Landing: ${dest_label}@${dest_addr}:${dest_port}"
    
    echo -e "${YELLOW}═══════════════════ 配置成功 ═══════════════════${NC}"
    _success "中转配置已生效！"
    echo -e "  节点名称: ${GREEN}$node_name${NC}"
    case "$entry_source" in
        clone) echo -e "  入口来源: ${CYAN}克隆主面板节点 ${clone_source}${NC}" ;;
        *) echo -e "  入口来源: ${CYAN}本模块新建${NC}" ;;
    esac
    echo -e "  中转协议: ${CYAN}$relay_type${NC}"
    echo -e "  落地协议: ${CYAN}$dest_label${NC}"
    echo -e "  落地地址: ${CYAN}${dest_addr}:${dest_port}${NC}"
    echo -e "  本地监听: ${CYAN}$listen_port${NC}"
    echo -e "分享链接:"
    echo -e "${CYAN}$link${NC}"
    if [ "$entry_source" = "clone" ]; then
        _info "克隆件与原节点互不影响：原节点 ${clone_source} 的端口、凭据与路由均未改动。"
    fi
    return 0
}

# 删除链路只是删掉中转侧记录，凭据仍留在落地机且继续有效。
# 提示文案集中一处，免得 [5] 与 [7] 各写一遍再慢慢走样。
_relay_pending_revoke_notice() { # 凭据编号（逗号分隔）
    local ids="${1:-}"
    [ -n "$ids" ] || return 0
    _warn "落地侧专属凭据仍在生效: ${ids}"
    _info "回收方式: 在落地机【进阶功能】-> [9] 按编号撤销；本机 [10] 可随时回看清单。"
}

# 中转机删掉链路只是删掉本地记录，落地侧凭据仍然有效。
# 编号留在本机台账里，才能事后成批带回落地机回收，而不是靠操作者当场抄一遍。
_relay_ref_upsert() { # 凭据编号 标签 状态(active|released)
    local id="${1:-}" label="${2:-}" state="${3:-active}" now
    [[ "$id" =~ ^[0-9a-f]{12}$ ]] || return 0
    [ -f "$RELAY_TOKEN_REF_FILE" ] || printf '{}\n' > "$RELAY_TOKEN_REF_FILE" || return 1
    now=$(date '+%Y-%m-%d %H:%M:%S') || return 1
    _atomic_modify_json "$RELAY_TOKEN_REF_FILE" '
        .[$id] = ((.[$id] // {}) + {state: $state})
        | if $label != "" then .[$id].label = $label else . end
        | .[$id].created_at = (.[$id].created_at // $now)
        | if $state == "released" then .[$id].released_at = $now else . end
    ' --arg id "$id" --arg label "$label" --arg state "$state" --arg now "$now"
}

_relay_refs_pending() { # 编号<TAB>标签<TAB>释放时间
    [ -s "$RELAY_TOKEN_REF_FILE" ] || return 0
    jq -r 'to_entries[] | select((.value.state // "") == "released")
        | [.key, (.value.label // ""), (.value.released_at // "")] | @tsv' \
        "$RELAY_TOKEN_REF_FILE" 2>/dev/null
}

_relay_refs_menu() {
    echo -e "\n  ${CYAN}【中转机：待回收凭据清单】${NC}"
    local rows="" id="" label="" when="" confirm="" choice=""
    rows=$(_relay_refs_pending)
    if [ -z "$rows" ]; then
        _success "没有待回收的落地侧凭据。"
        read -p "  按回车键返回..." || true
        return 0
    fi
    echo -e "  以下凭据在落地机仍然有效（本机已删除对应链路）："
    echo ""
    while IFS=$'\t' read -r id label when; do
        [ -n "$id" ] || continue
        printf '    %s  %s\n' "$id" "${label:--}"
        printf '        释放时间: %s\n' "${when:--}"
    done <<< "$rows"
    echo ""
    _info "回收方式：登录落地机 ->【进阶功能】-> [9]，把上面的编号粘贴进去批量撤销。"
    echo ""
    echo -e "    ${YELLOW}[C]${NC} 清空本清单（确认已在落地机回收）"
    echo -e "    ${YELLOW}[0]${NC} 返回"
    echo ""
    read -p "  请选择: " choice || return 0
    case "$choice" in
        C|c)
            read -r -p "  确认这些凭据都已在落地机撤销? (y/N): " confirm || return 0
            [[ "$confirm" == "y" || "$confirm" == "Y" ]] || return 0
            if _atomic_write_json "$RELAY_TOKEN_REF_FILE" '{}'; then
                _success "已清空待回收清单。"
            else
                _error "清空待回收清单失败。"
            fi
            read -p "  按回车键返回..." || true
            ;;
    esac
}

# --- 2. 中转机配置 (导入 Token) ---
_relay_config() {
    echo -e "\n  ${CYAN}【配置为 [中转机] (导入 Token)】${NC}"
    echo -e "  请输入来自 [落地机] 的 Token 字符串:"
    echo ""
    read -r token_input
    
    if [ -z "$token_input" ]; then _error "输入为空。"; read -r -p "  按回车键返回..."; return; fi
    
    local decoded_json="" token_passphrase="" token_reason=""

    case "$token_input" in
        ENC3:*)
            _info "检测到 ENC3 Token（头部含 PBKDF2 迭代数与明文摘要）。"
            read -r -s -p "  请输入单独收到的解密口令: " token_passphrase
            echo ""
            ;;
        ENC2:*)
            _info "检测到 ENC2 Token。"
            _warn "ENC2 不带明文摘要：口令错误与 Token 截断无法区分，建议在落地机重新生成为 ENC3。"
            read -r -s -p "  请输入单独收到的解密口令: " token_passphrase
            echo ""
            ;;
        ENC:*)
            _warn "检测到旧版 Token：它把密钥与密文放在一起，不具备有效保密性。"
            _warn "该格式将于 ${RELAY_TOKEN_LEGACY_REMOVAL_DATE} 停止支持，请重新生成 ENC3 Token。"
            ;;
        *)
            _warn "检测到未加密 Token（裸 Base64/明文），建议在落地机重新生成加密版本。"
            _warn "该格式将于 ${RELAY_TOKEN_LEGACY_REMOVAL_DATE} 停止支持。"
            ;;
    esac
    _relay_token_decode "$token_input" "$token_passphrase" decoded_json || true
    token_reason="${RELAY_TOKEN_REASON:-}"
    if [ -z "$decoded_json" ] || ! printf '%s' "$decoded_json" | jq . >/dev/null 2>&1; then
        case "$token_reason" in
            no-pass)
                _error "缺少解密口令：加密 Token 必须搭配落地机单独给出的口令。"
                ;;
            format)
                _error "Token 格式无法识别：请确认完整复制（加密 Token 形如 ENC3:<头部>:<密文>）。"
                ;;
            corrupt)
                _error "Token 密文结构损坏（多半是复制时被截断或缺字符），请重新完整复制。"
                ;;
            passphrase)
                _error "解密口令不正确：Token 结构完整，但用该口令解不出内容。"
                ;;
            legacy-expired)
                _error "旧版 Token（口令内嵌 / 未加密）已于 ${RELAY_TOKEN_LEGACY_REMOVAL_DATE} 停止支持。"
                _warn "请在落地机重新生成 ENC3 Token；确需临时导入可设置 SINGBOXLITE_TOKEN_LEGACY=1。"
                ;;
            *)
                _error "Token 无效或无法解码！"
                ;;
        esac
        read -r -p "  按回车键返回..."
        return
    fi
    case "$token_input" in
        ENC3:*) _success "Token 解密成功。" ;;
        ENC2:*) _success "Token 解密成功（ENC2，建议重新生成 ENC3）。" ;;
        ENC:*) ;;
        *) ;;
    esac
    
    # 新版 Token 是 {token_version,token_id,scope,landing,outbound} 信封；
    # 旧版 Token 就是 outbound 本体，两种都必须能导入。
    local token_meta token_id="" token_scope="" landing_inbound=""
    token_meta=$(_relay_token_meta "$decoded_json")
    IFS=$'\t' read -r landing_inbound token_scope token_id <<< "$token_meta"
    decoded_json=$(_relay_token_outbound "$decoded_json")
    if [ -z "$decoded_json" ]; then
        _error "Token 载荷为空。"
        read -r -p "  按回车键返回..."
        return
    fi
    if [ -n "$token_id" ]; then
        _info "凭据编号: ${CYAN}${token_id}${NC}（在落地机撤销该凭据时使用）"
    fi
    if [ -n "$landing_inbound" ]; then
        _info "落地节点: ${CYAN}${landing_inbound}${NC} 凭据作用域: ${token_scope:-none}"
    fi
    
    local dest_type=$(echo "$decoded_json" | jq -r '.type')
    local dest_addr=$(echo "$decoded_json" | jq -r '.server // .addr')
    local dest_port=$(echo "$decoded_json" | jq -r '.server_port // .port')
    
    # 构造 outbound
    local outbound_json=""
    
    # 智能检查 Token 类型
    if echo "$decoded_json" | jq -e '.server_port' >/dev/null 2>&1; then
        _info "检测到全协议增强型 Token..."
        outbound_json="$decoded_json"
    else
        _info "检测到旧版基础型 Token，正在转换..."
        if [ "$dest_type" == "vless" ]; then
            local uuid=$(echo "$decoded_json" | jq -r '.uuid')
            outbound_json=$(jq -n --arg ip "$dest_addr" --arg p "$dest_port" --arg u "$uuid" \
                '{"type":"vless","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"uuid":$u,"tls":{"enabled":false}}')
        elif [ "$dest_type" == "shadowsocks" ]; then
            local method=$(echo "$decoded_json" | jq -r '.method')
            local password=$(echo "$decoded_json" | jq -r '.password')
            outbound_json=$(jq -n --arg ip "$dest_addr" --arg p "$dest_port" --arg m "$method" --arg pw "$password" \
                '{"type":"shadowsocks","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"method":$m,"password":$pw}')
        fi
    fi
    
    if [ -z "$outbound_json" ]; then _error "Token 解析失败"; read -r -p "  按回车键返回..."; return; fi
    local landing_meta_json
    landing_meta_json=$(_relay_landing_meta "$landing_inbound" "$token_scope" "$token_id")
    _finalize_relay_setup "$outbound_json" "$landing_meta_json" || { read -r -p "  按回车键返回..."; return 1; }
}

# --- 3. 查看中转路由 ---
_view_relays() {
    clear
    echo -e "${CYAN}"
    echo "  ╔═══════════════════════════════════════╗"
    echo "  ║         当前中转链路列表              ║"
    echo "  ╚═══════════════════════════════════════╝"
    echo -e "${NC}"
    
    local CONFIG_FILE="$RELAY_CONFIG_FILE"
    if [ ! -f "$CONFIG_FILE" ]; then _error "配置文件不存在。"; return; fi
    
    local rules=$(jq -c '.route.rules[] | select(.inbound != null and .outbound != null and (.outbound | startswith("relay-out-")))' "$CONFIG_FILE" 2>/dev/null)
    
    if [ -z "$rules" ]; then
        echo -e "\n    ${YELLOW}暂无活跃中转链路${NC}"
        echo ""
        read -p "  按回车键继续..."
        return
    fi
    
    local LINKS_FILE="${RELAY_AUX_DIR}/relay_links.json"
    local i=1
    
    while IFS= read -r rule; do
        [ -z "$rule" ] && continue
        local in_tag=$(echo "$rule" | jq -r '.inbound')
        local metadata=""
        local link=""
        local landing_info="--"
        local node_name="未知节点"
        local relay_type="--"
        local token_id=""
        local entry_source="本模块新建"
        
        if [ -f "$LINKS_FILE" ]; then
            metadata=$(jq -r --arg t "$in_tag" '.[$t] // empty' "$LINKS_FILE")
            if [ -n "$metadata" ]; then
                if echo "$metadata" | jq -e '.link' >/dev/null 2>&1; then
                    link=$(echo "$metadata" | jq -r '.link')
                    landing_info=$(echo "$metadata" | jq -r '.landing_addr // "未知"')
                    node_name=$(echo "$metadata" | jq -r '.node_name // "未知节点"')
                    relay_type=$(echo "$metadata" | jq -r '.relay_type // "--"')
                    token_id=$(echo "$metadata" | jq -r '.token_id // ""')
                    # 克隆与历史复用入口删链路时都不会动主节点，列表里必须标出来。
                    case "$(echo "$metadata" | jq -r 'if .inbound_owned == false then "reuse" elif (.entry_source // "") == "clone" then "clone" else "own" end')" in
                        reuse)
                            entry_source="复用主配置节点（删除链路不会删除该节点）"
                            ;;
                        clone)
                            entry_source="克隆自 $(echo "$metadata" | jq -r '.source_tag // "主面板节点"')（原节点不受影响）"
                            ;;
                    esac
                else
                    link="$metadata"
                fi
            fi
        fi

        echo -e "  ${GREEN}[$i]${NC} ${YELLOW}${node_name}${NC}"
        echo -e "      入口索引: ${CYAN}${in_tag}${NC}"
        echo -e "      入口来源: ${entry_source}"
        echo -e "      中转方式: ${relay_type}"
        echo -e "      落地目标: ${landing_info}"
        [ -n "$token_id" ] && echo -e "      凭据编号: ${CYAN}${token_id}${NC}"
        [ -n "$link" ] && echo -e "      分享链接: ${CYAN}${link}${NC}"
        echo "  -------------------------------------------------"
        ((i++))
    done <<< "$rules"
    
    echo ""
    read -p "  按回车键继续..."
}

# --- 4. 删除中转路由 ---
_clear_all_relays() {
    local CONFIG_FILE="$RELAY_CONFIG_FILE"
    local LINKS_FILE="${RELAY_AUX_DIR}/relay_links.json"
    local txn_dir cleanup_rows relay_tags failed="false" with_nft=false token_ids="" ref_id="" ref_label=""

    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if jq -e '[.[] | select((.port_hopping // "") != "")] | length > 0' "$LINKS_FILE" >/dev/null; then
        with_nft=true
    fi
    if ! _relay_txn_snapshot "$txn_dir" "$with_nft"; then
        _error "无法创建中转状态快照，已取消清空"
        _txn_cleanup "$txn_dir"
        _state_lock_release
        return 1
    fi

    cleanup_rows=$(jq -r --slurpfile config "$CONFIG_FILE" '
        to_entries[]
        | .key as $tag
        | [
            $tag,
            (.value.node_name // "__SINGBOXLITE_EMPTY__"),
            (.value.port_hopping // "__SINGBOXLITE_EMPTY__"),
            ((.value.listen_port // ([ $config[0].inbounds[]? | select(.tag == $tag) | .listen_port ][0] // "")) | tostring),
            (if (.value | has("inbound_owned")) and (.value.inbound_owned == false) then "false" else "true" end)
          ]
        | @tsv
    ' "$LINKS_FILE" 2>/dev/null) || failed=true
    # 清空只删本地记录，落地侧凭据仍然有效：先把编号标记为待回收，再动配置文件。
    token_ids=""
    while IFS=$'\t' read -r ref_id ref_label; do
        [ -n "$ref_id" ] || continue
        _relay_ref_upsert "$ref_id" "$ref_label" released || failed=true
        token_ids="${token_ids:+${token_ids}, }${ref_id}"
    done < <(jq -r '[.[] | select((.token_id // "") != "")] | unique_by(.token_id)
                   | .[] | [.token_id, (.node_name // "")] | @tsv' "$LINKS_FILE" 2>/dev/null)

    while IFS=$'\t' read -r tag node_name hop port owned; do
        [ -z "$tag" ] && continue
        [ "$node_name" = "__SINGBOXLITE_EMPTY__" ] && node_name=""
        [ "$hop" = "__SINGBOXLITE_EMPTY__" ] && hop=""
        # 复用入口的 Clash 节点属于主面板，清空中转不能把它一起摘掉。
        if [ "$owned" = "true" ] && [ -n "$node_name" ] && ! _remove_node_from_relay_yaml "$node_name" "$port"; then
            failed="true"
            break
        fi
    done <<< "$cleanup_rows"

    # 只认 relay.json 中由本模块创建的入口 tag：路由规则里可能引用主配置节点，
    # 把它一起收进来会导致清空中转时误删主节点证书。
    relay_tags=$(jq -c '[
        (.inbounds[]? | select((.tag? // "") | test("^(clone-[a-z0-9-]+|vless-reality|hysteria2|tuic|anytls|shadowsocks)-in-[0-9]+$")) | .tag)
    ] | unique' "$CONFIG_FILE" 2>/dev/null) || failed=true

    if [ "$failed" != "true" ]; then
        local clear_filter
        clear_filter="$relay_tags as \$relay_in | [.route.rules[]? | select(((.outbound? // \"\") | startswith(\"relay-out-\"))) | .outbound] as \$relay_out | .inbounds = [(.inbounds // [])[] | select((.tag as \$tag | (\$relay_in | index(\$tag))) == null)] | .outbounds = [(.outbounds // [])[] | select((.tag as \$tag | (\$relay_out | index(\$tag))) == null and ((.tag? // \"\") | startswith(\"relay-out-\") | not))] | .route.rules = [(.route.rules // [])[] | select((.inbound as \$tag | (\$relay_in | index(\$tag))) == null and (((.outbound? // \"\") | startswith(\"relay-out-\")) | not))]"
        _atomic_modify_json "$CONFIG_FILE" "$clear_filter" || failed="true"
        _atomic_modify_json "$LINKS_FILE" '{}' || failed="true"
    fi

    if [ "$failed" = "true" ] || ! _restart_checked; then
        if _txn_rollback "$txn_dir"; then
            _error "清空中转失败，已恢复原配置"
        fi
        _state_lock_release
        return 1
    fi

    # 服务已接受新配置后，再精确删除中转自己的证书与 HY2 跳跃规则。
    while IFS=$'\t' read -r tag node_name hop port owned; do
        [ -z "$tag" ] && continue
        [ "$node_name" = "__SINGBOXLITE_EMPTY__" ] && node_name=""
        [ "$hop" = "__SINGBOXLITE_EMPTY__" ] && hop=""
        # 复用入口的证书归主面板节点所有，删掉会让原节点直接起不来。
        if [ "$owned" = "true" ]; then
            rm -f -- "${RELAY_AUX_DIR}/${tag}.pem" "${RELAY_AUX_DIR}/${tag}.key" || failed=true
        fi
        if [[ "$hop" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            _nft_apply_redirect_rule delete "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "$port" "singboxlite-relay-hop-${tag}" || failed=true
        fi
    done <<< "$cleanup_rows"
    while IFS= read -r tag; do
        [ -n "$tag" ] || continue
        rm -f -- "${RELAY_AUX_DIR}/${tag}.pem" "${RELAY_AUX_DIR}/${tag}.key" || failed=true
    done < <(printf '%s' "$relay_tags" | jq -r '.[]' 2>/dev/null)
    [ "$with_nft" != true ] || _save_nftables_rules || failed=true
    if [ "$failed" = true ]; then
        if _txn_rollback "$txn_dir"; then
            _error "清空中转资产失败，已恢复原配置"
        fi
        _state_lock_release
        return 1
    fi
    local commit_rc=0
    _txn_finish "$txn_dir" || commit_rc=1
    _state_lock_release
    [ "$commit_rc" -eq 0 ] || return 1
    _success "全部中转已清空；主节点、Xray 与端口转发配置均已保留"
    _relay_pending_revoke_notice "${token_ids:-}"
}

_delete_relay() {
    echo -e "\n  ${RED}【删除中转路由】${NC}"
    
    local CONFIG_FILE="$RELAY_CONFIG_FILE"
    if [ ! -f "$CONFIG_FILE" ]; then _error "配置文件不存在。"; return; fi
    
    local rules=$(jq -c '.route.rules[] | select(.inbound != null and .outbound != null and (.outbound | startswith("relay-out-")))' "$CONFIG_FILE" 2>/dev/null)
    
    if [ -z "$rules" ]; then
        echo -e "    ${YELLOW}暂无活跃中转链路${NC}"
        read -p "  按回车键继续..."
        return
    fi
    
    local LINKS_FILE="${RELAY_AUX_DIR}/relay_links.json"
    local i=1
    local rules_list=()
    
    # 构建列表
    while IFS= read -r rule; do
        [ -z "$rule" ] && continue
        local in_tag=$(echo "$rule" | jq -r '.inbound')
        local metadata=""
        local landing_info="--"
        local node_name="未知节点"
        
        if [ -f "$LINKS_FILE" ]; then
            metadata=$(jq -r --arg t "$in_tag" '.[$t] // empty' "$LINKS_FILE")
            if [ -n "$metadata" ]; then
                if echo "$metadata" | jq -e '.link' >/dev/null 2>&1; then
                    landing_info=$(echo "$metadata" | jq -r '.landing_addr // "未知"')
                    node_name=$(echo "$metadata" | jq -r '.node_name // "未知节点"')
                fi
            fi
        fi
        
        echo -e "  ${GREEN}[$i]${NC} ${YELLOW}${node_name}${NC} (${landing_info})"
        rules_list+=("$rule")
        ((i++))
    done <<< "$rules"
    
    echo ""
    echo -e "    ${YELLOW}[0]${NC} 取消"
    echo -e "    ${RED}[A]${NC} 删除全部"
    echo ""
    read -p "  请输入要删除的序号 [1-$((i-1))]: " choice
    
    # 处理 "0" 或空输入
    if [[ "$choice" == "0" || -z "$choice" ]]; then return; fi
    
    # 处理全部删除
    if [[ "$choice" == "A" || "$choice" == "a" ]]; then
        _warn "即将删除所有 $((i-1)) 个中转路由！"
        read -p "  确认删除所有? (yes/N): " confirm_all
        if [[ "$confirm_all" == "yes" ]]; then
            _info "正在批量删除中转自有对象..."
            _clear_all_relays
        fi
        return
    fi

    # 验证输入
    if ! [[ "$choice" =~ ^[1-9][0-9]*$ ]] || [ "$choice" -ge "$i" ]; then
        _error "无效序号"
        return
    fi
    
    local selected_rule="${rules_list[$((choice-1))]}"
    local in_tag out_tag relay_port owned_entry="true" links_meta=""
    in_tag=$(echo "$selected_rule" | jq -r '.inbound')
    out_tag=$(echo "$selected_rule" | jq -r '.outbound')
    relay_port=$(jq -r --arg tag "$in_tag" '.inbounds[]? | select(.tag == $tag) | .listen_port' "$CONFIG_FILE" | head -n 1)
    if [ -f "$LINKS_FILE" ]; then
        links_meta=$(jq -r --arg t "$in_tag" '.[$t] // empty' "$LINKS_FILE")
        [ -n "$relay_port" ] || relay_port=$(printf '%s' "$links_meta" | jq -r '.listen_port // empty' 2>/dev/null)
        if [ "$(printf '%s' "$links_meta" | jq -r 'if .inbound_owned == false then "false" else "true" end' 2>/dev/null)" = "false" ]; then
            owned_entry="false"
        fi
    fi
    # 复用入口的 inbound 在主配置里，端口要回主配置查，不能因为 relay.json 没有就拒绝删除。
    if [ "$owned_entry" = "false" ] && ! _valid_port "$relay_port"; then
        relay_port=$(jq -r --arg tag "$in_tag" '.inbounds[]? | select(.tag == $tag) | .listen_port' "$MAIN_CONFIG_FILE" | head -n 1)
    fi
    if ! _valid_port "$relay_port"; then
        _error "无法确认该中转入口端口，已取消删除以避免误操作"
        return 1
    fi

    local node_name_yaml="" port_hopping="" token_id_yaml=""
    if [ -f "$LINKS_FILE" ]; then
        node_name_yaml=$(jq -r --arg t "$in_tag" '.[$t].node_name // empty' "$LINKS_FILE")
        port_hopping=$(jq -r --arg t "$in_tag" '.[$t].port_hopping // empty' "$LINKS_FILE")
        token_id_yaml=$(jq -r --arg t "$in_tag" '.[$t].token_id // empty' "$LINKS_FILE")
    fi

    _info "正在事务删除中转链路: $in_tag -> $out_tag ..."
    local txn_dir failed="false" with_nft=false
    [[ "$port_hopping" =~ ^[0-9]+-[0-9]+$ ]] && with_nft=true
    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _relay_txn_snapshot "$txn_dir" "$with_nft"; then
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _error "无法创建删除前快照"
        return 1
    fi

    if [ "$owned_entry" = "true" ]; then
        _atomic_modify_json "$CONFIG_FILE" \
            ".inbounds = [(.inbounds // [])[] | select(.tag != \"$in_tag\")] | .outbounds = [(.outbounds // [])[] | select(.tag != \"$out_tag\")] | .route.rules = [(.route.rules // [])[] | select(.inbound != \"$in_tag\" and .outbound != \"$out_tag\")]" || failed="true"
    else
        # 复用入口的 inbound 属于主配置，只摘掉本链路的出口与路由规则。
        _atomic_modify_json "$CONFIG_FILE" \
            ".outbounds = [(.outbounds // [])[] | select(.tag != \"$out_tag\")] | .route.rules = [(.route.rules // [])[] | select(.inbound != \"$in_tag\" and .outbound != \"$out_tag\")]" || failed="true"
    fi
    if [ "$failed" != "true" ] && [ "$owned_entry" = "true" ] && [ -n "$node_name_yaml" ]; then
        _remove_node_from_relay_yaml "$node_name_yaml" "$relay_port" || failed="true"
    fi
    if [ "$failed" != "true" ] && [ -f "$LINKS_FILE" ]; then
        _atomic_modify_json "$LINKS_FILE" "del(.\"$in_tag\")" || failed="true"
    fi

    if [ "$failed" = "true" ] || ! _restart_checked; then
        if _txn_rollback "$txn_dir"; then
            _error "删除失败，已恢复原配置"
        fi
        _state_lock_release
        return 1
    fi

    if [ "$owned_entry" = "true" ]; then
        rm -f -- "${RELAY_AUX_DIR}/${in_tag}.pem" "${RELAY_AUX_DIR}/${in_tag}.key" || failed=true
    fi
    if [[ "$port_hopping" =~ ^([0-9]+)-([0-9]+)$ ]]; then
        _nft_apply_redirect_rule delete "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "$relay_port" "singboxlite-relay-hop-${in_tag}" || failed=true
        _save_nftables_rules || failed=true
    fi
    if [ "$failed" = true ]; then
        if _txn_rollback "$txn_dir"; then
            _error "删除中转资产失败，已恢复原配置"
        fi
        _state_lock_release
        return 1
    fi
    # 链路删了但凭据还在落地机：只标记状态，编号留给 [10] 回收。
    if [ -n "${token_id_yaml:-}" ] &&
        ! _relay_ref_upsert "$token_id_yaml" "${node_name_yaml:-}" released; then
        if _txn_rollback "$txn_dir"; then
            _error "待回收凭据台账写入失败，已恢复原配置"
        fi
        _state_lock_release
        return 1
    fi
    local commit_rc=0
    _txn_finish "$txn_dir" || commit_rc=1
    _state_lock_release
    [ "$commit_rc" -eq 0 ] || return 1
    _success "已移除中转链路 [$in_tag]。"
    _relay_pending_revoke_notice "${token_id_yaml:-}"
}

# --- 5. 修改中转路由端口 (功能恢复) ---
_modify_relay_port() {
    echo -e "\n  ${CYAN}【修改中转路由端口】${NC}"
    
    local CONFIG_FILE="$RELAY_CONFIG_FILE"
    local rules=$(jq -c '.route.rules[]? | select(.inbound != null and .outbound != null and ((.outbound | type) == "string") and (.outbound | startswith("relay-out-")))' "$CONFIG_FILE" 2>/dev/null)
    
    if [ -z "$rules" ]; then
        _warn "没有可修改的中转路由。"
        return
    fi
    
    local i=1 skipped=0 rule_list=()
    while IFS= read -r rule; do
        [ -n "$rule" ] || continue
        local in_tag=$(echo "$rule" | jq -r '.inbound')
        local inbound=$(jq -c --arg t "$in_tag" '.inbounds[] | select(.tag == $t)' "$CONFIG_FILE")
        # 复用入口的监听端口归主面板节点，本模块改了会直接改坏别人的节点。
        if [ -z "$inbound" ] || [ "$inbound" = "null" ]; then
            skipped=$((skipped + 1))
            continue
        fi
        local port=$(echo "$inbound" | jq -r '.listen_port')
        echo -e "    ${GREEN}[$i]${NC} 端口: ${port} [${in_tag}]"
        rule_list+=("$rule")
        ((i++))
    done <<< "$rules"

    if [ "$skipped" -gt 0 ]; then
        _info "已跳过 ${skipped} 条复用入口的链路：请到主面板 [5] 修改这些节点的监听端口。"
    fi
    if [ "${#rule_list[@]}" -eq 0 ]; then
        _warn "没有由本模块创建的中转入口可改端口。"
        return
    fi
    
    echo ""
    read -r -p "  请输入要修改端口的序号: " choice || return 1
    if ! [[ "$choice" =~ ^[1-9][0-9]*$ ]] || [ "$choice" -ge "$i" ]; then return; fi
    
    local selected_rule=${rule_list[$((choice-1))]}
    local in_tag=$(echo "$selected_rule" | jq -r '.inbound')
    local old_port=$(jq -r --arg t "$in_tag" '.inbounds[] | select(.tag == $t) | .listen_port' "$CONFIG_FILE")
    local inbound_type listen_network="tcp"
    inbound_type=$(jq -r --arg t "$in_tag" '.inbounds[] | select(.tag == $t) | .type' "$CONFIG_FILE")
    [[ "$inbound_type" == "hysteria2" || "$inbound_type" == "tuic" ]] && listen_network="udp"
    local LINKS_FILE="${RELAY_AUX_DIR}/relay_links.json"
    
    while true; do
        read -p "  请输入新的端口号: " new_port
        if [[ ! "$new_port" =~ ^[0-9]+$ ]] || [ "$new_port" -lt 1 ] || [ "$new_port" -gt 65535 ]; then
             _error "无效端口"; continue
        fi
        
        if _network_port_conflict "$new_port" "$listen_network" "$in_tag"; then
             _error "${listen_network^^} 端口 $new_port 已被系统或已有配置占用，请重试！"
             continue
        fi

        if [ "$listen_network" = "udp" ]; then
            local hop_conflict
            hop_conflict=$(_pf_find_hy2_hop_conflict "$new_port")
            if [ -n "$hop_conflict" ]; then
                local c_tag c_name c_range c_mode
                IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                if [ "$c_tag" != "$in_tag" ]; then
                    _error "新端口 ${new_port} 落在已有 HY2 端口跳跃范围 ${c_range} 内。"
                    _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。请换端口。"
                    continue
                fi
            fi
        fi
        break
    done
    
    _info "正在修改端口..."
    local old_node_name="" current_link="" new_link="" hop_info=""
    if [ -f "$LINKS_FILE" ]; then
        old_node_name=$(jq -r --arg tag "$in_tag" '.[$tag].node_name // empty' "$LINKS_FILE")
        current_link=$(jq -r --arg tag "$in_tag" '.[$tag].link // empty' "$LINKS_FILE")
        hop_info=$(jq -r --arg tag "$in_tag" '.[$tag].port_hopping // empty' "$LINKS_FILE")
    fi
    if [ -n "$current_link" ]; then
        new_link=$(printf '%s' "$current_link" | sed -E "s/(:${old_port})([?&#\/]|$)/:${new_port}\2/g")
    fi

    local txn_dir tmp failed="false" with_nft=false
    [[ "$hop_info" =~ ^[0-9]+-[0-9]+$ ]] && with_nft=true
    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _relay_txn_snapshot "$txn_dir" "$with_nft"; then
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _error "无法创建修改前快照"
        return 1
    fi

    if _network_port_conflict "$new_port" "$listen_network" "$in_tag"; then
        failed="true"
        _error "提交前发现 ${listen_network^^} 端口 ${new_port} 已被占用"
    fi
    if [ "$failed" != "true" ]; then
        _atomic_modify_json "$CONFIG_FILE" "(.inbounds[] | select(.tag == \"$in_tag\") | .listen_port) = ($new_port|tonumber)" || failed="true"
    fi
    if [ "$failed" != "true" ] && [ -f "$LINKS_FILE" ]; then
        tmp=$(_make_same_dir_tmp "$LINKS_FILE") || failed="true"
        if [ "$failed" != "true" ]; then
            if ! jq --arg tag "$in_tag" --arg link "$new_link" --argjson port "$new_port" \
                '.[$tag].listen_port = $port | if $link != "" then .[$tag].link = $link else . end' \
                "$LINKS_FILE" > "$tmp" || ! chmod 600 "$tmp" || ! mv -f "$tmp" "$LINKS_FILE"; then
                rm -f -- "$tmp"
                failed="true"
            fi
        fi
    fi
    if [ "$failed" != "true" ] && [ -n "$old_node_name" ]; then
        export OLD_RELAY_NAME="$old_node_name"
        export OLD_RELAY_PORT="$old_port"
        export NEW_RELAY_PORT="$new_port"
        _atomic_modify_yaml "$RELAY_CLASH_YAML" \
            '(.proxies[] | select(.name == strenv(OLD_RELAY_NAME) and .port == (env(OLD_RELAY_PORT) | tonumber)) | .port) = (env(NEW_RELAY_PORT) | tonumber)' || failed="true"
    fi

    if [ "$failed" = "true" ] || ! _restart_checked; then
        if _txn_rollback "$txn_dir"; then
            _error "端口修改失败，已恢复原配置"
        fi
        _state_lock_release
        return 1
    fi

    if [[ "$hop_info" =~ ^([0-9]+)-([0-9]+)$ ]]; then
        local hop_start="${BASH_REMATCH[1]}" hop_end="${BASH_REMATCH[2]}"
        if ! _nft_apply_redirect_rule add "$hop_start" "$hop_end" "$new_port" "singboxlite-relay-hop-${in_tag}" ||
            ! _save_nftables_rules; then
            if _txn_rollback "$txn_dir"; then
                _error "端口跳跃规则更新失败，已恢复原端口"
            fi
            _state_lock_release
            return 1
        fi
        _info "已将端口跳跃映射从 ${old_port} 联动更新到 ${new_port}"
    fi

    local commit_rc=0
    _txn_finish "$txn_dir" || commit_rc=1
    _state_lock_release
    [ "$commit_rc" -eq 0 ] || return 1
    _log_operation "MODIFY_RELAY_PORT" "Tag: $in_tag, Old Port: $old_port, New Port: $new_port"
    _success "中转端口已修改并通过组合配置校验"
    read -p "  按回车键继续..." || true
    return 0
}


# ============================================================
# --- 端口转发管理模块 (Port Forwarding) ---
# 智能双引擎方案:
#   引擎A (nftables DNAT): 内核级转发, TCP+UDP 全通, KVM/特权LXC 优先
#   引擎B (sing-box direct): 用户态转发, TCP+UDP 可用, 无特权环境降级
# 元数据统一存储于 relay_pf.json
# ============================================================

PF_METADATA_FILE="${RELAY_AUX_DIR}/relay_pf.json"
PF_ENGINE="singbox"
PF_ENV_KIND="unknown"
PF_ACCESS_HINT=""
PF_PUBLISH_HINT="false"

_pf_normalize_target_addr() {
    local addr="$1"
    if [[ "$addr" =~ ^\[(.*)\]$ ]]; then
        echo "${BASH_REMATCH[1]}"
    else
        echo "$addr"
    fi
}

_pf_is_ipv4_literal() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
}

_pf_is_ipv6_literal() {
    local addr="$(_pf_normalize_target_addr "$1")"
    [[ "$addr" == *:* ]]
}

_pf_nft_addr_key() {
    if [ "$1" == "ipv6" ]; then
        echo "ip6"
    else
        echo "ip"
    fi
}

_pf_nft_dnat_target() {
    local family="$1" ip="$2" port="$3"
    if [ "$family" == "ipv6" ]; then
        echo "[${ip}]:${port}"
    else
        echo "${ip}:${port}"
    fi
}

_pf_delete_nft_rule_set() {
    local listen_port="$1"
    local proto chain rc=0
    for proto in tcp udp; do
        for chain in prerouting output; do
            _nft_delete_rules_by_comment "singboxlite-pf-${listen_port}-${proto}-${chain}" || rc=1
        done
        _nft_delete_rules_by_comment "singboxlite-pf-${listen_port}-${proto}-fwd-in" || rc=1
        _nft_delete_rules_by_comment "singboxlite-pf-${listen_port}-${proto}-fwd-out" || rc=1
    done
    _nft_delete_rules_by_comment "singboxlite-pf-${listen_port}-masq" || rc=1
    return "$rc"
}

_pf_find_hy2_hop_conflict() {
    local listen_port="$1"
    local conflict=""
    if [ -f "$MAIN_METADATA_FILE" ]; then
        conflict=$(jq -r --argjson port "$listen_port" '
            to_entries[]
            | select(.value.portHopping)
            | (.value.portHopping | capture("^(?<start>[0-9]+)-(?<end>[0-9]+)$")?) as $range
            | select($range != null)
            | ($range.start | tonumber) as $start
            | ($range.end | tonumber) as $end
            | select($port >= $start and $port <= $end)
            | [
                .key,
                (.value.name // .key),
                .value.portHopping,
                ("主HY2/" + (.value.portHoppingMode // "unknown"))
              ]
            | @tsv
        ' "$MAIN_METADATA_FILE" 2>/dev/null | head -n 1)
        [ -n "$conflict" ] && { echo "$conflict"; return 0; }
    fi

    local relay_links="${RELAY_AUX_DIR}/relay_links.json"
    if [ -f "$relay_links" ]; then
        conflict=$(jq -r --argjson port "$listen_port" '
            to_entries[]
            | select(.value.port_hopping)
            | (.value.port_hopping | capture("^(?<start>[0-9]+)-(?<end>[0-9]+)$")?) as $range
            | select($range != null)
            | ($range.start | tonumber) as $start
            | ($range.end | tonumber) as $end
            | select($port >= $start and $port <= $end)
            | [
                .key,
                (.value.node_name // .key),
                .value.port_hopping,
                "中转HY2/nftables"
              ]
            | @tsv
        ' "$relay_links" 2>/dev/null | head -n 1)
        [ -n "$conflict" ] && { echo "$conflict"; return 0; }
    fi

    return 1
}

_pf_can_write_nft_rules() {
    local comment="singboxlite-pf-test-$$"
    command -v nft &>/dev/null || return 1
    _nft_ensure_base || return 1
    nft add rule inet "$NFT_TABLE" prerouting tcp dport 65535 dnat ip to 127.0.0.1:65535 comment "$comment" >/dev/null 2>&1 || return 1
    _nft_delete_rules_by_comment "$comment"
}

# 确保元数据文件存在
_pf_ensure_metadata() {
    [ -f "$PF_METADATA_FILE" ] || _atomic_write_json "$PF_METADATA_FILE" '{}' || return 1
    _secure_state_file "$PF_METADATA_FILE"
}

# 统计端口转发规则数量 (基于元数据)
_pf_count() {
    _pf_ensure_metadata
    jq 'length' "$PF_METADATA_FILE" 2>/dev/null || echo 0
}

# 启用内核 IP 转发 (nftables DNAT 的前提条件)
_pf_enable_forwarding() {
    # IPv4 转发
    if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" != "1" ]; then
        echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null
        if ! grep -q "^net.ipv4.ip_forward" /etc/sysctl.conf 2>/dev/null; then
            echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf
        else
            sed -i 's/^net.ipv4.ip_forward.*/net.ipv4.ip_forward=1/' /etc/sysctl.conf
        fi
        _info "已启用 IPv4 转发 (ip_forward=1)"
    fi
    # IPv6 转发
    if [ -f /proc/sys/net/ipv6/conf/all/forwarding ]; then
        if [ "$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null)" != "1" ]; then
            echo 1 > /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null
            if ! grep -q "^net.ipv6.conf.all.forwarding" /etc/sysctl.conf 2>/dev/null; then
                echo "net.ipv6.conf.all.forwarding=1" >> /etc/sysctl.conf
            else
                sed -i 's/^net.ipv6.conf.all.forwarding.*/net.ipv6.conf.all.forwarding=1/' /etc/sysctl.conf
            fi
        fi
    fi
}

# 查看当前转发规则
_pf_view() {
    echo ""
    _info "=== 当前端口转发规则 ==="
    echo ""
    _pf_ensure_metadata
    
    local count=$(_pf_count)
    if [ "$count" -eq 0 ]; then
        _warn "暂无转发规则"; read -p "  按回车继续..."; return
    fi
    
    local i=1
    while IFS=$'\t' read -r port name engine addr tport net_display; do
        [ -z "$port" ] && continue
        local engine_label=""
        if [ "$engine" == "nftables" ]; then
            engine_label="${GREEN}nftables${NC}"
        else
            engine_label="${YELLOW}sing-box${NC}"
        fi
        echo -e "  ${GREEN}[$i]${NC} 【${name}】 本机 :${CYAN}${port}${NC} → ${CYAN}${addr}:${tport}${NC}  [${YELLOW}${net_display}${NC}]  引擎: ${engine_label}"
        i=$((i+1))
    done < <(jq -r 'to_entries[] | [.key, .value.name, .value.engine, .value.target_addr, (.value.target_port|tostring), .value.network_display] | @tsv' "$PF_METADATA_FILE" 2>/dev/null)
    
    echo ""
    echo -e "  共 ${GREEN}${count}${NC} 条转发规则"
    echo ""
    read -p "  按回车继续..."
}

# 安装/卸载 DNS 定时刷新 cron 任务
_pf_setup_dns_cron() {
    local SCRIPT_PATH="$(readlink -f "$0")"
    local CRON_CMD="* * * * * /bin/bash \"${SCRIPT_PATH}\" pf-dns-refresh >/dev/null 2>&1"
    local CRON_TAG="# pf-dns-auto-refresh"

    # 始终替换带标签的旧任务，确保检查周期和脚本绝对路径保持最新。
    # 旧实现检测到标签后直接返回，导致 */5 的旧任务或失效路径永远不会被修复。
    if ! (crontab -l 2>/dev/null | grep -vF "$CRON_TAG"; echo "${CRON_CMD} ${CRON_TAG}") | crontab -; then
        _warning "安装域名动态刷新定时任务失败，请检查 cron/crond 服务"
        return 1
    fi
    _info "已安装域名动态刷新定时任务 (每 1 分钟检查一次)"
}

_pf_remove_dns_cron() {
    local CRON_TAG="# pf-dns-auto-refresh"
    if crontab -l 2>/dev/null | grep -qF "$CRON_TAG"; then
        crontab -l 2>/dev/null | grep -vF "$CRON_TAG" | crontab -
        _info "已卸载域名动态刷新定时任务"
    fi
}

# 端口转发子菜单
_pf_detect_engine() {
    PF_ENGINE="singbox"
    PF_ENV_KIND="unknown"
    PF_ACCESS_HINT=""
    PF_PUBLISH_HINT="false"

    if command -v systemd-detect-virt &>/dev/null; then
        local svirt
        svirt=$(systemd-detect-virt 2>/dev/null)
        case "$svirt" in
            lxc|lxc-libvirt|systemd-nspawn) PF_ENV_KIND="lxc" ;;
            docker) PF_ENV_KIND="docker" ;;
            podman) PF_ENV_KIND="podman" ;;
            wsl) PF_ENV_KIND="container" ;;
            kvm|qemu|vmware|oracle|microsoft|xen|zvm) PF_ENV_KIND="kvm" ;;
            none) PF_ENV_KIND="host" ;;
        esac
    fi

    if [ "$PF_ENV_KIND" == "unknown" ]; then
        if [ -f /.dockerenv ] || grep -qa 'docker' /proc/1/cgroup 2>/dev/null; then
            PF_ENV_KIND="docker"
        elif grep -qa 'libpod' /proc/1/cgroup 2>/dev/null || grep -qa 'podman' /proc/1/environ 2>/dev/null; then
            PF_ENV_KIND="podman"
        elif grep -qa 'container=lxc' /proc/1/environ 2>/dev/null || grep -qa 'lxc' /proc/1/cgroup 2>/dev/null || grep -qa 'lxd' /proc/1/cgroup 2>/dev/null || [ -e /dev/lxd ]; then
            PF_ENV_KIND="lxc"
        elif dmesg 2>/dev/null | grep -qi 'kvm\|qemu\|vmware\|virtualbox'; then
            PF_ENV_KIND="kvm"
        elif [ -f /sys/class/dmi/id/product_name ] && grep -qi 'kvm\|qemu\|vmware\|bochs' /sys/class/dmi/id/product_name 2>/dev/null; then
            PF_ENV_KIND="kvm"
        else
            PF_ENV_KIND="host"
        fi
    fi

    if _pf_can_write_nft_rules; then
        PF_ENGINE="nftables"
    fi

    case "$PF_ENV_KIND" in
        host|kvm)
            if [ "$PF_ENGINE" == "nftables" ]; then
                PF_ACCESS_HINT="当前环境具备完整 netfilter 权限，将使用内核级 nftables 转发。"
            else
                PF_ACCESS_HINT="当前环境缺少完整 netfilter 权限，将回退到 sing-box 用户态转发。"
            fi
            ;;
        lxc)
            if [ "$PF_ENGINE" == "nftables" ]; then
                PF_ACCESS_HINT="当前 LXC 具备 NET_ADMIN/nftables 能力，将使用内核级 nftables 转发。"
            else
                PF_ACCESS_HINT="当前 LXC 权限受限，将使用 sing-box 用户态转发；TCP/UDP 都可创建。"
            fi
            ;;
        docker|podman)
            PF_PUBLISH_HINT="true"
            if [ "$PF_ENGINE" == "nftables" ]; then
                PF_ACCESS_HINT="当前容器具备宿主级 netfilter 能力，将使用 nftables 转发。"
            else
                PF_ACCESS_HINT="当前容器将使用 sing-box 用户态转发；若未使用 host 网络，请确保宿主机已预先发布对应的 TCP/UDP 端口。"
            fi
            ;;
        *)
            PF_ACCESS_HINT="当前环境将使用 ${PF_ENGINE} 转发路径。"
            ;;
    esac
}

_pf_resolve_domain_family() {
    local raw_addr="$1"
    local family="${2:-ipv4}"
    local addr="$(_pf_normalize_target_addr "$raw_addr")"
    local resolved=""

    if [ "$family" == "ipv6" ]; then
        if command -v getent &>/dev/null; then
            resolved=$(getent ahostsv6 "$addr" 2>/dev/null | awk '{print $1}' | head -1)
        fi
        if [ -z "$resolved" ] && command -v dig &>/dev/null; then
            resolved=$(dig +short AAAA "$addr" 2>/dev/null | grep ':' | head -1)
        fi
        if [ -z "$resolved" ] && command -v nslookup &>/dev/null; then
            resolved=$(nslookup -query=AAAA "$addr" 2>/dev/null | awk '/^Address: / {print $2}' | grep ':' | head -1)
        fi
    else
        if command -v getent &>/dev/null; then
            resolved=$(getent ahostsv4 "$addr" 2>/dev/null | awk '{print $1}' | head -1)
        fi
        if [ -z "$resolved" ] && command -v dig &>/dev/null; then
            resolved=$(dig +short A "$addr" 2>/dev/null | grep -E '^[0-9]+\.' | head -1)
        fi
        if [ -z "$resolved" ] && command -v nslookup &>/dev/null; then
            resolved=$(nslookup "$addr" 2>/dev/null | awk '/^Address: / && !/127\.0\.0\.|#/ {print $2}' | grep -E '^[0-9]+\.' | head -1)
        fi
    fi

    [ -n "$resolved" ] && echo "$resolved"
}

_pf_prepare_nft_target() {
    local raw_addr="$1"
    local addr="$(_pf_normalize_target_addr "$raw_addr")"

    if _pf_is_ipv4_literal "$addr"; then
        printf 'ipv4\t%s\tfalse\n' "$addr"
        return 0
    fi
    if _pf_is_ipv6_literal "$addr"; then
        printf 'ipv6\t%s\tfalse\n' "$addr"
        return 0
    fi

    local resolved=""
    local family=""
    resolved=$(_pf_resolve_domain_family "$addr" "ipv4")
    if [ -n "$resolved" ]; then
        family="ipv4"
    else
        resolved=$(_pf_resolve_domain_family "$addr" "ipv6")
        [ -n "$resolved" ] && family="ipv6"
    fi

    [ -z "$resolved" ] && return 1
    printf '%s\t%s\ttrue\n' "$family" "$resolved"
}

_pf_apply_nft_rules() {
    local action="$1"
    local listen_port="$2"
    local target_ip="$3"
    local target_port="$4"
    local network="$5"
    local family="$6"
    local rc=0
    local addr_key
    addr_key=$(_pf_nft_addr_key "$family")

    if [ "$action" == "delete" ]; then
        _pf_delete_nft_rule_set "$listen_port"
        return $?
    fi

    _nft_ensure_base || return 1
    _pf_delete_nft_rule_set "$listen_port" || return 1

    local to_dest
    to_dest=$(_pf_nft_dnat_target "$family" "$target_ip" "$target_port")
    local proto
    for proto in tcp udp; do
        if [[ "$network" != "$proto" && "$network" != "tcp+udp" ]]; then
            continue
        fi
        if ! nft add rule inet "$NFT_TABLE" prerouting "$proto" dport "$listen_port" dnat "$addr_key" to "$to_dest" comment "singboxlite-pf-${listen_port}-${proto}-prerouting" >/dev/null 2>&1; then
            rc=1
        fi
        # 不在 output 链按“仅目标端口”做 DNAT：该规则会误改本机访问任意远端同端口的连接。
        # 外部进入本机的转发流量只需要 prerouting；删除函数仍会清理历史 output 规则。
        nft add rule inet "$NFT_TABLE" forward "$proto" dport "$target_port" "$addr_key" daddr "$target_ip" ct state new,established,related accept comment "singboxlite-pf-${listen_port}-${proto}-fwd-in" >/dev/null 2>&1 || rc=1
        nft add rule inet "$NFT_TABLE" forward "$proto" sport "$target_port" "$addr_key" saddr "$target_ip" ct state established,related accept comment "singboxlite-pf-${listen_port}-${proto}-fwd-out" >/dev/null 2>&1 || rc=1
    done

    nft add rule inet "$NFT_TABLE" postrouting "$addr_key" daddr "$target_ip" masquerade comment "singboxlite-pf-${listen_port}-masq" >/dev/null 2>&1 || rc=1
    if [ "$rc" -ne 0 ]; then
        _pf_delete_nft_rule_set "$listen_port"
    fi
    return "$rc"
}

_pf_build_inbound_json() {
    local tag="$1"
    local listen_port="$2"
    local network="$3"

    if [ "$network" == "tcp+udp" ]; then
        jq -n --arg t "$tag" --argjson p "$listen_port" \
            '{"type":"direct","tag":$t,"listen":"::","listen_port":$p}'
    else
        jq -n --arg t "$tag" --argjson p "$listen_port" --arg net "$network" \
            '{"type":"direct","tag":$t,"listen":"::","listen_port":$p,"network":$net}'
    fi
}

_pf_build_rule_json() {
    local inbound_tag="$1"
    local outbound_tag="$2"
    local target_addr="$3"
    local target_port="$4"
    local network="$5"

    jq -n --arg it "$inbound_tag" --arg ot "$outbound_tag" --arg addr "$target_addr" --argjson port "$target_port" --arg net "$network" '
        {
            inbound: $it,
            outbound: $ot,
            action: "route",
            override_address: $addr,
            override_port: $port
        }
        | if ($net == "udp" or $net == "tcp+udp") then .udp_connect = true | .udp_timeout = "5m" else . end
    '
}

_pf_apply_singbox_rules() {
    local action="$1"
    local listen_port="$2"
    local target_addr="${3:-}"
    local target_port="${4:-}"
    local network="${5:-}"
    local in_tag="pf-in-${listen_port}"
    local out_tag="pf-out-${listen_port}"

    [ ! -f "$RELAY_CONFIG_FILE" ] && _atomic_write_json "$RELAY_CONFIG_FILE" '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}'

    if [ "$action" == "delete" ]; then
        local del_filter="del(.inbounds[] | select(.tag == \"$in_tag\"))"
        del_filter="${del_filter} | del(.outbounds[] | select(.tag == \"$out_tag\"))"
        del_filter="${del_filter} | .route.rules = [.route.rules[] | select(.inbound != \"$in_tag\")]"
        _atomic_modify_json "$RELAY_CONFIG_FILE" "$del_filter"
        return $?
    fi

    local inbound_json
    inbound_json=$(_pf_build_inbound_json "$in_tag" "$listen_port" "$network")
    local outbound_json
    outbound_json=$(jq -n --arg t "$out_tag" '{"type":"direct","tag":$t}')
    local rule_json
    rule_json=$(_pf_build_rule_json "$in_tag" "$out_tag" "$target_addr" "$target_port" "$network")

    local combined_filter=".inbounds += [$inbound_json] | .outbounds += [$outbound_json]"
    if ! jq -e '.route' "$RELAY_CONFIG_FILE" >/dev/null 2>&1; then
        combined_filter="${combined_filter} | . + {\"route\":{\"rules\":[]}}"
    fi
    combined_filter="${combined_filter} | .route.rules += [$rule_json]"
    _atomic_modify_json "$RELAY_CONFIG_FILE" "$combined_filter"
}

_pf_store_metadata() {
    local listen_port="$1"
    local engine="$2"
    local custom_name="$3"
    local target_addr="$4"
    local target_port="$5"
    local network="$6"
    local network_display="$7"
    local target_family="${8:-}"
    local resolved_ip="${9:-}"
    local is_domain="${10:-false}"
    local publish_hint_json="false"
    [ "$PF_PUBLISH_HINT" == "true" ] && publish_hint_json="true"

    local meta
    meta=$(jq -n \
        --arg engine "$engine" \
        --arg env_kind "$PF_ENV_KIND" \
        --arg access_hint "$PF_ACCESS_HINT" \
        --argjson publish_hint "$publish_hint_json" \
        --arg name "$custom_name" \
        --arg addr "$target_addr" \
        --argjson tport "$target_port" \
        --arg net "$network" \
        --arg net_display "$network_display" \
        --arg created "$(date '+%Y-%m-%d %H:%M:%S')" \
        '{
            engine: $engine,
            env_kind: $env_kind,
            access_hint: $access_hint,
            publish_hint: $publish_hint,
            name: $name,
            target_addr: $addr,
            target_port: $tport,
            network: $net,
            network_display: $net_display,
            created_at: $created
        }')

    if [ -n "$target_family" ]; then
        meta=$(echo "$meta" | jq --arg fam "$target_family" '. + {target_family: $fam}')
    fi
    if [ -n "$resolved_ip" ]; then
        meta=$(echo "$meta" | jq --arg ip "$resolved_ip" '. + {resolved_ip: $ip}')
    fi
    if [ "$is_domain" == "true" ]; then
        meta=$(echo "$meta" | jq '. + {target_is_domain: true}')
    fi

    local updated
    updated=$(jq --arg port "$listen_port" --argjson meta "$meta" '.[$port] = $meta' "$PF_METADATA_FILE") || return 1
    _atomic_write_json "$PF_METADATA_FILE" "$updated"
}

_pf_guess_target_family() {
    local addr="$1"
    if _pf_is_ipv6_literal "$addr"; then
        echo "ipv6"
    else
        echo "ipv4"
    fi
}

_pf_add() {
    echo ""
    _pf_detect_engine
    _pf_ensure_metadata

    if [ "$PF_ENGINE" == "nftables" ]; then
        _info "=== 添加端口转发规则 (引擎: nftables DNAT) ==="
    else
        _warn "=== 添加端口转发规则 (引擎: sing-box 用户态转发) ==="
    fi
    [ -n "$PF_ACCESS_HINT" ] && _info "$PF_ACCESS_HINT"
    echo ""

    local listen_port
    while true; do
        read -p "  请输入本机监听端口: " listen_port
        if [[ ! "$listen_port" =~ ^[0-9]+$ ]] || [ "$listen_port" -lt 1 ] || [ "$listen_port" -gt 65535 ]; then
            _error "无效端口，请输入 1-65535 之间的数字"
            continue
        fi
        if jq -e ".\"$listen_port\"" "$PF_METADATA_FILE" >/dev/null 2>&1; then
            _error "端口 $listen_port 已存在转发规则，请换一个"
            continue
        fi
        break
    done

    local target_addr
    read -p "  请输入目标地址 (IP 或域名): " target_addr
    if [ -z "$target_addr" ]; then
        _error "目标地址不能为空"; read -p "  按回车继续..."; return
    fi

    local target_port
    read -p "  请输入目标端口: " target_port
    if [[ ! "$target_port" =~ ^[0-9]+$ ]] || [ "$target_port" -lt 1 ] || [ "$target_port" -gt 65535 ]; then
        _error "无效端口"; read -p "  按回车继续..."; return
    fi

    echo ""
    local proto_choice
    local network="tcp"
    local network_display="TCP"
    if [ "$PF_ENGINE" == "nftables" ]; then
        echo -e "  ${CYAN}【信息】已启用内核级 nftables 转发${NC}"
    else
        echo -e "  ${YELLOW}【提示】当前将使用 sing-box 用户态转发${NC}"
    fi
    echo -e "  ${CYAN}请选择转发协议：${NC}"
    echo -e "    ${GREEN}[1]${NC} 仅 TCP"
    echo -e "    ${GREEN}[2]${NC} 仅 UDP"
    echo -e "    ${GREEN}[3]${NC} TCP+UDP"
    echo ""
    read -p "  请选择 [1-3] (默认 1): " proto_choice
    case "$proto_choice" in
        2) network="udp"; network_display="UDP" ;;
        3) network="tcp+udp"; network_display="TCP+UDP" ;;
        *) ;;
    esac

    if _network_port_conflict "$listen_port" "$network"; then
        _error "${network_display} 端口 ${listen_port} 已被系统或已有配置占用"
        read -p "  按回车继续..."
        return
    fi

    if [[ "$network" == "udp" || "$network" == "tcp+udp" ]]; then
        local hop_conflict
        hop_conflict=$(_pf_find_hy2_hop_conflict "$listen_port")
        if [ -n "$hop_conflict" ]; then
            local c_tag c_name c_range c_mode
            IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
            _error "UDP 转发入口端口 ${listen_port} 落在已有 HY2 端口跳跃范围 ${c_range} 内。"
            _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。请换端口或先调整该 HY2 跳跃范围。"
            read -p "  按回车继续..."; return
        fi
    fi

    echo ""
    local custom_name
    read -p "  请输入备注名称 (直接回车默认: 转发规则-${listen_port}): " custom_name
    [ -z "$custom_name" ] && custom_name="转发规则-${listen_port}"
    custom_name="${custom_name//\"/}"
    custom_name="${custom_name//\\/}"
    custom_name="${custom_name//#/}"

    local target_family=""
    local resolved_ip=""
    local target_is_domain="false"
    local txn_dir apply_ok="false" with_nft=false
    [ "$PF_ENGINE" != nftables ] || with_nft=true
    _state_lock_acquire || return 1
    if _network_port_conflict "$listen_port" "$network"; then
        _state_lock_release
        _error "提交前发现 ${network_display} 端口 ${listen_port} 已被占用"
        return 1
    fi
    if [ "$PF_ENGINE" == "nftables" ]; then
        local resolved_payload=""
        resolved_payload=$(_pf_prepare_nft_target "$target_addr")
        if [ $? -ne 0 ] || [ -z "$resolved_payload" ]; then
            _error "目标地址无法解析为可用的 IPv4/IPv6，无法创建 nftables 转发规则"
            _state_lock_release
            read -p "  按回车继续..." || true
            return 1
        fi
        IFS=$'\t' read -r target_family resolved_ip target_is_domain <<< "$resolved_payload"
        [ "$target_is_domain" == "true" ] && _success "域名已解析: $target_addr -> $resolved_ip (${target_family})"
    fi
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _pf_txn_snapshot "$txn_dir" "$with_nft"; then
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _error "无法创建端口转发状态快照"
        return 1
    fi
    if [ "$PF_ENGINE" = nftables ]; then
        if _pf_enable_forwarding &&
            _pf_apply_nft_rules add "$listen_port" "$resolved_ip" "$target_port" "$network" "$target_family" &&
            _save_nftables_rules; then
            apply_ok=true
        fi
    else
        if _pf_apply_singbox_rules add "$listen_port" "$target_addr" "$target_port" "$network" &&
            _restart_checked; then
            apply_ok="true"
        fi
    fi

    if [ "$apply_ok" != "true" ] || ! _pf_store_metadata "$listen_port" "$PF_ENGINE" "$custom_name" "$target_addr" "$target_port" "$network" "$network_display" "$target_family" "$resolved_ip" "$target_is_domain"; then
        if _txn_rollback "$txn_dir"; then
            _error "端口转发创建失败，已恢复原配置"
        fi
        _state_lock_release
        read -p "  按回车继续..." || true
        return 1
    fi
    local commit_rc=0
    _txn_finish "$txn_dir" || commit_rc=1
    _state_lock_release
    [ "$commit_rc" -eq 0 ] || return 1

    echo ""
    _success "端口转发规则已添加并生效！"
    echo -e "  引擎: ${CYAN}${PF_ENGINE}${NC}"
    echo -e "  环境: ${CYAN}${PF_ENV_KIND}${NC}"
    echo -e "  转发模式: ${CYAN}${network_display}${NC}"
    echo -e "  本机端口: ${GREEN}${listen_port}${NC} -> 目标: ${GREEN}${target_addr}:${target_port}${NC}"
    if [ "$PF_PUBLISH_HINT" == "true" ]; then
        echo -e "  ${YELLOW}提示: 如果当前是 Docker/Podman 非 host 网络，请确保宿主机已发布 ${listen_port}/${network}${NC}"
    fi
    echo ""
    _pf_auto_manage_dns_cron
    read -p "  按回车继续..." || true
    return 0
}

# PF 删除和引擎切换必须同时保存运行表与持久化文件，不能靠重新生成近似规则回滚。
_pf_txn_snapshot() {
    local dir="$1" with_nft="$2"
    _txn_snapshot_file "$dir" relay "$RELAY_CONFIG_FILE" &&
        _txn_snapshot_file "$dir" pf "$PF_METADATA_FILE" || return 1
    [ "$with_nft" != true ] || _txn_snapshot_nft "$dir" || return 1
    _txn_activate "$dir" pf
}

_pf_txn_restore() {
    _txn_restore_state "$1"
}

_pf_txn_cleanup() {
    _txn_cleanup "$1"
}

_pf_delete() {
    echo ""
    _info "=== 删除端口转发规则 ==="
    echo ""
    _pf_ensure_metadata

    local count=$(_pf_count)
    if [ "$count" -eq 0 ]; then
        _warn "暂无转发规则"; read -p "  按回车继续..."; return
    fi

    local ports=()
    local i=1
    while IFS=$'\t' read -r port name engine addr tport net_display; do
        [ -z "$port" ] && continue
        ports+=("$port")
        echo -e "  ${GREEN}[$i]${NC} 【${name}】:${CYAN}${port}${NC} -> ${CYAN}${addr}:${tport}${NC}  [${YELLOW}${net_display}${NC}]"
        i=$((i+1))
    done < <(jq -r 'to_entries[] | [.key, .value.name, .value.engine, .value.target_addr, (.value.target_port|tostring), .value.network_display] | @tsv' "$PF_METADATA_FILE" 2>/dev/null)

    echo ""
    read -p "  请输入要删除的序号 (0 取消): " sel
    if [[ ! "$sel" =~ ^[0-9]+$ ]] || [ "$sel" -lt 1 ] || [ "$sel" -gt "${#ports[@]}" ]; then
        [ "$sel" != "0" ] && _error "无效选择"
        return
    fi

    local selected_port="${ports[$((sel-1))]}"
    local sel_engine=$(jq -r ".\"$selected_port\".engine" "$PF_METADATA_FILE")
    local sel_addr=$(jq -r ".\"$selected_port\".target_addr" "$PF_METADATA_FILE")
    local sel_tport=$(jq -r ".\"$selected_port\".target_port" "$PF_METADATA_FILE")
    local sel_net=$(jq -r ".\"$selected_port\".network" "$PF_METADATA_FILE")
    local sel_resolved=$(jq -r ".\"$selected_port\".resolved_ip // empty" "$PF_METADATA_FILE")
    local sel_family=$(jq -r ".\"$selected_port\".target_family // empty" "$PF_METADATA_FILE")
    local del_dest="${sel_resolved:-$sel_addr}"
    [ -z "$sel_family" ] && sel_family=$(_pf_guess_target_family "$del_dest")

    local txn_dir delete_ok="false" updated_meta
    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    local with_nft=false
    [ "$sel_engine" = nftables ] && with_nft=true
    if ! _pf_txn_snapshot "$txn_dir" "$with_nft"; then
        _pf_txn_cleanup "$txn_dir"
        _state_lock_release
        return 1
    fi
    if [ "$sel_engine" == "nftables" ]; then
        if _pf_apply_nft_rules "delete" "$selected_port" "$del_dest" "$sel_tport" "$sel_net" "$sel_family" && _save_nftables_rules; then
            delete_ok="true"
        fi
    else
        if _pf_apply_singbox_rules "delete" "$selected_port" && _restart_checked; then
            delete_ok="true"
        fi
    fi

    updated_meta=$(jq --arg p "$selected_port" 'del(.[$p])' "$PF_METADATA_FILE") || delete_ok="false"
    if [ "$delete_ok" != "true" ] || ! _atomic_write_json "$PF_METADATA_FILE" "$updated_meta"; then
        if _txn_rollback "$txn_dir"; then
            _error "端口转发删除失败，已恢复原规则"
        fi
        _state_lock_release
        return 1
    fi
    local commit_rc=0
    _txn_finish "$txn_dir" || commit_rc=1
    _state_lock_release
    [ "$commit_rc" -eq 0 ] || return 1

    _success "已删除端口 ${selected_port} 的转发规则"
    _pf_auto_manage_dns_cron
    read -p "  按回车继续..."
    return 0
}

_pf_modify() {
    echo ""
    _info "=== 修改端口转发规则 ==="
    echo ""
    _pf_ensure_metadata

    local count=$(_pf_count)
    if [ "$count" -eq 0 ]; then
        _warn "暂无转发规则"; read -p "  按回车继续..."; return
    fi

    local ports=()
    local i=1
    while IFS=$'\t' read -r port name engine addr tport net_display; do
        [ -z "$port" ] && continue
        ports+=("$port")
        echo -e "  ${GREEN}[$i]${NC} 【${name}】:${CYAN}${port}${NC} -> ${CYAN}${addr}:${tport}${NC}  [${YELLOW}${net_display}${NC}]"
        i=$((i+1))
    done < <(jq -r 'to_entries[] | [.key, .value.name, .value.engine, .value.target_addr, (.value.target_port|tostring), .value.network_display] | @tsv' "$PF_METADATA_FILE" 2>/dev/null)

    echo ""
    read -p "  请输入要修改的序号 (0 取消): " sel
    if [[ ! "$sel" =~ ^[0-9]+$ ]] || [ "$sel" -lt 1 ] || [ "$sel" -gt "${#ports[@]}" ]; then
        [ "$sel" != "0" ] && _error "无效选择"
        return
    fi

    local selected_port="${ports[$((sel-1))]}"
    local old_engine=$(jq -r ".\"$selected_port\".engine" "$PF_METADATA_FILE")
    local old_name=$(jq -r ".\"$selected_port\".name" "$PF_METADATA_FILE")
    local old_addr=$(jq -r ".\"$selected_port\".target_addr" "$PF_METADATA_FILE")
    local old_tport=$(jq -r ".\"$selected_port\".target_port" "$PF_METADATA_FILE")
    local old_net=$(jq -r ".\"$selected_port\".network" "$PF_METADATA_FILE")

    echo ""
    echo -e "  当前规则: 【${old_name}】:${CYAN}${selected_port}${NC} -> ${CYAN}${old_addr}:${old_tport}${NC}"
    echo ""

    read -p "  新备注名称 (回车保持 ${old_name}): " new_name
    [ -z "$new_name" ] && new_name="$old_name"
    new_name="${new_name//\"/}"
    new_name="${new_name//\\/}"
    new_name="${new_name//#/}"

    read -p "  新目标地址 (回车保持 ${old_addr}): " new_addr
    [ -z "$new_addr" ] && new_addr="$old_addr"

    read -p "  新目标端口 (回车保持 ${old_tport}): " new_tport
    if [ -n "$new_tport" ]; then
        if [[ ! "$new_tport" =~ ^[0-9]+$ ]] || [ "$new_tport" -lt 1 ] || [ "$new_tport" -gt 65535 ]; then
            _error "无效端口，保持原值"; new_tport="$old_tport"
        fi
    else
        new_tport="$old_tport"
    fi

    local old_net_display=$(echo "$old_net" | tr '[:lower:]' '[:upper:]')
    [ "$old_net" == "tcp+udp" ] && old_net_display="TCP+UDP"

    _pf_detect_engine
    [ -n "$PF_ACCESS_HINT" ] && _info "$PF_ACCESS_HINT"
    echo ""
    echo -e "  当前协议: ${YELLOW}${old_net_display}${NC}"
    local new_net="$old_net"
    echo -e "    ${GREEN}[1]${NC} 仅 TCP  ${GREEN}[2]${NC} 仅 UDP  ${GREEN}[3]${NC} TCP+UDP  ${GREEN}[0]${NC} 不改"
    read -p "  请选择 [0-3] (默认不改): " proto_choice
    case "$proto_choice" in
        1) new_net="tcp" ;;
        2) new_net="udp" ;;
        3) new_net="tcp+udp" ;;
        *) ;;
    esac

    local new_net_display=$(echo "$new_net" | tr '[:lower:]' '[:upper:]')
    [ "$new_net" == "tcp+udp" ] && new_net_display="TCP+UDP"

    if [[ "$new_net" == "udp" || "$new_net" == "tcp+udp" ]]; then
        local hop_conflict
        hop_conflict=$(_pf_find_hy2_hop_conflict "$selected_port")
        if [ -n "$hop_conflict" ]; then
            local c_tag c_name c_range c_mode
            IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
            _error "UDP 转发入口端口 ${selected_port} 落在已有 HY2 端口跳跃范围 ${c_range} 内。"
            _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。请换端口或先调整该 HY2 跳跃范围。"
            read -p "  按回车继续..."; return
        fi
    fi

    local modify_rc=0
    _state_lock_acquire || return 1
    _pf_modify_apply "$selected_port" "$new_name" "$new_addr" "$new_tport" "$new_net" "$new_net_display" || modify_rc=1
    _state_lock_release
    [ "$modify_rc" -eq 0 ] || return 1

    _success "转发规则已修改并生效！"
    echo -e "  【${new_name}】本机端口: ${GREEN}${selected_port}${NC} -> 目标: ${GREEN}${new_addr}:${new_tport}${NC}  [${new_net_display}]"
    [ "$PF_PUBLISH_HINT" == "true" ] && echo -e "  ${YELLOW}提示: Docker/Podman 桥接网络下，请确保宿主机已发布 ${selected_port}/${new_net}${NC}"
    _pf_auto_manage_dns_cron
    read -p "  按回车继续..." || true
    return 0
}

_pf_modify_apply() {
    local port="$1" name="$2" addr="$3" tport="$4" net="$5" display="$6"
    local old_engine old_addr old_tport old_net old_dest old_family payload
    local family="" ip="" is_domain=false with_nft=false txn_dir rc=0
    payload=$(jq -er --arg p "$port" '.[$p] | select(. != null) |
        [.engine, .target_addr, (.target_port|tostring), .network,
         (.resolved_ip // .target_addr), (.target_family // "")] | @tsv' "$PF_METADATA_FILE") || return 1
    IFS=$'\t' read -r old_engine old_addr old_tport old_net old_dest old_family <<< "$payload"
    [ -n "$old_family" ] || old_family=$(_pf_guess_target_family "$old_dest")
    if [ "$PF_ENGINE" = nftables ]; then
        payload=$(_pf_prepare_nft_target "$addr") || return 1
        [ -n "$payload" ] || return 1
        IFS=$'\t' read -r family ip is_domain <<< "$payload"
    fi
    if [ "$old_engine" = nftables ] || [ "$PF_ENGINE" = nftables ]; then with_nft=true; fi
    txn_dir=$(_txn_begin) || return 1
    if ! _pf_txn_snapshot "$txn_dir" "$with_nft"; then
        _txn_cleanup "$txn_dir"
        return 1
    fi
    if [ "$old_engine" = nftables ]; then
        _pf_apply_nft_rules delete "$port" "$old_dest" "$old_tport" "$old_net" "$old_family" || rc=1
    else
        _pf_apply_singbox_rules delete "$port" || rc=1
    fi
    if [ "$rc" -eq 0 ]; then
        if [ "$PF_ENGINE" = nftables ]; then
            _pf_enable_forwarding &&
                _pf_apply_nft_rules add "$port" "$ip" "$tport" "$net" "$family" || rc=1
        else
            _pf_apply_singbox_rules add "$port" "$addr" "$tport" "$net" || rc=1
        fi
    fi
    if [ "$rc" -eq 0 ] && { [ "$old_engine" = singbox ] || [ "$PF_ENGINE" = singbox ]; }; then
        _restart_checked || rc=1
    fi
    if [ "$rc" -eq 0 ] && [ "$with_nft" = true ]; then
        _save_nftables_rules || rc=1
    fi
    if [ "$rc" -eq 0 ]; then
        _pf_store_metadata "$port" "$PF_ENGINE" "$name" "$addr" "$tport" "$net" "$display" "$family" "$ip" "$is_domain" || rc=1
    fi
    if [ "$rc" -ne 0 ]; then
        if _txn_rollback "$txn_dir"; then
            _error "修改失败，已恢复原规则"
        fi
        return 1
    fi
    _txn_finish "$txn_dir"
}

_pf_clear() {
    local count=$(_pf_count)
    if [ "$count" -eq 0 ]; then
        _warn "暂无转发规则"; read -p "  按回车继续..."; return
    fi

    echo ""
    _warn "确认清空全部 ${count} 条端口转发规则？（中转规则不受影响）"
    read -p "  (y/N): " confirm
    if [ "$confirm" != "y" ]; then return; fi

    local need_singbox_restart=false with_nft=false failed=false txn_dir rows rc=0
    _state_lock_acquire || return 1
    rows=$(jq -r 'to_entries[] | [.key, .value.engine, .value.target_addr, (.value.target_port|tostring), .value.network, (.value.resolved_ip // "null"), (.value.target_family // "null")] | @tsv' "$PF_METADATA_FILE") || {
        _state_lock_release
        return 1
    }
    if jq -e '[.[] | select(.engine == "nftables")] | length > 0' "$PF_METADATA_FILE" >/dev/null; then
        with_nft=true
    fi
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _pf_txn_snapshot "$txn_dir" "$with_nft"; then
        _txn_cleanup "$txn_dir"
        _state_lock_release
        return 1
    fi
    while IFS=$'\t' read -r port engine addr tport net resolved family; do
        [ -z "$port" ] && continue
        local del_dest="${resolved:-$addr}"
        [ "$del_dest" == "null" ] && del_dest="$addr"
        if [ -z "$family" ] || [ "$family" == "null" ]; then
            family=$(_pf_guess_target_family "$del_dest")
        fi

        if [ "$engine" == "nftables" ]; then
            _pf_apply_nft_rules "delete" "$port" "$del_dest" "$tport" "$net" "$family" || failed=true
        else
            _pf_apply_singbox_rules "delete" "$port" || failed=true
            need_singbox_restart=true
        fi
        [ "$failed" = false ] || break
    done <<< "$rows"

    if [ "$failed" = false ]; then
        _atomic_write_json "$PF_METADATA_FILE" '{}' || failed=true
        if [ "$with_nft" = true ]; then
            _save_nftables_rules || failed=true
        fi
        if [ "$need_singbox_restart" = true ]; then
            _restart_checked || failed=true
        fi
    fi

    if [ "$failed" = "true" ]; then
        if _txn_rollback "$txn_dir"; then
            _error "清空端口转发失败，已恢复原规则"
        fi
        _state_lock_release
        return 1
    fi

    _txn_finish "$txn_dir" || rc=1
    _state_lock_release
    [ "$rc" -eq 0 ] || return 1

    _success "所有端口转发规则已清空"
    _pf_auto_manage_dns_cron
    read -p "  按回车继续..." || true
    return 0
}

_pf_dns_log() {
    logger -t "pf-dns-refresh" -- "$1" 2>/dev/null || printf '%s\n' "[pf-dns-refresh] $1" >&2
}

_pf_dns_refresh() {
    local acquired=false rc=0
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != 1 ]; then
        _state_lock_acquire || return 1
        acquired=true
    fi
    _pf_dns_refresh_locked || rc=$?
    [ "$acquired" != true ] || _state_lock_release
    return "$rc"
}

_pf_dns_refresh_locked() {
    [ ! -f "$PF_METADATA_FILE" ] && return 0
    local refresh_list=""
    local refresh_status=0 txn_dir

    # 不使用“jq | while”管道，避免循环在子 Shell 中运行后丢失 updated 状态。
    refresh_list=$(mktemp /tmp/singboxlite-pf-dns.XXXXXX) || return 1
    if ! jq -r 'to_entries[] | select(.value.engine == "nftables" and .value.target_is_domain == true and .value.resolved_ip != null) | [.key, .value.target_addr, .value.resolved_ip, (.value.target_port|tostring), .value.network, (.value.target_family // "ipv4")] | @tsv' \
        "$PF_METADATA_FILE" > "$refresh_list" 2>/dev/null; then
        _pf_dns_log "读取端口转发元数据失败"
        rm -f "$refresh_list"
        return 1
    fi

    # sing-box 用户态转发或没有域名规则时不要求安装 nftables。
    if [ -s "$refresh_list" ] && ! command -v nft >/dev/null 2>&1; then
        _pf_dns_log "DDNS 刷新失败：找不到 nft 命令，请检查 nftables 安装及后台 PATH=$PATH；保留原规则"
        rm -f "$refresh_list"
        return 1
    fi

    while IFS=$'\t' read -r port addr old_ip tport network family; do
        [ -z "$port" ] && continue
        [ -z "$old_ip" ] || [ "$old_ip" == "null" ] && continue
        if [ -z "$family" ] || [ "$family" == "null" ]; then
            family="ipv4"
        fi

        local new_ip=""
        new_ip=$(_pf_resolve_domain_family "$addr" "$family")
        if [ -z "$new_ip" ]; then
            _pf_dns_log "域名 $addr 解析失败 ($family，端口 $port)，保留旧地址 $old_ip，等待下次重试"
            refresh_status=1
            continue
        fi
        [ "$new_ip" == "$old_ip" ] && continue

        _pf_dns_log "域名 $addr 的 IP 已变化: $old_ip -> $new_ip (端口 $port)"
        txn_dir=$(_txn_begin) || { refresh_status=1; break; }
        if ! _pf_txn_snapshot "$txn_dir" true; then
            _txn_cleanup "$txn_dir"
            refresh_status=1
            break
        fi
        if ! _pf_apply_nft_rules "add" "$port" "$new_ip" "$tport" "$network" "$family"; then
            refresh_status=1
            _pf_dns_log "更新端口 $port 的 nftables 规则失败，尝试恢复旧地址 $old_ip"
            _txn_rollback "$txn_dir" || break
            continue
        fi

        local refreshed_meta
        refreshed_meta=$(jq --arg p "$port" --arg ip "$new_ip" '.[$p].resolved_ip = $ip' "$PF_METADATA_FILE")
        if [ -z "$refreshed_meta" ] || ! _atomic_write_json "$PF_METADATA_FILE" "$refreshed_meta" ||
            ! _save_nftables_rules; then
            refresh_status=1
            _pf_dns_log "更新端口 $port 的元数据或持久化失败，尝试恢复旧地址 $old_ip"
            _txn_rollback "$txn_dir" || break
            continue
        fi

        if ! _txn_finish "$txn_dir"; then
            refresh_status=1
            break
        fi
        _pf_dns_log "端口 $port 已同步到 $new_ip:$tport ($network)"
    done < "$refresh_list"

    rm -f "$refresh_list"
    return "$refresh_status"
}

_pf_auto_manage_dns_cron() {
    [ ! -f "$PF_METADATA_FILE" ] && return 0

    local domain_count
    domain_count=$(jq '[to_entries[] | select(.value.engine == "nftables" and .value.target_is_domain == true and .value.resolved_ip != null)] | length' "$PF_METADATA_FILE" 2>/dev/null || echo 0)
    if [ "$domain_count" -gt 0 ]; then
        _pf_setup_dns_cron
    else
        _pf_remove_dns_cron
    fi
}

_pf_switch_engine_apply() {
    local port="$1" engine="$2" addr="$3" tport="$4" net="$5" dest="$6" family="$7"
    local txn_dir payload new_family new_ip is_domain updated_meta ok=false
    if [ "$engine" != nftables ]; then
        payload=$(_pf_prepare_nft_target "$addr") || return 1
        [ -n "$payload" ] || return 1
        IFS=$'\t' read -r new_family new_ip is_domain <<< "$payload"
    fi
    txn_dir=$(_txn_begin) || return 1
    if ! _pf_txn_snapshot "$txn_dir" true; then
        _pf_txn_cleanup "$txn_dir"
        _error "无法创建端口转发变更快照"
        return 1
    fi
    if [ "$engine" = nftables ]; then
        [ -n "$family" ] || family=$(_pf_guess_target_family "$dest")
        if _pf_apply_nft_rules delete "$port" "$dest" "$tport" "$net" "$family" &&
            _save_nftables_rules &&
            _pf_apply_singbox_rules add "$port" "$addr" "$tport" "$net" &&
            _restart_checked &&
            updated_meta=$(jq --arg p "$port" \
                '.[$p].engine = "singbox" | del(.[$p].resolved_ip, .[$p].target_family, .[$p].target_is_domain)' "$PF_METADATA_FILE") &&
            _atomic_write_json "$PF_METADATA_FILE" "$updated_meta"; then
            ok=true
        fi
    else
        if _pf_apply_singbox_rules delete "$port" && _restart_checked &&
            _pf_enable_forwarding &&
            _pf_apply_nft_rules add "$port" "$new_ip" "$tport" "$net" "$new_family" &&
            _save_nftables_rules &&
            updated_meta=$(jq --arg p "$port" --arg fam "$new_family" --arg ip "$new_ip" --argjson domain "$is_domain" \
                '.[$p].engine = "nftables" | .[$p].target_family = $fam | .[$p].resolved_ip = $ip |
                 if $domain then .[$p].target_is_domain = true else del(.[$p].target_is_domain) end' "$PF_METADATA_FILE") &&
            _atomic_write_json "$PF_METADATA_FILE" "$updated_meta"; then
            ok=true
        fi
    fi
    if [ "$ok" != true ]; then
        if _txn_rollback "$txn_dir"; then
            _error "引擎切换失败，已恢复原状态"
        fi
        return 1
    fi
    _txn_finish "$txn_dir"
}

_pf_switch_engine() {
    local rc=0
    _state_lock_acquire || return 1
    _pf_switch_engine_locked || rc=$?
    _state_lock_release
    return "$rc"
}

_pf_switch_engine_locked() {
    echo ""
    _info "=== 切换转发引擎 ==="
    echo ""
    _pf_ensure_metadata

    local count=$(_pf_count)
    if [ "$count" -eq 0 ]; then
        _warn "暂无转发规则"; read -p "  按回车继续..."; return
    fi

    local ports=()
    local i=1
    while IFS=$'\t' read -r port name engine addr tport net_display; do
        [ -z "$port" ] && continue
        ports+=("$port")
        if [ "$engine" == "nftables" ]; then
            echo -e "  ${GREEN}[$i]${NC} 【${name}】:${CYAN}${port}${NC} -> ${CYAN}${addr}:${tport}${NC}  [${YELLOW}${net_display}${NC}]  引擎: ${GREEN}nftables${NC}"
        else
            echo -e "  ${GREEN}[$i]${NC} 【${name}】:${CYAN}${port}${NC} -> ${CYAN}${addr}:${tport}${NC}  [${YELLOW}${net_display}${NC}]  引擎: ${YELLOW}singbox${NC}"
        fi
        i=$((i+1))
    done < <(jq -r 'to_entries[] | [.key, .value.name, .value.engine, .value.target_addr, (.value.target_port|tostring), .value.network_display] | @tsv' "$PF_METADATA_FILE" 2>/dev/null)

    echo ""
    read -p "  请输入要切换引擎的规则序号 (0 取消): " sel
    if [[ ! "$sel" =~ ^[0-9]+$ ]] || [ "$sel" -lt 1 ] || [ "$sel" -gt "${#ports[@]}" ]; then
        [ "$sel" != "0" ] && _error "无效选择"
        return
    fi

    local selected_port="${ports[$((sel-1))]}"
    local cur_engine=$(jq -r ".\"$selected_port\".engine" "$PF_METADATA_FILE")
    local cur_name=$(jq -r ".\"$selected_port\".name" "$PF_METADATA_FILE")
    local cur_addr=$(jq -r ".\"$selected_port\".target_addr" "$PF_METADATA_FILE")
    local cur_tport=$(jq -r ".\"$selected_port\".target_port" "$PF_METADATA_FILE")
    local cur_net=$(jq -r ".\"$selected_port\".network" "$PF_METADATA_FILE")
    local cur_net_display=$(jq -r ".\"$selected_port\".network_display" "$PF_METADATA_FILE")
    local cur_resolved=$(jq -r ".\"$selected_port\".resolved_ip // empty" "$PF_METADATA_FILE")
    local cur_family=$(jq -r ".\"$selected_port\".target_family // empty" "$PF_METADATA_FILE")
    local cur_del_dest="${cur_resolved:-$cur_addr}"

    echo ""
    if [ "$cur_engine" == "nftables" ]; then
        echo -e "  当前引擎: ${GREEN}nftables${NC}  ->  切换目标: ${YELLOW}singbox${NC}"
        echo -e "  ${YELLOW}规则: 【${cur_name}】:${selected_port} -> ${cur_addr}:${cur_tport} [${cur_net_display}]${NC}"
        echo ""
        read -p "  确认将此规则从 nftables 切换到 singbox 用户态转发？(y/N): " confirm
        [ "$confirm" != "y" ] && return

        _pf_switch_engine_apply "$selected_port" "$cur_engine" "$cur_addr" "$cur_tport" "$cur_net" "$cur_del_dest" "$cur_family" || return 1

        _success "已切换到 singbox 引擎，规则生效！"
        echo -e "  ${YELLOW}注意: singbox 用户态转发 UDP 性能低于 nftables，但兼容性更好（如 QUIC/Hysteria2）${NC}"

    else
        # singbox -> nftables
        echo -e "  当前引擎: ${YELLOW}singbox${NC}  ->  切换目标: ${GREEN}nftables${NC}"
        echo -e "  ${YELLOW}规则: 【${cur_name}】:${selected_port} -> ${cur_addr}:${cur_tport} [${cur_net_display}]${NC}"
        echo ""

        # 先检测 nftables 是否可用
        _pf_detect_engine
        if [ "$PF_ENGINE" != "nftables" ]; then
            _error "当前环境无法使用 nftables 引擎（缺少 netfilter 权限），无法切换"
            read -p "  按回车继续..."; return
        fi

        if [[ "$cur_net" == "udp" || "$cur_net" == "tcp+udp" ]]; then
            local hop_conflict
            hop_conflict=$(_pf_find_hy2_hop_conflict "$selected_port")
            if [ -n "$hop_conflict" ]; then
                local c_tag c_name c_range c_mode
                IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                _error "UDP 转发入口端口 ${selected_port} 落在已有 HY2 端口跳跃范围 ${c_range} 内。"
                _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。请换端口或先调整该 HY2 跳跃范围。"
                read -p "  按回车继续..."; return
            fi
        fi

        read -p "  确认将此规则从 singbox 切换到 nftables 内核转发？(y/N): " confirm
        [ "$confirm" != "y" ] && return

        _pf_switch_engine_apply "$selected_port" "$cur_engine" "$cur_addr" "$cur_tport" "$cur_net" "$cur_del_dest" "$cur_family" || return 1

        _success "已切换到 nftables 引擎，规则生效！"
    fi

    _pf_auto_manage_dns_cron
    read -p "  按回车继续..."
    return 0
}

_port_forward_menu() {
    _relay_write_boundary || return 1
    # 进入菜单时同步修复已有 DDNS 规则的 cron 周期和脚本路径。
    _pf_auto_manage_dns_cron
    while true; do
        _relay_write_boundary || return 1
        clear
        local count=$(_pf_count)
        echo -e "${CYAN}"
        echo "  ╔═══════════════════════════════════════╗"
        echo -e "  ║    端口转发管理 (当前规则: ${GREEN}${count}${CYAN} 条)      ║"
        echo "  ╠═══════════════════════════════════════╣"
        echo -e "  ║  ${GREEN}[1]${CYAN} 添加转发规则                     ║"
        echo -e "  ║  ${GREEN}[2]${CYAN} 查看当前转发规则                 ║"
        echo -e "  ║  ${GREEN}[3]${CYAN} 修改转发规则                     ║"
        echo -e "  ║  ${GREEN}[4]${CYAN} 删除转发规则                     ║"
        echo -e "  ║  ${GREEN}[5]${CYAN} 切换转发引擎                     ║"
        echo -e "  ║  ${RED}[6]${CYAN} 清空所有转发规则                 ║"
        echo -e "  ║  ${YELLOW}[0]${CYAN} 返回上级菜单                     ║"
        echo "  ╚═══════════════════════════════════════╝"
        echo -e "${NC}"
        
        read -p "  请输入选项 [0-6]: " pf_choice
        case "$pf_choice" in
            1) _pf_add ;;
            2) _pf_view ;;
            3) _pf_modify ;;
            4) _pf_delete ;;
            5) _pf_switch_engine ;;
            6) _pf_clear ;;
            0) return ;;
            *) _error "无效输入"; sleep 1 ;;
        esac
    done
}


_menu() {
    _check_root || return 1
    _relay_recover_pending || return 1
    _relay_assert_no_foreign_pending || return 1
    _check_deps || return 1
    _install_yq || return 1
    _init_relay_dirs || return 1

    while true; do
        _relay_write_boundary || return 1
        clear
        # ASCII Logo (对齐主脚本)
        echo -e "${CYAN}"
        echo '  ____  _             ____            '
        echo ' / ___|(_)_ __   __ _| __ )  _____  __'
        echo ' \___ \| | '\''_ \ / _` |  _ \ / _ \ \/ /'
        echo '  ___) | | | | | (_| | |_) | (_) >  < '
        echo ' |____/|_|_| |_|\__, |____/ \___/_/\_\'
        echo '                |___/    Lite Manager '
        echo -e "${NC}"

        # 标题框
        echo -e "${CYAN}"
        echo "  ╔═══════════════════════════════════════╗"
        echo "  ║       singbox-lite 进阶转发管理       ║"
        echo "  ║                (v35)                  ║"
        echo "  ╚═══════════════════════════════════════╝"
        echo -e "${NC}"

        # 获取系统信息与服务状态
        local os_info="Linux"
        [ -f /etc/os-release ] && os_info=$(grep -E "^NAME=" /etc/os-release | cut -d'"' -f2 | head -1)
        
        local service_status="${RED}○ 已停止${NC}"
        local service_name="sing-box"
        [ -f "/etc/systemd/system/sing-box-relay.service" ] && service_name="sing-box-relay"
        
        if [ "$INIT_SYSTEM" == "systemd" ]; then
            systemctl is-active --quiet "$service_name" && service_status="${GREEN}● 运行中${NC}"
        elif [ "$INIT_SYSTEM" == "openrc" ]; then
            rc-service "$service_name" status 2>/dev/null | grep -q "started" && service_status="${GREEN}● 运行中${NC}"
        else
            _is_pid_file_running_cmd "$SINGBOX_PID_FILE" "$SINGBOX_BIN" && service_status="${GREEN}● 运行中${NC}"
        fi

        echo -e "  系统版本: ${CYAN}${os_info}${NC}"
        echo -e "  中转服务: ${service_status} (${service_name})"
        echo ""
        echo -e "  ${CYAN}【基础配置】${NC}"
        echo -e "    ${GREEN}[1]${NC} 落地机：生成全协议 Token"
        echo -e "    ${GREEN}[2]${NC} 中转机：通过 Token 导入规则"
        echo -e "    ${GREEN}[3]${NC} 中转机：导入第三方节点"
        echo ""
        echo -e "  ${CYAN}【链路管理】${NC}"
        echo -e "    ${GREEN}[4]${NC} 查看当前中转链路"
        echo -e "    ${GREEN}[5]${NC} 删除指定中转路由"
        echo -e "    ${GREEN}[6]${NC} 修改中转监听端口"
        echo -e "    ${RED}[7]${NC} 清空所有中转配置"
        echo ""
        echo -e "  ${CYAN}【端口转发】${NC}"
        echo -e "    ${GREEN}[8]${NC} 端口转发管理"
        echo ""
        echo -e "  ${CYAN}【凭据管理】${NC}"
        echo -e "    ${GREEN}[9]${NC} 落地机：撤销中转专属凭据"
        echo -e "    ${GREEN}[10]${NC} 中转机：待回收凭据清单"
        echo ""
        echo -e "  ─────────────────────────────────────────"
        echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
        echo ""
        read -p "  请输入选项 [0-10]: " choice || break
        case $choice in
            1) _landing_config ;;
            2) _relay_config ;;
            3) _import_link_config ;;
            4) _view_relays ;;
            5) _delete_relay ;;
            6) _modify_relay_port ;;
            7) echo ""; _warn "确认清空所有中转配置?"; read -p "  (y/N): " cn;
               if [ "$cn" == "y" ]; then
                   _clear_all_relays
               fi ;;
            8) _port_forward_menu ;;
            9) _relay_scope_revoke ;;
            10) _relay_refs_menu ;;
            0) break ;;
            *) _error "无效输入"; sleep 1 ;;
        esac
    done
}
# --- WARP 出口 ---
# 参考 sing-box-yg 的分流思路，但不引入任何第三方二进制：密钥由
# `sing-box generate wg-keypair` 本地生成，凭据直接向 Cloudflare 注册接口换取。
# sing-box 1.11 起 wireguard outbound 已废弃，因此出口以 endpoint 形态写入
# relay.json（覆盖层），不创建 TUN、不改系统路由与防火墙，卸载即完全回退。
# 注意：endpoint 上的 domain_strategy 在 1.12 废弃、1.13 直接 FATAL 拒绝，
# 所以地址族只能靠 address 与 peers[].allowed_ips 表达，不能用该字段。
WARP_DIR="${SINGBOX_DIR}/warp"
WARP_REG_FILE="${WARP_DIR}/registration.json"
WARP_RULES_FILE="${WARP_DIR}/rules.json"
WARP_NODES_FILE="${WARP_DIR}/nodes.json"
WARP_TAG="warp"
WARP_MIN_VERSION="1.11.0"
# WARP 入口是任播地址；用字面 IP 可以完全不依赖 DNS 解析。
# IPv4 与 IPv6 入口服务同一账号，但「传输」能不能通取决于本机：
# 纯 IPv6 或 CGNAT 出口的主机往 IPv4 的 UDP 2408 常被运营商直接丢弃。
WARP_PEER_PORTS="2408 4500 500"
WARP_PEER_CANDIDATES_V4="162.159.192.1 162.159.193.1 188.114.97.1"
WARP_PEER_CANDIDATES_V6="2606:4700:d0::a29f:c001 2606:4700:d1::a29f:c001"
WARP_PEER_DEFAULT_HOST="162.159.192.1"
WARP_PEER_DEFAULT_PORT="2408"
# 端到端首包超过该值就当作「能握手但不好用」，继续找更快的入口。
WARP_SLOW_MS="${WARP_SLOW_MS:-2000}"
WARP_API_REG_URL="https://api.cloudflareclient.com/v0a2158/reg"
WARP_API_CLIENT_VERSION="a-6.10-2158"
WARP_TRACE_URL="https://www.cloudflare.com/cdn-cgi/trace"

_warp_version_ge() { # 实测版本 最低版本
    local have="$1" need="$2" i ha he
    for i in 1 2 3; do
        ha=$(printf '%s' "$have" | cut -d. -f"$i")
        he=$(printf '%s' "$need" | cut -d. -f"$i")
        ha=${ha%%[!0-9]*}; he=${he%%[!0-9]*}
        [ -n "$ha" ] || ha=0
        [ -n "$he" ] || he=0
        [ "$ha" -gt "$he" ] && return 0
        [ "$ha" -lt "$he" ] && return 1
    done
    return 0
}

_warp_core_version() {
    [ -x "$SINGBOX_BIN" ] || return 1
    "$SINGBOX_BIN" version 2>/dev/null | sed -n 's/^sing-box version \([0-9][0-9.]*\).*/\1/p' | head -n 1
}

# 版本门槛前置：endpoints 语法在 1.11 之前不存在，硬写只会得到难懂的解析报错。
_warp_require_core() {
    local ver
    if ! ver=$(_warp_core_version) || [ -z "$ver" ]; then
        _error "未检测到可用的 sing-box 核心: ${SINGBOX_BIN}"
        return 1
    fi
    if ! _warp_version_ge "$ver" "$WARP_MIN_VERSION"; then
        _error "WARP 出口需要 sing-box >= v${WARP_MIN_VERSION}，当前 v${ver}"
        _warn "请先通过主菜单【核心管理】-> [15] 安装或更新 Sing-box 核心"
        return 1
    fi
    return 0
}

# 带额外 jq 参数的原子写入：_atomic_modify_json 不支持 --arg/--argjson，
# 而 WARP 的过滤表达式必须靠参数注入 JSON，避免拼接引号出错。
_warp_jq_apply() { # 文件 过滤表达式 [jq 参数...]
    local file="$1" filter="$2"
    [ "${RELAY_TX_BLOCKED:-0}" = 0 ] || return 1
    shift 2
    [ -f "$file" ] || return 1
    local acquired="false" tmp rc=0
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != "1" ]; then
        _state_lock_acquire || return 1
        acquired="true"
    fi
    tmp=$(_make_same_dir_tmp "$file") || rc=1
    if [ "$rc" -eq 0 ] && jq "$@" "$filter" "$file" > "$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$file"; then
        :
    else
        _error "修改 WARP 配置失败: $file"
        [ -n "$tmp" ] && rm -f -- "$tmp"
        rc=1
    fi
    [ "$acquired" = "true" ] && _state_lock_release
    return "$rc"
}

_warp_random_id() { # 长度
    tr -dc 'A-Za-z0-9' < /dev/urandom 2>/dev/null | head -c "$1"
}

# Cloudflare 的 client_id 是 3 字节二进制经 base64 编码的结果，
# WARP 的三元组 reserved 必须与之一致，否则握手会被丢包。
_warp_reserved_from_client_id() {
    local cid="$1" bytes
    if [ -z "$cid" ]; then echo '[]'; return 0; fi
    bytes=$(printf '%s' "$cid" | base64 -d 2>/dev/null | od -An -tu1 | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')
    if [ -z "$bytes" ]; then echo '[]'; return 0; fi
    printf '[%s]' "$(printf '%s' "$bytes" | tr ' ' ',')"
}

_warp_gen_keypair() {
    local kp
    kp=$("$SINGBOX_BIN" generate wg-keypair 2>/dev/null) || return 1
    WARP_PRIV_KEY=$(printf '%s\n' "$kp" | sed -n 's/^PrivateKey:[[:space:]]*//p' | head -n 1)
    WARP_PUB_KEY=$(printf '%s\n' "$kp" | sed -n 's/^PublicKey:[[:space:]]*//p' | head -n 1)
    [ -n "$WARP_PRIV_KEY" ] && [ -n "$WARP_PUB_KEY" ]
}

# 独立成函数是为了让测试用替身覆盖：CI 不允许访问外网。
_warp_api_register() { # 公钥 -> stdout 输出注册响应
    local pub_key="$1" install_id fcm_token tos body
    install_id=$(_warp_random_id 22)
    fcm_token="${install_id}:APA91b$(_warp_random_id 134)"
    tos=$(date -u +"%Y-%m-%dT%H:%M:%S.000Z")
    body=$(jq -cn --arg key "$pub_key" --arg iid "$install_id" --arg fcm "$fcm_token" --arg tos "$tos" \
        '{key:$key, install_id:$iid, fcm_token:$fcm, tos:$tos, model:"Linux", serial_number:$iid, locale:"zh_CN"}') || return 1
    curl --silent --show-error --location --max-time 30 \
        --request POST "$WARP_API_REG_URL" \
        --header 'User-Agent: okhttp/3.12.1' \
        --header "CF-Client-Version: ${WARP_API_CLIENT_VERSION}" \
        --header 'Content-Type: application/json' \
        --data "$body"
}

_warp_valid_domain() {
    local d="$1"
    [ -n "$d" ] || return 1
    [ "${#d}" -le 253 ] || return 1
    [[ "$d" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]
}

_warp_valid_cidr() {
    local c="$1" addr prefix octet colons
    local -a octets
    [ -n "$c" ] || return 1
    addr="$c"
    prefix=""
    if [[ "$c" == */* ]]; then
        addr="${c%%/*}"
        prefix="${c##*/}"
        [[ "$prefix" =~ ^[0-9]{1,3}$ ]] || return 1
    fi
    if [[ "$addr" == *:* ]]; then
        [[ "$addr" =~ ^[0-9A-Fa-f:]+$ ]] || return 1
        colons="${addr//[^:]/}"
        [ "${#colons}" -le 7 ] || return 1
        [ -z "$prefix" ] || [ "$prefix" -le 128 ] || return 1
        return 0
    fi
    IFS='.' read -r -a octets <<< "$addr"
    [ "${#octets[@]}" -eq 4 ] || return 1
    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^[0-9]{1,3}$ ]] || return 1
        [ "$octet" -le 255 ] || return 1
    done
    [ -z "$prefix" ] || [ "$prefix" -le 32 ] || return 1
    return 0
}

_warp_ensure_state_files() {
    mkdir -p "$WARP_DIR" && chmod 700 "$WARP_DIR" 2>/dev/null || {
        _error "无法创建 WARP 状态目录: $WARP_DIR"
        return 1
    }
    [ -s "$WARP_RULES_FILE" ] || { _atomic_write_json "$WARP_RULES_FILE" '{"domain_suffix":[],"ip_cidr":[]}' || return 1; }
    [ -s "$WARP_NODES_FILE" ] || { _atomic_write_json "$WARP_NODES_FILE" '[]' || return 1; }
    return 0
}
# 由注册信息推导 endpoint。地址族只改 address 与 allowed_ips；
# 绝不写 domain_strategy（1.12 废弃、1.13 FATAL）。
_warp_build_endpoint_json() {
    [ -s "$WARP_REG_FILE" ] || { echo 'null'; return 0; }
    jq -c --arg tag "$WARP_TAG" '
        . as $r
        | ($r.address_family // "both") as $af
        | ($r.peer_address // "162.159.192.1") as $host
        | (($r.peer_port // 2408) | tonumber) as $port
        | {
            type: "wireguard",
            tag: $tag,
            private_key: $r.private_key,
            mtu: 1280,
            address: (
                (if ($af != "ipv6") and (($r.address_v4 // "") != "") then [($r.address_v4 + "/32")] else [] end)
                + (if ($af != "ipv4") and (($r.address_v6 // "") != "") then [($r.address_v6 + "/128")] else [] end)
            ),
            peers: [{
                address: $host,
                port: $port,
                public_key: $r.peer_public_key,
                reserved: ($r.reserved // [0,0,0]),
                allowed_ips: (
                    (if $af != "ipv6" then ["0.0.0.0/0"] else [] end)
                    + (if $af != "ipv4" then ["::/0"] else [] end)
                )
            }]
          }
    ' "$WARP_REG_FILE" 2>/dev/null
}

_warp_candidate_inbounds() {
    local tags
    [ -s "$MAIN_CONFIG_FILE" ] || return 0
    tags=$(jq -r '(.inbounds // [])[].tag // empty | select(test("^(argo-|pf-in-)") | not)' "$MAIN_CONFIG_FILE" 2>/dev/null) || return 1
    [ -z "$tags" ] || printf '%s\n' "$tags" | tr -d '\r' | sort -u
}

_warp_endpoint_installed() {
    [ -s "$RELAY_CONFIG_FILE" ] || return 1
    jq -e --arg t "$WARP_TAG" '[.endpoints[]? | select(.tag == $t)] | length > 0' "$RELAY_CONFIG_FILE" >/dev/null 2>&1
}

# 同一入站不能既做中转入口又做 WARP 节点分流：
# 规则按顺序首条命中生效，并存会造成菜单显示两条、实际只有一条生效。
_warp_inbound_bound_to_relay() {
    local in_tag="$1"
    [ -s "$RELAY_CONFIG_FILE" ] || return 1
    jq -e --arg in "$in_tag" '
        [ (.route.rules // [])[]
          | select(((.outbound // "") | startswith("relay-out-")))
          | (.inbound // [])
          | (if type == "array" then .[] else . end) ]
        | index($in) != null
    ' "$RELAY_CONFIG_FILE" >/dev/null 2>&1
}

_warp_inbound_bound_to_warp() {
    local in_tag="$1"
    [ -s "$WARP_NODES_FILE" ] || return 1
    jq -e --arg in "$in_tag" 'index($in) != null' "$WARP_NODES_FILE" >/dev/null 2>&1
}

_warp_pick_free_port() {
    local i p
    for i in 1 2 3 4 5 6 7 8 9 10; do
        p=$(( (RANDOM % 20000) + 40000 ))
        if command -v ss >/dev/null 2>&1; then
            if ! ss -tln 2>/dev/null | awk '{print $4}' | grep -q ":${p}$"; then
                printf '%s' "$p"
                return 0
            fi
        else
            printf '%s' "$p"
            return 0
        fi
    done
    return 1
}

_warp_global_ipv4() {
    command -v ip >/dev/null 2>&1 || return 1
    ip -4 addr show scope global 2>/dev/null | sed -n 's/.*inet \([0-9.]*\)\/.*/\1/p' | head -n 1
}

_warp_global_ipv6() {
    command -v ip >/dev/null 2>&1 || return 1
    ip -6 addr show scope global 2>/dev/null | sed -n 's/.*inet6 \([0-9a-fA-F:]*\)\/.*/\1/p' \
        | grep -v '^fe80' | head -n 1
}

# 私网 / CGNAT 的 IPv4 说明出站要过运营商 NAT，
# WARP 的 UDP 2408 在这种链路上经常被直接丢弃（实测可复现）。
_warp_ipv4_is_private() {
    case "$1" in
        10.*|192.168.*) return 0 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
        100.6[4-9].*|100.[7-9][0-9].*|100.1[0-2][0-9].*) return 0 ;;
        *) return 1 ;;
    esac
}

# 传输地址族与「隧道内地址族」是两件独立的事，这里只决定往哪连。
# 纯 IPv6 主机直接用 IPv6 入口；IPv4 为 CGNAT/私网且有原生 IPv6 时优先 IPv6；
# 其余情况先试 IPv4，再兜底试 IPv6。
# 端口同样是候选维度：实测有主机丢 2408 但 500/4500 正常，只试 2408 会误判为不可用。
_warp_peer_candidates() {
    local v4 v6 ip port
    v4=$(_warp_global_ipv4)
    v6=$(_warp_global_ipv6)
    if [ -z "$v4" ]; then
        for ip in $WARP_PEER_CANDIDATES_V6; do
            for port in $WARP_PEER_PORTS; do printf '%s %s\n' "$ip" "$port"; done
        done
        return 0
    fi
    if [ -n "$v6" ] && _warp_ipv4_is_private "$v4"; then
        for ip in $WARP_PEER_CANDIDATES_V6 $WARP_PEER_CANDIDATES_V4; do
            for port in $WARP_PEER_PORTS; do printf '%s %s\n' "$ip" "$port"; done
        done
        return 0
    fi
    for ip in $WARP_PEER_CANDIDATES_V4; do
        for port in $WARP_PEER_PORTS; do printf '%s %s\n' "$ip" "$port"; done
    done
    if [ -n "$v6" ]; then
        for ip in $WARP_PEER_CANDIDATES_V6; do
            for port in $WARP_PEER_PORTS; do printf '%s %s\n' "$ip" "$port"; done
        done
    fi
    return 0
}

_warp_set_peer() { # 地址 端口
    _warp_jq_apply "$WARP_REG_FILE" '.peer_address = $h | .peer_port = $p' \
        --arg h "$1" --argjson p "$2"
}

# 逐个尝试「地址 × 端口」，把第一个既能握手、转发又不异常慢的写回注册信息。
# 不依赖「有 IPv4 地址就等于 UDP 可用」这类假设，以实测为准。
# 只握手成功但转发极慢的入口（实测出现过 3 秒首包）先记为备选，继续找更快的。
_warp_select_peer() {
    local host port orig_addr orig_port chosen_addr="" chosen_port="" cands
    local slow_addr="" slow_port="" slow_ms="" ms first pref_v6="false" cur_v6="false"
    orig_addr=$(jq -r '.peer_address // empty' "$WARP_REG_FILE" 2>/dev/null)
    orig_port=$(jq -r '.peer_port // empty' "$WARP_REG_FILE" 2>/dev/null)
    cands=$(_warp_peer_candidates)
    first=$(printf '%s\n' "$cands" | head -n 1)
    case "$first" in *:*) pref_v6="true" ;; esac
    case "$orig_addr" in *:*) cur_v6="true" ;; esac
    # 已记录的组合先试：重探多半只是网络变了，常见情况可从十几秒压到 1 秒。
    # 但只在它与当前首选地址族一致时才提前——否则一次「强制 IPv4」的探测
    # 会把 IPv4 入口粘住，压过「CGNAT 主机应优先 IPv6」的偏好。
    if [ -n "$orig_addr" ] && [ -n "$orig_port" ] \
        && [ "$pref_v6" = "$cur_v6" ] \
        && printf '%s\n' "$cands" | grep -qxF -- "${orig_addr} ${orig_port}"; then
        cands=$(printf '%s\n' "${orig_addr} ${orig_port}"; printf '%s\n' "$cands" | grep -vxF -- "${orig_addr} ${orig_port}")
    fi
    _info "正在探测可用的 WARP 入口（地址 × 端口）..."
    while read -r host port; do
        [ -n "$host" ] || continue
        if ! _warp_set_peer "$host" "$port"; then
            [ -n "$orig_addr" ] && _warp_set_peer "$orig_addr" "${orig_port:-2408}"
            return 1
        fi
        # 探测期把单次预算压短：握手要么几秒内完成，要么就不通，
        # 否则 15 个候选在失败路径上会累积成几分钟。
        if WARP_PROBE_TRIES="${WARP_SELECT_PROBE_TRIES:-3}" \
            WARP_PROBE_MAX_TIME="${WARP_SELECT_MAX_TIME:-3}" _warp_selfcheck; then
            ms="${WARP_TRACE_MS:-0}"
            if [ "$ms" -le "$WARP_SLOW_MS" ]; then
                chosen_addr="$host"
                chosen_port="$port"
                break
            fi
            _warn "入口 ${host}:${port} 可握手但转发很慢（${ms}ms），继续找更快的"
            if [ -z "$slow_addr" ]; then
                slow_addr="$host"
                slow_port="$port"
                slow_ms="$ms"
            fi
        else
            _warn "入口 ${host}:${port} 不可达，尝试下一个"
        fi
    done <<< "$cands"
    # 没有低延迟入口时退而用能握手的那个，总比完全不可用强。
    if [ -z "$chosen_addr" ] && [ -n "$slow_addr" ]; then
        chosen_addr="$slow_addr"
        chosen_port="$slow_port"
        _warn "未找到低延迟入口，改用 ${chosen_addr}:${chosen_port}（首包 ${slow_ms}ms）"
    fi
    if [ -z "$chosen_addr" ]; then
        [ -n "$orig_addr" ] && _warp_set_peer "$orig_addr" "${orig_port:-2408}"
        _error "所有 WARP 入口（地址 × 端口）均不可达"
        _warn "请确认主机允许出站 UDP 2408/4500/500，或换一台机器再试"
        return 1
    fi
    if ! _warp_set_peer "$chosen_addr" "$chosen_port"; then
        return 1
    fi
    _success "已选用 WARP 入口: ${chosen_addr}:${chosen_port}"
    return 0
}

# 重建 relay.json 中的 WARP 部分：先摘掉全部 warp 归属对象再按状态文件重排。
# 规则顺序为「其他规则 → 节点规则 → 域名规则 → IP 规则」，节点规则优先，
# 保证「整条节点流量走 WARP」的语义不受域名规则影响。
_warp_sync_relay() { # [drop] 强行摘除该出口（卸载时用）
    local mode="${1:-keep}" ep_json rules_json nodes_json cands tags
    if [ "$mode" = "drop" ]; then
        ep_json="null"
        rules_json='{"domain_suffix":[],"ip_cidr":[]}'
        nodes_json='[]'
        cands='[]'
    else
        ep_json=$(_warp_build_endpoint_json 2>/dev/null) && [ -n "$ep_json" ] || {
            _error "无法读取 WARP 注册状态"
            return 1
        }
        # 地址族可能把该账号唯一可用的地址排除掉，此时写空的 address
        # 会让 endpoint 无法启动，必须在落盘前拦住。
        if [ "$ep_json" != "null" ] \
            && [ "$(printf '%s' "$ep_json" | jq -r '.address | length' 2>/dev/null)" = "0" ]; then
            _error "当前出口地址族没有任何可用地址，请先在 [5] 切换地址族"
            return 1
        fi
        rules_json=$(jq -c '{domain_suffix: ((.domain_suffix // []) | map(select(type == "string"))), ip_cidr: ((.ip_cidr // []) | map(select(type == "string")))}' "$WARP_RULES_FILE" 2>/dev/null) &&
            nodes_json=$(jq -c '[.[]? | select(type == "string")]' "$WARP_NODES_FILE" 2>/dev/null) &&
            tags=$(_warp_candidate_inbounds) &&
            cands=$(printf '%s\n' "$tags" | jq -R -s -c 'split("\n") | map(select(length > 0))' 2>/dev/null) || {
            _error "无法读取 WARP 分流状态或主配置，已取消同步"
            return 1
        }
    fi
    _warp_jq_apply "$RELAY_CONFIG_FILE" '
        ($ep // null) as $e
        | ($rules.domain_suffix // []) as $ds
        | ($rules.ip_cidr // []) as $ip
        | ([ $nodes[]? | select(. as $n | ($cands | index($n)) != null) ]) as $ns
        | .route = (.route // {"rules": []})
        | .route.rules = [ (.route.rules // [])[] | select(((.outbound // "") == $tag) | not) ]
        | .endpoints = [ (.endpoints // [])[] | select((.tag // "") != $tag) ]
        | .route.rules as $base
        | if $e == null then .
          else
            .endpoints = (.endpoints + [$e])
            | .route.rules = (
                $base
                + [ $ns[] | {inbound: [.], outbound: $tag} ]
                + (if ($ds | length) > 0 then [{"domain_suffix": $ds, "outbound": $tag}] else [] end)
                + (if ($ip | length) > 0 then [{"ip_cidr": $ip, "outbound": $tag}] else [] end)
              )
          end
    ' --arg tag "$WARP_TAG" --argjson ep "$ep_json" --argjson rules "$rules_json" --argjson nodes "$nodes_json" --argjson cands "$cands"
}
# 出口自检：用临时 sing-box 进程实际拨号并回读 cdn-cgi/trace。
# `sing-box check` 只校验结构、不校验 outbound 引用，因此不能替代真实探测。
_warp_probe_config() { # 配置文件 端口
    local ep_json
    ep_json=$(_warp_build_endpoint_json 2>/dev/null) || return 1
    [ -n "$ep_json" ] && [ "$ep_json" != "null" ] || return 1
    jq -n --argjson ep "$ep_json" --argjson port "$2" '{
          log: {level: "warn"},
          dns: {servers: [{type: "local", tag: "dns-local"}], final: "dns-local", strategy: "prefer_ipv4"},
          inbounds: [{type: "socks", tag: "warp-probe-in", listen: "127.0.0.1", listen_port: $port}],
          endpoints: [$ep],
          route: {rules: [], final: $ep.tag}
        }' > "$1"
}

_warp_probe_verdict() { # 端口
    local port="$1" elapsed trace
    elapsed=$(curl -s --max-time "${WARP_PROBE_MAX_TIME:-4}" --socks5-hostname "127.0.0.1:${port}" \
        -o "${PROBE_DIR}/trace.out" -w '%{time_total}' "$WARP_TRACE_URL" 2>/dev/null)
    trace=$(cat "${PROBE_DIR}/trace.out" 2>/dev/null)
    if ! printf '%s' "$trace" | grep -qE '^warp=(on|plus)'; then
        PROBE_FAIL_MSG="WARP 出口自检失败：无法经 WARP 访问 ${WARP_TRACE_URL}"
        return 1
    fi
    WARP_TRACE_RESULT=$(printf '%s' "$trace" | grep -E '^(warp|ip|loc)=' | tr '\n' ' ')
    # 首包耗时用于判断「能握手但转发慢」，供入口选择排掉慢入口。
    WARP_TRACE_MS=$(awk -v t="${elapsed:-0}" 'BEGIN { printf "%d", t * 1000 }' 2>/dev/null)
    [ -n "$WARP_TRACE_MS" ] || WARP_TRACE_MS=0
    [ "${WARP_PROBE_VERBOSE:-}" = "verbose" ] && PROBE_MSG="出口自检通过: ${WARP_TRACE_RESULT}（首包 ${WARP_TRACE_MS}ms）"
    return 0
}

_warp_selfcheck() { # [verbose]
    # 预检保持静默：入口选择会对十几个候选逐个调用，缺核心或缺注册时不必刷屏。
    [ -x "$SINGBOX_BIN" ] || return 1
    [ -s "$WARP_REG_FILE" ] || return 1
    WARP_PROBE_VERBOSE="${1:-}"
    _probe_run _warp_probe_config _warp_probe_verdict "${WARP_PROBE_TRIES:-12}" "WARP 出口自检"
}

_warp_commit() { # [yes|no] 是否执行出口自检 [keep|drop] 是否摘除出口
    local want_check="${1:-yes}" sync_mode="${2:-keep}" txn_dir rc=0
    if [ "$#" -ge 2 ]; then shift 2; else shift "$#"; fi
    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _txn_snapshot_file "$txn_dir" relay "$RELAY_CONFIG_FILE" ||
        ! _txn_snapshot_file "$txn_dir" warp-reg "$WARP_REG_FILE" ||
        ! _txn_snapshot_file "$txn_dir" warp-rules "$WARP_RULES_FILE" ||
        ! _txn_snapshot_file "$txn_dir" warp-nodes "$WARP_NODES_FILE" ||
        ! _txn_activate "$txn_dir" warp; then
        _error "无法创建 WARP 状态快照，已取消本次操作"
        _txn_cleanup "$txn_dir"
        _state_lock_release
        return 1
    fi
    if ! _warp_ensure_state_files || { [ "$#" -gt 0 ] && ! "$@"; }; then
        _error "修改 WARP 状态失败"
        rc=1
    elif ! _warp_sync_relay "$sync_mode"; then
        _error "写入 WARP 出口配置失败"
        rc=1
    elif ! _check_combined_config 2>/dev/null; then
        _error "sing-box 组合配置校验失败"
        rc=1
    elif ! _manage_service restart; then
        _error "sing-box 服务重启失败"
        rc=1
    elif [ "$want_check" = "yes" ] && ! _warp_selfcheck; then
        rc=1
    fi
    if [ "$rc" -ne 0 ]; then
        if _txn_rollback "$txn_dir"; then
            _error "WARP 出口更新失败，已恢复原状态"
        fi
        _state_lock_release
        return 1
    fi
    _txn_finish "$txn_dir" || rc=1
    _state_lock_release
    return "$rc"
}

_warp_register_device() {
    local resp reg_json reserved
    mkdir -p "$WARP_DIR" && chmod 700 "$WARP_DIR" 2>/dev/null || {
        _error "无法创建 WARP 状态目录: $WARP_DIR"
        return 1
    }
    _info "正在生成 WireGuard 密钥对..."
    if ! _warp_gen_keypair; then
        _error "生成 WireGuard 密钥对失败"
        return 1
    fi
    _info "正在向 Cloudflare 注册 WARP 设备..."
    if ! resp=$(_warp_api_register "$WARP_PUB_KEY"); then
        _error "WARP 注册请求失败：无法访问 Cloudflare 注册接口"
        return 1
    fi
    if ! printf '%s' "$resp" | jq -e '.config.peers[0].public_key' >/dev/null 2>&1; then
        _error "WARP 注册失败：服务端未返回有效的 peer 配置（可能被限流或接口已变更）"
        [ -n "$resp" ] && _warn "响应摘要: $(printf '%s' "$resp" | head -c 200)"
        return 1
    fi
    reserved=$(_warp_reserved_from_client_id "$(printf '%s' "$resp" | jq -r '.config.client_id // ""')")
    [ "$reserved" = "[]" ] && reserved='[0,0,0]'
    if ! reg_json=$(printf '%s' "$resp" | jq -c \
        --arg priv "$WARP_PRIV_KEY" \
        --argjson reserved "$reserved" \
        --arg host "$WARP_PEER_DEFAULT_HOST" \
        --argjson port "$WARP_PEER_DEFAULT_PORT" \
        --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '
        {
          private_key: $priv,
          peer_public_key: .config.peers[0].public_key,
          peer_address: $host,
          peer_port: $port,
          registered_endpoint: (.config.peers[0].endpoint.host // ""),
          address_v4: (.config.interface.addresses.v4 // ""),
          address_v6: (.config.interface.addresses.v6 // ""),
          reserved: $reserved,
          client_id: (.config.client_id // ""),
          device_id: (.id // ""),
          token: (.token // ""),
          address_family: "both",
          registered_at: $now
        }'); then
        _error "解析 WARP 注册响应失败"
        return 1
    fi
    # 该文件等价于设备身份，必须是 0600。
    if ! _atomic_write_json "$WARP_REG_FILE" "$reg_json"; then
        _error "写入 WARP 注册信息失败: $WARP_REG_FILE"
        return 1
    fi
    _warp_ensure_state_files || return 1
    return 0
}

_warp_family_label() {
    case "$(jq -r '.address_family // "both"' "$WARP_REG_FILE" 2>/dev/null)" in
        ipv4) echo "仅 IPv4" ;;
        ipv6) echo "仅 IPv6" ;;
        *) echo "双栈（IPv4 + IPv6）" ;;
    esac
}

_warp_print_summary() {
    local v4 v6
    v4=$(jq -r '.address_v4 // ""' "$WARP_REG_FILE" 2>/dev/null)
    v6=$(jq -r '.address_v6 // ""' "$WARP_REG_FILE" 2>/dev/null)
    echo -e "  隧道内地址族: ${CYAN}$(_warp_family_label)${NC}"
    echo -e "  入口线路: ${CYAN}$(jq -r '.peer_address // "-"' "$WARP_REG_FILE" 2>/dev/null):$(jq -r '.peer_port // "-"' "$WARP_REG_FILE" 2>/dev/null)${NC}"
    [ -n "$v4" ] && echo -e "  WARP IPv4: ${CYAN}${v4}${NC}"
    [ -n "$v6" ] && echo -e "  WARP IPv6: ${CYAN}${v6}${NC}"
    echo -e "  ${YELLOW}提示${NC}: 走 WARP 需要先在 [3] 或 [4] 里指定分流范围"
}

_warp_install() {
    local ans
    _warp_require_core || return 1
    if [ -s "$WARP_REG_FILE" ]; then
        _warn "已存在 WARP 注册信息（注册于 $(jq -r '.registered_at // "未知"' "$WARP_REG_FILE" 2>/dev/null)）"
        read -r -p "  重新注册会获得新的 WARP 身份，确认继续？(y/N): " ans
        [ "$ans" = "y" ] || { _info "已取消"; return 0; }
    fi
    _warp_commit yes keep _warp_register_and_select || return 1
    _success "WARP 出口已启用"
    _warp_print_summary
}

_warp_register_and_select() {
    _warp_register_device || return 1
    # 注册只给出「隧道内地址」；能不能连上取决于本机的出站传输能力，
    # 必须在写配置前把入口地址试出来，否则会拿到一份连不通的配置。
    _warp_select_peer
}
_warp_quota_line() {
    local device token
    [ -s "$WARP_REG_FILE" ] || return 1
    device=$(jq -r '.device_id // empty' "$WARP_REG_FILE" 2>/dev/null)
    token=$(jq -r '.token // empty' "$WARP_REG_FILE" 2>/dev/null)
    [ -n "$device" ] && [ -n "$token" ] || return 1
    curl -s --max-time 10 -H 'User-Agent: okhttp/3.12.1' -H "Authorization: Bearer ${token}" \
        "https://api.cloudflareclient.com/v0a884/reg/${device}" 2>/dev/null \
        | jq -r '"WARP+ 状态: \(if .account.warp_plus then "已启用" else "未启用" end)    账号额度: \(.account.quota // 0) GB"' 2>/dev/null
}

_warp_status() {
    local ver
    ver=$(_warp_core_version)
    [ -n "$ver" ] || ver="未安装"
    echo -e "\\n  ${CYAN}【WARP 出口状态】${NC}"
    echo -e "  sing-box 核心: ${CYAN}v${ver}${NC}（WARP 需要 >= v${WARP_MIN_VERSION}）"
    if [ -s "$WARP_REG_FILE" ]; then
        echo -e "  注册信息: ${GREEN}已注册${NC}    注册时间: $(jq -r '.registered_at // "未知"' "$WARP_REG_FILE" 2>/dev/null)"
        echo -e "  出口地址族: ${CYAN}$(_warp_family_label)${NC}"
        echo -e "  WARP 内网地址: $(jq -r '.address_v4 // "-"' "$WARP_REG_FILE" 2>/dev/null) / $(jq -r '.address_v6 // "-"' "$WARP_REG_FILE" 2>/dev/null)"
        echo -e "  peer 端点: $(jq -r '.peer_address // "-"' "$WARP_REG_FILE" 2>/dev/null):$(jq -r '.peer_port // "-"' "$WARP_REG_FILE" 2>/dev/null)"
        # 设备私钥等价于身份，任何菜单输出都不回显。
        echo -e "  设备私钥: ******（已隐藏）"
        local quota
        if quota=$(_warp_quota_line); then
            echo -e "  账号信息: ${CYAN}${quota}${NC}"
        else
            echo -e "  账号信息: ${YELLOW}查询失败（不影响出口本身）${NC}"
        fi
    else
        echo -e "  注册信息: ${YELLOW}未注册${NC}"
    fi
    if _warp_endpoint_installed; then
        echo -e "  出口状态: ${GREEN}已写入 relay.json${NC}"
    else
        echo -e "  出口状态: ${YELLOW}未启用${NC}"
    fi
    local -a node_list
    mapfile -t node_list < <(jq -r '.[]?' "$WARP_NODES_FILE" 2>/dev/null)
    if [ "${#node_list[@]}" -gt 0 ]; then
        echo -e "  节点分流: ${CYAN}${node_list[*]}${NC}"
    else
        echo -e "  节点分流: 未配置"
    fi
    local ds ip
    ds=$(jq -r '(.domain_suffix // []) | join(", ")' "$WARP_RULES_FILE" 2>/dev/null)
    ip=$(jq -r '(.ip_cidr // []) | join(", ")' "$WARP_RULES_FILE" 2>/dev/null)
    echo -e "  域名分流: ${ds:-未配置}"
    echo -e "  IP  分流: ${ip:-未配置}"
    if _warp_endpoint_installed; then
        echo ""
        _info "正在执行出口自检（约需 10 秒）..."
        if _warp_selfcheck verbose; then
            _success "出口可用"
        else
            _warn "出口当前不可用，可尝试菜单 [1] 重新注册"
        fi
    fi
}

_warp_node_menu() {
    local -a tags
    local i=1 t choice bound
    mapfile -t tags < <(_warp_candidate_inbounds)
    if [ "${#tags[@]}" -eq 0 ]; then
        _warn "当前没有可用的入站节点，请先创建节点"
        return 0
    fi
    echo -e "\\n  ${CYAN}【节点分流】整条节点流量强制走 WARP${NC}"
    for t in "${tags[@]}"; do
        bound=""
        if _warp_inbound_bound_to_warp "$t"; then
            bound=" ${GREEN}[已绑定]${NC}"
        fi
        echo -e "    ${GREEN}[$i]${NC} ${t}${bound}"
        i=$((i + 1))
    done
    echo -e "    ${YELLOW}[0]${NC} 返回"
    read -r -p "  请输入选项（选择已绑定的节点将解除绑定）: " choice
    [[ "$choice" =~ ^[0-9]+$ ]] || { _error "无效输入"; return 1; }
    [ "$choice" -eq 0 ] && return 0
    [ "$choice" -le "${#tags[@]}" ] || { _error "无效输入"; return 1; }
    t="${tags[$((choice - 1))]}"
    _warp_commit yes keep _warp_change_node "$t" || return 1
    _success "节点分流已更新"
}

_warp_change_node() {
    local t="$1"
    if _warp_inbound_bound_to_warp "$t"; then
        _warp_jq_apply "$WARP_NODES_FILE" 'map(select(. != $in))' --arg in "$t" || return 1
    else
        if _warp_inbound_bound_to_relay "$t"; then
            _error "节点 $t 已作为中转入口，不能同时走 WARP"
            _warn "请先在【进阶功能】-> [5] 删除该中转链路"
            return 1
        fi
        if [ ! -s "$WARP_REG_FILE" ]; then
            _error "尚未安装 WARP 出口，请先执行 [1]"
            return 1
        fi
        _warp_jq_apply "$WARP_NODES_FILE" 'if index($in) == null then . + [$in] else . end' --arg in "$t" || return 1
    fi
    return 0
}

_warp_domain_menu() {
    local choice entry added skipped item key prompt
    local -a valid_items
    while true; do
        echo -e "\\n  ${CYAN}【域名 / IP 分流】${NC}"
        echo -e "  域名后缀: ${CYAN}$(jq -r '(.domain_suffix // []) | join(", ")' "$WARP_RULES_FILE" 2>/dev/null)${NC}"
        echo -e "  IP 段  : ${CYAN}$(jq -r '(.ip_cidr // []) | join(", ")' "$WARP_RULES_FILE" 2>/dev/null)${NC}"
        echo ""
        echo -e "    ${GREEN}[1]${NC} 添加域名后缀"
        echo -e "    ${GREEN}[2]${NC} 添加 IP / CIDR"
        echo -e "    ${RED}[3]${NC} 清空全部分流条目"
        echo -e "    ${YELLOW}[0]${NC} 返回"
        read -r -p "  请输入选项 [0-3]: " choice
        case "$choice" in
            0) return 0 ;;
            1|2)
                key="domain_suffix"
                prompt="  请输入域名后缀（多个用空格或逗号分隔，如 openai.com）: "
                if [ "$choice" = "2" ]; then
                    key="ip_cidr"
                    prompt="  请输入 IP 或 CIDR（多个用空格或逗号分隔，如 1.1.1.1 或 203.0.113.0/24）: "
                fi
                read -r -p "$prompt" entry
                entry=$(printf '%s' "$entry" | tr ',，' '  ')
                [ -n "$(printf '%s' "$entry" | tr -d ' ')" ] || { _error "输入为空"; continue; }
                added=0
                skipped=0
                valid_items=()
                for item in $entry; do
                    if [ "$key" = "domain_suffix" ]; then
                        if ! _warp_valid_domain "$item"; then
                            _warn "忽略非法域名: $item"
                            skipped=$((skipped + 1))
                            continue
                        fi
                    else
                        if ! _warp_valid_cidr "$item"; then
                            _warn "忽略非法 IP/CIDR: $item"
                            skipped=$((skipped + 1))
                            continue
                        fi
                    fi
                    valid_items+=("$item")
                    added=$((added + 1))
                done
                if [ "$added" -eq 0 ]; then
                    _error "没有有效条目"
                    continue
                fi
                _warp_commit yes keep _warp_add_rules "$key" "${valid_items[@]}" || return 1
                _success "已添加 ${added} 条分流条目（跳过 ${skipped} 条）"
                ;;
            3)
                read -r -p "  确认清空全部分流条目？(y/N): " entry
                [ "$entry" = "y" ] || continue
                _warp_commit yes keep _atomic_write_json "$WARP_RULES_FILE" '{"domain_suffix":[],"ip_cidr":[]}' || return 1
                _success "分流条目已清空"
                ;;
            *) _error "无效输入"; sleep 1 ;;
        esac
    done
}

_warp_add_rules() {
    local key="$1" item
    shift
    for item in "$@"; do
        _warp_jq_apply "$WARP_RULES_FILE" \
            ".${key} = (((.${key} // []) + [\$item]) | unique)" --arg item "$item" || return 1
    done
}

_warp_family_menu() {
    local choice family
    echo -e "\\n  ${CYAN}【WARP 出口地址族】${NC}"
    echo -e "  隧道内地址族: ${CYAN}$(_warp_family_label)${NC}"
    echo -e "  当前入口线路: ${CYAN}$(jq -r '.peer_address // "未知"' "$WARP_REG_FILE" 2>/dev/null)${NC}"
    echo ""
    echo -e "    ${GREEN}[1]${NC} 双栈（IPv4 + IPv6）"
    echo -e "    ${GREEN}[2]${NC} 仅 IPv4"
    echo -e "    ${GREEN}[3]${NC} 仅 IPv6"
    echo -e "    ${CYAN}[4]${NC} 重新探测入口线路（换 IPv4 / IPv6 传输）"
    echo -e "    ${YELLOW}[0]${NC} 返回"
    read -r -p "  请输入选项 [0-4]: " choice
    case "$choice" in
        0) return 0 ;;
        1) family="both" ;;
        2) family="ipv4" ;;
        3) family="ipv6" ;;
        4) family="" ;;
        *) _error "无效输入"; return 1 ;;
    esac
    _warp_require_core || return 1
    [ -s "$WARP_REG_FILE" ] || { _error "尚未安装 WARP 出口，请先执行 [1]"; return 1; }
    # [4] 只重探入口线路：本机出站能力变化后（换网络、换机器镜像）
    # 不必重新注册就能换到能通的传输上。
    if [ -z "$family" ]; then
        _warp_commit yes keep _warp_select_peer || return 1
        _success "入口线路已更新为 $(jq -r '.peer_address' "$WARP_REG_FILE")"
        return 0
    fi
    _warp_commit yes keep _atomic_modify_json "$WARP_REG_FILE" ".address_family = \"${family}\"" || return 1
    _success "出口地址族已切换为 $(_warp_family_label)"
}

_warp_uninstall() {
    local ans
    if ! _warp_endpoint_installed && [ ! -s "$WARP_REG_FILE" ]; then
        _info "尚未安装 WARP 出口"
        return 0
    fi
    _warn "卸载只摘除 WARP 出口与分流规则，注册信息会保留以便重新启用"
    read -r -p "  确认卸载 WARP 出口？(y/N): " ans
    [ "$ans" = "y" ] || { _info "已取消"; return 0; }
    _warp_require_core || return 1
    if ! _warp_commit no drop; then
        _error "卸载 WARP 出口失败"
        return 1
    fi
    _success "WARP 出口已卸载（注册信息保留于 ${WARP_REG_FILE}）"
}

_warp_menu() {
    local choice
    _relay_write_boundary || return 1
    if ! _warp_require_core; then
        return 1
    fi
    while true; do
        _relay_write_boundary || return 1
        echo ""
        echo -e "  ${CYAN}【WARP 出口】${NC}"
        echo -e "    ${GREEN}[1]${NC} 安装 / 重新注册 WARP"
        echo -e "    ${GREEN}[2]${NC} 查看状态"
        echo -e "    ${GREEN}[3]${NC} 节点分流（整条节点走 WARP）"
        echo -e "    ${GREEN}[4]${NC} 域名 / IP 分流"
        echo -e "    ${GREEN}[5]${NC} 出口地址族 / 入口线路"
        echo -e "    ${RED}[6]${NC} 卸载 WARP 出口"
        echo ""
        echo -e "  ─────────────────────────────────────────"
        echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
        echo ""
        read -r -p "  请输入选项 [0-6]: " choice
        case "$choice" in
            1) _warp_install ;;
            2) _warp_status ;;
            3) _warp_node_menu ;;
            4) _warp_domain_menu ;;
            5) _warp_family_menu ;;
            6) _warp_uninstall ;;
            0) return 0 ;;
            *) _error "无效输入"; sleep 1 ;;
        esac
        echo ""
        read -r -p "  按回车键继续..." _ || true
    done
}
# --- WARP 出口结束 ---

# 命令行参数解析：支持 cron 定时任务直接调用刷新函数
case "${1:-}" in
    recover-pending)
        _check_root || exit 1
        _relay_recover_pending
        exit $?
        ;;
    pf-dns-refresh)
        _check_root || exit 1
        _check_deps || exit 1
        _state_lock_acquire || exit 1
        _pf_dns_refresh
        refresh_status=$?
        _state_lock_release
        exit "$refresh_status"
        ;;
    warp-menu)
        _check_root || exit 1
        _check_deps || exit 1
        _warp_menu
        exit $?
esac

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    _menu
fi
