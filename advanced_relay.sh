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
RELAY_XRAY_BIN="/usr/local/bin/xray"
RELAY_XRAY_CONFIG="/usr/local/etc/xray/config.json"
GITHUB_RAW_BASE="https://raw.githubusercontent.com/0xdabiaoge/singbox-lite/main"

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

# 叶子操作与菜单循环共用一次确认，避免结果被下一轮 clear 立即抹掉。
_menu_pause() {
    RELAY_RESULT_ACKNOWLEDGED=true
    [ -t 0 ] || return 0
    local unused
    read -r -p "  按回车返回菜单..." unused
}

_menu_pause_if_needed() {
    [ "$RELAY_RESULT_ACKNOWLEDGED" = true ] || _menu_pause
}

_menu_skip_pause() {
    RELAY_RESULT_ACKNOWLEDGED=true
}

# --- 全局变量 ---
# 工具路径
YQ_BINARY="/usr/local/bin/yq"

# 配置文件路径
MAIN_CONFIG_FILE="${SINGBOX_DIR}/config.json"
MAIN_METADATA_FILE="${SINGBOX_DIR}/metadata.json"
RELAY_AUX_DIR="${SINGBOX_DIR}"
RELAY_CLASH_YAML="${RELAY_AUX_DIR}/clash.yaml"
RELAY_CONFIG_FILE="${RELAY_AUX_DIR}/relay.json"
STATE_LOCK_FILE="${SINGBOX_DIR}/.singboxlite.lock"
RUN_DIR="/run/singboxlite"
SINGBOX_PID_FILE="${RUN_DIR}/sing-box.pid"
RELAY_XRAY_PID_FILE="${RUN_DIR}/xray.pid"
XRAY_LEGACY_PID_FILE="/run/xray/xray.pid"
STATE_LOCK_FD=""
STATE_LOCK_OWNED="false"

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
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" = "1" ]; then
        return 0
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
}

_state_lock_release() {
    [ "$STATE_LOCK_OWNED" = "true" ] || return 0
    flock -u "$STATE_LOCK_FD" 2>/dev/null || true
    exec {STATE_LOCK_FD}>&-
    STATE_LOCK_FD=""
    STATE_LOCK_OWNED="false"
    unset SINGBOXLITE_LOCK_HELD
}

trap '_state_lock_release' EXIT
trap '_state_lock_release; exit 130' INT TERM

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
            if (.network? == "udp" or .type == "hysteria2" or .type == "tuic" or .protocol == "hysteria") then false else true end;
        def uses_udp:
            if .network? == "tcp" then false
            elif (.type == "hysteria2" or .type == "tuic" or .type == "shadowsocks" or .type == "socks" or .type == "direct" or .protocol == "shadowsocks" or .protocol == "socks" or .protocol == "hysteria") then true
            else false end;
        any(.inbounds[]?;
            (.tag // "") != $exclude
            and ((.listen_port? // .port?) == $port)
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
    [[ "$pid" =~ ^[0-9]+$ ]] && [ "$pid" -gt 1 ] || return 1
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
    local entries chain handle delete_failed=0
    command -v nft &>/dev/null || return 0
    entries=$(nft -a list table inet "$NFT_TABLE" 2>/dev/null | awk -v c="comment \"$comment\"" '
        /^[[:space:]]*chain / { chain=$2 }
        index($0, c) && /# handle / { print chain, $NF }
    ')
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
    mkdir -p /etc/nftables.d
    local nft_tmp
    nft_tmp=$(mktemp "${NFT_PERSIST_FILE}.tmp.XXXXXX") || return 1
    if nft list table inet "$NFT_TABLE" > "$nft_tmp" 2>/dev/null \
        && chmod 600 "$nft_tmp" && mv -f "$nft_tmp" "$NFT_PERSIST_FILE"; then
        if [ ! -f /etc/nftables.conf ]; then
            {
                echo '#!/usr/sbin/nft -f'
                echo 'include "/etc/nftables.d/*.nft"'
            } > /etc/nftables.conf
        elif ! grep -q 'singboxlite\.nft\|/etc/nftables\.d/\*\.nft' /etc/nftables.conf 2>/dev/null; then
            echo 'include "/etc/nftables.d/singboxlite.nft"' >> /etc/nftables.conf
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

# 原子修改 JSON。必须与 singbox.sh 保持同一契约：file、filter 之后可跟 jq
# 参数（--arg / --argjson 等）。任一加载顺序下，主菜单写 metadata 与中转改
# 配置都要能成功，不能用无 --arg 的实现覆盖主脚本同名函数。
_atomic_modify_json() {
    local file="$1" filter="$2"
    shift 2
    [ ! -f "$file" ] && return 1
    local acquired="false" tmp rc=0
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != "1" ]; then
        _state_lock_acquire || return 1
        acquired="true"
    fi
    tmp=$(_make_same_dir_tmp "$file") || rc=1
    if [ "$rc" -eq 0 ] && jq "$@" "$filter" "$file" > "$tmp" && jq empty "$tmp" >/dev/null 2>&1 && chmod 600 "$tmp" && mv -f "$tmp" "$file"; then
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

_txn_begin() {
    mktemp -d /tmp/singboxlite-relay-txn.XXXXXX
}

_txn_snapshot_file() {
    local dir="$1" key="$2" file="$3"
    if [ -e "$file" ]; then
        cp -p "$file" "$dir/$key"
    else
        : > "$dir/${key}.absent"
    fi
}

_txn_restore_file() {
    local dir="$1" key="$2" file="$3"
    if [ -e "$dir/${key}.absent" ]; then
        rm -f -- "$file"
    elif [ -e "$dir/$key" ]; then
        cp -p "$dir/$key" "$file"
        _secure_state_file "$file"
    fi
}

_txn_cleanup() {
    local dir="$1"
    case "$dir" in
        /tmp/singboxlite-relay-txn.*)
            rm -f -- \
                "$dir/relay" "$dir/relay.absent" \
                "$dir/links" "$dir/links.absent" \
                "$dir/clash" "$dir/clash.absent" \
                "$dir/xray" "$dir/xray.absent" \
                "$dir/pf" "$dir/pf.absent" 2>/dev/null || true
            rmdir -- "$dir" 2>/dev/null || true
            ;;
    esac
}

_relay_xray_ready() {
    if [ ! -x "$RELAY_XRAY_BIN" ] || [ ! -s "$RELAY_XRAY_CONFIG" ] || ! jq empty "$RELAY_XRAY_CONFIG" >/dev/null 2>&1; then
        _error "Xray 中转入口需要先通过 Xray 管理脚本安装核心并初始化配置。"
        return 1
    fi
    case "$INIT_SYSTEM" in
        systemd) [ -f /etc/systemd/system/xray.service ] || [ -f /lib/systemd/system/xray.service ] ;;
        openrc) [ -x /etc/init.d/xray ] ;;
        direct) : ;;
        *) return 1 ;;
    esac || { _error "Xray 服务未由管理脚本安装，请先运行 Xray 管理脚本。"; return 1; }
    "$RELAY_XRAY_BIN" run -test -config "$RELAY_XRAY_CONFIG" >/dev/null 2>&1 || { _error "现有 Xray 配置校验失败"; return 1; }
}

# direct 服务由三个可独立运行的脚本管理。旧中转进程在下次停止时一并回收。
_direct_xray_pid() {
    local action="$1" current_file="$2" binary="$3" config="$4"
    local file pid stopped_pid="" attempt
    for file in "$current_file" "$XRAY_LEGACY_PID_FILE"; do
        [ -f "$file" ] && [ ! -L "$file" ] || continue
        IFS= read -r pid < "$file" || continue
        [[ "$pid" =~ ^[1-9][0-9]*$ && "$pid" != 1 ]] || continue
        if [ "$pid" != "$stopped_pid" ]; then
            # 旧路径也可能由另一套 Xray 使用，必须同时匹配程序、命令和配置文件。
            cmp -s "/proc/$pid/cmdline" <(printf '%s\0' "$binary" run -c "$config") || continue
            if [ "$action" = status ]; then
                printf '%s\n' "$pid"
                return 0
            fi
            kill "$pid" 2>/dev/null || { [ ! -d "/proc/$pid" ] || return 1; }
            for ((attempt=0; attempt<50; attempt++)); do
                cmp -s "/proc/$pid/cmdline" <(printf '%s\0' "$binary" run -c "$config") || break
                sleep 0.1
            done
            if ((attempt == 50)); then
                _error "等待 Xray 进程 $pid 停止超时，已保留 PID 文件 $file"
                return 1
            fi
            stopped_pid="$pid"
        fi
        rm -f -- "$file" || return 1
    done
    [ "$action" = stop ]
}

_relay_xray_service() {
    local action="$1" pid
    case "$INIT_SYSTEM" in
        systemd)
            systemctl reset-failed xray >/dev/null 2>&1 || true
            if [ "$STATE_LOCK_OWNED" = "true" ] && [[ "$STATE_LOCK_FD" =~ ^[0-9]+$ ]]; then
                systemctl "$action" xray 8>&- 9>&- 219>&- {STATE_LOCK_FD}>&-
            else
                systemctl "$action" xray 8>&- 9>&- 219>&-
            fi ;;
        openrc)
            if [ "$STATE_LOCK_OWNED" = "true" ] && [[ "$STATE_LOCK_FD" =~ ^[0-9]+$ ]]; then
                rc-service xray "$action" 8>&- 9>&- 219>&- {STATE_LOCK_FD}>&-
            else
                rc-service xray "$action" 8>&- 9>&- 219>&-
            fi ;;
        direct)
            case "$action" in
                restart)
                    _prepare_run_dir || return 1
                    _direct_xray_pid stop "$RELAY_XRAY_PID_FILE" "$RELAY_XRAY_BIN" "$RELAY_XRAY_CONFIG" || return 1
                    rm -f -- "$RELAY_XRAY_PID_FILE" || return 1
                    if [ "$STATE_LOCK_OWNED" = "true" ] && [[ "$STATE_LOCK_FD" =~ ^[0-9]+$ ]]; then
                        nohup "$RELAY_XRAY_BIN" run -c "$RELAY_XRAY_CONFIG" >> /var/log/xray.log 2>&1 8>&- 9>&- 219>&- {STATE_LOCK_FD}>&- &
                    else
                        nohup "$RELAY_XRAY_BIN" run -c "$RELAY_XRAY_CONFIG" >> /var/log/xray.log 2>&1 8>&- 9>&- 219>&- &
                    fi
                    pid=$!
                    printf '%s\n' "$pid" > "$RELAY_XRAY_PID_FILE" || { kill "$pid" 2>/dev/null; return 1; }
                    sleep 1
                    _is_pid_file_running_cmd "$RELAY_XRAY_PID_FILE" "$RELAY_XRAY_BIN"
                    ;;
                *) return 1 ;;
            esac ;;
        *) return 1 ;;
    esac
}

_relay_xray_restart_checked() {
    "$RELAY_XRAY_BIN" run -test -config "$RELAY_XRAY_CONFIG" >/dev/null 2>&1 && _relay_xray_service restart
}

_relay_xray_add_direct() {
    local inbound="$1" outbound="$2" tag="$3" payload
    payload=$(jq --argjson inbound "$inbound" --argjson outbound "$outbound" --arg tag "$tag" '
        .inbounds = (.inbounds // []) + [$inbound]
        | .outbounds = (.outbounds // []) + [$outbound]
        | .routing = (.routing // {})
        | .routing.rules = [{type:"field",inboundTag:[$tag],outboundTag:$outbound.tag}] + (.routing.rules // [])
    ' "$RELAY_XRAY_CONFIG") || return 1
    _atomic_write_json "$RELAY_XRAY_CONFIG" "$payload"
}

_relay_xray_remove_direct() {
    local tag="$1" outbound_tag="$2" payload
    payload=$(jq --arg tag "$tag" --arg outbound_tag "$outbound_tag" '
        .inbounds = [(.inbounds // [])[] | select(.tag != $tag)]
        | .outbounds = [(.outbounds // [])[] | select(.tag != $outbound_tag)]
        | .routing.rules = [(.routing.rules // [])[] | select(.inboundTag != [$tag] or .outboundTag != $outbound_tag)]
    ' "$RELAY_XRAY_CONFIG") || return 1
    _atomic_write_json "$RELAY_XRAY_CONFIG" "$payload"
}

_relay_xray_remove() {
    local tag="$1" payload
    payload=$(jq --arg tag "$tag" '
        .inbounds = [(.inbounds // [])[] | select(.tag != $tag)]
        | .outbounds = [(.outbounds // [])[] | select(.tag != ($tag + "-bridge-out"))]
        | .routing.rules = [(.routing.rules // [])[] | select(.outboundTag != ($tag + "-bridge-out"))]' "$RELAY_XRAY_CONFIG") || return 1
    _atomic_write_json "$RELAY_XRAY_CONFIG" "$payload"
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

# 与主脚本一致：start/restart 前若缺少 systemd/OpenRC 服务文件则补齐。
# 独立运行进阶脚本时，主脚本的 _ensure_service_files 可能不在当前进程，这里提供同等兜底。
_relay_ensure_service_files() {
    if declare -f _ensure_service_files >/dev/null 2>&1; then
        _ensure_service_files
        return $?
    fi
    [ -z "$INIT_SYSTEM" ] && _detect_init_system
    if [ "$INIT_SYSTEM" = systemd ]; then
        local unit="${SERVICE_FILE:-/etc/systemd/system/sing-box.service}"
        if [ ! -f "$unit" ]; then
            local mem_limit_mb=0
            declare -f _get_mem_limit >/dev/null 2>&1 && mem_limit_mb=$(_get_mem_limit)
            [ -n "$mem_limit_mb" ] && [ "$mem_limit_mb" -gt 0 ] 2>/dev/null || mem_limit_mb=256
            _info "正在创建 systemd 服务文件..."
            cat > "$unit" <<EOF
[Unit]
Description=sing-box service
Documentation=https://sing-box.sagernet.org
After=network.target nss-lookup.target

[Service]
Environment="GOMEMLIMIT=${mem_limit_mb}MiB"
ExecStart=${SINGBOX_BIN} run -c ${MAIN_CONFIG_FILE} -c ${RELAY_CONFIG_FILE}
Restart=on-failure
RestartSec=3s
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
EOF
            systemctl daemon-reload
            systemctl enable sing-box >/dev/null 2>&1 || true
            _success "systemd 服务创建并启用成功。"
        fi
    elif [ "$INIT_SYSTEM" = openrc ]; then
        local unit="${SERVICE_FILE:-/etc/init.d/sing-box}"
        if [ ! -f "$unit" ] && declare -f _create_service_files >/dev/null 2>&1; then
            _create_service_files || return 1
        elif [ ! -f "$unit" ]; then
            _error "OpenRC 服务文件缺失，请先通过主菜单 [15] 安装核心。"
            return 1
        fi
    fi
    return 0
}

# 服务管理
_manage_service() {
    local action="$1"
    # 中转脚本可能使用独立服务或主服务，此处保持与主脚本一致的逻辑
    local service_pkg="sing-box"
    # 如果检测到中转专用服务文件，则使用单机中转模式
    [ -f "/etc/systemd/system/sing-box-relay.service" ] && service_pkg="sing-box-relay"

    if [[ "$action" == "restart" || "$action" == "start" ]]; then
        _relay_ensure_service_files || return 1
    fi
    _info "执行服务操作: $action ($service_pkg)..."
    case "$INIT_SYSTEM" in
        systemd)
            if [ "$action" = "start" ] || [ "$action" = "restart" ]; then
                systemctl reset-failed "$service_pkg" >/dev/null 2>&1 || true
            fi
            if [ "$STATE_LOCK_OWNED" = "true" ] && [[ "$STATE_LOCK_FD" =~ ^[0-9]+$ ]]; then
                systemctl "$action" "$service_pkg" 8>&- 9>&- 219>&- {STATE_LOCK_FD}>&-
            else
                systemctl "$action" "$service_pkg" 8>&- 9>&- 219>&-
            fi
            ;;
        openrc)
            if [ "$STATE_LOCK_OWNED" = "true" ] && [[ "$STATE_LOCK_FD" =~ ^[0-9]+$ ]]; then
                rc-service "$service_pkg" "$action" 8>&- 9>&- 219>&- {STATE_LOCK_FD}>&-
            else
                rc-service "$service_pkg" "$action" 8>&- 9>&- 219>&-
            fi
            ;;
        direct)
            _prepare_run_dir || return 1
            local pid_file="$SINGBOX_PID_FILE"
            local log_file="/var/log/sing-box.log"
            case "$action" in
                start)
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
                            kill "$pid" 2>/dev/null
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
_init_xray_relay_state() {
    local acquired=false links_file="${RELAY_AUX_DIR}/relay_links.json"
    _install_yq || return 1
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != 1 ]; then
        _state_lock_acquire || return 1
        acquired=true
    fi
    mkdir -p "$RELAY_AUX_DIR" || { [ "$acquired" = true ] && _state_lock_release; return 1; }
    chmod 700 "$RELAY_AUX_DIR" 2>/dev/null || true
    if [ ! -e "$links_file" ]; then
        _atomic_write_json "$links_file" '{}' || { [ "$acquired" = true ] && _state_lock_release; return 1; }
    fi
    if [ ! -e "$RELAY_CLASH_YAML" ]; then
        cat > "$RELAY_CLASH_YAML" <<'EOF'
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
    fi
    _secure_state_file "$links_file"
    _secure_state_file "$RELAY_CLASH_YAML"
    _ensure_relay_yaml_groups
    local rc=$?
    [ "$acquired" = true ] && _state_lock_release
    return "$rc"
}

_init_relay_dirs() {
    local acquired="false"
    if [ "${SINGBOXLITE_LOCK_HELD:-0}" != "1" ]; then
        _state_lock_acquire || return 1
        acquired="true"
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
            and ((.username? == null and .password? == null) or ((.username | type) == "string" and (.username | length) > 0 and (.password | type) == "string"))
        elif $mode == "http-proxy" then
            (only_keys(["type","tag","server","server_port"]) or only_keys(["type","tag","server","server_port","username","password"]))
            and .type == "http"
            and ((.username? == null and .password? == null) or ((.username | type) == "string" and (.username | length) > 0 and (.password | type) == "string"))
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

# 第三方节点沿用既有严格解析，再只为 XHTTP 入口转换为 Xray 原生出站。
_xray_outbound_from_singbox() {
    local singbox_outbound="$1" outbound_tag="$2" pin="" server port sni
    if printf '%s' "$singbox_outbound" | jq -e '.tls.enabled == true and .tls.insecure == true' >/dev/null 2>&1; then
        IFS=$'\t' read -r server port sni <<< "$(printf '%s' "$singbox_outbound" | jq -r '[.server,(.server_port|tostring),(.tls.server_name // "")] | @tsv')"
        _https_proxy_tls_args "$server" "$port" "$sni"
        pin=$(timeout 8 openssl s_client "${_HTTPS_TLS_ARGS[@]}" -showcerts </dev/null 2>/dev/null \
            | openssl x509 -noout -fingerprint -sha256 2>/dev/null \
            | sed -n 's/^.*=//p' | tr -d ':\r\n' | tr 'A-F' 'a-f')
        if [[ ! "$pin" =~ ^[0-9a-f]{64}$ ]]; then
            _error "无法读取落地节点的 TLS 证书指纹；Xray 不支持直接跳过证书校验，已取消导入。" >&2
            return 1
        fi
        _warn "Xray 将固定当前落地证书的 SHA-256 指纹；证书更新后需重新导入此中转。" >&2
    fi
    jq -n --argjson sb "$singbox_outbound" --arg tag "$outbound_tag" --arg pin "$pin" '
        if $sb.type == "vless" then
            {tag:$tag,protocol:"vless",settings:{address:$sb.server,port:$sb.server_port,id:$sb.uuid,encryption:"none",flow:($sb.flow // "")},
             streamSettings:{network:(if $sb.transport.type? == "ws" then "ws" else "raw" end),
               security:(if $sb.tls.reality.enabled? == true then "reality" elif $sb.tls.enabled? == true then "tls" else "none" end)}}
            | if $sb.transport.type? == "ws" then
                .streamSettings.wsSettings = {path:$sb.transport.path,headers:$sb.transport.headers}
              else . end
            | if $sb.tls.reality.enabled? == true then
                .streamSettings.realitySettings = {serverName:$sb.tls.server_name,fingerprint:$sb.tls.utls.fingerprint,
                  password:$sb.tls.reality.public_key,shortId:$sb.tls.reality.short_id}
              elif $sb.tls.enabled? == true then
                .streamSettings.tlsSettings = {serverName:$sb.tls.server_name,
                  fingerprint:($sb.tls.utls.fingerprint // "chrome")}
                | if $pin != "" then .streamSettings.tlsSettings.pinnedPeerCertSha256=$pin else . end
              else . end
        elif $sb.type == "shadowsocks" then
            {tag:$tag,protocol:"shadowsocks",settings:{address:$sb.server,port:$sb.server_port,method:$sb.method,password:$sb.password}}
        elif $sb.type == "http" then
            {tag:$tag,protocol:"http",settings:{address:$sb.server,port:$sb.server_port}}
            | if $sb.username? != null then .settings.user=$sb.username | .settings.pass=$sb.password else . end
            | if $sb.tls.enabled? == true then
                .streamSettings={security:"tls",tlsSettings:{serverName:$sb.tls.server_name}}
                | if $pin != "" then .streamSettings.tlsSettings.pinnedPeerCertSha256=$pin else . end
              else . end
        elif $sb.type == "socks" then
            {tag:$tag,protocol:"socks",settings:{address:$sb.server,port:$sb.server_port}}
            | if $sb.username? != null then .settings.user=$sb.username | .settings.pass=$sb.password else . end
        else error("unsupported Xray landing protocol") end
    ' 2>/dev/null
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
        read -r -p "  密码 (输入内容会显示在屏幕上): " password
        echo "" >&2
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
        read -r -p "  SOCKS5 密码 (输入内容会显示在屏幕上): " password
        echo "" >&2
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
    mkdir -p "$SINGBOX_DIR" && chmod 700 "$SINGBOX_DIR" || return 1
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
    echo -e "    ${GREEN}[6]${NC} HTTPS / HTTP 代理（链接导入，支持 URL 或 host:port:user:password）"
    echo -e "    ${GREEN}[7]${NC} HTTPS / HTTP 代理（手动输入）"
    echo -e "    ${GREEN}[8]${NC} SOCKS5 无认证（手动输入）"
    echo -e "    ${GREEN}[9]${NC} SOCKS5 用户名密码认证（手动输入）"
    echo -e "    ${GREEN}[10]${NC} Shadowsocks 2022-blake3-aes-128-gcm（链接）"
    echo -e "    ${GREEN}[11]${NC} Shadowsocks 2022-blake3-aes-256-gcm（链接）"
    echo ""

    local choice parser_mode validation_mode outbound_json parser_status share_link
    read -r -p "  请选择第三方节点类型 [0-11]: " choice
    case "$choice" in
        0) _menu_skip_pause; return ;;
        1) parser_mode="vless-reality-vision" ;;
        2) parser_mode="vless-ws-tls" ;;
        3) parser_mode="vless-tcp" ;;
        4) parser_mode="ss-aes-128-gcm" ;;
        5) parser_mode="ss-aes-256-gcm" ;;
        6) parser_mode="https-proxy" ;;
        7)
            outbound_json=$(_manual_http_outbound) || { _menu_pause; return; }
            if echo "$outbound_json" | jq -e '.tls.enabled == true' >/dev/null 2>&1; then
                validation_mode="https-proxy"
            else
                validation_mode="http-proxy"
            fi
            ;;
        8)
            validation_mode="socks5-none"
            outbound_json=$(_manual_socks_outbound none) || { _menu_pause; return; }
            ;;
        9)
            validation_mode="socks5-auth"
            outbound_json=$(_manual_socks_outbound auth) || { _menu_pause; return; }
            ;;
        10) parser_mode="ss-2022-aes-128-gcm" ;;
        11) parser_mode="ss-2022-aes-256-gcm" ;;
        *) _error "无效选项"; _menu_pause; return ;;
    esac

    if [ -n "$parser_mode" ]; then
        if [[ "$parser_mode" == ss-2022-* ]]; then
            _info "SS2022 需要 Base64 密钥和准确时间；分享链接无法表达的 Multiplex/Padding 设置不会自动启用。"
        fi
        _check_parser || { _menu_pause; return; }
        local PARSER_BIN="$_PARSER_PATH"
        if [ "$parser_mode" = "https-proxy" ]; then
            echo "  HTTPS 示例：https://203.0.113.10:443?sni=proxy.example.com" >&2
            echo "  HTTP  示例：http://203.0.113.10:8080" >&2
            echo "  认证 HTTP 示例：proxy.example.com:8080:user:password" >&2
            echo "  认证 HTTPS 示例：https://user:password@proxy.example.com:443" >&2
            _info "四段式 host:port:user:password 按明文 HTTP 处理；host:port 按 HTTPS 处理。IP 连接域名证书请加 ?sni=证书域名。"
            _warn "明文 HTTP 代理的用户名和密码会在中转机到落地代理的链路上明文传输。"
        fi
        read -r -p "  请输入对应类型的节点分享链接: " share_link
        [ -n "$share_link" ] || { _error "节点链接不能为空"; _menu_pause; return; }
        _info "正在按 ${parser_mode} 严格解析链接..."
        outbound_json=$(printf '%s\n' "$share_link" | bash "$PARSER_BIN" "$parser_mode")
        parser_status=$?
        if [ "$parser_status" -ne 0 ]; then
            local parser_error
            parser_error=$(printf '%s' "$outbound_json" | jq -r '.error // empty' 2>/dev/null)
            _error "链接解析失败（解析器退出码: ${parser_status}）"
            [ -n "$parser_error" ] && _error "$parser_error"
            _menu_pause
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
        _menu_pause
        return
    fi

    if [ "$validation_mode" = "https-proxy" ]; then
        outbound_json=$(_review_https_proxy_tls "$outbound_json") || {
            _menu_pause
            return 1
        }
        if ! _validate_imported_outbound "$validation_mode" "$outbound_json"; then
            _error "HTTPS 证书探测结果未通过配置校验"
            _menu_pause
            return 1
        fi
    fi

    outbound_json=$(printf '%s' "$outbound_json" | jq -c '.tag = "TEMP_TAG"') || {
        _error "解析结果不是有效 JSON"
        _menu_pause
        return
    }
    local dest_type dest_addr dest_port
    IFS=$'\t' read -r dest_type dest_addr dest_port <<< "$(printf '%s' "$outbound_json" | jq -r '[.type,.server,(.server_port|tostring)] | @tsv')"
    if ! _valid_server_address "$dest_addr"; then
        _error "解析结果中的服务器地址无效"
        _menu_pause
        return 1
    fi
    _finalize_relay_setup "$dest_type" "$dest_addr" "$dest_port" "$outbound_json" || { _menu_pause_if_needed; return 1; }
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

# --- 1. 落地机配置 (生成 Token) ---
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
    local MAIN_CLASH_YAML="/usr/local/etc/sing-box/clash.yaml"
    local METADATA_FILE="/usr/local/etc/sing-box/metadata.json"

    # 获取所有有效的落地节点 (排除 tag 为 direct 的 outbound，获取所有 inbounds)
    local nodes=$(jq -c '.inbounds[] | select(.tag != "direct")' "$MAIN_CONFIG_FILE")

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
        
        echo -e "    ${GREEN}[$i]${NC} ${display_name} (${type}:${port})"
        node_list+=("$node")
        ((i++))
    done <<< "$nodes"
    echo -e "  ─────────────────────────────────────────"
    
    if [ "$has_ss2022" == "true" ]; then
        echo -e "${YELLOW}[注意] 已自动隐藏 Shadowsocks-2022 节点 (因需要同步时间，屏蔽SS2022加密)${NC}"
    fi
    
    read -p "  请选择落地节点编号: " choice
    if ! [[ "$choice" =~ ^[1-9][0-9]*$ ]] || [ "$choice" -ge "$i" ]; then
        if [ "$choice" = 0 ] || [ -z "$choice" ]; then
            _menu_skip_pause
        else
            _error "无效序号"
        fi
        return
    fi
    
    local selected_node=${node_list[$((choice-1))]}
    # [资源优化] 合并3次jq为1次 (重复提取tag/type/port)
    local _sel_fields
    _sel_fields=$(echo "$selected_node" | jq -r '[.tag, .type, (.listen_port|tostring)] | @tsv')
    IFS=$'\t' read -r tag type port <<< "$_sel_fields"
    
    # 自动检测地址
    local token_addr="$server_ip"
    local use_auto_detect=false
    if [ -f "$MAIN_CLASH_YAML" ] && [ -f "$YQ_BINARY" ]; then
        local detected_addr=$(${YQ_BINARY} eval '.proxies[] | select(.port == '${port}') | .server' "$MAIN_CLASH_YAML" 2>/dev/null | head -n 1)
        if [ -n "$detected_addr" ] && [ "$detected_addr" != "null" ]; then
            token_addr="$detected_addr"
            use_auto_detect=true
            _info "自动检测到连接地址: ${CYAN}${token_addr}${NC}"
        fi
    fi
    
    # 检测落地机监听地址 (适配层强制 127.0.0.1)
    local listen_addr=$(echo "$selected_node" | jq -r '.listen // "::"')
    if [[ "$listen_addr" == "127.0.0.1" || "$listen_addr" == "localhost" ]]; then
        token_addr="127.0.0.1"
    fi
    if [ -z "$token_addr" ]; then
        _error "无法获取有效的落地连接地址"
        return 1
    fi

    # --- 核心改造：全协议出站(Outbound)构造器 ---
    _info "正在构造全协议中转 Token..."
    
    local outbound_json=""
    case "$type" in
        "vless")
            # [资源优化] 合并vless基础字段2次jq为1次
            local uuid flow
            IFS=$'\t' read -r uuid flow <<< "$(echo "$selected_node" | jq -r '[.users[0].uuid, (.users[0].flow // "")] | @tsv')"
            outbound_json=$(jq -n --arg ip "$token_addr" --arg p "$port" --arg u "$uuid" --arg f "$flow" \
                '{"type":"vless","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"uuid":$u,"flow":$f}')
            
            # [资源优化] 合并TLS字段提取3次jq为1次
            local _tls_fields
            _tls_fields=$(echo "$selected_node" | jq -r '[(.tls.enabled // false | tostring), (.tls.server_name // ""), (.tls.reality.enabled // false | tostring)] | @tsv')
            local tls_enabled sni reality_enabled
            IFS=$'\t' read -r tls_enabled sni reality_enabled <<< "$_tls_fields"
            
            if [ "$tls_enabled" == "true" ]; then
                # 尝试从 clash.yaml 获取 SNI (如果 inbound 里没存)
                if [ -z "$sni" ] && [ -f "$MAIN_CLASH_YAML" ]; then
                    sni=$(${YQ_BINARY} eval ".proxies[] | select(.port == $port) | .servername // .sni" "$MAIN_CLASH_YAML" 2>/dev/null | head -n 1)
                fi
                [ -z "$sni" ] || [ "$sni" == "null" ] && sni="www.analog.com" # 极简保底

                local utls_json='{"enabled":true,"fingerprint":"chrome"}'
                
                if [ "$reality_enabled" == "true" ]; then
                    # Reality 需要从 metadata 读取 publicKey
                    local pbk="" sid=""
                    if [ -f "$MAIN_METADATA_FILE" ]; then
                        # [资源优化] 合并2次meta jq为1次
                        IFS=$'\t' read -r pbk sid <<< "$(jq -r --arg t "$tag" '.[$t] | [(.publicKey // ""), (.shortId // "")] | @tsv' "$MAIN_METADATA_FILE")"
                    fi
                    [ -z "$pbk" ] && _warn "Reality 节点未在 metadata 中找到公钥，可能无法连接。"
                    outbound_json=$(echo "$outbound_json" | jq --arg sni "$sni" --arg pbk "$pbk" --arg sid "$sid" --argjson utls "$utls_json" \
                        '.tls = {enabled:true, server_name:$sni, utls:$utls, reality:{enabled:true, public_key:$pbk, short_id:$sid}}')
                else
                    outbound_json=$(echo "$outbound_json" | jq --arg sni "$sni" --argjson utls "$utls_json" \
                        '.tls = {enabled:true, server_name:$sni, utls:$utls, insecure:true}')
                fi
            fi
            
            # 处理 Transport (WS) - 合并多次jq为1次
            local _ws_fields
            _ws_fields=$(echo "$selected_node" | jq -r '[(.transport.type // ""), (.transport.path // "/"), (.transport.headers.Host // "")] | @tsv')
            local trans_type path host
            IFS=$'\t' read -r trans_type path host <<< "$_ws_fields"
            if [ "$trans_type" == "ws" ]; then
                # 尝试从 clash.yaml 获取 Host
                if [ -z "$host" ] && [ -f "$MAIN_CLASH_YAML" ]; then
                    host=$(${YQ_BINARY} eval ".proxies[] | select(.port == $port) | .\"ws-opts\".headers.Host" "$MAIN_CLASH_YAML" 2>/dev/null | head -n 1)
                fi
                [ -z "$host" ] || [ "$host" == "null" ] && host="$sni" # 兜底使用 SNI
                
                outbound_json=$(echo "$outbound_json" | jq --arg path "$path" --arg host "$host" \
                    '.transport = {type:"ws", path:$path, headers:{Host:$host}}')
            fi
            ;;
            
        "shadowsocks")
            # [修复] 放弃对密码字段使用 @tsv
            local method=$(echo "$selected_node" | jq -r '.method')
            local password=$(echo "$selected_node" | jq -r '.password')
            outbound_json=$(jq -n --arg ip "$token_addr" --arg p "$port" --arg m "$method" --arg pw "$password" \
                '{"type":"shadowsocks","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"method":$m,"password":$pw}')
            ;;
            
        "trojan")
            local password=$(echo "$selected_node" | jq -r '.users[0].password')
            outbound_json=$(jq -n --arg ip "$token_addr" --arg p "$port" --arg pw "$password" \
                '{"type":"trojan","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"password":$pw}')
            
            # [资源优化] 合并TLS字段提取2次jq为1次
            local _trojan_tls_fields
            _trojan_tls_fields=$(echo "$selected_node" | jq -r '[(.tls.enabled // false | tostring), (.tls.server_name // "")] | @tsv')
            local tls_enabled sni
            IFS=$'\t' read -r tls_enabled sni <<< "$_trojan_tls_fields"
            
            if [ "$tls_enabled" == "true" ]; then
                if [ -z "$sni" ] && [ -f "$MAIN_CLASH_YAML" ]; then
                    sni=$(${YQ_BINARY} eval ".proxies[] | select(.port == $port) | .sni // .servername" "$MAIN_CLASH_YAML" 2>/dev/null | head -n 1)
                fi
                [ -z "$sni" ] || [ "$sni" == "null" ] && sni="www.analog.com"
                outbound_json=$(echo "$outbound_json" | jq --arg sni "$sni" '.tls = {enabled:true, server_name:$sni, insecure:true}')
            fi
            
            # [资源优化] 合并transport字段提取3次jq为1次
            local _trojan_ws_fields
            _trojan_ws_fields=$(echo "$selected_node" | jq -r '[(.transport.type // ""), (.transport.path // "/"), (.transport.headers.Host // "")] | @tsv')
            local trans_type path host
            IFS=$'\t' read -r trans_type path host <<< "$_trojan_ws_fields"
            if [ "$trans_type" == "ws" ]; then
                if [ -z "$host" ] && [ -f "$MAIN_CLASH_YAML" ]; then
                    host=$(${YQ_BINARY} eval ".proxies[] | select(.port == $port) | .\"ws-opts\".headers.Host" "$MAIN_CLASH_YAML" 2>/dev/null | head -n 1)
                fi
                [ -z "$host" ] || [ "$host" == "null" ] && host="$sni"
                outbound_json=$(echo "$outbound_json" | jq --arg path "$path" --arg host "$host" \
                    '.transport = {type:"ws", path:$path, headers:{Host:$host}}')
            fi
            ;;

        "hysteria2")
            # [修复] 放弃对密钥字段使用 @tsv
            local password=$(echo "$selected_node" | jq -r '.users[0].password')
            local sni=$(echo "$selected_node" | jq -r '.tls.server_name // ""')
            local obfs_type=$(echo "$selected_node" | jq -r '.obfs.type // ""')
            local obfs_pw=$(echo "$selected_node" | jq -r '.obfs.password // ""')
            if [ -z "$sni" ] && [ -f "$MAIN_CLASH_YAML" ]; then
                sni=$(${YQ_BINARY} eval ".proxies[] | select(.port == $port) | .sni" "$MAIN_CLASH_YAML" 2>/dev/null | head -n 1)
            fi
            [ -z "$sni" ] || [ "$sni" == "null" ] && sni="www.analog.com"

            outbound_json=$(jq -n --arg ip "$token_addr" --arg p "$port" --arg pw "$password" --arg sni "$sni" \
                '{"type":"hysteria2","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"password":$pw,"tls":{"enabled":true,"server_name":$sni,"insecure":true,"alpn":["h3"]}}')
            
            if [ -n "$obfs_type" ] && [ -n "$obfs_pw" ]; then
                outbound_json=$(echo "$outbound_json" | jq --arg ot "$obfs_type" --arg op "$obfs_pw" '.obfs = {type:$ot, password:$op}')
            fi
            ;;

        "tuic")
            # [修复] 放弃对 UUID/Password 使用 @tsv
            local uuid=$(echo "$selected_node" | jq -r '.users[0].uuid')
            local password=$(echo "$selected_node" | jq -r '.users[0].password')
            local sni=$(echo "$selected_node" | jq -r '.tls.server_name // ""')
            local cc=$(echo "$selected_node" | jq -r '.congestion_control // "bbr"')
            
            if [ -z "$sni" ] && [ -f "$MAIN_CLASH_YAML" ]; then
                sni=$(${YQ_BINARY} eval ".proxies[] | select(.port == $port) | .sni" "$MAIN_CLASH_YAML" 2>/dev/null | head -n 1)
            fi
            [ -z "$sni" ] || [ "$sni" == "null" ] && sni="www.analog.com"

            outbound_json=$(jq -n --arg ip "$token_addr" --arg p "$port" --arg u "$uuid" --arg pw "$password" --arg sni "$sni" --arg cc "$cc" \
                '{"type":"tuic","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"uuid":$u,"password":$pw,"congestion_control":$cc,"tls":{"enabled":true,"server_name":$sni,"insecure":true,"alpn":["h3"]}}')
            ;;

        "anytls")
            # [资源优化] 合并2次jq为1次
            local password sni
            IFS=$'\t' read -r password sni <<< "$(echo "$selected_node" | jq -r '[.users[0].password, (.tls.server_name // "")] | @tsv')"
            if [ -z "$sni" ] && [ -f "$MAIN_CLASH_YAML" ]; then
                sni=$(${YQ_BINARY} eval ".proxies[] | select(.port == $port) | .sni" "$MAIN_CLASH_YAML" 2>/dev/null | head -n 1)
            fi
            [ -z "$sni" ] || [ "$sni" == "null" ] && sni="www.analog.com"
            outbound_json=$(jq -n --arg ip "$token_addr" --arg p "$port" --arg pw "$password" --arg sni "$sni" \
                '{"type":"anytls","tag":"TEMP_TAG","server":$ip,"server_port":($p|tonumber),"password":$pw,"tls":{"enabled":true,"server_name":$sni,"insecure":true}}')
            ;;
            
        *)
            _error "暂不支持对协议 [$type] 自动生成 Token。"
            return
            ;;
    esac
    
    if [ -n "$outbound_json" ]; then
        # 密文与解密口令分开展示，避免旧版 ENC:<口令>:<密文> 的伪加密。
        local passphrase encrypted_token
        passphrase=$(openssl rand -hex 32) || { _error "生成 Token 口令失败"; return; }
        encrypted_token=$(printf '%s' "$outbound_json" | openssl enc -aes-256-cbc -pbkdf2 -salt -a -A -pass fd:3 3<<<"$passphrase" 2>/dev/null)
        if [ -n "$encrypted_token" ]; then
            local token_final="ENC2:${encrypted_token}"
            echo -e "\n  ${GREEN}成功！全协议加密 Token 已生成:${NC}"
            echo -e "  Token: ${YELLOW}${token_final}${NC}"
            echo -e "  解密口令: ${YELLOW}${passphrase}${NC}\n"
            _warn "请通过不同渠道传递 Token 与解密口令；二者同时泄露等同于节点凭据泄露。"
        else
            _error "Token 加密失败；为避免明文泄露，本次不再回退到 Base64"
            return
        fi
        _info "使用说明: 请在中转机上使用 [2] 导入此 Token。"
    else
        _error "Token 生成失败。"
    fi
    
    _menu_pause
}

# 清理由尚未提交的中转创建流程产生的精确资产，不触碰其他模块证书或 PF。
_cleanup_pending_relay_assets() {
    local inbound_tag="$1" listen_port="$2" port_range="$3" cert_path="$4" key_path="$5"
    rm -f -- "$cert_path" "$key_path"
    if [[ "$port_range" =~ ^([0-9]+)-([0-9]+)$ ]]; then
        _nft_apply_redirect_rule delete "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "$listen_port" "singboxlite-relay-hop-${inbound_tag}"
        _save_nftables_rules
    fi
}

# --- 通用：完成中转配置 (Inbound + Outbound写入) ---
# 参数: $1=dest_type, $2=dest_addr, $3=dest_port, $4=outbound_json
_create_xray_direct_relay() {
    local xray_inbound="$1" xray_outbound="$2" inbound_tag="$3" outbound_tag="$4"
    local listen_port="$5" node_name="$6" link="$7" proxy_json="$8"
    local dest_label="$9" dest_addr="${10}" dest_port="${11}" relay_type="${12}" listen_network="${13}" client_port="${14}"
    local links_file="${RELAY_AUX_DIR}/relay_links.json" txn_dir metadata tmp failed=false
    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _txn_snapshot_file "$txn_dir" xray "$RELAY_XRAY_CONFIG" \
        || ! _txn_snapshot_file "$txn_dir" links "$links_file" \
        || ! _txn_snapshot_file "$txn_dir" clash "$RELAY_CLASH_YAML"; then
        _txn_cleanup "$txn_dir"; _state_lock_release
        _error "无法创建 Xray 中转状态快照"
        return 1
    fi
    if _network_port_conflict "$listen_port" "$listen_network" \
        || jq -e --arg tag "$inbound_tag" --arg out "$outbound_tag" \
            'any(.inbounds[]?; .tag == $tag) or any(.outbounds[]?; .tag == $out)' "$RELAY_XRAY_CONFIG" >/dev/null 2>&1 \
        || jq -e --arg tag "$inbound_tag" 'has($tag)' "$links_file" >/dev/null 2>&1; then
        _error "提交前发现入口端口或 Xray 中转标签已被占用"
        _txn_cleanup "$txn_dir"; _state_lock_release
        return 1
    fi
    export PROXY_NAME="$node_name"
    if "$YQ_BINARY" eval -e '.proxies[] | select(.name == strenv(PROXY_NAME))' "$RELAY_CLASH_YAML" >/dev/null 2>&1; then
        _error "Clash 节点名称已存在: $node_name"
        _txn_cleanup "$txn_dir"; _state_lock_release
        return 1
    fi
    metadata=$(jq -n --arg link "$link" --arg created "$(date '+%Y-%m-%d %H:%M:%S')" \
        --arg name "$node_name" --arg landing_type "$dest_label" --arg landing_addr "${dest_addr}:${dest_port}" \
        --arg tag "$outbound_tag" --arg relay_type "$relay_type" --argjson port "$listen_port" --argjson client_port "$client_port" '
        {link:$link,created_at:$created,engine:"xray",relay_type:$relay_type,
         xray_outbound_tag:$tag,landing_type:$landing_type,landing_addr:$landing_addr,node_name:$name,listen_port:$port,client_port:$client_port}') || failed=true
    if [ "$failed" = false ]; then
        _relay_xray_add_direct "$xray_inbound" "$xray_outbound" "$inbound_tag" || failed=true
    fi
    if [ "$failed" = false ]; then
        _atomic_modify_json "$links_file" ". + {\"$inbound_tag\": $metadata}" || failed=true
    fi
    if [ "$failed" = false ]; then
        _add_node_to_relay_yaml "$proxy_json" || failed=true
    fi
    if [ "$failed" = false ]; then
        _relay_xray_restart_checked || failed=true
    fi
    if [ "$failed" = true ]; then
        _txn_restore_file "$txn_dir" xray "$RELAY_XRAY_CONFIG"
        _txn_restore_file "$txn_dir" links "$links_file"
        _txn_restore_file "$txn_dir" clash "$RELAY_CLASH_YAML"
        _relay_xray_service restart >/dev/null 2>&1 || true
        _txn_cleanup "$txn_dir"; _state_lock_release
        _error "Xray 中转提交失败，已恢复原配置"
        return 1
    fi
    _txn_cleanup "$txn_dir"; _state_lock_release
    _log_operation "CREATE_XRAY_RELAY" "Port: $listen_port, Landing: ${dest_label}@${dest_addr}:${dest_port}"
    _success "${relay_type} 中转已由 Xray 生效"
    echo -e "  节点名称: ${GREEN}${node_name}${NC}"
    echo -e "  落地地址: ${CYAN}${dest_addr}:${dest_port}${NC}"
    echo -e "  本机监听: ${CYAN}${listen_port}${NC}"
    [ "$client_port" = "$listen_port" ] || echo -e "  客户端端口: ${CYAN}${client_port}${NC}"
    echo -e "分享链接:\n${CYAN}${link}${NC}"
    _menu_pause
}

_finalize_relay_setup() {
    local dest_type="$1"
    local dest_addr="$2"
    local dest_port="$3"
    local outbound_json="$4"
    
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
    
    # --- 选择中转入口协议 ---
    echo -e "\n  ${CYAN}【请选择本机的 [中转入口] 协议】${NC}"
    echo -e "    ${GREEN}[1]${NC} VLESS + TCP + Reality + Vision"
    echo -e "    ${GREEN}[2]${NC} VLESS + TCP (明文)"
    echo -e "    ${GREEN}[3]${NC} VLESS + XHTTP + Reality (Xray / Biao-Box)"
    echo -e "    ${GREEN}[4]${NC} Hysteria2 (sing-box)"
    echo -e "    ${GREEN}[5]${NC} TUICv5 (sing-box)"
    echo -e "    ${GREEN}[6]${NC} AnyTLS (sing-box)"
    echo -e "    ${GREEN}[7]${NC} Shadowsocks aes-128-gcm"
    echo -e "    ${GREEN}[8]${NC} Shadowsocks aes-256-gcm"
    echo -e "    ${GREEN}[9]${NC} Shadowsocks 2022-blake3-aes-128-gcm"
    echo -e "    ${GREEN}[10]${NC} Shadowsocks 2022-blake3-aes-256-gcm"
    echo -e "    ${GREEN}[11]${NC} VLESS + WebSocket + TLS (CF 回源)"
    echo ""
    read -p "  请输入选项 [1-11]: " relay_choice
    
    local relay_type="" relay_engine="" ss_method="" engine_choice=""
    local listen_network="tcp"
    case "$relay_choice" in
        1) relay_type="vless-reality" ;;
        2) relay_type="vless-tcp" ;;
        3) relay_type="vless-xhttp-reality" ;;
        4) relay_type="hysteria2"; relay_engine="sing-box"; listen_network="udp" ;;
        5) relay_type="tuic"; relay_engine="sing-box"; listen_network="udp" ;;
        6) relay_type="anytls"; relay_engine="sing-box" ;;
        7) relay_type="shadowsocks"; ss_method="aes-128-gcm" ;;
        8) relay_type="shadowsocks"; ss_method="aes-256-gcm" ;;
        9) relay_type="shadowsocks"; ss_method="2022-blake3-aes-128-gcm" ;;
        10) relay_type="shadowsocks"; ss_method="2022-blake3-aes-256-gcm" ;;
        11) relay_type="vless-ws-tls" ;;
        *) _error "无效选项"; return 1 ;;
    esac
    if [ "$relay_type" = "vless-xhttp-reality" ]; then
        _relay_select_xhttp_engine || return 1
    elif [ -z "$relay_engine" ]; then
        if [ -x "$SINGBOX_BIN" ] && [ -x "$RELAY_XRAY_BIN" ] && [ -s "$RELAY_XRAY_CONFIG" ]; then
            echo "  [1] sing-box  [2] Xray"
            read -r -p "  请选择中转核心 [1-2]: " engine_choice || return 1
            case "$engine_choice" in 1) relay_engine="sing-box" ;; 2) relay_engine="xray" ;; *) _error "无效核心选项"; return 1 ;; esac
        elif [ -x "$SINGBOX_BIN" ]; then relay_engine="sing-box"
        elif [ -x "$RELAY_XRAY_BIN" ] && [ -s "$RELAY_XRAY_CONFIG" ]; then relay_engine="xray"
        else _error "请先安装 sing-box 或 Xray 核心"; return 1
        fi
    fi
    if [ "$relay_type" = "vless-xhttp-reality" ] && [ "$relay_engine" = "sing-box" ] && ! _relay_core_is_biaobox; then
        _error "官方 sing-box 不能作为 XHTTP 中转引擎，已禁止创建。"
        _info "请前往主菜单 [15] → [3] 安装自维护版 Biao-Box，或改选 Xray。"
        return 1
    fi
    if [ "$relay_engine" = "xray" ]; then
        _relay_xray_ready && _init_xray_relay_state || return 1
    else
        _require_relay_core || return 1
    fi
    if [ "$relay_type" = "vless-ws-tls" ] && [ "$relay_engine" = xray ]; then
        _warn "Xray 26.10.31 已提示 WebSocket 传输弃用；此入口可用，但长期使用建议选择 sing-box 核心。"
    fi
    [ "$relay_type" != "shadowsocks" ] || listen_network="tcp+udp"
    [ "$relay_type" != "vless-tcp" ] || _warn "纯 VLESS + TCP 不加密；v2rayN 使用新版 Xray 核心时会拒绝公网地址，请选 sing-box 核心或改用加密协议。"
    if [[ "$ss_method" == 2022-* && "$relay_engine" == xray ]]; then
        _warn "Xray SS2022 依赖准确的系统时间；容器时钟偏差可能导致连接失败。"
    fi
    
    # 分享链接和 Clash 使用客户端连接中转入口的地址，不能假定出口 IP 就是入口 IP。
    local detected_relay_ip relay_server_ip input_relay_ip
    detected_relay_ip=$(_get_public_ip)
    while true; do
        if [ "$relay_type" = "vless-ws-tls" ]; then
            read -r -p "  请输入客户端连接的 CF 代理域名或优选 IP（必填）: " input_relay_ip || return 1
            [ -n "$input_relay_ip" ] || { _error "CF 入口必须填写客户端连接地址"; continue; }
        elif [ -n "$detected_relay_ip" ]; then
            read -r -p "  请输入客户端连接中转入口的 IP 或域名 (回车默认: ${detected_relay_ip}): " input_relay_ip || return 1
        else
            read -r -p "  无法自动检测入口 IP，请输入客户端连接中转入口的 IP 或域名: " input_relay_ip || return 1
        fi
        if [ "$relay_type" = "vless-ws-tls" ]; then relay_server_ip="$input_relay_ip"; else relay_server_ip="${input_relay_ip:-$detected_relay_ip}"; fi
        if [[ "$relay_server_ip" == \[*\] ]]; then
            relay_server_ip="${relay_server_ip:1:${#relay_server_ip}-2}"
        fi
        if _valid_server_address "$relay_server_ip"; then
            break
        fi
        _error "连接地址无效，请输入 IPv4、IPv6 或域名。"
    done

    # --- 配置入口详细信息 ---
    while true; do
        read -p "  请输入本机监听端口 (回车随机): " listen_port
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

    local relay_client_port="$listen_port"
    if [ "$relay_type" = "vless-ws-tls" ]; then
        read -r -p "  请输入客户端连接 CF 的 HTTPS 端口 (回车默认 443): " relay_client_port || return 1
        relay_client_port="${relay_client_port:-443}"
        case "$relay_client_port" in
            443|2053|2083|2087|2096|8443) ;;
            *) _error "CF 标准代理不支持 HTTPS 端口 ${relay_client_port}；请选择 443、2053、2083、2087、2096 或 8443。"; return 1 ;;
        esac
        _info "客户端连接 ${relay_client_port}，CF 按路径回源至本机监听端口 ${listen_port}。"
    fi
    
    local entrance_sni=""
    if [ "$relay_type" = "vless-ws-tls" ]; then
        read -r -p "  请输入 CF 代理域名（用于 TLS SNI 和 WS Host）: " entrance_sni || return 1
        if [[ ! "$entrance_sni" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || [[ "$entrance_sni" != *.* ]]; then
            _error "请输入有效的 CF 代理域名"
            return 1
        fi
        _info "客户端连接地址应填写该 CF 代理域名；如使用 CF 优选 IP，SNI/Host 仍须保持该域名。"
    elif [ "$relay_type" != "shadowsocks" ] && [ "$relay_type" != "vless-tcp" ]; then
        read -p "  请输入中转机入口 SNI (回车默认 www.analog.com): " entrance_sni
        [[ -z "$entrance_sni" ]] && entrance_sni="www.analog.com"
    fi
    
    local default_name="${dest_label}-Relay-${listen_port}"
    read -p "  请输入节点名称 (回车: ${default_name}): " node_name
    [[ -z "$node_name" ]] && node_name="$default_name"
    if [ -s "$RELAY_CLASH_YAML" ] && [ -x "$YQ_BINARY" ]; then
        export PROXY_NAME="$node_name"
        if "$YQ_BINARY" eval -e '.proxies[] | select(.name == strenv(PROXY_NAME))' "$RELAY_CLASH_YAML" >/dev/null 2>&1; then
            _error "节点名称已存在，请使用唯一名称: $node_name"
            return 1
        fi
    fi

    # --- 生成配置 ---
    local tag_suffix="${listen_port}"
    local inbound_tag="${relay_type}-in-${tag_suffix}"
    local outbound_tag="relay-out-${tag_suffix}"
    
    # 更新 outbound_json 中的 tag
    outbound_json=$(echo "$outbound_json" | jq --arg t "$outbound_tag" '.tag = $t')

    # 1. 生成 Inbound (本机入口)
    local inbound_json=""
    local link=""
    local keypair=""
    local pbk=""
    local xray_inbound="" xhttp_path="" ws_path=""
    
    # 证书处理 (仅中转入口使用)
    local cert_path="${RELAY_AUX_DIR}/${inbound_tag}.pem"
    local key_path="${RELAY_AUX_DIR}/${inbound_tag}.key"
    if [ "$relay_type" = "vless-ws-tls" ]; then
        local cert_choice="" source_cert="" source_key="" cert_pub="" key_pub=""
        if [ -e "$cert_path" ] || [ -e "$key_path" ]; then
            _error "中转入口证书文件已存在，避免覆盖: $inbound_tag"
            return 1
        fi
        ws_path="/$(openssl rand -hex 8)" || return 1
        read -r -p "  请输入 WebSocket 路径 (例如 /ws0，回车随机 ${ws_path}): " custom_path || return 1
        ws_path="${custom_path:-$ws_path}"
        if [[ "$ws_path" != /* || "$ws_path" == *[[:space:]?#]* ]]; then
            _error "WebSocket 路径须以 / 开头，且不能包含空白、? 或 #"
            return 1
        fi
        echo "  [1] 使用已有证书与私钥（CF Full (strict) 推荐受信任证书或 Origin CA）"
        echo "  [2] 生成自签证书（仅适用于 CF Full，不能用于 Full (strict)）"
        read -r -p "  请选择回源证书 [1-2]: " cert_choice || return 1
        case "$cert_choice" in
            1)
                read -r -p "  请输入证书文件路径（fullchain.pem 或 Origin CA 证书）: " source_cert || return 1
                read -r -p "  请输入私钥文件路径: " source_key || return 1
                [ -f "$source_cert" ] && [ -f "$source_key" ] || { _error "证书或私钥文件不存在"; return 1; }
                openssl x509 -in "$source_cert" -noout -checkend 0 >/dev/null 2>&1 && openssl pkey -in "$source_key" -noout >/dev/null 2>&1 || { _error "证书已过期，或证书/私钥格式无效"; return 1; }
                cert_pub=$(openssl x509 -in "$source_cert" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256 2>/dev/null) || return 1
                key_pub=$(openssl pkey -in "$source_key" -pubout -outform DER 2>/dev/null | openssl dgst -sha256 2>/dev/null) || return 1
                [ -n "$cert_pub" ] && [ "$cert_pub" = "$key_pub" ] || { _error "证书与私钥不匹配"; return 1; }
                openssl x509 -in "$source_cert" -noout -checkhost "$entrance_sni" 2>/dev/null | grep -q 'does match' || { _error "证书不匹配 CF 代理域名: $entrance_sni"; return 1; }
                cp -- "$source_cert" "$cert_path" && cp -- "$source_key" "$key_path" || { _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "" "$cert_path" "$key_path"; _error "复制回源证书失败"; return 1; }
                ;;
            2)
                openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -keyout "$key_path" -out "$cert_path" -subj "/CN=${entrance_sni}" -addext "subjectAltName=DNS:${entrance_sni}" >/dev/null 2>&1 || { _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "" "$cert_path" "$key_path"; _error "生成自签证书失败"; return 1; }
                _warn "自签证书仅适用于 CF Full；回源证书不会被验证，请优先使用 Full (strict)。"
                ;;
            *) _error "无效证书选项"; return 1 ;;
        esac
        chmod 600 "$cert_path" "$key_path" 2>/dev/null || true
    elif [[ "$relay_type" == "hysteria2" || "$relay_type" == "tuic" || "$relay_type" == "anytls" ]]; then
        _info "正在生成中转入口自签名证书..."
        if ! openssl ecparam -genkey -name prime256v1 -out "$key_path" >/dev/null 2>&1 \
            || ! openssl req -new -x509 -days 3650 -key "$key_path" -out "$cert_path" -subj "/CN=${entrance_sni}" >/dev/null 2>&1; then
            rm -f -- "$cert_path" "$key_path"
            _error "生成中转入口证书失败"
            return 1
        fi
        chmod 600 "$cert_path" "$key_path" 2>/dev/null || true
    fi

    # 构造路由规则内容 (修复：定义被误删的变量)
    local rule_json=$(jq -n --arg it "$inbound_tag" --arg ot "$outbound_tag" '{"inbound": $it, "outbound": $ot}')
    
    # 客户端连接地址已在生成配置前确认；IPv6 分享链接需要加方括号。
    local link_ip="$relay_server_ip"; [[ "$relay_server_ip" == *":"* ]] && link_ip="[$relay_server_ip]"
    
    if [ "$relay_type" == "vless-ws-tls" ]; then
        local uuid
        if [ "$relay_engine" = xray ]; then
            uuid=$("$RELAY_XRAY_BIN" uuid) || { _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "" "$cert_path" "$key_path"; return 1; }
            xray_inbound=$(jq -n --arg t "$inbound_tag" --argjson p "$listen_port" --arg u "$uuid" --arg cert "$cert_path" --arg key "$key_path" --arg path "$ws_path" \
                '{tag:$t,listen:"::",port:$p,protocol:"vless",settings:{clients:[{id:$u}],decryption:"none"},streamSettings:{network:"ws",security:"tls",tlsSettings:{certificates:[{certificateFile:$cert,keyFile:$key}],alpn:["http/1.1"]},wsSettings:{path:$path}}}') || { _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "" "$cert_path" "$key_path"; return 1; }
        else
            uuid=$("$SINGBOX_BIN" generate uuid) || { _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "" "$cert_path" "$key_path"; return 1; }
            inbound_json=$(jq -n --arg t "$inbound_tag" --argjson p "$listen_port" --arg u "$uuid" --arg sn "$entrance_sni" --arg cert "$cert_path" --arg key "$key_path" --arg path "$ws_path" \
                '{type:"vless",tag:$t,listen:"::",listen_port:$p,users:[{uuid:$u}],tls:{enabled:true,server_name:$sn,alpn:["http/1.1"],certificate_path:$cert,key_path:$key},transport:{type:"ws",path:$path}}') || { _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "" "$cert_path" "$key_path"; return 1; }
        fi
        link="vless://${uuid}@${link_ip}:${relay_client_port}?encryption=none&security=tls&sni=$(_url_encode "$entrance_sni")&type=ws&host=$(_url_encode "$entrance_sni")&path=$(_url_encode "$ws_path")#$(_url_encode "$node_name")"
    elif [ "$relay_type" == "vless-xhttp-reality" ]; then
        local uuid raw_keys pk sid
        xhttp_path="/$(openssl rand -hex 6)" || return 1
        read -r -p "  请输入 XHTTP 路径 (回车默认 ${xhttp_path}): " custom_path || return 1
        xhttp_path="${custom_path:-$xhttp_path}"
        if [[ "$xhttp_path" != /* || "$xhttp_path" == *[[:space:]?#]* ]]; then
            _error "XHTTP 路径须以 / 开头，且不能包含空白、? 或 #"
            return 1
        fi
        # Xray XHTTP 会把路径规范成带尾斜杠；服务端与分享/Clash 必须一致，否则客户端 404。
        if [ "$relay_engine" = xray ] && [[ "$xhttp_path" != */ ]]; then
            xhttp_path="${xhttp_path}/"
        fi
        if [ "$relay_engine" = xray ]; then
            uuid=$("$RELAY_XRAY_BIN" uuid) || return 1
            raw_keys=$("$RELAY_XRAY_BIN" x25519) || return 1
            pk=$(printf '%s\n' "$raw_keys" | awk 'NR==1 {print $NF}')
            pbk=$(printf '%s\n' "$raw_keys" | awk 'NR==2 {print $NF}')
            sid=$(openssl rand -hex 8) || return 1
            if [ -z "$pk" ] || [ -z "$pbk" ]; then _error "Xray Reality 密钥生成失败"; return 1; fi
            xray_inbound=$(jq -n --arg t "$inbound_tag" --argjson p "$listen_port" --arg u "$uuid" --arg sn "$entrance_sni" --arg pk "$pk" --arg sid "$sid" --arg path "$xhttp_path" \
                '{tag:$t,listen:"::",port:$p,protocol:"vless",settings:{clients:[{id:$u,flow:""}],decryption:"none"},streamSettings:{network:"xhttp",security:"reality",realitySettings:{show:false,dest:($sn + ":443"),xver:0,serverNames:[$sn],privateKey:$pk,shortIds:[$sid]},xhttpSettings:{path:$path}}}') || return 1
        else
            uuid=$("$SINGBOX_BIN" generate uuid) || return 1
            keypair=$("$SINGBOX_BIN" generate reality-keypair) || return 1
            pk=$(printf '%s\n' "$keypair" | awk '/PrivateKey/ {print $2}')
            pbk=$(printf '%s\n' "$keypair" | awk '/PublicKey/ {print $2}')
            sid=$("$SINGBOX_BIN" generate rand --hex 8) || return 1
            if [ -z "$pk" ] || [ -z "$pbk" ] || [ -z "$sid" ]; then _error "Biao-Box Reality 密钥生成失败"; return 1; fi
            inbound_json=$(jq -n --arg t "$inbound_tag" --argjson p "$listen_port" --arg u "$uuid" --arg sn "$entrance_sni" --arg pk "$pk" --arg sid "$sid" --arg path "$xhttp_path" \
                '{type:"vless",tag:$t,listen:"::",listen_port:$p,users:[{uuid:$u,flow:""}],tls:{enabled:true,server_name:$sn,alpn:["h2"],reality:{enabled:true,handshake:{server:$sn,server_port:443},private_key:$pk,short_id:[$sid]}},transport:{type:"xhttp",path:$path,mode:"auto"}}') || return 1
        fi
        link="vless://${uuid}@${link_ip}:${listen_port}?security=reality&encryption=none&pbk=$(_url_encode "$pbk")&fp=chrome&type=xhttp&mode=stream-one&path=$(_url_encode "$xhttp_path")&sni=$(_url_encode "$entrance_sni")&sid=${sid}&support-x25519mlkem768=true#$(_url_encode "$node_name")"
    elif [ "$relay_type" = "vless-tcp" ] && [ "$relay_engine" = xray ]; then
        local uuid
        uuid=$("$RELAY_XRAY_BIN" uuid) || return 1
        xray_inbound=$(jq -n --arg t "$inbound_tag" --argjson p "$listen_port" --arg u "$uuid" \
            '{tag:$t,listen:"::",port:$p,protocol:"vless",settings:{clients:[{id:$u}],decryption:"none"},streamSettings:{network:"raw",security:"none"}}') || return 1
        link="vless://${uuid}@${link_ip}:${listen_port}?encryption=none&type=tcp#$(_url_encode "$node_name")"
    elif [ "$relay_type" = "vless-tcp" ]; then
        local uuid
        uuid=$("$SINGBOX_BIN" generate uuid) || return 1
        inbound_json=$(jq -n --arg t "$inbound_tag" --argjson p "$listen_port" --arg u "$uuid" \
            '{type:"vless",tag:$t,listen:"::",listen_port:$p,users:[{uuid:$u}]}') || return 1
        link="vless://${uuid}@${link_ip}:${listen_port}?encryption=none&type=tcp#$(_url_encode "$node_name")"
    elif [ "$relay_type" = "vless-reality" ] && [ "$relay_engine" = xray ]; then
        local uuid raw_keys pk sid flow="xtls-rprx-vision"
        uuid=$("$RELAY_XRAY_BIN" uuid) || return 1
        raw_keys=$("$RELAY_XRAY_BIN" x25519) || return 1
        pk=$(printf '%s\n' "$raw_keys" | awk 'NR==1 {print $NF}')
        pbk=$(printf '%s\n' "$raw_keys" | awk 'NR==2 {print $NF}')
        sid=$(openssl rand -hex 8) || return 1
        [ -n "$pk" ] && [ -n "$pbk" ] || { _error "Reality 密钥生成失败"; return 1; }
        xray_inbound=$(jq -n --arg t "$inbound_tag" --argjson p "$listen_port" --arg u "$uuid" --arg sn "$entrance_sni" --arg pk "$pk" --arg sid "$sid" \
            '{tag:$t,listen:"::",port:$p,protocol:"vless",settings:{clients:[{id:$u,flow:"xtls-rprx-vision"}],decryption:"none"},streamSettings:{network:"raw",security:"reality",realitySettings:{show:false,dest:($sn + ":443"),xver:0,serverNames:[$sn],privateKey:$pk,shortIds:[$sid]}}}') || return 1
        link="vless://${uuid}@${link_ip}:${listen_port}?encryption=none&flow=${flow}&security=reality&sni=$(_url_encode "$entrance_sni")&fp=chrome&pbk=$(_url_encode "$pbk")&sid=${sid}&type=tcp&support-x25519mlkem768=true#$(_url_encode "$node_name")"
    elif [ "$relay_type" == "vless-reality" ]; then
        local uuid=$($SINGBOX_BIN generate uuid)
        keypair=$($SINGBOX_BIN generate reality-keypair)
        local pk=$(echo "$keypair" | awk '/PrivateKey/ {print $2}')
        pbk=$(echo "$keypair" | awk '/PublicKey/ {print $2}')
        local sid=$($SINGBOX_BIN generate rand --hex 8)
        
        # 默认开启 XTLS-Vision 流控
        local flow="xtls-rprx-vision"

        inbound_json=$(jq -n --arg t "$inbound_tag" --arg p "$listen_port" --arg u "$uuid" --arg f "$flow" --arg sn "$entrance_sni" --arg pk "$pk" --arg sid "$sid" \
            '{"type":"vless","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"uuid":$u,"flow":$f}],"tls":{"enabled":true,"server_name":$sn,"reality":{"enabled":true,"handshake":{"server":$sn,"server_port":443},"private_key":$pk,"short_id":[$sid]}}}')
             
        link="vless://${uuid}@${link_ip}:${listen_port}?encryption=none&flow=${flow}&security=reality&sni=${entrance_sni}&fp=chrome&pbk=${pbk}&sid=${sid}&type=tcp&support-x25519mlkem768=true#$(_url_encode "${node_name}")"
        
    elif [ "$relay_type" == "hysteria2" ]; then
        local password=$($SINGBOX_BIN generate rand --hex 16)
        local obfs_password="" obfs_choice="" obfs_param=""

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
            obfs_param="&obfs=salamander&obfs-password=$(_url_encode "$obfs_password")"
        fi
        
        local hop_str=""
        local port_range=""
        read -p "是否为本 Hysteria2 中转入口开启跳跃端口? (y/N): " hop_choice
        if [[ "$hop_choice" == "y" || "$hop_choice" == "Y" ]]; then
            read -p "请输入接收跳转端口范围 (例如 40000-45000): " port_range
            if [[ "$port_range" =~ ^([0-9]+)-([0-9]+)$ ]]; then
                local hop_start="${BASH_REMATCH[1]}"
                local hop_end="${BASH_REMATCH[2]}"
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
                
                if [ -n "$port_range" ]; then
                    local nft_comment="singboxlite-relay-hop-${inbound_tag}"
                    if _nft_apply_redirect_rule add "$hop_start" "$hop_end" "$listen_port" "$nft_comment"; then
                        hop_str="&mport=${port_range}"
                        _save_nftables_rules
                        _info "已注入底层 nftables 高效端口映射: UDP ${port_range} -> ${listen_port}"
                    else
                        _warn "环境受限：原生容器 (LXC/Docker) 缺失必需的系统级 nftables NAT 操作权限。"
                        _warn "高级中转为了节点本身的绝对稳定，不支持易崩溃的 JSON 多实例监听平替，现已安全截停并取消本次跳跃设定。"
                        port_range=""
                    fi
                fi
            else
                _warn "跳跃端口格式错误，已取消该功能。"
                port_range=""
            fi
        fi
        
        inbound_json=$(jq -n --arg t "$inbound_tag" --arg p "$listen_port" --arg pw "$password" --arg op "$obfs_password" --arg sn "$entrance_sni" --arg cert "$cert_path" --arg key "$key_path" \
            '{"type":"hysteria2","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"password":$pw}],"tls":{"enabled":true,"server_name":$sn,"alpn":["h3"],"certificate_path":$cert,"key_path":$key}} | if $op != "" then .obfs={type:"salamander",password:$op} else . end')

        local cert_pcs=$(_cert_sha256_hex "$cert_path")
        local pin_param=""
        [ -n "$cert_pcs" ] && pin_param="&pinSHA256=${cert_pcs}"
        link="hysteria2://${password}@${link_ip}:${listen_port}?sni=${entrance_sni}&insecure=1&up=10000&down=10000${obfs_param}${hop_str}${pin_param}#$(_url_encode "${node_name}")"
        
    elif [ "$relay_type" == "tuic" ]; then
        local uuid=$($SINGBOX_BIN generate uuid)
        local password=$($SINGBOX_BIN generate rand --hex 16)
        inbound_json=$(jq -n --arg t "$inbound_tag" --arg p "$listen_port" --arg u "$uuid" --arg pw "$password" --arg sn "$entrance_sni" --arg cert "$cert_path" --arg key "$key_path" \
            '{"type":"tuic","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"uuid":$u,"password":$pw}],"congestion_control":"bbr","tls":{"enabled":true,"server_name":$sn,"alpn":["h3"],"certificate_path":$cert,"key_path":$key}}')
            
        link="tuic://${uuid}:${password}@${link_ip}:${listen_port}?sni=${entrance_sni}&alpn=h3&congestion_control=bbr&udp_relay_mode=native&allow_insecure=1#$(_url_encode "${node_name}")"
        
    elif [ "$relay_type" == "anytls" ]; then
        local password=$($SINGBOX_BIN generate uuid)
        inbound_json=$(jq -n --arg t "$inbound_tag" --arg p "$listen_port" --arg pw "$password" --arg sn "$entrance_sni" --arg cert "$cert_path" --arg key "$key_path" \
            '{"type":"anytls","tag":$t,"listen":"::","listen_port":($p|tonumber),"users":[{"name":"default","password":$pw}],"padding_scheme":["stop=2","0=100-200","1=100-200"],"tls":{"enabled":true,"server_name":$sn,"certificate_path":$cert,"key_path":$key}}')
            
        local cert_pcs=$(_cert_sha256_hex "$cert_path")
        local pin_param=""
        [ -n "$cert_pcs" ] && pin_param="&pcs=${cert_pcs}"
        link="anytls://${password}@${link_ip}:${listen_port}?security=tls&sni=${entrance_sni}&insecure=1&type=tcp${pin_param}#$(_url_encode "${node_name}")"
        
    elif [ "$relay_type" == "shadowsocks" ]; then
        local method="$ss_method" password="" key_bytes=16
        case "$method" in
            aes-128-gcm|aes-256-gcm) password=$(openssl rand -hex 16) || return 1 ;;
            2022-blake3-aes-128-gcm) password=$(openssl rand -base64 16) || return 1 ;;
            2022-blake3-aes-256-gcm) password=$(openssl rand -base64 32) || return 1 ;;
            *) _error "不支持的 Shadowsocks 加密方式"; return 1 ;;
        esac
        if [ "$relay_engine" = xray ]; then
            xray_inbound=$(jq -n --arg t "$inbound_tag" --argjson p "$listen_port" --arg m "$method" --arg pw "$password" \
                '{tag:$t,listen:"::",port:$p,protocol:"shadowsocks",settings:{method:$m,password:$pw,network:"tcp,udp"}}') || return 1
        else
            inbound_json=$(jq -n --arg t "$inbound_tag" --arg p "$listen_port" --arg m "$method" --arg pw "$password" \
                '{"type":"shadowsocks","tag":$t,"listen":"::","listen_port":($p|tonumber),"method":$m,"password":$pw}') || return 1
        fi
            
        local userinfo=$(printf '%s' "${method}:${password}" | base64 | tr -d '\n\r ' | tr '+/' '-_' | tr -d '=')
        link="ss://${userinfo}@${link_ip}:${listen_port}#$(_url_encode "${node_name}")"
    fi
    
    # 构造 Clash 客户端节点，随后与 config/metadata 一起事务提交。
    local proxy_json=""
    if [ "$relay_type" == "vless-ws-tls" ]; then
        local uuid
        if [ "$relay_engine" = xray ]; then
            uuid=$(printf '%s' "$xray_inbound" | jq -r '.settings.clients[0].id')
        else
            uuid=$(printf '%s' "$inbound_json" | jq -r '.users[0].uuid')
        fi
        proxy_json=$(jq -n --arg n "$node_name" --arg s "$relay_server_ip" --argjson p "$relay_client_port" --arg u "$uuid" --arg sn "$entrance_sni" --arg path "$ws_path" \
            '{name:$n,type:"vless",server:$s,port:$p,uuid:$u,encryption:"none",tls:true,udp:true,sni:$sn,network:"ws","ws-opts":{path:$path,headers:{Host:$sn}}}') || { _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "" "$cert_path" "$key_path"; return 1; }
    elif [ "$relay_type" == "vless-xhttp-reality" ]; then
        local uuid sid
        if [ "$relay_engine" = xray ]; then
            uuid=$(printf '%s' "$xray_inbound" | jq -r '.settings.clients[0].id')
            sid=$(printf '%s' "$xray_inbound" | jq -r '.streamSettings.realitySettings.shortIds[0]')
        else
            uuid=$(printf '%s' "$inbound_json" | jq -r '.users[0].uuid')
            sid=$(printf '%s' "$inbound_json" | jq -r '.tls.reality.short_id[0]')
        fi
        if [ -z "$uuid" ] || [ "$uuid" = "null" ] || [ -z "$sid" ] || [ "$sid" = "null" ] || [ -z "$pbk" ]; then
            _error "无法导出 XHTTP 中转的 UUID / Reality 参数"
            return 1
        fi
        proxy_json=$(jq -n --arg n "$node_name" --arg s "$relay_server_ip" --arg p "$listen_port" --arg u "$uuid" --arg sn "$entrance_sni" --arg pbk "$pbk" --arg sid "$sid" --arg path "$xhttp_path" \
            '{name:$n,type:"vless",server:$s,port:($p|tonumber),uuid:$u,encryption:"none",tls:true,servername:$sn,alpn:["h2"],network:"xhttp","client-fingerprint":"chrome","reality-opts":{"public-key":$pbk,"short-id":$sid,"support-x25519mlkem768":true},"xhttp-opts":{path:$path,mode:"stream-one"}}') || return 1
    elif [ "$relay_type" = "vless-tcp" ]; then
        local uuid
        if [ "$relay_engine" = xray ]; then
            uuid=$(printf '%s' "$xray_inbound" | jq -r '.settings.clients[0].id')
        else
            uuid=$(printf '%s' "$inbound_json" | jq -r '.users[0].uuid')
        fi
        proxy_json=$(jq -n --arg n "$node_name" --arg s "$relay_server_ip" --argjson p "$listen_port" --arg u "$uuid" \
            '{name:$n,type:"vless",server:$s,port:$p,uuid:$u,encryption:"none",tls:false,network:"tcp"}') || return 1
    elif [ "$relay_type" = "vless-reality" ] && [ "$relay_engine" = xray ]; then
        local uuid sid
        uuid=$(printf '%s' "$xray_inbound" | jq -r '.settings.clients[0].id')
        sid=$(printf '%s' "$xray_inbound" | jq -r '.streamSettings.realitySettings.shortIds[0]')
        proxy_json=$(jq -n --arg n "$node_name" --arg s "$relay_server_ip" --argjson p "$listen_port" --arg u "$uuid" --arg sn "$entrance_sni" --arg pbk "$pbk" --arg sid "$sid" \
            '{name:$n,type:"vless",server:$s,port:$p,uuid:$u,encryption:"none",flow:"xtls-rprx-vision",tls:true,servername:$sn,network:"tcp","client-fingerprint":"chrome","reality-opts":{"public-key":$pbk,"short-id":$sid,"support-x25519mlkem768":true}}') || return 1
    elif [ "$relay_type" == "vless-reality" ]; then
        local uuid=$(echo "$inbound_json" | jq -r '.users[0].uuid')
        local sn=$(echo "$inbound_json" | jq -r '.tls.server_name')
        local flow=$(echo "$inbound_json" | jq -r '.users[0].flow')
        local pk=$(echo "$inbound_json" | jq -r '.tls.reality.private_key')
        local sid=$(echo "$inbound_json" | jq -r '.tls.reality.short_id[0]')
        local pbk=$(echo "$keypair" | awk '/PublicKey/ {print $2}')
        proxy_json=$(jq -n --arg n "$node_name" --arg s "$relay_server_ip" --arg p "$listen_port" --arg u "$uuid" --arg sn "$sn" --arg pbk "$pbk" --arg sid "$sid" --arg flow "$flow" \
            '{name:$n,type:"vless",server:$s,port:($p|tonumber),uuid:$u,tls:true,udp:true,network:"tcp",flow:$flow,servername:$sn,"client-fingerprint":"chrome","reality-opts":{"public-key":$pbk,"short-id":$sid,"support-x25519mlkem768":true}}')
    elif [ "$relay_type" == "hysteria2" ]; then
        local password=$(echo "$inbound_json" | jq -r '.users[0].password')
        local sn=$(echo "$inbound_json" | jq -r '.tls.server_name')
        proxy_json=$(jq -n --arg n "$node_name" --arg s "$relay_server_ip" --arg p "$listen_port" --arg pw "$password" --arg sn "$sn" --arg op "$obfs_password" --arg hop "$port_range" \
            '{name:$n,type:"hysteria2",server:$s,port:($p|tonumber),password:$pw,sni:$sn,"skip-cert-verify":true,alpn:["h3"]} | if $op != "" then .obfs="salamander" | .["obfs-password"]=$op else . end | if $hop != "" then .ports=$hop else . end')
    elif [ "$relay_type" == "tuic" ]; then
        local uuid=$(echo "$inbound_json" | jq -r '.users[0].uuid')
        local password=$(echo "$inbound_json" | jq -r '.users[0].password')
        local sn=$(echo "$inbound_json" | jq -r '.tls.server_name')
        proxy_json=$(jq -n --arg n "$node_name" --arg s "$relay_server_ip" --arg p "$listen_port" --arg u "$uuid" --arg pw "$password" --arg sn "$sn" \
            '{name:$n,type:"tuic",server:$s,port:($p|tonumber),uuid:$u,password:$pw,sni:$sn,"skip-cert-verify":true,alpn:["h3"],"udp-relay-mode":"native","congestion-controller":"bbr"}')
    elif [ "$relay_type" == "anytls" ]; then
        local password=$(echo "$inbound_json" | jq -r '.users[0].password')
        local sn=$(echo "$inbound_json" | jq -r '.tls.server_name')
        proxy_json=$(jq -n --arg n "$node_name" --arg s "$relay_server_ip" --arg p "$listen_port" --arg pw "$password" --arg sn "$sn" \
            '{name:$n,type:"anytls",server:$s,port:($p|tonumber),password:$pw,"client-fingerprint":"chrome",udp:true,sni:$sn,alpn:["h2","http/1.1"],"skip-cert-verify":true}')
    elif [ "$relay_type" == "shadowsocks" ]; then
        local password method
        if [ "$relay_engine" = xray ]; then
            password=$(printf '%s' "$xray_inbound" | jq -r '.settings.password')
            method=$(printf '%s' "$xray_inbound" | jq -r '.settings.method')
        else
            password=$(printf '%s' "$inbound_json" | jq -r '.password')
            method=$(printf '%s' "$inbound_json" | jq -r '.method')
        fi
        proxy_json=$(jq -n --arg n "$node_name" --arg s "$relay_server_ip" --arg p "$listen_port" --arg m "$method" --arg pw "$password" \
            '{name:$n,type:"ss",server:$s,port:($p|tonumber),cipher:$m,password:$pw,udp:true}')
    fi
    if [ -z "$proxy_json" ]; then
        _error "无法生成中转客户端配置"
        _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"
        return 1
    fi

    if [ "$relay_engine" = xray ]; then
        local xray_outbound
        xray_outbound=$(_xray_outbound_from_singbox "$outbound_json" "$outbound_tag") || {
            _error "该落地节点无法转换为 Xray 原生出站，未写入任何中转配置"
            _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "" "$cert_path" "$key_path"
            return 1
        }
        _create_xray_direct_relay "$xray_inbound" "$xray_outbound" "$inbound_tag" "$outbound_tag" \
            "$listen_port" "$node_name" "$link" "$proxy_json" "$dest_label" "$dest_addr" "$dest_port" "$relay_type" "$listen_network" "$relay_client_port"
        local relay_result=$?
        [ "$relay_result" -eq 0 ] || _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "" "$cert_path" "$key_path"
        return "$relay_result"
    fi

    _info "正在事务写入中转配置..."
    local CONFIG_FILE="$RELAY_CONFIG_FILE"
    local LINKS_FILE="${RELAY_AUX_DIR}/relay_links.json"
    local txn_dir tmp metadata combined_filter
    _state_lock_acquire || { _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"; return 1; }
    txn_dir=$(_txn_begin) || { _state_lock_release; _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"; return 1; }
    if ! _txn_snapshot_file "$txn_dir" relay "$CONFIG_FILE" \
        || ! _txn_snapshot_file "$txn_dir" links "$LINKS_FILE" \
        || ! _txn_snapshot_file "$txn_dir" clash "$RELAY_CLASH_YAML"; then
        _error "无法创建中转状态快照"
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"
        return 1
    fi

    if _network_port_conflict "$listen_port" "$listen_network"; then
        _error "提交前发现 ${listen_network^^} 端口 ${listen_port} 已被占用"
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"
        return 1
    fi
    export PROXY_NAME="$node_name"
    if "$YQ_BINARY" eval -e '.proxies[] | select(.name == strenv(PROXY_NAME))' "$RELAY_CLASH_YAML" >/dev/null 2>&1; then
        _error "提交前发现 Clash 节点名称已存在: $node_name"
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"
        return 1
    fi

    if jq -e --arg tag "$inbound_tag" '.inbounds[]? | select(.tag == $tag)' "$CONFIG_FILE" >/dev/null 2>&1; then
        _error "中转入口 tag 已存在: $inbound_tag"
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"
        return 1
    fi

    combined_filter=".inbounds = (.inbounds // []) + [$inbound_json] | .outbounds = [$outbound_json] + (.outbounds // []) | .route = (.route // {\"rules\":[]}) | .route.rules = (.route.rules // []) + [$rule_json]"
    if ! _atomic_modify_json "$CONFIG_FILE" "$combined_filter"; then
        _txn_restore_file "$txn_dir" relay "$CONFIG_FILE"
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"
        return 1
    fi

    metadata=$(jq -n --arg link "$link" --arg created "$(date '+%Y-%m-%d %H:%M:%S')" --arg relay_type "$relay_type" \
        --arg landing_type "$dest_label" --arg landing_addr "${dest_addr}:${dest_port}" --arg node_name "$node_name" \
        --argjson listen_port "$listen_port" --argjson client_port "$relay_client_port" --arg hop "${port_range:-}" \
        '{link:$link,created_at:$created,engine:"sing-box",relay_type:$relay_type,landing_type:$landing_type,landing_addr:$landing_addr,node_name:$node_name,listen_port:$listen_port,client_port:$client_port} | if $hop != "" then .port_hopping=$hop else . end') || true
    tmp=$(_make_same_dir_tmp "$LINKS_FILE") || true
    if [ -z "$metadata" ] || [ -z "$tmp" ] || ! jq --arg tag "$inbound_tag" --argjson meta "$metadata" '.[$tag] = $meta' "$LINKS_FILE" > "$tmp" \
        || ! chmod 600 "$tmp" || ! mv -f "$tmp" "$LINKS_FILE" || ! _add_node_to_relay_yaml "$proxy_json" \
        || ! _restart_checked; then
        [ -n "$tmp" ] && rm -f -- "$tmp"
        _txn_restore_file "$txn_dir" relay "$CONFIG_FILE"
        _txn_restore_file "$txn_dir" links "$LINKS_FILE"
        _txn_restore_file "$txn_dir" clash "$RELAY_CLASH_YAML"
        _manage_service restart >/dev/null 2>&1 || true
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _cleanup_pending_relay_assets "$inbound_tag" "$listen_port" "${port_range:-}" "$cert_path" "$key_path"
        _error "中转配置提交失败，已恢复原配置"
        return 1
    fi
    _secure_state_file "$CONFIG_FILE"
    _secure_state_file "$LINKS_FILE"
    _secure_state_file "$RELAY_CLASH_YAML"
    _secure_state_file "$cert_path"
    _secure_state_file "$key_path"
    _txn_cleanup "$txn_dir"
    _state_lock_release
    _save_nftables_rules
    _log_operation "CREATE_RELAY" "Type: $relay_type, Port: $listen_port, Landing: ${dest_label}@${dest_addr}:${dest_port}"
    
    echo -e "${YELLOW}═══════════════════ 配置成功 ═══════════════════${NC}"
    _success "中转配置已生效！"
    echo -e "  节点名称: ${GREEN}$node_name${NC}"
    echo -e "  中转协议: ${CYAN}$relay_type${NC}"
    echo -e "  落地协议: ${CYAN}$dest_label${NC}"
    echo -e "  落地地址: ${CYAN}${dest_addr}:${dest_port}${NC}"
    echo -e "  本地监听: ${CYAN}$listen_port${NC}"
    [ "$relay_client_port" = "$listen_port" ] || echo -e "  客户端端口: ${CYAN}$relay_client_port${NC}"
    echo -e "分享链接:"
    echo -e "${CYAN}$link${NC}"
    echo -e "${YELLOW}═════════════════════════════════════════════════${NC}"
    _menu_pause
}

# --- 2. 中转机配置 (导入 Token) ---
_relay_config() {
    echo -e "\n  ${CYAN}【配置为 [中转机] (导入 Token)】${NC}"
    echo -e "  请输入来自 [落地机] 的 Token 字符串:"
    echo ""
    read -r token_input
    
    if [ -z "$token_input" ]; then _error "输入为空。"; _menu_pause; return; fi
    
    local decoded_json
    
    if [[ "$token_input" == ENC2:* ]]; then
        _info "检测到新版分离式加密 Token。"
        local passphrase encrypted_data
        encrypted_data="${token_input#ENC2:}"
        read -r -p "  请输入单独收到的解密口令 (输入内容会显示在屏幕上): " passphrase
        echo ""
        decoded_json=$(printf '%s' "$encrypted_data" | openssl enc -aes-256-cbc -pbkdf2 -d -a -A -pass fd:3 3<<<"$passphrase" 2>/dev/null)
        if [ -z "$decoded_json" ] || ! echo "$decoded_json" | jq . >/dev/null 2>&1; then
            _error "Token 解密失败！密钥可能不正确。"
            _menu_pause
            return
        fi
        _success "Token 解密成功。"
    elif [[ "$token_input" == ENC:* ]]; then
        _warn "检测到旧版 Token：它把密钥与密文放在一起，不具备有效保密性。"
        _warn "本次仍兼容导入，之后请重新生成 ENC2 Token。"
        local legacy_passphrase legacy_encrypted_data
        legacy_passphrase=$(echo "$token_input" | cut -d':' -f2)
        legacy_encrypted_data=$(echo "$token_input" | cut -d':' -f3-)
        decoded_json=$(printf '%s' "$legacy_encrypted_data" | openssl enc -aes-256-cbc -pbkdf2 -d -a -A -pass fd:3 3<<<"$legacy_passphrase" 2>/dev/null)
        if [ -z "$decoded_json" ] || ! printf '%s' "$decoded_json" | jq . >/dev/null 2>&1; then
            _error "旧版 Token 解密失败"
            _menu_pause
            return
        fi
    else
        # 向后兼容: 尝试旧版 Base64 解码
        decoded_json=$(echo "$token_input" | base64 -d 2>/dev/null)
        local decode_status=$?
        if [ $decode_status -ne 0 ] || [ -z "$decoded_json" ] || ! echo "$decoded_json" | jq . >/dev/null 2>&1; then
            _error "Token 无效或无法解码！"
            _menu_pause
            return
        fi
        _warn "检测到旧版未加密 Token，建议在落地机重新生成加密版本。"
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
    
    if [ -z "$outbound_json" ]; then _error "Token 解析失败"; _menu_pause; return; fi
    _finalize_relay_setup "$dest_type" "$dest_addr" "$dest_port" "$outbound_json" || { _menu_pause_if_needed; return 1; }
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
    local LINKS_FILE="${RELAY_AUX_DIR}/relay_links.json"
    local rules xray_rows
    rules=$(jq -c '.route.rules[]? | select(.inbound != null and .outbound != null and (.outbound | startswith("relay-out-")))' "$CONFIG_FILE" 2>/dev/null)
    xray_rows=$(jq -c 'to_entries[]? | select(.value.engine == "xray" and .value.xray_outbound_tag != null)' "$LINKS_FILE" 2>/dev/null)
    if [ -z "$rules" ] && [ -z "$xray_rows" ]; then
        echo -e "\n    ${YELLOW}暂无活跃中转链路${NC}"
        echo ""
        _menu_pause
        return
    fi
    local i=1
    
    while IFS= read -r rule; do
        [ -z "$rule" ] && continue
        local in_tag=$(echo "$rule" | jq -r '.inbound')
        local metadata=""
        local link=""
        local landing_info="--"
        local node_name="未知节点"
        local relay_type="--"
        
        if [ -f "$LINKS_FILE" ]; then
            metadata=$(jq -r --arg t "$in_tag" '.[$t] // empty' "$LINKS_FILE")
            if [ -n "$metadata" ]; then
                if echo "$metadata" | jq -e '.link' >/dev/null 2>&1; then
                    link=$(echo "$metadata" | jq -r '.link')
                    landing_info=$(echo "$metadata" | jq -r '.landing_addr // "未知"')
                    node_name=$(echo "$metadata" | jq -r '.node_name // "未知节点"')
                    relay_type=$(echo "$metadata" | jq -r '.relay_type // "--"')
                else
                    link="$metadata"
                fi
            fi
        fi

        echo -e "  ${GREEN}[$i]${NC} ${YELLOW}${node_name}${NC}"
        echo -e "      入口索引: ${CYAN}${in_tag}${NC}"
        echo -e "      中转方式: ${relay_type}"
        if [ "$relay_type" = "vless-ws-tls" ]; then
            echo -e "      CF 连接端口: $(printf '%s' "$metadata" | jq -r '.client_port // .listen_port // "未知"')"
            echo -e "      本机回源端口: $(printf '%s' "$metadata" | jq -r '.listen_port // "未知"')"
        fi
        if [ "$relay_type" = "vless-xhttp-reality" ]; then
            local xhttp_engine
            xhttp_engine=$(printf '%s' "$metadata" | jq -r '.engine // "unknown"')
            if [ "$xhttp_engine" = "xray" ]; then
                echo -e "      公网端口: $(printf '%s' "$metadata" | jq -r '.listen_port // "未知"') (Xray)"
            else
                echo -e "      本机监听: $(printf '%s' "$metadata" | jq -r '.listen_port // "未知"') (Biao-Box)"
            fi
        fi
        echo -e "      落地目标: ${landing_info}"
        [ -n "$link" ] && echo -e "      分享链接: ${CYAN}${link}${NC}"
        echo "  -------------------------------------------------"
        ((i++))
    done <<< "$rules"

    while IFS= read -r row; do
        [ -n "$row" ] || continue
        local tag name landing port client_port link
        tag=$(printf '%s' "$row" | jq -r '.key')
        name=$(printf '%s' "$row" | jq -r '.value.node_name // .key')
        landing=$(printf '%s' "$row" | jq -r '.value.landing_addr // "未知"')
        port=$(printf '%s' "$row" | jq -r '.value.listen_port // "未知"')
        client_port=$(printf '%s' "$row" | jq -r '.value.client_port // .value.listen_port // "未知"')
        link=$(printf '%s' "$row" | jq -r '.value.link // empty')
        echo -e "  ${GREEN}[$i]${NC} ${YELLOW}${name}${NC}"
        echo -e "      入口索引: ${CYAN}${tag}${NC}"
        echo -e "      中转方式: $(printf '%s' "$row" | jq -r '.value.relay_type') (Xray)"
        echo -e "      本机监听: ${port} (Xray)"
        [ "$client_port" = "$port" ] || echo -e "      CF 连接端口: ${client_port}"
        echo -e "      落地目标: ${landing}"
        [ -z "$link" ] || echo -e "      分享链接: ${CYAN}${link}${NC}"
        echo "  -------------------------------------------------"
        i=$((i + 1))
    done <<< "$xray_rows"
    
    echo ""
    _menu_pause
}

# --- 4. 删除中转路由 ---
_clear_all_relays() {
    _init_xray_relay_state || return 1
    local CONFIG_FILE="$RELAY_CONFIG_FILE"
    local LINKS_FILE="${RELAY_AUX_DIR}/relay_links.json"
    local txn_dir cleanup_rows relay_tags failed="false" xray_tags="" direct_tags="" legacy_present=false xray_present=false
    direct_tags=$(jq -r 'to_entries[]? | select(.value.engine == "xray" and .value.xray_outbound_tag != null) | .key' "$LINKS_FILE" 2>/dev/null || true)
    xray_tags=$(jq -r 'to_entries[]? | select(.value.relay_type == "vless-xhttp-reality" and .value.engine == "xray" and (.value.xray_outbound_tag == null)) | .key' "$LINKS_FILE" 2>/dev/null || true)
    [ -z "$xray_tags$direct_tags" ] || { xray_present=true; _relay_xray_ready || return 1; }
    if jq -e '.route.rules[]? | select((.outbound? // "") | startswith("relay-out-"))' "$CONFIG_FILE" >/dev/null 2>&1; then
        legacy_present=true
        _require_relay_core || return 1
    fi

    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _txn_snapshot_file "$txn_dir" relay "$CONFIG_FILE" \
        || ! _txn_snapshot_file "$txn_dir" links "$LINKS_FILE" \
        || ! _txn_snapshot_file "$txn_dir" clash "$RELAY_CLASH_YAML" \
        || ! { [ "$xray_present" != true ] || _txn_snapshot_file "$txn_dir" xray "$RELAY_XRAY_CONFIG"; }; then
        _error "无法创建中转状态快照，已取消清空"
        _txn_cleanup "$txn_dir"
        _state_lock_release
        return 1
    fi

    local relay_config_json='{}'
    [ ! -s "$CONFIG_FILE" ] || relay_config_json=$(cat "$CONFIG_FILE")
    cleanup_rows=$(jq -nc --argjson links "$(cat "$LINKS_FILE")" --argjson config "$relay_config_json" '
        $links | to_entries[]
        | .key as $tag
        | {tag:$tag, node_name:(.value.node_name // ""), hop:(.value.port_hopping // ""),
           port:((.value.listen_port // ([ $config.inbounds[]? | select(.tag == $tag) | .listen_port ][0] // "")) | tostring),
           yaml_port:((.value.client_port // .value.listen_port // ([ $config.inbounds[]? | select(.tag == $tag) | .listen_port ][0] // "")) | tostring)}
    ' 2>/dev/null) || { _error "中转元数据读取失败，已取消清空"; _txn_cleanup "$txn_dir"; _state_lock_release; return 1; }

    while IFS= read -r row; do
        local tag node_name hop port yaml_port
        tag=$(printf '%s' "$row" | jq -r '.tag')
        node_name=$(printf '%s' "$row" | jq -r '.node_name')
        hop=$(printf '%s' "$row" | jq -r '.hop')
        port=$(printf '%s' "$row" | jq -r '.port')
        yaml_port=$(printf '%s' "$row" | jq -r '.yaml_port')
        [ -z "$tag" ] && continue
        if [ -n "$node_name" ] && ! _remove_node_from_relay_yaml "$node_name" "$yaml_port"; then
            failed="true"
            break
        fi
    done <<< "$cleanup_rows"

    relay_tags=$(jq -c '[
        (.route.rules[]? | select(((.outbound? // "") | startswith("relay-out-"))) | .inbound),
        (.inbounds[]? | select((.tag? // "") | test("^(vless-reality|vless-xhttp-reality|vless-ws-tls|hysteria2|tuic|anytls|shadowsocks)-in-[0-9]+$")) | .tag)
    ] | unique' "$CONFIG_FILE" 2>/dev/null)
    [ -n "$relay_tags" ] || relay_tags='[]'

    if [ "$failed" != "true" ] && [ "$legacy_present" = true ]; then
        local clear_filter
        clear_filter="$relay_tags as \$relay_in | [.route.rules[]? | select(((.outbound? // \"\") | startswith(\"relay-out-\"))) | .outbound] as \$relay_out | .inbounds = [(.inbounds // [])[] | select((.tag as \$tag | (\$relay_in | index(\$tag))) == null)] | .outbounds = [(.outbounds // [])[] | select((.tag as \$tag | (\$relay_out | index(\$tag))) == null and ((.tag? // \"\") | startswith(\"relay-out-\") | not))] | .route.rules = [(.route.rules // [])[] | select((.inbound as \$tag | (\$relay_in | index(\$tag))) == null and (((.outbound? // \"\") | startswith(\"relay-out-\")) | not))]"
        _atomic_modify_json "$CONFIG_FILE" "$clear_filter" || failed="true"
    fi
    [ "$failed" = "true" ] || _atomic_modify_json "$LINKS_FILE" '{}' || failed="true"
    if [ "$failed" != "true" ] && [ -n "$xray_tags" ]; then
        while IFS= read -r tag; do
            [ -z "$tag" ] && continue
            _relay_xray_remove "$tag" || { failed="true"; break; }
        done <<< "$xray_tags"
    fi
    if [ "$failed" != "true" ] && [ -n "$direct_tags" ]; then
        while IFS= read -r tag; do
            [ -z "$tag" ] && continue
            local direct_out_tag
            direct_out_tag=$(jq -r --arg tag "$tag" '.[$tag].xray_outbound_tag // empty' "$txn_dir/links" 2>/dev/null)
            [ -n "$direct_out_tag" ] && _relay_xray_remove_direct "$tag" "$direct_out_tag" || { failed="true"; break; }
        done <<< "$direct_tags"
    fi

    if [ "$failed" = "true" ] \
        || { [ "$legacy_present" = true ] && ! _restart_checked; } \
        || { [ "$xray_present" = true ] && ! _relay_xray_restart_checked; }; then
        _txn_restore_file "$txn_dir" relay "$CONFIG_FILE"
        _txn_restore_file "$txn_dir" links "$LINKS_FILE"
        _txn_restore_file "$txn_dir" clash "$RELAY_CLASH_YAML"
        [ "$xray_present" = true ] && _txn_restore_file "$txn_dir" xray "$RELAY_XRAY_CONFIG"
        [ "$legacy_present" = true ] && _manage_service restart >/dev/null 2>&1 || true
        [ "$xray_present" = true ] && _relay_xray_service restart >/dev/null 2>&1 || true
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _error "清空中转失败，已恢复原配置"
        return 1
    fi

    # 服务已接受新配置后，再精确删除中转自己的证书与 HY2 跳跃规则。
    while IFS= read -r row; do
        local tag node_name hop port
        tag=$(printf '%s' "$row" | jq -r '.tag')
        node_name=$(printf '%s' "$row" | jq -r '.node_name')
        hop=$(printf '%s' "$row" | jq -r '.hop')
        port=$(printf '%s' "$row" | jq -r '.port')
        [ -z "$tag" ] && continue
        rm -f -- "${RELAY_AUX_DIR}/${tag}.pem" "${RELAY_AUX_DIR}/${tag}.key"
        if [[ "$hop" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            _nft_apply_redirect_rule delete "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "$port" "singboxlite-relay-hop-${tag}"
        fi
    done <<< "$cleanup_rows"
    while IFS= read -r tag; do
        [ -n "$tag" ] || continue
        rm -f -- "${RELAY_AUX_DIR}/${tag}.pem" "${RELAY_AUX_DIR}/${tag}.key"
    done < <(printf '%s' "$relay_tags" | jq -r '.[]' 2>/dev/null)
    [ "$legacy_present" != true ] || _save_nftables_rules
    _txn_cleanup "$txn_dir"
    _state_lock_release
    _success "全部中转已清空；主节点、其他 Xray 节点与端口转发配置均已保留"
}

_delete_xray_direct_relay() {
    local tag="$1" links_file="${RELAY_AUX_DIR}/relay_links.json" name port client_port outbound_tag txn_dir failed=false
    _relay_xray_ready && _init_xray_relay_state || return 1
    name=$(jq -r --arg tag "$tag" '.[$tag].node_name // empty' "$links_file")
    port=$(jq -r --arg tag "$tag" '.[$tag].listen_port // empty' "$links_file")
    client_port=$(jq -r --arg tag "$tag" '.[$tag].client_port // .[$tag].listen_port // empty' "$links_file")
    outbound_tag=$(jq -r --arg tag "$tag" '.[$tag].xray_outbound_tag // empty' "$links_file")
    if ! _valid_port "$port" || ! _valid_port "$client_port" || [ -z "$name" ] || [ -z "$outbound_tag" ]; then
        _error "Xray 中转元数据不完整，已取消删除"
        return 1
    fi
    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _txn_snapshot_file "$txn_dir" xray "$RELAY_XRAY_CONFIG" \
        || ! _txn_snapshot_file "$txn_dir" links "$links_file" \
        || ! _txn_snapshot_file "$txn_dir" clash "$RELAY_CLASH_YAML"; then
        _txn_cleanup "$txn_dir"; _state_lock_release; return 1
    fi
    _remove_node_from_relay_yaml "$name" "$client_port" || failed=true
    [ "$failed" = true ] || _relay_xray_remove_direct "$tag" "$outbound_tag" || failed=true
    [ "$failed" = true ] || _atomic_modify_json "$links_file" "del(.\"$tag\")" || failed=true
    [ "$failed" = true ] || _relay_xray_restart_checked || failed=true
    if [ "$failed" = true ]; then
        _txn_restore_file "$txn_dir" xray "$RELAY_XRAY_CONFIG"
        _txn_restore_file "$txn_dir" links "$links_file"
        _txn_restore_file "$txn_dir" clash "$RELAY_CLASH_YAML"
        _relay_xray_service restart >/dev/null 2>&1 || true
        _txn_cleanup "$txn_dir"; _state_lock_release
        _error "删除 Xray 中转失败，已恢复原配置"
        return 1
    fi
    _txn_cleanup "$txn_dir"; _state_lock_release
    rm -f -- "${RELAY_AUX_DIR}/${tag}.pem" "${RELAY_AUX_DIR}/${tag}.key"
    _success "已删除 Xray 中转链路 [$tag]"
}

_delete_relay() {
    echo -e "\n  ${RED}【删除中转路由】${NC}"
    
    local CONFIG_FILE="$RELAY_CONFIG_FILE"
    local LINKS_FILE="${RELAY_AUX_DIR}/relay_links.json"
    local rules xray_rows
    rules=$(jq -c '.route.rules[]? | select(.inbound != null and .outbound != null and (.outbound | startswith("relay-out-")))' "$CONFIG_FILE" 2>/dev/null)
    xray_rows=$(jq -c 'to_entries[]? | select(.value.engine == "xray" and .value.xray_outbound_tag != null)' "$LINKS_FILE" 2>/dev/null)
    if [ -z "$rules" ] && [ -z "$xray_rows" ]; then
        echo -e "    ${YELLOW}暂无活跃中转链路${NC}"
        _menu_pause
        return
    fi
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
    while IFS= read -r row; do
        [ -n "$row" ] || continue
        local direct_tag direct_name direct_landing
        direct_tag=$(printf '%s' "$row" | jq -r '.key')
        direct_name=$(printf '%s' "$row" | jq -r '.value.node_name // .key')
        direct_landing=$(printf '%s' "$row" | jq -r '.value.landing_addr // "未知"')
        echo -e "  ${GREEN}[$i]${NC} ${YELLOW}${direct_name}${NC} (${direct_landing}, Xray)"
        rules_list+=("$(jq -nc --arg tag "$direct_tag" '{xray_direct_tag:$tag}')")
        ((i++))
    done <<< "$xray_rows"
    
    echo ""
    echo -e "    ${YELLOW}[0]${NC} 取消"
    echo -e "    ${RED}[A]${NC} 删除全部"
    echo ""
    read -p "  请输入要删除的序号 [1-$((i-1))]: " choice
    
    # 处理 "0" 或空输入
    if [[ "$choice" == "0" || -z "$choice" ]]; then _menu_skip_pause; return; fi
    
    # 处理全部删除
    if [[ "$choice" == "A" || "$choice" == "a" ]]; then
        _warn "即将删除所有 $((i-1)) 个中转路由！"
        read -p "  确认删除所有? (yes/N): " confirm_all
        if [[ "$confirm_all" == "yes" ]]; then
            _info "正在批量删除中转自有对象..."
            _clear_all_relays
        else
            _menu_skip_pause
        fi
        return
    fi

    # 验证输入
    if ! [[ "$choice" =~ ^[1-9][0-9]*$ ]] || [ "$choice" -ge "$i" ]; then
        _error "无效序号"
        return
    fi
    
    local selected_rule="${rules_list[$((choice-1))]}"
    local direct_tag
    direct_tag=$(printf '%s' "$selected_rule" | jq -r '.xray_direct_tag // empty')
    if [ -n "$direct_tag" ]; then
        _delete_xray_direct_relay "$direct_tag"
        return $?
    fi
    _require_relay_core || return 1
    local in_tag out_tag relay_port
    in_tag=$(echo "$selected_rule" | jq -r '.inbound')
    out_tag=$(echo "$selected_rule" | jq -r '.outbound')
    relay_port=$(jq -r --arg tag "$in_tag" '.inbounds[]? | select(.tag == $tag) | .listen_port' "$CONFIG_FILE" | head -n 1)
    local is_xhttp="false" relay_engine_meta=""
    if [ -f "$LINKS_FILE" ]; then
        relay_engine_meta=$(jq -r --arg tag "$in_tag" '.[$tag].engine // empty' "$LINKS_FILE")
        if [ "$(jq -r --arg tag "$in_tag" '.[$tag].relay_type // empty' "$LINKS_FILE")" = "vless-xhttp-reality" ]             && [ "$relay_engine_meta" != "sing-box" ]; then
            is_xhttp="true"
            relay_port=$(jq -r --arg tag "$in_tag" '.[$tag].listen_port // empty' "$LINKS_FILE")
            _relay_xray_ready || return 1
            jq -e --arg tag "$in_tag" '.inbounds[]? | select(.tag == $tag)' "$RELAY_XRAY_CONFIG" >/dev/null 2>&1 || { _error "Xray 入口配置缺失，已取消删除"; return 1; }
        fi
    fi
    if ! _valid_port "$relay_port"; then
        _error "无法确认该中转入口端口，已取消删除以避免误操作"
        return 1
    fi

    local node_name_yaml="" port_hopping="" relay_client_port=""
    if [ -f "$LINKS_FILE" ]; then
        node_name_yaml=$(jq -r --arg t "$in_tag" '.[$t].node_name // empty' "$LINKS_FILE")
        port_hopping=$(jq -r --arg t "$in_tag" '.[$t].port_hopping // empty' "$LINKS_FILE")
        relay_client_port=$(jq -r --arg t "$in_tag" '.[$t].client_port // empty' "$LINKS_FILE")
    fi
    relay_client_port="${relay_client_port:-$relay_port}"

    _info "正在事务删除中转链路: $in_tag -> $out_tag ..."
    local txn_dir failed="false"
    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _txn_snapshot_file "$txn_dir" relay "$CONFIG_FILE" \
        || ! _txn_snapshot_file "$txn_dir" links "$LINKS_FILE" \
        || ! _txn_snapshot_file "$txn_dir" clash "$RELAY_CLASH_YAML" \
        || ! { [ "$is_xhttp" != "true" ] || _txn_snapshot_file "$txn_dir" xray "$RELAY_XRAY_CONFIG"; }; then
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _error "无法创建删除前快照"
        return 1
    fi

    _atomic_modify_json "$CONFIG_FILE" \
        ".inbounds = [(.inbounds // [])[] | select(.tag != \"$in_tag\")] | .outbounds = [(.outbounds // [])[] | select(.tag != \"$out_tag\")] | .route.rules = [(.route.rules // [])[] | select(.inbound != \"$in_tag\" and .outbound != \"$out_tag\")]" || failed="true"
    if [ "$failed" != "true" ] && [ -n "$node_name_yaml" ]; then
        _remove_node_from_relay_yaml "$node_name_yaml" "$relay_client_port" || failed="true"
    fi
    if [ "$failed" != "true" ] && [ -f "$LINKS_FILE" ]; then
        _atomic_modify_json "$LINKS_FILE" "del(.\"$in_tag\")" || failed="true"
    fi
    if [ "$failed" != "true" ] && [ "$is_xhttp" = "true" ]; then
        _relay_xray_remove "$in_tag" || failed="true"
    fi

    if [ "$failed" = "true" ] || ! _restart_checked || { [ "$is_xhttp" = "true" ] && ! _relay_xray_restart_checked; }; then
        _txn_restore_file "$txn_dir" relay "$CONFIG_FILE"
        _txn_restore_file "$txn_dir" links "$LINKS_FILE"
        _txn_restore_file "$txn_dir" clash "$RELAY_CLASH_YAML"
        [ "$is_xhttp" = "true" ] && _txn_restore_file "$txn_dir" xray "$RELAY_XRAY_CONFIG"
        _manage_service restart >/dev/null 2>&1 || true
        [ "$is_xhttp" = "true" ] && _relay_xray_service restart >/dev/null 2>&1 || true
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _error "删除失败，已恢复原配置"
        return 1
    fi

    rm -f -- "${RELAY_AUX_DIR}/${in_tag}.pem" "${RELAY_AUX_DIR}/${in_tag}.key"
    if [[ "$port_hopping" =~ ^([0-9]+)-([0-9]+)$ ]]; then
        _nft_apply_redirect_rule delete "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "$relay_port" "singboxlite-relay-hop-${in_tag}"
        _save_nftables_rules
        _info "已卸载绑定的 nftables UDP 端口跳跃范围转发规则 (${port_hopping})"
    fi
    _txn_cleanup "$txn_dir"
    _state_lock_release
    _success "已移除中转链路 [$in_tag]。"
}

# --- 5. 修改中转路由端口 (功能恢复) ---
_modify_xray_direct_port() {
    local tag="$1" new_port="$2" links_file="${RELAY_AUX_DIR}/relay_links.json"
    local old_port old_client_port new_client_port name old_link new_link txn_dir tmp payload failed=false network=tcp
    _relay_xray_ready && _init_xray_relay_state || return 1
    old_port=$(jq -r --arg tag "$tag" '.[$tag].listen_port // empty' "$links_file")
    old_client_port=$(jq -r --arg tag "$tag" '.[$tag].client_port // .[$tag].listen_port // empty' "$links_file")
    name=$(jq -r --arg tag "$tag" '.[$tag].node_name // empty' "$links_file")
    old_link=$(jq -r --arg tag "$tag" '.[$tag].link // empty' "$links_file")
    [ "$(jq -r --arg tag "$tag" '.[$tag].relay_type // empty' "$links_file")" != shadowsocks ] || network=tcp+udp
    _valid_port "$old_port" && _valid_port "$old_client_port" && _valid_port "$new_port" && [ -n "$name" ] || return 1
    [ "$old_port" != "$new_port" ] || { _info "端口未变化"; return 0; }
    _network_port_conflict "$new_port" "$network" "$tag" && { _error "端口 $new_port 已占用"; return 1; }
    new_client_port="$old_client_port"
    [ "$old_client_port" != "$old_port" ] || new_client_port="$new_port"
    new_link="$old_link"
    [ "$old_client_port" = "$new_client_port" ] || new_link=$(printf '%s' "$old_link" | sed -E "s/(:${old_client_port})([?&#\/]|$)/:${new_client_port}\2/g")
    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _txn_snapshot_file "$txn_dir" xray "$RELAY_XRAY_CONFIG" \
        || ! _txn_snapshot_file "$txn_dir" links "$links_file" \
        || ! _txn_snapshot_file "$txn_dir" clash "$RELAY_CLASH_YAML"; then
        _txn_cleanup "$txn_dir"; _state_lock_release; return 1
    fi
    if _network_port_conflict "$new_port" "$network" "$tag" \
        || ! jq -e --arg tag "$tag" 'any(.inbounds[]?; .tag == $tag)' "$RELAY_XRAY_CONFIG" >/dev/null 2>&1; then
        _error "提交前入口端口冲突或 Xray 入口已丢失"
        failed=true
    fi
    if [ "$failed" = false ]; then
        payload=$(jq --arg tag "$tag" --argjson port "$new_port" \
            '(.inbounds[] | select(.tag == $tag) | .port) = $port' "$RELAY_XRAY_CONFIG") || failed=true
        [ "$failed" = true ] || _atomic_write_json "$RELAY_XRAY_CONFIG" "$payload" || failed=true
    fi
    if [ "$failed" = false ]; then
        tmp=$(_make_same_dir_tmp "$links_file") || failed=true
        if [ "$failed" = false ]; then
            jq --arg tag "$tag" --arg link "$new_link" --argjson port "$new_port" --argjson client_port "$new_client_port" \
                '.[$tag].listen_port=$port | .[$tag].client_port=$client_port | .[$tag].link=$link' "$links_file" > "$tmp" \
                && chmod 600 "$tmp" && mv -f "$tmp" "$links_file" || failed=true
        fi
    fi
    if [ "$failed" = false ]; then
        export OLD_RELAY_NAME="$name" OLD_RELAY_PORT="$old_client_port" NEW_RELAY_PORT="$new_client_port"
        _atomic_modify_yaml "$RELAY_CLASH_YAML" \
            '(.proxies[] | select(.name == strenv(OLD_RELAY_NAME) and .port == (env(OLD_RELAY_PORT) | tonumber)) | .port) = (env(NEW_RELAY_PORT) | tonumber)' || failed=true
    fi
    [ "$failed" = true ] || _relay_xray_restart_checked || failed=true
    if [ "$failed" = true ]; then
        [ -z "$tmp" ] || rm -f -- "$tmp"
        _txn_restore_file "$txn_dir" xray "$RELAY_XRAY_CONFIG"
        _txn_restore_file "$txn_dir" links "$links_file"
        _txn_restore_file "$txn_dir" clash "$RELAY_CLASH_YAML"
        _relay_xray_service restart >/dev/null 2>&1 || true
        _txn_cleanup "$txn_dir"; _state_lock_release
        _error "Xray 中转端口修改失败，已恢复原配置"
        return 1
    fi
    _txn_cleanup "$txn_dir"; _state_lock_release
    _success "Xray 中转入口端口已改为 $new_port"
    [[ "$tag" != vless-ws-tls-in-* ]] || _warn "请同步将 CF Origin Rule 的该路径回源端口改为 ${new_port}；客户端连接端口仍为 ${new_client_port}。"
}

_modify_relay_port() {
    echo -e "\n  ${CYAN}【修改中转路由端口】${NC}"
    
    local CONFIG_FILE="$RELAY_CONFIG_FILE"
    local rules=$(jq -c '.route.rules[]? | select(.inbound != null and .outbound != null and ((.outbound | type) == "string") and (.outbound | startswith("relay-out-")))' "$CONFIG_FILE" 2>/dev/null)
    local xray_rows
    xray_rows=$(jq -c 'to_entries[]? | select(.value.engine == "xray" and .value.xray_outbound_tag != null)' "${RELAY_AUX_DIR}/relay_links.json" 2>/dev/null)
    
    if [ -z "$rules" ] && [ -z "$xray_rows" ]; then
        _warn "没有可修改的中转路由。"
        return
    fi
    
    local i=1; local rule_list=()
    while IFS= read -r rule; do
        local in_tag=$(echo "$rule" | jq -r '.inbound')
        local inbound=$(jq -c --arg t "$in_tag" '.inbounds[] | select(.tag == $t)' "$CONFIG_FILE")
        local port=$(echo "$inbound" | jq -r '.listen_port')
        if [ -f "${RELAY_AUX_DIR}/relay_links.json" ]; then
            local public_port
            public_port=$(jq -r --arg t "$in_tag" '.[$t] | select(.relay_type == "vless-xhttp-reality") | .listen_port // empty' "${RELAY_AUX_DIR}/relay_links.json" 2>/dev/null)
            [ -z "$public_port" ] || port="$public_port"
        fi
        echo -e "    ${GREEN}[$i]${NC} 端口: ${port} [${in_tag}]"
        rule_list+=("$rule")
        ((i++))
    done <<< "$rules"
    while IFS= read -r row; do
        [ -n "$row" ] || continue
        local direct_tag direct_port
        direct_tag=$(printf '%s' "$row" | jq -r '.key')
        direct_port=$(printf '%s' "$row" | jq -r '.value.listen_port')
        echo -e "    ${GREEN}[$i]${NC} 端口: ${direct_port} [${direct_tag}, Xray]"
        rule_list+=("$(jq -nc --arg tag "$direct_tag" '{xray_direct_tag:$tag}')")
        ((i++))
    done <<< "$xray_rows"
    
    echo ""
    read -p "  请输入要修改端口的序号: " choice
    if ! [[ "$choice" =~ ^[1-9][0-9]*$ ]] || [ "$choice" -ge "$i" ]; then
        if [ "$choice" = 0 ] || [ -z "$choice" ]; then
            _menu_skip_pause
        else
            _error "无效序号"
        fi
        return
    fi
    
    local selected_rule=${rule_list[$((choice-1))]}
    local direct_tag
    direct_tag=$(printf '%s' "$selected_rule" | jq -r '.xray_direct_tag // empty')
    if [ -n "$direct_tag" ]; then
        local direct_new_port
        read -p "  请输入新的端口号: " direct_new_port
        if ! _valid_port "$direct_new_port"; then _error "无效端口"; return 1; fi
        _modify_xray_direct_port "$direct_tag" "$direct_new_port"
        return $?
    fi
    _require_relay_core || return 1
    local in_tag=$(echo "$selected_rule" | jq -r '.inbound')
    local old_port=$(jq -r --arg t "$in_tag" '.inbounds[] | select(.tag == $t) | .listen_port' "$CONFIG_FILE")
    local inbound_type listen_network="tcp"
    inbound_type=$(jq -r --arg t "$in_tag" '.inbounds[] | select(.tag == $t) | .type' "$CONFIG_FILE")
    [[ "$inbound_type" == "hysteria2" || "$inbound_type" == "tuic" ]] && listen_network="udp"
    local LINKS_FILE="${RELAY_AUX_DIR}/relay_links.json"
    local is_xhttp="false" relay_engine_meta=""
    if [ -f "$LINKS_FILE" ]; then
        relay_engine_meta=$(jq -r --arg t "$in_tag" '.[$t].engine // empty' "$LINKS_FILE")
        if [ "$(jq -r --arg t "$in_tag" '.[$t].relay_type // empty' "$LINKS_FILE")" = "vless-xhttp-reality" ] \
            && [ "$relay_engine_meta" != "sing-box" ]; then
            is_xhttp="true"
            old_port=$(jq -r --arg t "$in_tag" '.[$t].listen_port // empty' "$LINKS_FILE")
            _valid_port "$old_port" && _relay_xray_ready || return 1
        fi
    fi
    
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
    local old_node_name="" current_link="" new_link="" hop_info="" old_client_port="$old_port" new_client_port=""
    if [ -f "$LINKS_FILE" ]; then
        old_node_name=$(jq -r --arg tag "$in_tag" '.[$tag].node_name // empty' "$LINKS_FILE")
        current_link=$(jq -r --arg tag "$in_tag" '.[$tag].link // empty' "$LINKS_FILE")
        hop_info=$(jq -r --arg tag "$in_tag" '.[$tag].port_hopping // empty' "$LINKS_FILE")
        old_client_port=$(jq -r --arg tag "$in_tag" '.[$tag].client_port // .[$tag].listen_port // empty' "$LINKS_FILE")
    fi
    old_client_port="${old_client_port:-$old_port}"
    new_client_port="$old_client_port"
    [ "$old_client_port" != "$old_port" ] || new_client_port="$new_port"
    new_link="$current_link"
    if [ -n "$current_link" ] && [ "$old_client_port" != "$new_client_port" ]; then
        new_link=$(printf '%s' "$current_link" | sed -E "s/(:${old_client_port})([?&#\/]|$)/:${new_client_port}\2/g")
    fi

    local txn_dir tmp failed="false"
    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _txn_snapshot_file "$txn_dir" relay "$CONFIG_FILE" \
        || ! _txn_snapshot_file "$txn_dir" links "$LINKS_FILE" \
        || ! _txn_snapshot_file "$txn_dir" clash "$RELAY_CLASH_YAML" \
        || ! { [ "$is_xhttp" != "true" ] || _txn_snapshot_file "$txn_dir" xray "$RELAY_XRAY_CONFIG"; }; then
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
        if [ "$is_xhttp" = "true" ]; then
            local xray_payload
            xray_payload=$(jq --arg tag "$in_tag" --argjson port "$new_port" '(.inbounds[] | select(.tag == $tag) | .port) = $port' "$RELAY_XRAY_CONFIG") || failed="true"
            [ "$failed" = "true" ] || _atomic_write_json "$RELAY_XRAY_CONFIG" "$xray_payload" || failed="true"
        else
            _atomic_modify_json "$CONFIG_FILE" "(.inbounds[] | select(.tag == \"$in_tag\") | .listen_port) = ($new_port|tonumber)" || failed="true"
        fi
    fi
    if [ "$failed" != "true" ] && [ -f "$LINKS_FILE" ]; then
        tmp=$(_make_same_dir_tmp "$LINKS_FILE") || failed="true"
        if [ "$failed" != "true" ]; then
            if ! jq --arg tag "$in_tag" --arg link "$new_link" --argjson port "$new_port" --argjson client_port "$new_client_port" \
                '.[$tag].listen_port = $port | .[$tag].client_port = $client_port | if $link != "" then .[$tag].link = $link else . end' \
                "$LINKS_FILE" > "$tmp" || ! chmod 600 "$tmp" || ! mv -f "$tmp" "$LINKS_FILE"; then
                rm -f -- "$tmp"
                failed="true"
            fi
        fi
    fi
    if [ "$failed" != "true" ] && [ -n "$old_node_name" ]; then
        export OLD_RELAY_NAME="$old_node_name"
        export OLD_RELAY_PORT="$old_client_port"
        export NEW_RELAY_PORT="$new_client_port"
        _atomic_modify_yaml "$RELAY_CLASH_YAML" \
            '(.proxies[] | select(.name == strenv(OLD_RELAY_NAME) and .port == (env(OLD_RELAY_PORT) | tonumber)) | .port) = (env(NEW_RELAY_PORT) | tonumber)' || failed="true"
    fi

    if [ "$failed" = "true" ] || { [ "$is_xhttp" = "true" ] && ! _check_combined_config; } \
        || { [ "$is_xhttp" != "true" ] && ! _restart_checked; } \
        || { [ "$is_xhttp" = "true" ] && ! _relay_xray_restart_checked; }; then
        _txn_restore_file "$txn_dir" relay "$CONFIG_FILE"
        _txn_restore_file "$txn_dir" links "$LINKS_FILE"
        _txn_restore_file "$txn_dir" clash "$RELAY_CLASH_YAML"
        [ "$is_xhttp" = "true" ] && _txn_restore_file "$txn_dir" xray "$RELAY_XRAY_CONFIG"
        _manage_service restart >/dev/null 2>&1 || true
        [ "$is_xhttp" = "true" ] && _relay_xray_service restart >/dev/null 2>&1 || true
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _error "端口修改失败，已恢复原配置"
        return 1
    fi

    if [[ "$hop_info" =~ ^([0-9]+)-([0-9]+)$ ]]; then
        local hop_start="${BASH_REMATCH[1]}" hop_end="${BASH_REMATCH[2]}"
        if ! _nft_apply_redirect_rule add "$hop_start" "$hop_end" "$new_port" "singboxlite-relay-hop-${in_tag}"; then
            _txn_restore_file "$txn_dir" relay "$CONFIG_FILE"
            _txn_restore_file "$txn_dir" links "$LINKS_FILE"
            _txn_restore_file "$txn_dir" clash "$RELAY_CLASH_YAML"
            _nft_apply_redirect_rule add "$hop_start" "$hop_end" "$old_port" "singboxlite-relay-hop-${in_tag}" >/dev/null 2>&1 || true
            _manage_service restart >/dev/null 2>&1 || true
            _save_nftables_rules
            _txn_cleanup "$txn_dir"
            _state_lock_release
            _error "端口跳跃规则更新失败，已恢复原端口"
            return 1
        fi
        _save_nftables_rules
        _info "已将端口跳跃映射从 ${old_port} 联动更新到 ${new_port}"
    fi

    _txn_cleanup "$txn_dir"
    _state_lock_release
    _log_operation "MODIFY_RELAY_PORT" "Tag: $in_tag, Old Port: $old_port, New Port: $new_port"
    _success "中转端口已修改并通过组合配置校验"
    [[ "$in_tag" != vless-ws-tls-in-* ]] || _warn "请同步将 CF Origin Rule 的该路径回源端口改为 ${new_port}；客户端连接端口仍为 ${new_client_port}。"
    _menu_pause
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
    local proto chain
    for proto in tcp udp; do
        for chain in prerouting output; do
            _nft_delete_rules_by_comment "singboxlite-pf-${listen_port}-${proto}-${chain}"
        done
        _nft_delete_rules_by_comment "singboxlite-pf-${listen_port}-${proto}-fwd-in"
        _nft_delete_rules_by_comment "singboxlite-pf-${listen_port}-${proto}-fwd-out"
    done
    _nft_delete_rules_by_comment "singboxlite-pf-${listen_port}-masq"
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

_pf_can_write_nft_rules() (
    # 在独立临时表内探测权限，避免仅进入菜单就创建正式的转发表和链。
    local test_table="sbl_pf_probe_${BASHPID}"
    command -v nft >/dev/null 2>&1 || exit 1
    nft add table inet "$test_table" >/dev/null 2>&1 || exit 1
    trap 'nft delete table inet "$test_table" >/dev/null 2>&1' EXIT
    nft add chain inet "$test_table" prerouting '{ type nat hook prerouting priority -110; policy accept; }' >/dev/null 2>&1 || exit 1
    nft add rule inet "$test_table" prerouting meta mark 0x53424c54 tcp dport 65535 dnat ip to 127.0.0.1:65535 >/dev/null 2>&1
)

# 确保元数据文件存在
_pf_ensure_metadata() {
    [ -f "$PF_METADATA_FILE" ] || _atomic_write_json "$PF_METADATA_FILE" '{}' || return 1
    _secure_state_file "$PF_METADATA_FILE"
}

_init_pf_state() {
    local rc=0
    _state_lock_acquire || return 1
    _pf_ensure_metadata || rc=1
    _state_lock_release
    return "$rc"
}

# 统计端口转发规则数量 (基于元数据)
_pf_count() {
    _pf_ensure_metadata
    jq 'length' "$PF_METADATA_FILE" 2>/dev/null || echo 0
}

# 启用内核 IP 转发 (nftables DNAT 的前提条件)
_pf_enable_forwarding() {
    local family="${1:-ipv4}" setting key
    if [ "$family" = "ipv6" ]; then
        setting=/proc/sys/net/ipv6/conf/all/forwarding
        key=net.ipv6.conf.all.forwarding
    else
        setting=/proc/sys/net/ipv4/ip_forward
        key=net.ipv4.ip_forward
    fi
    if [ "$(cat "$setting" 2>/dev/null)" != "1" ]; then
        if ! (printf '1\n' > "$setting") 2>/dev/null || [ "$(cat "$setting" 2>/dev/null)" != "1" ]; then
            _error "无法启用 ${family} 内核转发；当前 nftables 转发不可用"
            return 1
        fi
        if ! grep -q "^${key}=" /etc/sysctl.conf 2>/dev/null; then
            printf '%s=1\n' "$key" >> /etc/sysctl.conf || return 1
        else
            sed -i "s/^${key}=.*/${key}=1/" /etc/sysctl.conf || return 1
        fi
        _info "已启用 ${family} 内核转发"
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
        _warn "暂无转发规则"; _menu_pause; return
    fi
    if [ ! -x "$SINGBOX_BIN" ] && jq -e 'any(.[]; .engine == "singbox")' "$PF_METADATA_FILE" >/dev/null 2>&1; then
        _warn "列表中有 sing-box 用户态规则，但核心未安装；这些规则当前无法运行。"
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
    _menu_pause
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
_pf_require_singbox() {
    if [ ! -x "$SINGBOX_BIN" ]; then
        _error "此操作需要 sing-box 用户态转发；请先在主菜单 [15] 安装 sing-box 核心。"
        return 1
    fi
    if [ ! -s "$MAIN_CONFIG_FILE" ] || [ ! -s "$RELAY_CONFIG_FILE" ]; then
        if [ "$STATE_LOCK_OWNED" = "true" ]; then
            _error "sing-box 配置尚未初始化；请先在主菜单 [15] 完成安装。"
            return 1
        fi
        _install_yq && _init_relay_dirs || return 1
    fi
    return 0
}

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
        return 0
    fi

    _nft_ensure_base || return 1
    _pf_delete_nft_rule_set "$listen_port"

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
        nft add rule inet "$NFT_TABLE" forward "$proto" dport "$target_port" "$addr_key" daddr "$target_ip" ct state new,established,related accept comment "singboxlite-pf-${listen_port}-${proto}-fwd-in" >/dev/null 2>&1 || true
        nft add rule inet "$NFT_TABLE" forward "$proto" sport "$target_port" "$addr_key" saddr "$target_ip" ct state established,related accept comment "singboxlite-pf-${listen_port}-${proto}-fwd-out" >/dev/null 2>&1 || true
    done

    nft add rule inet "$NFT_TABLE" postrouting "$addr_key" daddr "$target_ip" masquerade comment "singboxlite-pf-${listen_port}-masq" >/dev/null 2>&1 || true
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
    local target_addr="$3"
    local target_port="$4"
    local network="$5"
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
    if [ "$PF_ENGINE" = "singbox" ]; then
        _pf_require_singbox || { _menu_pause; return 1; }
    fi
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
        _error "目标地址不能为空"; _menu_pause; return
    fi

    local target_port
    read -p "  请输入目标端口: " target_port
    if [[ ! "$target_port" =~ ^[0-9]+$ ]] || [ "$target_port" -lt 1 ] || [ "$target_port" -gt 65535 ]; then
        _error "无效端口"; _menu_pause; return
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
        _menu_pause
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
            _menu_pause; return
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
    local txn_dir apply_ok="false"
    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _txn_snapshot_file "$txn_dir" relay "$RELAY_CONFIG_FILE" \
        || ! _txn_snapshot_file "$txn_dir" pf "$PF_METADATA_FILE"; then
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _error "无法创建端口转发状态快照"
        return 1
    fi
    if _network_port_conflict "$listen_port" "$network"; then
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _error "提交前发现 ${network_display} 端口 ${listen_port} 已被占用"
        return 1
    fi
    if [ "$PF_ENGINE" == "nftables" ]; then
        local resolved_payload=""
        resolved_payload=$(_pf_prepare_nft_target "$target_addr")
        if [ $? -ne 0 ] || [ -z "$resolved_payload" ]; then
            _error "目标地址无法解析为可用的 IPv4/IPv6，无法创建 nftables 转发规则"
            _txn_cleanup "$txn_dir"
            _state_lock_release
            _menu_pause; return
        fi
        IFS=$'\t' read -r target_family resolved_ip target_is_domain <<< "$resolved_payload"
        [ "$target_is_domain" == "true" ] && _success "域名已解析: $target_addr -> $resolved_ip (${target_family})"
        if ! _pf_enable_forwarding "$target_family" \
            || ! _pf_apply_nft_rules "add" "$listen_port" "$resolved_ip" "$target_port" "$network" "$target_family"; then
            _warn "内核转发准备或规则写入失败，尝试 sing-box 用户态转发。"
            if ! _pf_require_singbox; then
                _txn_cleanup "$txn_dir"
                _state_lock_release
                _menu_pause; return 1
            fi
            PF_ENGINE="singbox"
            PF_ACCESS_HINT="nftables 提交失败，已改用 sing-box 用户态转发。"
            target_family="" resolved_ip="" target_is_domain="false"
        elif ! _save_nftables_rules; then
            _pf_apply_nft_rules "delete" "$listen_port" "$resolved_ip" "$target_port" "$network" "$target_family" >/dev/null 2>&1 || true
            _txn_cleanup "$txn_dir"
            _state_lock_release
            _error "nftables 规则无法持久化，已撤销本次创建"
            _menu_pause; return 1
        else
            apply_ok="true"
        fi
    fi
    if [ "$PF_ENGINE" == "singbox" ]; then
        if ! _pf_apply_singbox_rules "add" "$listen_port" "$target_addr" "$target_port" "$network"; then
            _error "配置写入失败"
            _txn_restore_file "$txn_dir" relay "$RELAY_CONFIG_FILE"
            _txn_cleanup "$txn_dir"
            _state_lock_release
            _menu_pause; return
        fi
        if _restart_checked; then
            apply_ok="true"
        fi
    fi

    if [ "$apply_ok" != "true" ] || ! _pf_store_metadata "$listen_port" "$PF_ENGINE" "$custom_name" "$target_addr" "$target_port" "$network" "$network_display" "$target_family" "$resolved_ip" "$target_is_domain"; then
        _txn_restore_file "$txn_dir" relay "$RELAY_CONFIG_FILE"
        _txn_restore_file "$txn_dir" pf "$PF_METADATA_FILE"
        if [ "$PF_ENGINE" == "nftables" ]; then
            _pf_apply_nft_rules "delete" "$listen_port" "$resolved_ip" "$target_port" "$network" "$target_family"
            _save_nftables_rules
        else
            _manage_service restart >/dev/null 2>&1 || true
        fi
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _error "端口转发创建失败，已恢复原配置"
        _menu_pause
        return 1
    fi
    _txn_cleanup "$txn_dir"
    _state_lock_release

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
    _menu_pause
}

_pf_delete() {
    echo ""
    _info "=== 删除端口转发规则 ==="
    echo ""
    _pf_ensure_metadata

    local count=$(_pf_count)
    if [ "$count" -eq 0 ]; then
        _warn "暂无转发规则"; _menu_pause; return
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
        if [ "$sel" = 0 ]; then _menu_skip_pause; else _error "无效选择"; fi
        return
    fi

    local selected_port="${ports[$((sel-1))]}"
    local sel_engine=$(jq -r ".\"$selected_port\".engine" "$PF_METADATA_FILE")
    if [ "$sel_engine" = "singbox" ]; then
        _pf_require_singbox || { _menu_pause; return 1; }
    fi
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
    if ! _txn_snapshot_file "$txn_dir" relay "$RELAY_CONFIG_FILE" \
        || ! _txn_snapshot_file "$txn_dir" pf "$PF_METADATA_FILE"; then
        _txn_cleanup "$txn_dir"
        _state_lock_release
        return 1
    fi
    if [ "$sel_engine" == "nftables" ]; then
        if _pf_apply_nft_rules "delete" "$selected_port" "$del_dest" "$sel_tport" "$sel_net" "$sel_family" \
            && _save_nftables_rules; then
            delete_ok="true"
        fi
    else
        if _pf_apply_singbox_rules "delete" "$selected_port" && _restart_checked; then
            delete_ok="true"
        fi
    fi

    updated_meta=$(jq --arg p "$selected_port" 'del(.[$p])' "$PF_METADATA_FILE") || delete_ok="false"
    if [ "$delete_ok" != "true" ] || ! _atomic_write_json "$PF_METADATA_FILE" "$updated_meta"; then
        _txn_restore_file "$txn_dir" relay "$RELAY_CONFIG_FILE"
        _txn_restore_file "$txn_dir" pf "$PF_METADATA_FILE"
        if [ "$sel_engine" == "nftables" ]; then
            _pf_apply_nft_rules "add" "$selected_port" "$del_dest" "$sel_tport" "$sel_net" "$sel_family" >/dev/null 2>&1 || true
            _save_nftables_rules
        else
            _manage_service restart >/dev/null 2>&1 || true
        fi
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _error "端口转发删除失败，已恢复原规则"
        return 1
    fi
    _txn_cleanup "$txn_dir"
    _state_lock_release

    _success "已删除端口 ${selected_port} 的转发规则"
    _pf_auto_manage_dns_cron
    _menu_pause
}

_pf_modify() {
    echo ""
    _info "=== 修改端口转发规则 ==="
    echo ""
    _pf_ensure_metadata

    local count=$(_pf_count)
    if [ "$count" -eq 0 ]; then
        _warn "暂无转发规则"; _menu_pause; return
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
        if [ "$sel" = 0 ]; then _menu_skip_pause; else _error "无效选择"; fi
        return
    fi

    local selected_port="${ports[$((sel-1))]}"
    local old_engine=$(jq -r ".\"$selected_port\".engine" "$PF_METADATA_FILE")
    if [ "$old_engine" = "singbox" ]; then
        _pf_require_singbox || { _menu_pause; return 1; }
    fi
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
    if [ "$PF_ENGINE" = "singbox" ]; then
        _pf_require_singbox || { _menu_pause; return 1; }
    fi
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
            _menu_pause; return
        fi
    fi

    local old_resolved=$(jq -r ".\"$selected_port\".resolved_ip // empty" "$PF_METADATA_FILE")
    local old_del_dest="${old_resolved:-$old_addr}"
    local old_family=$(jq -r ".\"$selected_port\".target_family // empty" "$PF_METADATA_FILE")
    [ -z "$old_family" ] && old_family=$(_pf_guess_target_family "$old_del_dest")

    local delete_ok="true"
    if [ "$old_engine" == "nftables" ]; then
        _pf_apply_nft_rules "delete" "$selected_port" "$old_del_dest" "$old_tport" "$old_net" "$old_family"
    else
        if ! _pf_apply_singbox_rules "delete" "$selected_port"; then
            delete_ok="false"
        fi
    fi

    if [ "$delete_ok" != "true" ]; then
        _error "旧规则删除失败，已取消修改"
        _menu_pause; return
    fi

    local target_family=""
    local resolved_ip=""
    local target_is_domain="false"
    local apply_ok="false"
    if [ "$PF_ENGINE" == "nftables" ]; then
        local resolved_payload=""
        resolved_payload=$(_pf_prepare_nft_target "$new_addr")
        if [ $? -ne 0 ] || [ -z "$resolved_payload" ]; then
            _error "目标地址无法解析为可用的 IPv4/IPv6，正在恢复旧规则..."
            if [ "$old_engine" == "nftables" ]; then
                _pf_apply_nft_rules "add" "$selected_port" "$old_del_dest" "$old_tport" "$old_net" "$old_family" >/dev/null 2>&1
                _save_nftables_rules
            else
                _pf_apply_singbox_rules "add" "$selected_port" "$old_addr" "$old_tport" "$old_net" >/dev/null 2>&1 && _manage_service restart >/dev/null 2>&1
            fi
            _error "修改失败，已恢复旧规则"
            _menu_pause; return
        fi
        IFS=$'\t' read -r target_family resolved_ip target_is_domain <<< "$resolved_payload"
        [ "$target_is_domain" == "true" ] && _success "域名已解析: $new_addr -> $resolved_ip (${target_family})"
        if _pf_enable_forwarding "$target_family" \
            && _pf_apply_nft_rules "add" "$selected_port" "$resolved_ip" "$new_tport" "$new_net" "$target_family" \
            && _save_nftables_rules; then
            apply_ok="true"
        fi
    else
        if _pf_apply_singbox_rules "add" "$selected_port" "$new_addr" "$new_tport" "$new_net"; then
            if _restart_checked; then
                apply_ok="true"
            else
                _pf_apply_singbox_rules "delete" "$selected_port" >/dev/null 2>&1
            fi
        fi
    fi

    if [ "$apply_ok" != "true" ]; then
        _error "新规则创建失败，正在恢复旧规则..."
        if [ "$old_engine" == "nftables" ]; then
            _pf_apply_nft_rules "add" "$selected_port" "$old_del_dest" "$old_tport" "$old_net" "$old_family" >/dev/null 2>&1
            _save_nftables_rules
        else
            _pf_apply_singbox_rules "add" "$selected_port" "$old_addr" "$old_tport" "$old_net" >/dev/null 2>&1 && _manage_service restart >/dev/null 2>&1
        fi
        _error "修改失败，已恢复旧规则"
        _menu_pause; return
    fi

    if ! _pf_store_metadata "$selected_port" "$PF_ENGINE" "$new_name" "$new_addr" "$new_tport" "$new_net" "$new_net_display" "$target_family" "$resolved_ip" "$target_is_domain"; then
        _error "metadata 更新失败，正在恢复原规则..."
        if [ "$PF_ENGINE" == "nftables" ]; then
            _pf_apply_nft_rules "delete" "$selected_port" "$resolved_ip" "$new_tport" "$new_net" "$target_family" >/dev/null 2>&1 || true
        else
            _pf_apply_singbox_rules "delete" "$selected_port" >/dev/null 2>&1 || true
        fi
        if [ "$old_engine" == "nftables" ]; then
            _pf_apply_nft_rules "add" "$selected_port" "$old_del_dest" "$old_tport" "$old_net" "$old_family" >/dev/null 2>&1 || true
            _save_nftables_rules
        else
            _pf_apply_singbox_rules "add" "$selected_port" "$old_addr" "$old_tport" "$old_net" >/dev/null 2>&1 || true
            _manage_service restart >/dev/null 2>&1 || true
        fi
        _error "修改失败，已恢复原规则"
        _menu_pause
        return 1
    fi

    _success "转发规则已修改并生效！"
    echo -e "  【${new_name}】本机端口: ${GREEN}${selected_port}${NC} -> 目标: ${GREEN}${new_addr}:${new_tport}${NC}  [${new_net_display}]"
    [ "$PF_PUBLISH_HINT" == "true" ] && echo -e "  ${YELLOW}提示: Docker/Podman 桥接网络下，请确保宿主机已发布 ${selected_port}/${new_net}${NC}"
    _pf_auto_manage_dns_cron
    _menu_pause
}

_pf_clear() {
    local count=$(_pf_count)
    if [ "$count" -eq 0 ]; then
        _warn "暂无转发规则"; _menu_pause; return
    fi
    if jq -e 'any(.[]; .engine == "singbox")' "$PF_METADATA_FILE" >/dev/null 2>&1; then
        _pf_require_singbox || { _menu_pause; return 1; }
    fi

    echo ""
    _warn "确认清空全部 ${count} 条端口转发规则？（中转规则不受影响）"
    read -p "  (y/N): " confirm
    if [ "$confirm" != "y" ]; then _menu_skip_pause; return; fi

    local need_singbox_restart=false failed="false" txn_dir
    _state_lock_acquire || return 1
    txn_dir=$(_txn_begin) || { _state_lock_release; return 1; }
    if ! _txn_snapshot_file "$txn_dir" relay "$RELAY_CONFIG_FILE" \
        || ! _txn_snapshot_file "$txn_dir" pf "$PF_METADATA_FILE"; then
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
            _pf_apply_nft_rules "delete" "$port" "$del_dest" "$tport" "$net" "$family" || failed="true"
        else
            _pf_apply_singbox_rules "delete" "$port" || failed="true"
            need_singbox_restart=true
        fi
    done < <(jq -r 'to_entries[] | [.key, .value.engine, .value.target_addr, (.value.target_port|tostring), .value.network, (.value.resolved_ip // "null"), (.value.target_family // "null")] | @tsv' "$PF_METADATA_FILE" 2>/dev/null)

    _atomic_write_json "$PF_METADATA_FILE" '{}' || failed="true"
    _save_nftables_rules || failed="true"
    if [ "$need_singbox_restart" = true ]; then
        _restart_checked || failed="true"
    fi

    if [ "$failed" = "true" ]; then
        _txn_restore_file "$txn_dir" relay "$RELAY_CONFIG_FILE"
        _txn_restore_file "$txn_dir" pf "$PF_METADATA_FILE"
        while IFS=$'\t' read -r port engine addr tport net resolved family; do
            [ "$engine" = "nftables" ] || continue
            local restore_dest="${resolved:-$addr}"
            [ "$restore_dest" = "null" ] && restore_dest="$addr"
            if [ -z "$family" ] || [ "$family" = "null" ]; then
                family=$(_pf_guess_target_family "$restore_dest")
            fi
            _pf_apply_nft_rules "add" "$port" "$restore_dest" "$tport" "$net" "$family" >/dev/null 2>&1 || true
        done < <(jq -r 'to_entries[] | [.key, .value.engine, .value.target_addr, (.value.target_port|tostring), .value.network, (.value.resolved_ip // "null"), (.value.target_family // "null")] | @tsv' "$txn_dir/pf" 2>/dev/null)
        _save_nftables_rules
        if [ "$need_singbox_restart" = true ]; then
            _manage_service restart >/dev/null 2>&1 || true
        fi
        _txn_cleanup "$txn_dir"
        _state_lock_release
        _error "清空端口转发失败，已恢复原规则"
        return 1
    fi

    _txn_cleanup "$txn_dir"
    _state_lock_release

    _success "所有端口转发规则已清空"
    _pf_auto_manage_dns_cron
    _menu_pause
}

_pf_dns_log() {
    logger -t "pf-dns-refresh" -- "$1" 2>/dev/null || printf '%s\n' "[pf-dns-refresh] $1" >&2
}

_pf_dns_refresh() {
    [ ! -f "$PF_METADATA_FILE" ] && return 0
    local updated=false
    local refresh_list=""
    local refresh_status=0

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
        if ! _pf_apply_nft_rules "add" "$port" "$new_ip" "$tport" "$network" "$family"; then
            refresh_status=1
            _pf_dns_log "更新端口 $port 的 nftables 规则失败，尝试恢复旧地址 $old_ip"
            if ! _pf_apply_nft_rules "add" "$port" "$old_ip" "$tport" "$network" "$family" >/dev/null 2>&1; then
                _pf_dns_log "端口 $port 恢复旧规则也失败，请检查 nftables 权限及规则状态"
            fi
            continue
        fi

        local refreshed_meta
        refreshed_meta=$(jq --arg p "$port" --arg ip "$new_ip" '.[$p].resolved_ip = $ip' "$PF_METADATA_FILE")
        if [ -z "$refreshed_meta" ] || ! _atomic_write_json "$PF_METADATA_FILE" "$refreshed_meta"; then
            refresh_status=1
            _pf_dns_log "更新端口 $port 的元数据失败，尝试恢复旧地址 $old_ip"
            if ! _pf_apply_nft_rules "add" "$port" "$old_ip" "$tport" "$network" "$family" >/dev/null 2>&1; then
                _pf_dns_log "端口 $port 恢复旧规则也失败，请检查 nftables 权限及规则状态"
            fi
            continue
        fi

        updated=true
        _pf_dns_log "端口 $port 已同步到 $new_ip:$tport ($network)"
    done < "$refresh_list"

    if [ "$updated" = true ]; then
        if ! _save_nftables_rules; then
            _pf_dns_log "nftables 运行规则已更新，但持久化失败，请检查磁盘空间及配置目录权限"
            refresh_status=1
        fi
    fi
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

_pf_switch_engine() {
    echo ""
    _info "=== 切换转发引擎 ==="
    echo ""
    _pf_ensure_metadata

    local count=$(_pf_count)
    if [ "$count" -eq 0 ]; then
        _warn "暂无转发规则"; _menu_pause; return
    fi
    _pf_require_singbox || { _menu_pause; return 1; }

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
        if [ "$sel" = 0 ]; then _menu_skip_pause; else _error "无效选择"; fi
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
        [ "$confirm" != "y" ] && { _menu_skip_pause; return; }

        # 删除旧 nftables 规则
        [ -z "$cur_family" ] && cur_family=$(_pf_guess_target_family "$cur_del_dest")
        _pf_apply_nft_rules "delete" "$selected_port" "$cur_del_dest" "$cur_tport" "$cur_net" "$cur_family"
        _save_nftables_rules

        # 用原始域名/IP 建 singbox 规则（singbox 自己做 DNS 解析）
        if ! _pf_apply_singbox_rules "add" "$selected_port" "$cur_addr" "$cur_tport" "$cur_net"; then
            _pf_apply_nft_rules "add" "$selected_port" "$cur_del_dest" "$cur_tport" "$cur_net" "$cur_family" >/dev/null 2>&1
            _save_nftables_rules
            _error "切换失败，已恢复旧的 nftables 规则"
            _menu_pause; return
        fi
        if ! _restart_checked; then
            _pf_apply_singbox_rules "delete" "$selected_port" >/dev/null 2>&1
            _pf_apply_nft_rules "add" "$selected_port" "$cur_del_dest" "$cur_tport" "$cur_net" "$cur_family" >/dev/null 2>&1
            _save_nftables_rules
            _error "切换失败，已恢复旧的 nftables 规则"
            _menu_pause; return
        fi

        # 更新 metadata：引擎改为 singbox，清除 nftables 专用字段
        local switched_meta
        switched_meta=$(jq --arg p "$selected_port" \
            '.[$p].engine = "singbox" | del(.[$p].resolved_ip) | del(.[$p].target_family) | del(.[$p].target_is_domain)' \
            "$PF_METADATA_FILE")
        _atomic_write_json "$PF_METADATA_FILE" "$switched_meta" || {
            _error "端口转发 metadata 更新失败"
            return 1
        }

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
            _menu_pause; return
        fi

        if [[ "$cur_net" == "udp" || "$cur_net" == "tcp+udp" ]]; then
            local hop_conflict
            hop_conflict=$(_pf_find_hy2_hop_conflict "$selected_port")
            if [ -n "$hop_conflict" ]; then
                local c_tag c_name c_range c_mode
                IFS=$'\t' read -r c_tag c_name c_range c_mode <<< "$hop_conflict"
                _error "UDP 转发入口端口 ${selected_port} 落在已有 HY2 端口跳跃范围 ${c_range} 内。"
                _error "冲突节点: ${c_name} (${c_tag}, ${c_mode})。请换端口或先调整该 HY2 跳跃范围。"
                _menu_pause; return
            fi
        fi

        read -p "  确认将此规则从 singbox 切换到 nftables 内核转发？(y/N): " confirm
        [ "$confirm" != "y" ] && { _menu_skip_pause; return; }

        # 删除旧 singbox 规则
        if ! _pf_apply_singbox_rules "delete" "$selected_port"; then
            _error "旧的 singbox 规则删除失败，无法切换"
            _menu_pause; return
        fi
        if ! _restart_checked; then
            _pf_apply_singbox_rules "add" "$selected_port" "$cur_addr" "$cur_tport" "$cur_net" >/dev/null 2>&1
            _manage_service restart >/dev/null 2>&1
            _error "切换失败，已恢复旧的 singbox 规则"
            _menu_pause; return
        fi

        # nftables 需要解析域名拿到 IP
        local new_family=""
        local new_resolved=""
        local new_is_domain="false"
        local resolved_payload=""
        resolved_payload=$(_pf_prepare_nft_target "$cur_addr")
        if [ $? -ne 0 ] || [ -z "$resolved_payload" ]; then
            _pf_apply_singbox_rules "add" "$selected_port" "$cur_addr" "$cur_tport" "$cur_net" >/dev/null 2>&1
            _manage_service restart >/dev/null 2>&1
            _error "目标地址无法解析为可用的 IPv4/IPv6，已恢复旧的 singbox 规则"
            _menu_pause; return
        fi
        IFS=$'\t' read -r new_family new_resolved new_is_domain <<< "$resolved_payload"
        [ "$new_is_domain" == "true" ] && _success "域名已解析: $cur_addr -> $new_resolved (${new_family})"

        if ! _pf_enable_forwarding "$new_family" \
            || ! _pf_apply_nft_rules "add" "$selected_port" "$new_resolved" "$cur_tport" "$cur_net" "$new_family"; then
            _pf_apply_singbox_rules "add" "$selected_port" "$cur_addr" "$cur_tport" "$cur_net" >/dev/null 2>&1
            _manage_service restart >/dev/null 2>&1
            _error "切换失败，已恢复旧的 singbox 规则"
            _menu_pause; return
        fi
        if ! _save_nftables_rules; then
            _pf_apply_nft_rules "delete" "$selected_port" "$new_resolved" "$cur_tport" "$cur_net" "$new_family" >/dev/null 2>&1 || true
            _pf_apply_singbox_rules "add" "$selected_port" "$cur_addr" "$cur_tport" "$cur_net" >/dev/null 2>&1 || true
            _manage_service restart >/dev/null 2>&1 || true
            _error "nftables 规则无法持久化，已恢复旧的 sing-box 规则"
            _menu_pause; return 1
        fi

        # 更新 metadata：引擎改为 nftables，补充 nftables 专用字段
        local updated_meta
        updated_meta=$(jq --arg p "$selected_port" --arg fam "$new_family" --arg ip "$new_resolved" \
            '.[$p].engine = "nftables" | .[$p].target_family = $fam | .[$p].resolved_ip = $ip' \
            "$PF_METADATA_FILE")
        if [ "$new_is_domain" == "true" ]; then
            updated_meta=$(echo "$updated_meta" | jq --arg p "$selected_port" '.[$p].target_is_domain = true')
        fi
        _atomic_write_json "$PF_METADATA_FILE" "$updated_meta" || {
            _error "端口转发 metadata 更新失败"
            return 1
        }

        _success "已切换到 nftables 引擎，规则生效！"
    fi

    _pf_auto_manage_dns_cron
    _menu_pause
}

_port_forward_menu() {
    _init_pf_state || { _error "端口转发状态初始化失败"; return 1; }
    # 进入菜单时同步修复已有 DDNS 规则的 cron 周期和脚本路径。
    _pf_auto_manage_dns_cron
    while true; do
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
        RELAY_RESULT_ACKNOWLEDGED=false
        case "$pf_choice" in
            1) _pf_add ;;
            2) _pf_view ;;
            3) _pf_modify ;;
            4) _pf_delete ;;
            5) _pf_switch_engine ;;
            6) _pf_clear ;;
            0) return ;;
            *) _error "无效输入" ;;
        esac
        _menu_pause_if_needed
    done
}



# 当前 sing-box 是否为自维护 Biao-Box。
_relay_core_is_biaobox() {
    [ -x "$SINGBOX_BIN" ] || return 1
    local ver
    ver=$("$SINGBOX_BIN" version 2>/dev/null | head -n 1)
    printf '%s' "$ver" | grep -Eqi 'biaobox|Biao-Box'
}

_relay_xray_is_installed() {
    [ -x "$RELAY_XRAY_BIN" ]
}

# 中转 XHTTP 只允许 Xray 或 Biao-Box；官方 sing-box 必须拦截。
_relay_select_xhttp_engine() {
    local have_biao=false have_xray=false engine_choice=""
    _relay_core_is_biaobox && have_biao=true
    _relay_xray_is_installed && have_xray=true
    if [ "$have_biao" = true ] && [ "$have_xray" = true ]; then
        echo "  [1] 自维护 Biao-Box  [2] Xray"
        read -r -p "  请选择 XHTTP 中转核心 [1-2]: " engine_choice || return 1
        case "$engine_choice" in
            1) relay_engine="sing-box" ;;
            2) relay_engine="xray" ;;
            *) _error "无效核心选项"; return 1 ;;
        esac
    elif [ "$have_biao" = true ]; then
        relay_engine="sing-box"
        _info "将使用自维护 Biao-Box 创建 XHTTP 中转入口。"
    elif [ "$have_xray" = true ]; then
        relay_engine="xray"
        _info "将使用 Xray 创建 XHTTP 中转入口。"
    else
        if [ -x "$SINGBOX_BIN" ] && ! _relay_core_is_biaobox; then
            local ver
            ver=$("$SINGBOX_BIN" version 2>/dev/null | head -n 1)
            _error "官方 sing-box（${ver:-未知}）不能作为 XHTTP 中转引擎，已禁止创建。"
        else
            _error "创建 XHTTP 中转入口需要自维护 Biao-Box 或 Xray 核心。"
        fi
        _info "请前往主菜单 [15] → [3] 安装自维护版 Biao-Box，或 [16] 安装 Xray。"
        return 1
    fi
    if [ "$relay_engine" = "sing-box" ] && ! _relay_core_is_biaobox; then
        local ver
        ver=$("$SINGBOX_BIN" version 2>/dev/null | head -n 1)
        _error "当前/所选引擎是官方 sing-box（${ver:-未知}），无法创建 XHTTP 中转入口。"
        _info "请前往主菜单 [15] → [3] 安装自维护版 Biao-Box，或改选 Xray。"
        return 1
    fi
    return 0
}

_require_relay_core() {
    if [ ! -x "$SINGBOX_BIN" ]; then
        _error "中转节点功能需要 sing-box 核心。请先在主菜单 [15] 安装。"
        return 1
    fi
    _install_yq && _init_relay_dirs
}

_with_relay_core() {
    _require_relay_core || return 1
    "$@"
}

_menu() {
    _check_root || return 1
    _check_deps || return 1

    while true; do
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
        echo "  ║                (v21)                  ║"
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

        local xray_status="${YELLOW}○ 未安装${NC}"
        if [ -x "$RELAY_XRAY_BIN" ]; then
            xray_status="${RED}○ 已停止${NC}"
            if [ "$INIT_SYSTEM" = systemd ]; then
                systemctl is-active --quiet xray && xray_status="${GREEN}● 运行中${NC}"
            elif [ "$INIT_SYSTEM" = openrc ]; then
                rc-service xray status 2>/dev/null | grep -q started && xray_status="${GREEN}● 运行中${NC}"
            else
                _direct_xray_pid status "$RELAY_XRAY_PID_FILE" "$RELAY_XRAY_BIN" "$RELAY_XRAY_CONFIG" >/dev/null && xray_status="${GREEN}● 运行中${NC}"
            fi
        fi

        echo -e "  系统版本: ${CYAN}${os_info}${NC}"
        echo -e "  中转服务: ${service_status} (${service_name})"
        echo -e "  Xray 服务: ${xray_status} (xray)"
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
        echo -e "  ─────────────────────────────────────────"
        echo -e "    ${YELLOW}[0]${NC} 返回主菜单"
        echo ""
        read -p "  请输入选项 [0-8]: " choice
        RELAY_RESULT_ACKNOWLEDGED=false
        case $choice in
            1) _with_relay_core _landing_config ;;
            2) _with_relay_core _relay_config ;;
            3) _import_link_config ;;
            4) _view_relays ;;
            5) _delete_relay ;;
            6) _modify_relay_port ;;
            7) if _init_xray_relay_state; then
                   echo ""; _warn "确认清空所有中转配置?"; read -p "  (y/N): " cn
                   if [ "$cn" = "y" ]; then
                       _clear_all_relays
                   else
                       _menu_skip_pause
                   fi
               fi ;;
            0) break ;;
            8) if _port_forward_menu; then _menu_skip_pause; fi ;;
            *) _error "无效输入" ;;
        esac
        _menu_pause_if_needed
    done
}
# 命令行参数解析：支持 cron 定时任务直接调用刷新函数
case "${1:-}" in
    pf-dns-refresh)
        _check_root || exit 1
        _check_deps || exit 1
        _state_lock_acquire || exit 1
        _pf_dns_refresh
        refresh_status=$?
        _state_lock_release
        exit "$refresh_status"
esac

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    _menu
fi
