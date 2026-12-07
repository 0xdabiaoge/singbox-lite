#!/usr/bin/env bash
# 中转链路自检回归测试
# 覆盖点：探针配置只含落地 outbound（不得有 direct 兜底）、环回 SOCKS 入口、route.final 指向落地 tag；
#         成功/失败/关闭开关三条路径都不残留子进程与临时目录；
#         生成流程中自检必须先于事务提交，失败分支必须回滚并重启回原状态；
#         退出收尾会清理探测进程。
# 依赖: bash、jq、sed、grep、awk、mktemp
# 用法: bash tests/test_relay_chain.sh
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

for bin in bash jq sed grep awk mktemp; do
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
# singbox.sh / advanced_relay.sh 都不能整体 source，按注释锚点抽取自检块。
awk '/^# --- 中转链路自检 ---$/,/^# --- 中转链路自检结束 ---$/' "$ROOT/advanced_relay.sh" > "$WORK/selfcheck.sh"
awk '/^# --- 探针运行器 ---$/,/^# --- 探针运行器结束 ---$/' "$ROOT/advanced_relay.sh" > "$WORK/probe-runner.sh"
[ -s "$WORK/selfcheck.sh" ] || { echo "抽取中转链路自检块失败" >&2; exit 1; }
[ -s "$WORK/probe-runner.sh" ] || { echo "抽取探针运行器块失败" >&2; exit 1; }

SINGBOX_DIR="$WORK/etc"
RELAY_CONFIG_FILE="$SINGBOX_DIR/relay.json"
mkdir -p "$SINGBOX_DIR"
# 探针目录落在测试自己的临时区，便于断言清理结果。
export TMPDIR="$WORK/probe-tmp"
mkdir -p "$TMPDIR"

# 被测块依赖这些消息函数与颜色变量（测试开启了 set -u）。
RED='' GREEN='' YELLOW='' CYAN='' NC=''
_info() { printf '[信息] %s\n' "$1" >&2; }
_error() { printf '[错误] %s\n' "$1" >&2; }
_success() { printf '[成功] %s\n' "$1" >&2; }
_warn() { printf '[注意] %s\n' "$1" >&2; }

# 运行器与自检块同属被测代码：自检只负责配置与判定，拉起核心与清理都在运行器里。
# shellcheck disable=SC1090
. "$WORK/probe-runner.sh"
# shellcheck disable=SC1090
. "$WORK/selfcheck.sh"

# --- 替身：测试不得依赖外网、真实服务与真实端口 -------------------------
export STUB_CHECK_RC=0
PROBE_CONF_COPY="$WORK/probe-config.json"
PROBE_PID_FILE="$WORK/probe.pid"
PROBE_ARGS_FILE="$WORK/probe.args"
cat > "$WORK/bin-sing-box" <<'EOS'
#!/usr/bin/env bash
case "${1:-}" in
    check)
        [ -n "${PROBE_CONF_COPY:-}" ] && rm -f "$PROBE_CONF_COPY"
        cp "$3" "$PROBE_CONF_COPY" 2>/dev/null || true
        exit "${STUB_CHECK_RC:-0}"
        ;;
    run)
        printf '%s\n' "$$" > "$PROBE_PID_FILE"
        trap 'exit 0' TERM
        while :; do sleep 1; done
        ;;
    *) exit 1 ;;
esac
EOS
chmod 755 "$WORK/bin-sing-box"
SINGBOX_BIN="$WORK/bin-sing-box"
export PROBE_CONF_COPY PROBE_PID_FILE PROBE_ARGS_FILE

# 探针端口固定，避免测试依赖真实端口占用状态。
_warp_pick_free_port() { printf '48000'; }
export RELAY_PROBE_TRIES=1
export RELAY_PROBE_MAX_TIME=1
export RELAY_PROBE_URL="https://probe.example.com/trace"

STUB_HTTP_CODE="200"
curl() { # 只解析被测代码实际使用的参数，并按 -w '%{http_code}' 输出状态码
    local proxy="" url=""
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --socks5-hostname) proxy="$2"; shift 2 ;;
            --max-time|-o|-w) shift 2 ;;
            -*) shift ;;
            *) url="$1"; shift ;;
        esac
    done
    # 被测代码把 curl 放在命令替换里，函数内变量回不到父 shell，改由文件记录调用参数。
    printf '%s\t%s\n' "$proxy" "$url" >> "$PROBE_ARGS_FILE"
    printf '%s' "$STUB_HTTP_CODE"
    return 0
}

seed_relay() { # 只写入一条落地 outbound
    jq -n '{inbounds: [{type: "vless", tag: "vless-in-1", listen_port: 10001}],
            outbounds: [{type: "shadowsocks", tag: "relay-out-20000", server: "192.0.2.20",
                         server_port: 20000, method: "aes-256-gcm", password: "password-must-not-leak"}],
            route: {rules: [{inbound: "vless-in-1", outbound: "relay-out-20000"}]}}' > "$RELAY_CONFIG_FILE"
}

# --- 1. 配置写入顺序与回滚结构 ------------------------------------------
echo '== 生成流程结构约束 =='
finalize=$(sed -n '/^_finalize_relay_setup() {$/,/^}$/p' "$ROOT/advanced_relay.sh")
[ -n "$finalize" ] || { echo "抽取 _finalize_relay_setup 失败" >&2; exit 1; }
self_line=$(printf '%s\n' "$finalize" | grep -n '_relay_selfcheck "\$outbound_tag"' | head -n 1 | cut -d: -f1)
write_line=$(printf '%s\n' "$finalize" | grep -n '_atomic_modify_json "\$CONFIG_FILE"' | head -n 1 | cut -d: -f1)
finish_line=$(printf '%s\n' "$finalize" | grep -n '^    _txn_finish ' | head -n 1 | cut -d: -f1)
check "存在自检调用" "yes" "$([ -n "$self_line" ] && echo yes || echo no)"
check "自检晚于配置写入" "yes" "$([ "${self_line:-0}" -gt "${write_line:-0}" ] && echo yes || echo no)"
check "自检先于事务提交" "yes" "$([ "${self_line:-0}" -gt 0 ] && [ "${finish_line:-0}" -gt "${self_line:-0}" ] && echo yes || echo no)"
self_block=$(printf '%s\n' "$finalize" | awk -v s="${self_line:-0}" 'NR>=s && NR<=s+9')
check "自检失败回滚原配置" "yes" "$(printf '%s\n' "$self_block" | grep -q '_txn_rollback' && echo yes || echo no)"
check "自检失败重启回原状态" "yes" "$(printf '%s\n' "$self_block" | grep -q '_manage_service restart' && echo yes || echo no)"

exit_fn=$(sed -n '/^_relay_exit() {$/,/^}$/p' "$ROOT/advanced_relay.sh")
check "退出收尾清理探测进程" "yes" "$(printf '%s\n' "$exit_fn" | grep -q '_probe_cleanup' && echo yes || echo no)"

# --- 2. 成功路径：探针配置与清理 ----------------------------------------
echo '== 成功路径 =='
seed_relay
rm -f "$PROBE_PID_FILE" "$PROBE_CONF_COPY" "$PROBE_ARGS_FILE"
_relay_selfcheck relay-out-20000; rc=$?
check_rc "自检返回 0" 0 "$rc"
check "探针核心已启动" "yes" "$([ -f "$PROBE_PID_FILE" ] && echo yes || echo no)"
check "探针核心已被清理" "stopped" "$(pid=$(cat "$PROBE_PID_FILE" 2>/dev/null); kill -0 "${pid:-0}" 2>/dev/null && echo running || echo stopped)"
check "探针目录已删除" "" "${PROBE_DIR:-}"
check "临时目录无残留" "" "$(ls -A "$TMPDIR" 2>/dev/null)"
check "探针经环回 SOCKS 入口" "127.0.0.1:48000" "$(awk -F'\t' 'NR==1{print $1}' "$PROBE_ARGS_FILE" 2>/dev/null)"
check "探针访问配置的端点" "$RELAY_PROBE_URL" "$(awk -F'\t' 'NR==1{print $2}' "$PROBE_ARGS_FILE" 2>/dev/null)"
check "探针配置含唯一入口" "socks" "$(jq -r '.inbounds | length as $n | if $n == 1 then .[0].type else "count=\($n)" end' "$PROBE_CONF_COPY")"
check "探针入口仅监听环回" "127.0.0.1" "$(jq -r '.inbounds[0].listen' "$PROBE_CONF_COPY")"
check "探针只带落地 outbound" "relay-out-20000" "$(jq -r '.outbounds | length as $n | if $n == 1 then .[0].tag else "count=\($n)" end' "$PROBE_CONF_COPY")"
check "探针无 direct 兜底" "0" "$(jq '[.outbounds[] | select(.type == "direct")] | length' "$PROBE_CONF_COPY")"
check "路由终点指向落地 outbound" "relay-out-20000" "$(jq -r '.route.final' "$PROBE_CONF_COPY")"

# --- 3. 失败路径 --------------------------------------------------------
echo '== 失败路径 =='
STUB_HTTP_CODE="000"
seed_relay
rm -f "$PROBE_PID_FILE" "$PROBE_CONF_COPY"
_relay_selfcheck relay-out-20000 >> "$WORK/errors" 2>&1; rc=$?
check_rc "探测无标记时返回非零" 1 "$rc"
check "失败后探针核心已清理" "stopped" "$(pid=$(cat "$PROBE_PID_FILE" 2>/dev/null); kill -0 "${pid:-0}" 2>/dev/null && echo running || echo stopped)"
check "失败后探针目录已删除" "" "${PROBE_DIR:-}"
check "失败有可读报错" "yes" "$(grep -q '自检失败' "$WORK/errors" && echo yes || echo no)"
STUB_HTTP_CODE="200"

# --- 4. 前置条件失败 ----------------------------------------------------
echo '== 前置条件失败 =='
seed_relay
jq 'del(.outbounds)' "$RELAY_CONFIG_FILE" > "$WORK/t.json" && mv "$WORK/t.json" "$RELAY_CONFIG_FILE"
rm -f "$PROBE_PID_FILE"
_relay_selfcheck relay-out-20000 >/dev/null 2>&1; rc=$?
check_rc "缺少落地 outbound 时返回非零" 1 "$rc"
check "缺少 outbound 时不启动探针" "no" "$([ -f "$PROBE_PID_FILE" ] && echo yes || echo no)"

seed_relay
rm -f "$PROBE_PID_FILE"
STUB_CHECK_RC=1
_relay_selfcheck relay-out-20000 >/dev/null 2>&1; rc=$?
check_rc "探针配置校验失败时返回非零" 1 "$rc"
check "校验失败时不启动探针" "no" "$([ -f "$PROBE_PID_FILE" ] && echo yes || echo no)"
STUB_CHECK_RC=0

seed_relay
rm -f "$PROBE_PID_FILE"
SINGBOXLITE_RELAY_PROBE=0 _relay_selfcheck relay-out-20000 >/dev/null 2>&1; rc=$?
check_rc "关闭开关时直接通过" 0 "$rc"
check "关闭开关时不启动探针" "no" "$([ -f "$PROBE_PID_FILE" ] && echo yes || echo no)"

# --- 5. 清理函数与中断收尾 ----------------------------------------------
echo '== 清理 =='
cleanup_dir="$TMPDIR/cleanup-case"
mkdir -p "$cleanup_dir"
# 子进程用能响应 TERM 的 bash 循环，避免把 Windows 上忽略 SIGTERM 的原生 sleep 当作被测对象。
( trap 'exit 0' TERM; while :; do sleep 1; done ) &
child=$!
sleep 1
PROBE_PID="$child"
PROBE_DIR="$cleanup_dir"
_probe_cleanup
check "清理函数停止子进程" "stopped" "$(kill -0 "$child" 2>/dev/null && echo running || echo stopped)"
check "清理函数删除目录" "no" "$([ -d "$cleanup_dir" ] && echo yes || echo no)"

# 中断：探针启动中收到 TERM，退出陷阱必须摘掉后台核心。
seed_relay
rm -f "$PROBE_PID_FILE"
(
    trap '_probe_cleanup' EXIT
    trap '_probe_cleanup; exit 143' TERM
    owner="$BASHPID"
    curl() { kill -TERM "$owner"; }
    _relay_selfcheck relay-out-20000
) >/dev/null 2>&1
check_rc "中断时返回非零" 1 "$?"
interrupt_pid=$(cat "$PROBE_PID_FILE" 2>/dev/null)
check "中断不留下后台核心" "stopped" "$(kill -0 "${interrupt_pid:-0}" 2>/dev/null && echo running || echo stopped)"
kill "$interrupt_pid" 2>/dev/null || true

printf '\n'
if [ "$fail" -eq 0 ]; then
    echo "全部通过"
    exit 0
fi
echo "失败 $fail 项"
exit 1