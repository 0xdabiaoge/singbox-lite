#!/usr/bin/env bash
# 核心更新残留清理回归；外部写入只落在临时目录和 /var/tmp 下的唯一前缀目录。
set -uo pipefail
exec < /dev/null
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK=$(mktemp -d)
var_tmp_dirs=""
cleanup() {
    [ -z "$var_tmp_dirs" ] || rm -rf $var_tmp_dirs
    rm -rf "$WORK"
}
trap cleanup EXIT
fail=0
load_fn() { source <(sed -n "/^${1}() [({]$/,/^[)}]$/p" "$ROOT/singbox.sh"); }
check() {
    if [ "$2" = "$3" ]; then printf 'ok    %s\n' "$1"; else printf 'FAIL  %s (期望 %s，实际 %s)\n' "$1" "$2" "$3"; fail=$((fail + 1)); fi
}
_info() { :; }; _warn() { :; }; _warning() { :; }; _error() { :; }; _success() { :; }
_cleanup_main_temp_files() { :; }

# 取一个确定已退出的 PID：启动一个立即结束的进程并回收它。
dead_pid() {
    local pid
    ( exit 0 ) &
    pid=$!
    wait "$pid" 2>/dev/null
    printf '%s' "$pid"
}

# 1. 死进程留下的暂存核与回滚副本必须被清掉
dead=$(dead_pid)
mkdir -p "$WORK/bin1"
printf 'core' > "$WORK/bin1/sing-box"
printf 'old-core' > "$WORK/bin1/.sing-box.rollback.$dead"
printf 'new-core' > "$WORK/bin1/.sing-box.new.$dead.AAAAAA"
(
    load_fn _singbox_core_leftover_pid; load_fn _sweep_singbox_core_leftovers
    SINGBOX_BIN="$WORK/bin1/sing-box"
    _sweep_singbox_core_leftovers
) >/dev/null 2>&1
check "死进程的暂存核被清理" no "$([ -e "$WORK/bin1/.sing-box.new.$dead.AAAAAA" ] && echo yes || echo no)"
check "死进程的回滚副本被清理" no "$([ -e "$WORK/bin1/.sing-box.rollback.$dead" ] && echo yes || echo no)"
check "核心本体不受清理影响" core "$(cat "$WORK/bin1/sing-box" 2>/dev/null)"

# 2. 另一个存活面板实例的回滚副本不能被删
sleep 300 &
live=$!
mkdir -p "$WORK/bin2"
printf 'old-core' > "$WORK/bin2/.sing-box.rollback.$live"
(
    load_fn _singbox_core_leftover_pid; load_fn _sweep_singbox_core_leftovers
    SINGBOX_BIN="$WORK/bin2/sing-box"
    _sweep_singbox_core_leftovers
) >/dev/null 2>&1
check "存活进程的回滚副本被保留" yes "$([ -e "$WORK/bin2/.sing-box.rollback.$live" ] && echo yes || echo no)"
kill "$live" 2>/dev/null
wait "$live" 2>/dev/null

# 3. 本进程（同一会话内重试）的残留也要清掉，否则会被判活而永久留下
mkdir -p "$WORK/bin3"
printf 'old-core' > "$WORK/bin3/.sing-box.rollback.$$"
printf 'new-core' > "$WORK/bin3/.sing-box.new.$$.BBBBBB"
(
    load_fn _singbox_core_leftover_pid; load_fn _sweep_singbox_core_leftovers
    SINGBOX_BIN="$WORK/bin3/sing-box"
    _sweep_singbox_core_leftovers
) >/dev/null 2>&1
check "本进程的暂存核与回滚副本被清理" 0 "$(ls -A "$WORK/bin3" | wc -l | tr -d ' ')"

# 4. 其他组件的临时文件与核心本体不能被误删
mkdir -p "$WORK/bin4"
printf 'core' > "$WORK/bin4/sing-box"
printf 'x' > "$WORK/bin4/.xray.new.$$"
printf 'y' > "$WORK/bin4/.yq.new.$$"
(
    load_fn _singbox_core_leftover_pid; load_fn _sweep_singbox_core_leftovers
    SINGBOX_BIN="$WORK/bin4/sing-box"
    _sweep_singbox_core_leftovers
) >/dev/null 2>&1
check "其他组件的临时文件与核心本体未被误删" 3 "$(ls -A "$WORK/bin4" | wc -l | tr -d ' ')"

# 5. 回滚副本内容正确，并优先以硬链接复用旧核 inode
mkdir -p "$WORK/hlprobe"
printf 'probe' > "$WORK/hlprobe/source"
hardlink_supported=no
if ln -- "$WORK/hlprobe/source" "$WORK/hlprobe/probe" 2>/dev/null; then hardlink_supported=yes; fi
mkdir -p "$WORK/bin5"
printf 'old-core' > "$WORK/bin5/sing-box"
(
    load_fn _stage_singbox_core_backup
    _stage_singbox_core_backup "$WORK/bin5/.sing-box.rollback.$$" "$WORK/bin5/sing-box"
) >/dev/null 2>&1
check "回滚副本内容与旧核一致" old-core "$(cat "$WORK/bin5/.sing-box.rollback.$$" 2>/dev/null)"
if [ "$hardlink_supported" = yes ]; then
    check "回滚副本以硬链接复用旧核 inode（不额外占盘）" \
        "$(ls -i "$WORK/bin5/sing-box" | awk '{print $1}')" \
        "$(ls -i "$WORK/bin5/.sing-box.rollback.$$" | awk '{print $1}')"
else
    printf 'skip  文件系统不支持硬链接，跳过 inode 复用断言\n'
fi

# 6. 回滚把旧核移回核心路径，副本与 INFLIGHT 标记都归零
# 生产里换核是把新 inode mv 到核心路径，这里同样用 mv 模拟，避免原地写入
# 顺着硬链接把回滚副本一起改掉。
printf 'new-core' > "$WORK/bin5/staged"
mv -f "$WORK/bin5/staged" "$WORK/bin5/sing-box"
check "换核后回滚副本仍是旧核内容" old-core "$(cat "$WORK/bin5/.sing-box.rollback.$$" 2>/dev/null)"
(
    load_fn _rollback_singbox_binary
    SINGBOX_BIN="$WORK/bin5/sing-box"
    SINGBOX_UPDATE_BACKUP="$WORK/bin5/.sing-box.rollback.$$"
    SINGBOX_UPDATE_HAD_OLD="true"
    SINGBOX_UPDATE_INFLIGHT=1
    _rollback_singbox_binary
    printf '%s' "$SINGBOX_UPDATE_INFLIGHT" > "$WORK/inflight-rollback"
) >/dev/null 2>&1
check "回滚后核心路径恢复为旧核" old-core "$(cat "$WORK/bin5/sing-box" 2>/dev/null)"
check "回滚后不留回滚副本" no "$([ -e "$WORK/bin5/.sing-box.rollback.$$" ] && echo yes || echo no)"
check "回滚后 INFLIGHT 归零" 0 "$(cat "$WORK/inflight-rollback" 2>/dev/null)"

# 7. 提交删除旧核副本，副本不再留在磁盘
mkdir -p "$WORK/bin6"
printf 'old-core' > "$WORK/bin6/.sing-box.rollback.$$"
(
    load_fn _commit_singbox_binary
    SINGBOX_UPDATE_BACKUP="$WORK/bin6/.sing-box.rollback.$$"
    SINGBOX_UPDATE_INFLIGHT=1
    _commit_singbox_binary
    printf '%s' "$SINGBOX_UPDATE_INFLIGHT" > "$WORK/inflight-commit"
) >/dev/null 2>&1
check "提交后旧核副本被删除" no "$([ -e "$WORK/bin6/.sing-box.rollback.$$" ] && echo yes || echo no)"
check "提交后 INFLIGHT 归零" 0 "$(cat "$WORK/inflight-commit" 2>/dev/null)"

# 8. 中断（Ctrl+C / 断连）时恢复旧核并清掉本轮暂存
mkdir -p "$WORK/bin7"
printf 'old-core' > "$WORK/bin7/sing-box"
(
    load_fn _singbox_core_leftover_pid; load_fn _sweep_singbox_core_leftovers
    load_fn _stage_singbox_core_backup; load_fn _rollback_singbox_binary
    load_fn _singbox_core_update_abort
    SINGBOX_BIN="$WORK/bin7/sing-box"
    SINGBOX_UPDATE_HAD_OLD="true"
    SINGBOX_UPDATE_INFLIGHT=1
    SINGBOX_UPDATE_BACKUP="$WORK/bin7/.sing-box.rollback.$$"
    _stage_singbox_core_backup "$SINGBOX_UPDATE_BACKUP" "$SINGBOX_BIN"
    printf 'new-core' > "$WORK/bin7/staged"
    mv -f "$WORK/bin7/staged" "$SINGBOX_BIN"
    printf 'new-core' > "$WORK/bin7/.sing-box.new.$$.CCCCCC"
    _singbox_core_update_abort 130
) > "$WORK/abort.log" 2>&1
abort_rc=$?
check "中断处理以 130 退出" 130 "$abort_rc"
check "中断后核心路径恢复为旧核" old-core "$(cat "$WORK/bin7/sing-box" 2>/dev/null)"
check "中断后不留回滚副本" no "$([ -e "$WORK/bin7/.sing-box.rollback.$$" ] && echo yes || echo no)"
check "中断后不留暂存核" no "$([ -e "$WORK/bin7/.sing-box.new.$$.CCCCCC" ] && echo yes || echo no)"

# 9. /var/tmp 下的解压临时目录：本进程与死进程的残留都要收掉
if mkdir -p /var/tmp 2>/dev/null && probe_dir=$(mktemp -d /var/tmp/.singbox-install.XXXXXX 2>/dev/null); then
    rmdir "$probe_dir" 2>/dev/null
    own_dir=$(mktemp -d /var/tmp/.singbox-install.XXXXXX)
    stale_dir=$(mktemp -d /var/tmp/.singbox-install.XXXXXX)
    var_tmp_dirs="$own_dir $stale_dir"
    printf '%s\n' "$$" > "$own_dir/.active"
    printf '%s\n' "$(dead_pid)" > "$stale_dir/.active"
    (
        load_fn _singbox_core_leftover_pid; load_fn _sweep_singbox_core_leftovers
        SINGBOX_BIN="$WORK/bin9/sing-box"; mkdir -p "$WORK/bin9"
        _sweep_singbox_core_leftovers
    ) >/dev/null 2>&1
    check "本进程的解压临时目录被清理" no "$([ -d "$own_dir" ] && echo yes || echo no)"
    check "死进程的解压临时目录被清理" no "$([ -d "$stale_dir" ] && echo yes || echo no)"
else
    printf 'skip  /var/tmp 不可写，跳过解压临时目录清理断言\n'
fi

echo ""
if [ "$fail" -eq 0 ]; then
    echo "全部通过"
    exit 0
fi
echo "失败 ${fail} 项"
exit 1
