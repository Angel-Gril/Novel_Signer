#!/system/bin/sh
# Run on Android with "sh sample_main_thread.sh [--pid PID] PROCESS [SAMPLES]".
set -f

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

is_uint() {
    case $1 in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac
}

pid=''
if [ "${1-}" = "--pid" ]; then
    is_uint "${2-}" && [ "$2" -gt 0 ] 2>/dev/null || fail "PID must be a positive integer"
    pid=$2
    shift 2
fi
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || fail "usage: sh sample_main_thread.sh [--pid PID] PROCESS [SAMPLES]"
process=$1
samples=${2-160}
case $process in ''|-*|*[!A-Za-z0-9._:]*) fail "invalid process name" ;; esac
case $samples in ''|*[!0-9]*) fail "samples must be a positive integer" ;; esac
[ "$samples" -gt 0 ] 2>/dev/null || fail "samples must be a positive integer"
proc_root=${PROCFS_ROOT:-/proc}
case $proc_root in /*) ;; *) fail "PROCFS_ROOT must be absolute" ;; esac

attempt=0
while [ -z "$pid" ]; do
    command -v pidof >/dev/null || fail "pidof is unavailable"
    pid=$(pidof "$process")
    case $pid in
        '') [ "$attempt" -lt 60 ] || fail "no visible PID for $process within 60s" ;;
        *[!0-9]*) fail "expected one PID for $process" ;;
        *) break ;;
    esac
    sleep 1
    attempt=$((attempt + 1))
done

# Relative opens stay with this task if the kernel recycles its PID.
cd "$proc_root/$pid/task/$pid" || fail "cannot access the main thread"
actual=$(tr '\000' '\n' < cmdline | head -n 1)
[ "$actual" = "$process" ] || fail "could not confirm the process name"

printf '%s\n' 'device_time,uptime_s,pid,start_ticks,state,user_ticks,system_ticks,runtime_ns,runqueue_ns'
i=0
while [ "$i" -lt "$samples" ]; do
    IFS= read -r line < stat || fail "thread stat unavailable; capture incomplete"
    # comm (field 2) may contain spaces and closing parentheses.
    fields=${line##*) }
    [ "$fields" != "$line" ] || fail "malformed thread stat"
    set -- $fields
    [ "$#" -ge 20 ] || fail "thread stat is truncated"
    state=$1 user_ticks=${12} system_ticks=${13} start_ticks=${20}
    is_uint "$user_ticks" && is_uint "$system_ticks" && is_uint "$start_ticks" || fail "invalid thread counters"
    read -r uptime rest < "$proc_root/uptime" || fail "cannot read uptime"
    runtime=NA queue=NA
    if { read -r rt delay switches < schedstat; } 2>/dev/null &&
            is_uint "$rt" && is_uint "$delay" && is_uint "$switches"; then
        runtime=$rt
        queue=$delay
    fi
    if ! { read -r enabled < "$proc_root/sys/kernel/sched_schedstats"; } 2>/dev/null || [ "$enabled" != 1 ]; then
        queue=NA
    fi
    clock=$(date '+%m-%dT%H:%M:%S') || fail "cannot read device clock"
    printf '%s,%s,%s,%s,%s,%s,%s,%s,%s\n' "$clock" "$uptime" "$pid" "$start_ticks" \
        "$state" "$user_ticks" "$system_ticks" "$runtime" "$queue" || exit 1
    i=$((i + 1))
    [ "$i" -eq "$samples" ] || sleep 1
done
