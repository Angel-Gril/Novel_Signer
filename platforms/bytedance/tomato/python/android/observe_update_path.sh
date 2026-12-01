#!/system/bin/sh
# Run in a private shell-owned work directory. Create "stop" there to finish.
# --hold-file tracks an open inode; --sample-identity timestamps pathname stat calls.
set -eu
hold=${3:-}
case "$hold" in ''|--hold-file|--watch-inode|--sample-identity|--track-transfer|--sample-destination) ;; *) exit 2;; esac
cd "$1"
candidate=/sdcard/Android/data/com.dragon.read/files/update/update.apk.part
folder=${candidate%/*}
test -d "$folder"
test ! -f "$candidate"
if [ "$hold" = --track-transfer ]; then test ! -e "$candidate.tp"; fi
control=$(mktemp -d /sdcard/Download/update-watch.XXXXXX)
watch=
logger=
inode_watch=
cleanup() {
    if [ -n "$watch" ]; then kill "$watch" 2>/dev/null || :; fi
    if [ -n "$logger" ]; then kill "$logger" 2>/dev/null || :; fi
    if [ -n "$inode_watch" ]; then kill "$inode_watch" 2>/dev/null || :; fi
    wait || :
    rm -f "$control/ready" "$control/done"
    rmdir "$control"
    rm -f pause
}
trap cleanup EXIT
mkfifo pause
exec 3<>pause
test -n "${EPOCHREALTIME:-}"
toybox inotifyd - "$folder:dmynoux" "$control:nd" > directory.txt &
watch=$!
logcat -b main -b system -T 1 -v epoch,usec --pid="$2" -s UpdateHelper PackageParser > app.log &
logger=$!
check_watch() {
    i=0
    pattern=$(printf 'd\t%s\t%s' "$control" "$1")
    until grep -Fxq "$pattern" directory.txt; do
        [ "$i" -lt 20 ] || return 1
        touch "$control/$1"
        rm "$control/$1"
        sleep .2
        i=$((i+1))
    done
}
check_watch ready
date +%s.%6N > ready
last=
held=
open_candidate() {
    exec 4<&0
}
record_fd() {
    # mksh closes extra fds across exec. Pass the open file as standard input.
    printf '%s %s ' "$1" "$EPOCHREALTIME"
    stat -Lc '%d %i %h %s' /proc/self/fd/0 <&4
    readlink /proc/self/fd/0 <&4
}
sample_destination() {
    sample_start=$EPOCHREALTIME
    src=0; dst=0
    [ ! -f "$candidate" ] || src=1
    [ ! -f "$folder/update.apk" ] || dst=1
    printf '%s %s %s %s\n' "$sample_start" "$EPOCHREALTIME" "$src" "$dst" >> destination.txt
}
while [ ! -f stop ] && [ "$SECONDS" -lt 6800 ]; do
    if [ "$hold" = --track-transfer ] && [ ! -e transfer.txt ] && [ -f "$candidate.tp" ]; then
        if open_candidate < "$candidate.tp"; then
            held=transfer
            record_fd downloading > transfer.txt
        fi
    fi
    before=$EPOCHREALTIME
    if [ -f "$candidate" ]; then
        if [ -z "$last" ]; then
            printf 'seen %s\n' "$before" >> observations.txt
            if [ "$held" = transfer ]; then
                record_fd candidate >> transfer.txt
                stat -Lc 'pathname %d %i %h %s' "$candidate" >> transfer.txt
            fi
            if { [ "$hold" = --hold-file ] || [ "$hold" = --watch-inode ]; } && open_candidate < "$candidate"; then
                held=yes
                record_fd open >> descriptor.txt
                if [ "$hold" = --watch-inode ]; then
                    toybox inotifyd - "$candidate:eMDuox" > inode_events.txt 2>inode_watch.err &
                    inode_watch=$!
                fi
            fi
        fi
        last=$before
        if [ -n "$inode_watch" ] && [ ! -s inode_watch.info ]; then
            # This is the kernel watch registration, including the inode in hex.
            grep -h '^inotify wd:' /proc/"$inode_watch"/fdinfo/* > inode_watch.info 2>/dev/null || :
        fi
        if [ "$hold" = --sample-identity ]; then
            stat_start=$EPOCHREALTIME
            if identity=$(stat -Lc '%d %i %h %s' "$candidate" 2>/dev/null); then
                printf '%s %s %s\n' "$stat_start" "$EPOCHREALTIME" "$identity" >> pathname_stats.txt
            fi
        fi
        if [ "$hold" = --sample-destination ]; then sample_destination; fi
        read -r -t 0.002 unused <&3 || :
    else
        if [ -n "$last" ]; then
            printf 'absent %s %s\n' "$last" "$EPOCHREALTIME" >> observations.txt
            if [ "$hold" = --sample-destination ]; then
                count=0
                while [ "$count" -lt 64 ]; do
                    sample_destination
                    read -r -t 0.002 unused <&3 || :
                    count=$((count+1))
                done
            fi
            if [ -n "$held" ]; then
                output=descriptor.txt
                if [ "$held" = transfer ]; then output=transfer.txt; fi
                record_fd absent >> "$output"
                sha256sum <&4 >> "$output"
                exec 4<&-
                held=
            fi
            last=
        fi
        sleep .10
    fi
done
test -f stop
check_watch done
date +%s.%6N > done
