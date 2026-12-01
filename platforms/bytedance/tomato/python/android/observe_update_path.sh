#!/system/bin/sh
# Run in a private shell-owned work directory. Create "stop" there to finish.
set -eu
cd "$1"
candidate=/sdcard/Android/data/com.dragon.read/files/update/update.apk.part
folder=${candidate%/*}
test -d "$folder"
test ! -f "$candidate"
control=$(mktemp -d /sdcard/Download/update-watch.XXXXXX)
watch=
logger=
cleanup() {
    if [ -n "$watch" ]; then kill "$watch" 2>/dev/null || :; fi
    if [ -n "$logger" ]; then kill "$logger" 2>/dev/null || :; fi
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
while [ ! -f stop ] && [ "$SECONDS" -lt 6800 ]; do
    before=$EPOCHREALTIME
    if [ -f "$candidate" ]; then
        if [ -z "$last" ]; then
            printf 'seen %s\n' "$before" >> observations.txt
        fi
        last=$before
        read -r -t 0.002 unused <&3 || :
    else
        if [ -n "$last" ]; then
            printf 'absent %s %s\n' "$last" "$EPOCHREALTIME" >> observations.txt
            last=
        fi
        sleep .10
    fi
done
test -f stop
check_watch done
date +%s.%6N > done
