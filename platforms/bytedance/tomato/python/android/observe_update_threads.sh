#!/system/bin/sh
# Read thread identity and start time around the lifetime of a normal reader update.
p=$1
case "${2:-}" in ''|--sample-path-types) ;; *) exit 2;; esac
sample_types=${2:-}
case "$p" in ''|*[!0-9]*) exit 2;; esac
root=/proc/$p/task
file=/sdcard/Android/data/com.dragon.read/files/update/update.apk.part
IFS= read -r name < "/proc/$p/comm" && [ "$name" = com.dragon.read ] || exit 2
[ ! -e "$file" ] || exit 2

path_type() {
    if kind=$(LC_ALL=C stat -c %F "$1" 2>&1); then
        case "$kind" in "regular file"|"regular empty file") echo file;; directory) echo directory;; *) echo other;; esac
    else
        case "$kind" in *"No such file or directory") echo missing;; *) echo "$kind" >&2; return 1;; esac
    fi
}

snapshot() {
    if [ "$sample_types" = --sample-path-types ]; then
        before=$EPOCHREALTIME
        src=$(path_type "$file") && dst=$(path_type "${file%.part}") || exit 3
        printf '%s %s %s %s\n' "$before" "$EPOCHREALTIME" "$src" "$dst" >> path-types
    fi
    echo "begin $EPOCHREALTIME"
    # The last ')' terminates comm. The remaining fields start with field 3.
    cat "$root"/*/stat | awk -v lower="$EPOCHREALTIME" '
        {
            tid = $1
            if (!match($0, /^[0-9]+ \(.*\) /)) exit 3
            name = substr($0, length(tid) + 3, RLENGTH - length(tid) - 4)
            if (split(substr($0, RLENGTH + 1), fields, " ") < 20) exit 3
            print lower, tid, fields[20], name
        }' || exit 3
    echo "end $EPOCHREALTIME"
}

echo "ready $EPOCHREALTIME"
snapshot
deadline=$((SECONDS + 900))
transfer=0
until [ -f "$file" ]; do
    [ -d "$root" ] || exit 3
    [ "$SECONDS" -lt "$deadline" ] || exit 4
    if [ "$transfer" = 0 ] && [ -f "$file.tp" ]; then
        transfer=1
        echo "transfer $EPOCHREALTIME"
        snapshot
    fi
    sleep .1
done
echo "present $EPOCHREALTIME"
snapshot
deadline=$((SECONDS + 20))
while [ -f "$file" ]; do
    [ "$SECONDS" -lt "$deadline" ] || exit 4
    sleep .08
    snapshot
done
echo "absent $EPOCHREALTIME"
snapshot
sleep .25
snapshot
sleep 1
snapshot
