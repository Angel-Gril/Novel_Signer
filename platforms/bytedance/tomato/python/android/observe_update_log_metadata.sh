#!/system/bin/sh
# Run in a fresh shell-owned working directory. Create "stop" there to finish.
# Each row brackets stat(1) of the most recently modified reader default log.
dir=/sdcard/Android/data/com.dragon.read/files/logs
[ -d "$dir" ] || exit 2
deadline=$((SECONDS + 1000))
while [ ! -e stop ] && [ "$SECONDS" -lt "$deadline" ]; do
    begin=$EPOCHREALTIME
    latest=$(cd "$dir" && ls -1t -- *__com.dragon.read__default.alog.hot | head -1)
    case "$latest" in
        [0-9]*__com.dragon.read__default.alog.hot) ;;
        *) echo "no default log found" >&2; exit 3 ;;
    esac
    fields=$(stat -c '%d %i %u %a %s %Y' "$dir/$latest") || exit 4
    printf '%s %s %s\n' "$begin" "$EPOCHREALTIME" "$fields"
    sleep .5
done
[ -e stop ]
