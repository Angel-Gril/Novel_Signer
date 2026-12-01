#!/system/bin/sh
# Write a marker and read it back while it is still in the main buffer.
set -eu
cd "$1"
run=$2
phase=$3
case "$phase" in begin|end|control) ;; *) exit 2;; esac
case "$run" in ''|*[!a-zA-Z0-9_]*) exit 2;; esac
test ! -e "$phase.receipt" || exit 1
for attempt in 1 2 3 4; do
    name="${run}_try${attempt}_${phase}"
    before=$EPOCHREALTIME
    log -p i -t UpdateWindow "$name" </dev/null
    printf '%s %s %s\n' "$name" "$before" "$EPOCHREALTIME" > "$phase.$attempt.receipt"
    for delay in 0 .25; do
        sleep "$delay"
        logcat -b main -d -T "${before%.*}.000" -v epoch -s UpdateWindow > "$phase.tmp"
        awk -v name="$name" '$5 == "UpdateWindow:" && $6 == name && NF == 6' \
            "$phase.tmp" > "$phase.$attempt.log"
        [ "$(wc -l < "$phase.$attempt.log")" -eq 1 ] || continue
        cp "$phase.$attempt.log" "$phase.log"
        cp "$phase.$attempt.receipt" "$phase.receipt"
        rm "$phase.tmp"
        exit 0
    done
done
rm "$phase.tmp"
echo "main-buffer readback missing for $phase" >&2
exit 1
