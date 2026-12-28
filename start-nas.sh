#!/bin/sh
# Starts Family Brain on a NAS or home server, for the home network only.
# Run it again to restart the app. Messages go to log/brain.log.
HERE=$(cd "$(dirname "$0")" && pwd -P)
cd "$HERE" || exit 1
umask 077
mkdir -p data log
exec > log/brain.log 2>&1
echo "Starting $(date)"
if [ -z "$NODE" ]; then
  for v in 24 22 20; do
    n=/var/packages/Node.js_v$v/target/usr/local/bin/node      # Synology package
    [ -x "$n" ] && NODE=$n && break
  done
fi
NODE=${NODE:-$(command -v node)}
[ -n "$NODE" ] || { echo "Node.js was not found. Install the Node.js v20 or v22 package first."; exit 1; }
echo "Node.js $("$NODE" --version) at $NODE"

# Stop a copy that was already started from this folder.
for f in $(grep -lzxF "$HERE/brain.js" /proc/[0-9]*/cmdline 2>/dev/null); do
  p=${f#/proc/}; p=${p%/cmdline}
  kill "$p" 2>/dev/null || continue
  echo "Stopping the running copy ($p)"
  i=0; while kill -0 "$p" 2>/dev/null && [ $i -lt 10 ]; do sleep 1; i=$((i + 1)); done
done

# This flag stops the app reading or writing anything outside its own folder.
LOCK=--permission
"$NODE" $LOCK --version >/dev/null 2>&1 || LOCK=--experimental-permission   # its name in Node.js 20
export BRAIN_HOST=0.0.0.0 BRAIN_PORT=${BRAIN_PORT:-7777} BRAIN_DATA="$HERE/data"
# Runs in the background, so this script ends and the NAS lets you run it again.
if command -v setsid >/dev/null; then BG=setsid; else BG=nohup; fi
$BG "$NODE" $LOCK --allow-fs-read="$HERE/*" --allow-fs-write="$HERE/data/*" "$HERE/brain.js" </dev/null &
sleep 3
if grep -qzxF "$HERE/brain.js" /proc/[0-9]*/cmdline 2>/dev/null; then echo "Started"; else echo "Family Brain did not start"; exit 1; fi
