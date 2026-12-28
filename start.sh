#!/bin/sh
# Mac and Linux: opens Family Brain on this computer only.
cd "$(dirname "$0")" || exit 1
command -v node >/dev/null || { echo "Install Node.js (LTS) from https://nodejs.org first."; exit 1; }
(sleep 2; open http://localhost:7777 2>/dev/null || xdg-open http://localhost:7777 2>/dev/null) &
exec node brain.js
