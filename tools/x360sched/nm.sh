#!/bin/bash
# nm.sh ADDR: LSC4 match.py diff and c2sched --all trace of one near miss ($LSC4 = an LSC4 checkout with near-misses/;
# $LSC4_ENV = lsc4-work's env.sh, which sets the Xbox 360 cl / include / image for match.py). Output in $NM_DIR (default work/s3/nm).
a=$1
. "${LSC4_ENV:?set LSC4_ENV to lsc4-work/tools/env.sh}"; export PYTHONIOENCODING=utf-8 C2TRACE_REMOTE=0 CCACHE=0
W="${LSC4:?set LSC4 to an LSC4 checkout with near-misses/}"; O="$(cygpath -m "${NM_DIR:-$PWD/work/s3/nm}")"; mkdir -p "$O"
hdr=$(grep -m1 '// symbol:' "$W/near-misses/$a.cpp")
sym=$(echo "$hdr" | sed -E 's/.*symbol: *([^,]+),.*/\1/'); fl=$(echo "$hdr" | sed -E 's/.*flags: *//' | tr -d '\r')
[ -z "$sym" ] && sym=Sub_$a; [ -z "$fl" ] && fl=/O2
(cd "$W" && python tools/match.py "near-misses/$a.cpp" "$sym" $fl > "$O/$a.diff" 2>&1)
cd "$(dirname "$0")/../.."; rm -rf "$O/$a"
uv run tools/c2sched.py --c2 6251 "$W/near-misses/$a.cpp" --func "$sym" --keep "$O/$a" --all -- /c $fl "/I$W/src" > "$O/$a.txt" 2>&1
echo "$a $sym $fl moved rows: $(grep -c '^\*\*' "$O/$a.diff")"
