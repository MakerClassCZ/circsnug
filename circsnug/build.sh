#!/bin/bash
# Diagnostic CircuitPython build for circsnug: -g, -fdebug-prefix-map and
# -Wl,--emit-relocs. These do not change the firmware bytes (checked on
# feather_m0_express with GCC 15.3); --verify checks it again.
#
# usage: build.sh [--verify] WORKTREE PORT BOARD LANG OUT.elf [make VAR=value ...]
# example: build.sh ~/circuitpython atmel-samd feather_m0_express pt_BR /tmp/base.elf
#
# The flags go in through the environment as CFLAGS_MOD, which every port adds
# to CFLAGS (LDFLAGS includes CFLAGS); the makefiles' own += still apply.
# Nothing in the worktree changes, so the version string has no "-dirty".
set -u
VERIFY=0
if [ "${1:-}" = "--verify" ]; then VERIFY=1; shift; fi
if [ $# -lt 5 ]; then sed -n '2,9p' "$0"; exit 2; fi
W=$1; PORT=$2; BOARD=$3; LANG_=$4; OUT=$5; shift 5
# An ARM toolchain other than the one on PATH: CSNUG_ARM_TOOLCHAIN=<its root>
if [ -n "${CSNUG_ARM_TOOLCHAIN:-}" ]; then export PATH=$CSNUG_ARM_TOOLCHAIN/bin:$PATH; fi
if [ "$PORT" = espressif ] && [ -z "${IDF_PATH:-}" ]; then
  set +u; . "$W/ports/espressif/esp-idf/export.sh" > /dev/null 2>&1 || { echo "ESP-IDF export failed"; exit 1; }; set -u
fi
# A short name: the link command names every object file, and ESP32-P4 has thousands.
BD=build-sg-$$
LOG=/tmp/sg-build-$$.log
# Remove the build directories however the script ends; the log is kept on failure.
trap 'rm -rf "$W/ports/$PORT/$BD" ${PD:+"$W/ports/$PORT/$PD"}' EXIT
CFLAGS_MOD="${CFLAGS_MOD:-} -g -fdebug-prefix-map=$W=. -Wl,--emit-relocs" \
  make -C "$W/ports/$PORT" BOARD="$BOARD" TRANSLATION="$LANG_" BUILD="$BD" "$@" -j16 > "$LOG" 2>&1
rc=$?
grep -h 'bytes used, .* flash' "$LOG" | head -1
if [ $rc != 0 ]; then echo "build failed, see $LOG"; { grep -m3 'undefined reference' "$LOG"; grep -m5 -E 'error:|Error:|Error [0-9]' "$LOG"; }; tail -3 "$LOG"; exit $rc; fi
cp "$W/ports/$PORT/$BD/firmware.elf" "$OUT"
cp "$W/ports/$PORT/$BD/firmware.elf.map" "$OUT.map" 2>/dev/null
# qstrs and messages per source file (makeqstrdefs split output)
python3 "$(dirname "$0")/graph.py" qstrdump "$W/ports/$PORT" "$W/ports/$PORT/$BD/genhdr/qstr" "$OUT.strings.tsv" || echo "no qstr lists"
if [ $VERIFY = 1 ]; then
  PD=build-pl${BD#build-sg}  # same length: build paths end up in strings
  make -C "$W/ports/$PORT" BOARD="$BOARD" TRANSLATION="$LANG_" BUILD="$PD" "$@" -j16 > "$LOG.plain" 2>&1
  if python3 "$(dirname "$0")/secmp.py" "$W/ports/$PORT/$BD/firmware.elf" "$W/ports/$PORT/$PD/firmware.elf"; then
    echo "verify: identical to a normal build"
  else
    echo "verify: DIFFERS from a normal build"
    cp "$W/ports/$PORT/$PD/firmware.elf" "${OUT%.elf}.plain.elf"
  fi
  rm -rf "$W/ports/$PORT/$PD"
fi
rm -rf "$W/ports/$PORT/$BD" "$LOG" "$LOG.plain"
echo "wrote $OUT"
