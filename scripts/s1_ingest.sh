#!/bin/bash
# S1 (V8-PLAN.md): re-ingest one event's local pcaps on THIS Mac with Suricata as a second sensor.
# Reads ~/wrccdc/<comp>/pcap in place (day_ingest.py never deletes a --source dir's files) and writes ONLY under
# ~/v8/<comp>. Uses the production ingest code copied from ~/wrccdc unchanged, so Suricata is the only difference
# from the existing dataset. Needs ~/v8/bin/suricata-run (scripts/suricata-run) and Suricata + ET Open installed.
#   nohup ~/v8/bin/s1_ingest.sh invitationals5 > ~/v8/s1_ingest.log 2>&1 &
set -eu
COMP=${1:-invitationals5}
SRC=$HOME/wrccdc/$COMP/pcap; OUT=$HOME/v8/$COMP; CODE=$HOME/v8/ingest
PY=/Library/Frameworks/Python.framework/Versions/3.12/bin/python3   # = day.sh
mkdir -p "$CODE" "$OUT"
cp "$HOME"/wrccdc/{day_ingest.py,events_lib.py,pcapjoin.py,ingest.zeek} "$CODE"/
ls "$SRC" | grep -E '\.pcap(\.gz)?$' > "$OUT/files.txt"
export PATH=$HOME/v8/bin:/opt/homebrew/bin:$PATH
command -v suricata-run >/dev/null || { echo "suricata-run not on PATH"; exit 1; }
echo "$(date '+%F %T') S1 ingest $COMP: $(wc -l < "$OUT/files.txt") pcaps from $SRC -> $OUT"
cd "$CODE"
"$PY" -u day_ingest.py --comp "$COMP" --files "$OUT/files.txt" --source "$SRC" --out "$OUT"
echo "$(date '+%F %T') S1_DONE"
