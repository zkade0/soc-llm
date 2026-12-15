#!/usr/bin/env bash
# V8 G2: one command re-derives every offline v8 result from datasets/ (no model or cloud calls: the scores each
# experiment saved are re-evaluated), writes repro/<name>.txt, and compares each with the committed docs/*-RESULTS.txt.
#   scripts/reproduce.sh            # all            scripts/reproduce.sh A5 A6     # some
# Needs: datasets/ (the gitignored working data: per-event conn.logs, events, verdicts, flow profiles, v8 outputs).
# Not covered here (need the Macs / raw pcaps): Zeek ingest, deep pcap pass, model scoring runs, cloud calls —
# their commands are in each experiment's docstring and docs/*-PREREG.md.
set -u
cd "$(dirname "$0")/.."
OUT=repro; mkdir -p "$OUT"
declare -A CMD=(
  [A1]="python3 experiments/calibrate.py --a1"
  [A3]="python3 experiments/a3.py --eval"
  [A3b]="python3 experiments/a3b.py --eval"
  [A3c]="python3 experiments/a3c.py --eval"
  [A3d]="python3 experiments/a3d.py --eval"
  [A4]="python3 experiments/cascade.py --eval --out $OUT/A4.raw"
  [A5]="python3 experiments/a5.py --eval"
  [A6]="python3 experiments/a6.py"
  [R1]="python3 experiments/r1.py --base datasets"
  [R2]="python3 experiments/r2.py --base datasets"
  [R2b]="python3 experiments/r2.py --base datasets --tag _fresh"
  [R3]="python3 experiments/r3.py --base datasets"
  [R5]="python3 experiments/r5.py --base datasets --out $OUT/R5.raw"
  [W2]="python3 experiments/w2.py --base datasets"
  [HOSTOS]="python3 experiments/host_os.py report datasets/v8/hostos/quals_host_os.json datasets/v8/hostos/invitationals2_host_os.json datasets/v8/hostos/invitationals3_host_os.json datasets/v8/hostos/invitationals4_host_os.json datasets/v8/hostos/invitationals5_host_os.json datasets/v8/hostos/invitationals6_host_os.json"
  [S6]="python3 experiments/s6.py --eval"
  [DEEP]="python3 experiments/deep_report.py"
  [ADFEED]="python3 experiments/ad_feed.py"
)
declare -A REF=([A1]=A1 [A3]=A3 [A3b]=A3b [A3c]=A3c [A3d]=A3d [A4]=A4 [A5]=A5 [A6]=A6 [R1]=R1 [R2]=R2 [R2b]=R2b [R3]=R3 [R5]=R5 [W2]=W2 [HOSTOS]=HOSTOS [ADFEED]=AD-FEED)
ORDER=(A1 A3 A3b A3c A3d A4 A5 A6 R1 R2 R2b R3 R5 W2 HOSTOS S6 DEEP ADFEED)
[ $# -gt 0 ] && ORDER=("$@")
nums() { grep -oE '[0-9]+\.[0-9]+' "$1" 2>/dev/null; }   # every decimal number (AUCs, %s with decimals, CIs)
printf "%-8s %-8s %8s  %s\n" step status seconds "numbers matching the committed result"
for k in "${ORDER[@]}"; do
  t0=$(date +%s)
  if eval "nice -n 10 ${CMD[$k]}" > "$OUT/$k.txt" 2>&1; then st=ok; else st=FAIL; fi
  dt=$(( $(date +%s) - t0 ))
  ref="docs/${REF[$k]:-none}-RESULTS.txt"; [ "$k" = ADFEED ] && ref=docs/AD-FEED.txt
  if [ -f "$ref" ]; then
    a=$(nums "$OUT/$k.txt" | sort | uniq); b=$(nums "$ref" | sort | uniq)
    same=$(comm -12 <(echo "$a") <(echo "$b") | grep -c .); tot=$(echo "$b" | grep -c .)
    cmp="$same / $tot"
  else
    cmp="(no committed .txt)"
  fi
  printf "%-8s %-8s %8s  %s\n" "$k" "$st" "$dt" "$cmp"
done
