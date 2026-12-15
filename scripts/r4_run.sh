#!/bin/bash
# R4 planted-attack runs on one Mac, laptop-independent (V8-PLAN.md R4). Expects ~/r4 with plant.py + its imports and
# datasets/<event>/{zeek/*/conn.log.gz,netmap.json,verdicts}. Uses only THIS Mac's 4B, so Macs running different
# events never depend on each other; starts it, runs each event, stops it.
#   nohup ~/r4/r4_run.sh invitationals3 [more events] > ~/r4/r4.log 2>&1 &
cd ~/r4 || exit 1
V=$HOME/.local/share/uv/tools/mlx-lm/bin
URL=http://127.0.0.1:8097
pgrep -f qclassd.py >/dev/null || nohup env PATH=/opt/homebrew/bin:$PATH $V/python ~/qclassd.py mlx-community/Qwen3.5-4B-4bit 8097 0.0.0.0 >~/qclassd.log 2>&1 &
for i in $(seq 1 60); do
  curl -s -m 20 -X POST $URL/classify -d '{"question":"q","options":null,"texts":["x"]}' | grep -q results && break
  sleep 10
done
echo "$(date '+%F %T') classifier ready"
for e in "$@"; do
  echo "$(date '+%F %T') START $e"
  mkdir -p datasets/v8/$e   # v8 outputs never go into the event's own directory
  /usr/local/bin/python3 plant.py datasets/$e --seeds 10 --llm $URL > datasets/v8/$e/plant_llm.txt 2>&1
  echo "$(date '+%F %T') END $e exit=$?"
done
echo "$(date '+%F %T') ALL_DONE"
pkill -f qclassd.py
