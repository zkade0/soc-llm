#!/bin/bash
# Re-download one event's pcaps onto THIS Mac: exactly the files whose Zeek folders this Mac already holds
# (~/wrccdc/<event>/zeek/<pcap name>/), so the 3-Mac split stays as it was. Laptop-independent, resumable.
#   screen -dmS fetch bash -c '~/fetch_pcaps.sh invitationals4 > ~/fetch_invitationals4.log 2>&1'
# Waits (checks every 15 min) while archive.wrccdc.org is down; stops if free disk < 50 GB; 2 downloads at a time;
# curl -C - resumes partial files (*.part). Never touches the Zeek logs, events or dataset.
EV=${1:?event}; BASE="https://archive.wrccdc.org/pcaps/2026/$EV"; D=~/wrccdc/$EV
mkdir -p "$D/pcap"
until curl -sf -o /dev/null -m 60 "$BASE/"; do echo "$(date '+%F %T') archive not reachable; retry in 15 min"; sleep 900; done
echo "$(date '+%F %T') archive up; $(ls "$D/zeek" | wc -l | tr -d ' ') files for this Mac"
fetch() {
  n=$1; D=$2; BASE=$3
  [ -f "$D/pcap/$n" ] && return 0
  free=$(df -g ~ | tail -1 | awk '{print $4}'); [ "$free" -lt 50 ] && { echo "low disk ($free GB), skip $n"; return 1; }
  for try in 1 2 3 4 5; do
    curl -fsSL -C - -m 7200 -o "$D/pcap/$n.part" "$BASE/$n" && mv "$D/pcap/$n.part" "$D/pcap/$n" && echo "$(date '+%T') ok $n" && return 0
    echo "$(date '+%T') retry $try $n"; sleep $((60 * try))
  done
  echo "FAILED $n"
}
export -f fetch
ls "$D/zeek" | xargs -P 2 -I{} bash -c 'fetch "$@"' _ {} "$D" "$BASE"
echo "$(date '+%F %T') FETCH_DONE: $(ls "$D/pcap" | grep -vc '\.part$') files, $(du -sh "$D/pcap" | cut -f1)"
