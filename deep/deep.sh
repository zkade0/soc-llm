#!/bin/zsh
# Deep pass over this Mac's share of an event's pcaps, P captures at a time. usage: deep.sh <event> [P]
EV=$1; P=${2:-6}; OUT=$HOME/v8/deep/$EV; mkdir -p $OUT
ls $HOME/wrccdc/$EV/pcap/*.pcap.gz | xargs -P $P -n 1 -I{} $HOME/v8/deep/deep1.sh {} $OUT
echo ALLDONE $(ls $OUT/*/.done | wc -l) of $(ls $HOME/wrccdc/$EV/pcap/*.pcap.gz | wc -l)
