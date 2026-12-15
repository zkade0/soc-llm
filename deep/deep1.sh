#!/bin/zsh
# One capture: deep Zeek pass (ingest.zeek + tcpfp.zeek + JA4+ scripts). Resumable via .done. Keeps only the logs the
# first ingest lacked or that gain fields: ssl/http (+ja4/ja4s/ja4h), ja4ssh, ja4d, tcpfp, known_services, software,
# files, pe, x509 + extract_files/ (executables/scripts, for YARA).
f=$1; OUT=$2; D=$HOME/v8/deep; n=$(basename $f .pcap.gz); o=$OUT/$n
export PATH=/opt/homebrew/bin:$PATH
[[ -f $o/.done ]] && exit 0
mkdir -p $o; cd $o || exit 1
gzip -dc $f | zeek -C -r - $HOME/v8/ingest/ingest.zeek $D/tcpfp.zeek $D/ja4src/zeek LogAscii::use_json=T >zeek.out 2>&1
for l in *.log(N); do
  case $l in ssl.log|http.log|ja4ssh.log|ja4d.log|tcpfp.log|known_services.log|software.log|files.log|pe.log|x509.log) gzip -f $l;; *) rm -f $l;; esac
done
touch .done
