# Zeek detections for day_ingest.py / live.sh, on top of base scripts. Not site/local.zeek: its detect-MHR looks up every
# file hash with Team Cymru over DNS (sends competition data out, stalls offline runs).
# Thresholds lowered: one WRCCDC pcap file is only ~2-3 min of traffic.
@load policy/protocols/ssh/detect-bruteforcing
@load policy/protocols/http/detect-sql-injection
@load policy/protocols/ssl/validate-certs
@load policy/protocols/ftp/detect
@load policy/misc/detect-traceroute
@load-sigs policy/frameworks/signatures/detect-windows-shells
redef LogAscii::use_json = T;
redef SSH::password_guesses_limit = 10;
redef HTTP::sqli_requests_threshold = 10;

# --- more signal (2026-09-28): join key, inventory, request bodies ---
@load policy/protocols/conn/community-id-logging   # community_id on conn.log: joins Zeek flows with Suricata alerts
@load policy/protocols/conn/known-services         # known_services.log: which host offers which service
@load policy/protocols/http/software               # software.log: client/server software + versions
@load policy/protocols/ssh/software
@load policy/protocols/smtp/software
@load policy/protocols/ftp/software

# HTTP request bodies (first 512 bytes): SQLi/command injection/webshell commands in POSTs are invisible otherwise
redef record HTTP::Info += { post_body: string &log &optional; };
const post_body_limit = 512 &redef;
event http_entity_data(c: connection, is_orig: bool, length: count, data: string)
	{
	if ( ! is_orig || ! c?$http )
		return;
	if ( ! c$http?$post_body )
		c$http$post_body = "";
	local room = post_body_limit - |c$http$post_body|;
	if ( room > 0 )
		c$http$post_body += sub_bytes(data, 1, room);
	}

# --- v5 (docs/V5-PLAN.md #4, #5) ---
# The captures are VXLAN-encapsulated by the capture network; long flows keep tripping this notice (445,744 weirds in
# Inv5). It says nothing about attackers, so don't log it (tunnel handling itself is unchanged).
redef Weird::actions += { ["tunnel_max_changes_per_connection_exceeded"] = Weird::ACTION_IGNORE };
# Plain HTTP on TLS ports: the Inv5 C2 channel (POSTs to 10.213.37.72:443) was invisible to Zeek because only the SSL
# analyzer was tried on 443. Register HTTP there too; on real TLS it fails harmlessly (analyzer.log).
event zeek_init()
	{
	Analyzer::register_for_ports(Analyzer::ANALYZER_HTTP, set(443/tcp, 8443/tcp));
	}

# --- v6 B6: extract + hash executables and scripts for offline YARA (day_ingest.py scans extract_files/) ---
@load base/files/extract
@load base/files/hash
const extract_mimes: set[string] = { "application/x-dosexec", "application/x-executable", "application/x-elf",
	"application/x-sharedlib", "application/x-mach-o-executable", "text/x-shellscript", "text/x-python",
	"text/x-perl", "application/x-sh", "application/zip", "application/x-7z-compressed", "application/java-archive",
	"text/x-msdos-batch", "application/x-powershell" } &redef;  # not .cab: Windows Update floods it (150+ per pcap)
redef FileExtract::default_limit = 20971520;  # 20 MB
event file_sniff(f: fa_file, meta: fa_metadata)
	{
	if ( ! meta?$mime_type || meta$mime_type !in extract_mimes )
		return;
	Files::add_analyzer(f, Files::ANALYZER_SHA256);
	Files::add_analyzer(f, Files::ANALYZER_EXTRACT, [$extract_filename=f$id]);
	}
