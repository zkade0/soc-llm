# TCP/IP stack fingerprint per host (V8 S3/"deep packet"): the SYN (client) and SYN-ACK (server) carry the sender's
# initial TTL (minus hops), window size, MSS, window scale, SACK / timestamp options and DF bit. These are set by the OS
# network stack, not by applications, so they give an OS signal independent of banners and user agents.
# One row per (host, direction, fingerprint) per capture file, with a count — not one row per SYN.
module TCPFP;
export {
	redef enum Log::ID += { LOG };
	type Info: record {
		ts: time &log;  host: addr &log;  is_orig: bool &log;  ttl: count &log;  win: count &log;  mss: count &log;
		ws: int &log;  sack: bool &log;  tsopt: bool &log;  df: bool &log;  n: count &log;  peer: addr &log;
	};
}
global seen: table[addr, bool, count, count, count, int, bool, bool, bool] of Info;
event zeek_init() { Log::create_stream(LOG, [$columns=Info, $path="tcpfp"]); }
event connection_SYN_packet(c: connection, pkt: SYN_packet)
	{
	local h = pkt$is_orig ? c$id$orig_h : c$id$resp_h;
	local p = pkt$is_orig ? c$id$resp_h : c$id$orig_h;
	local tso = pkt?$TSval;
	if ( [h, pkt$is_orig, pkt$ttl, pkt$win_size, pkt$MSS, pkt$win_scale, pkt$SACK_OK, tso, pkt$DF] in seen )
		++seen[h, pkt$is_orig, pkt$ttl, pkt$win_size, pkt$MSS, pkt$win_scale, pkt$SACK_OK, tso, pkt$DF]$n;
	else
		seen[h, pkt$is_orig, pkt$ttl, pkt$win_size, pkt$MSS, pkt$win_scale, pkt$SACK_OK, tso, pkt$DF] =
			[$ts=network_time(), $host=h, $is_orig=pkt$is_orig, $ttl=pkt$ttl, $win=pkt$win_size, $mss=pkt$MSS,
			 $ws=pkt$win_scale, $sack=pkt$SACK_OK, $tsopt=tso, $df=pkt$DF, $n=1, $peer=p];
	}
event zeek_done() { for ( [a, b, c, d, e, f, g, h, i], r in seen ) Log::write(LOG, r); }
