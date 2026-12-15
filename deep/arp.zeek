# ARP watch (G2). Zeek decodes ARP (arp_request / arp_reply / bad_arp events) but no default script logs it: ARP is
# below IP, so there is no connection for conn.log, and on large networks it is constant noise. ARP spoofing (a
# machine answering "that IP is at MY MAC address" to sit in the middle) is only visible here.
# arp.log: one row per (IP, MAC) claim first seen, with the count; `changed` = this IP was earlier claimed by a
# different MAC (the spoofing tell, as in the classic arpwatch tool); `macs_for_ip` = how many MACs claimed it.
module ARPWatch;
export {
	redef enum Log::ID += { LOG };
	type Info: record {
		ts: time &log;  ip: addr &log;  mac: string &log;  n: count &log;  changed: bool &log;
		prev_mac: string &log &optional;  macs_for_ip: count &log;  gratuitous: count &log;
	};
}
global claims: table[addr, string] of Info;
global owner: table[addr] of string;
global macs: table[addr] of set[string];
event zeek_init() { Log::create_stream(LOG, [$columns=Info, $path="arp"]); }
function claim(ip: addr, mac: string, grat: bool)
	{
	if ( ip !in macs )
		macs[ip] = set();
	add macs[ip][mac];
	if ( [ip, mac] in claims )
		{
		++claims[ip, mac]$n;
		if ( grat ) ++claims[ip, mac]$gratuitous;
		}
	else
		{
		local r: Info = [$ts=network_time(), $ip=ip, $mac=mac, $n=1, $changed=F, $macs_for_ip=0, $gratuitous=grat ? 1 : 0];
		if ( ip in owner && owner[ip] != mac )
			{ r$changed = T; r$prev_mac = owner[ip]; }
		claims[ip, mac] = r;
		}
	owner[ip] = mac;
	}
event arp_reply(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
	{
	claim(SPA, SHA, SPA == TPA);
	}
event arp_request(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
	{
	if ( SPA != 0.0.0.0 )
		claim(SPA, SHA, SPA == TPA);
	}
event zeek_done()
	{
	for ( [ip, mac], r in claims )
		{
		r$macs_for_ip = |macs[ip]|;
		Log::write(LOG, r);
		}
	}
