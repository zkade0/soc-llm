# Dump the payload of reverse-shell callbacks (team host -> 10.193.62.197 / 10.198.226.77 on the shell ports) in order.
redef tcp_content_deliver_all_orig = T;
redef tcp_content_deliver_all_resp = T;
global shell_ports: set[port] = { 1337/tcp, 8443/tcp, 9001/tcp, 8081/tcp, 8080/tcp };
global attackers: set[addr] = { 10.193.62.197, 10.198.226.77 };
event tcp_contents(c: connection, is_orig: bool, seq: count, contents: string)
	{
	if ( c$id$resp_h !in attackers || c$id$resp_p !in shell_ports ) return;
	print fmt("@@ %.3f %s %s:%s %s %s", network_time(), c$uid, c$id$orig_h, c$id$resp_p, is_orig ? "VICTIM>" : "ATTACKER>", |contents|);
	print c$id$resp_p == 8080/tcp && ! is_orig ? sub_bytes(contents, 1, 300) : contents;
	}
