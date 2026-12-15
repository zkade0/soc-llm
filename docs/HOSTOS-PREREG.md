# HOSTOS — pre-registration: what each defended machine is, and behaviour that doesn't fit it (written 2026-11-16, before any host_os run)

Kaden's idea: identify each machine's type (Windows / Linux distro / router-infra) so we can say "this Windows box is
doing Linux things — be concerned". Passive only (`host_os.py`, from events_all).

**Typing (what the box IS)** — evidence credited to the correct end: SSH *server* banners, OS-update client traffic
(APT; Windows Update / CryptoAPI / BITS), OS connectivity checks (NCSI; Ubuntu) = strong; *serving* SMB / NTLM /
Kerberos / DCE_RPC / RDP = medium (Samba exists); browser user agents = weak. Confidence grows with the share and the
amount of agreeing evidence; < 0.3 = unknown. Roles = services served >= 3 times (DNS, DHCP, web, SSH, SMB, Kerberos,
LDAP). Never 100 %: banners and user agents can be faked — the evidence list is shown with every type.

**Mismatch (what the box DOES as a client — never used for typing), rule fixed now:** a Windows-typed box opening
SSH with a Linux / Go / libssh / paramiko / dropbear client, or making curl / wget / python / Go HTTP requests; a
Linux-typed box acting as an NTLM / Kerberos / DCE_RPC / SMB / RDP / WinRM client to a defended host.

**Measured:** typing coverage (share of defended hosts typed, by event) and the type mix; real hosts with a mismatch
(listed and inspected — real red activity, admins, or typing errors?); planted wrong-OS activity into typed hosts
(plumbing check — recall should be ~100 % by construction; what matters is coverage and the real flag rate).
**Criterion:** mismatch flags on <= 5 % of typed real defended hosts, and every flag explainable from its evidence.

**Then:** type, roles and mismatches join pivot facts in A5's verified-facts line (a re-run: "A5b"), and become R2
voters.
