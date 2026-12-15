# AD — pre-registration: Active Directory attack detectors from Zeek logs (written 2026-11-16, before any source was looked at)

Kaden: keep refining what the captures give us. Zeek kept `dce_rpc`, `kerberos`, `smb_mapping` and `ldap` logs for
all six events (split across the Macs); nothing in the pipeline reads them. A survey of mac1's share (operation counts
only — no sources, destinations or times looked at) found DRSUAPI DRSGetNCChanges in all six events, netlogon
challenge/authenticate floods with NetrServerPasswordSet2 in inv2 / inv3 / inv5, efsrpc EfsRpcOpenFileRaw in inv4,
WMI ExecMethod in quals / inv6, and no RC4 Kerberos tickets anywhere.

**Rules** (`ad_detect.py`, fixed now): DCSync = DRSGetNCChanges from outside the destination's unit; ZeroLogon
attempt = >= 50 NetrServerAuthenticate3 from one source to one destination, "exploited" if the pair also has
NetrServerPasswordSet2; coercion = PetitPotam (EfsRpcOpenFileRaw / EncryptFileSrv) or PrinterBug
(RpcRemoteFindFirstPrinterChangeNotification*) from outside the unit; remote exec = WMI ExecMethod/ExecQuery, svcctl
Create/StartService, task-scheduler registration from outside the unit; Kerberoasting = RC4 TGS; admin share =
ADMIN$ / C$ mapping. Recon operations are recorded, not flagged.

**Measured.** Per event: flagged (source, destination, kind) and the attribution of each flagged source — known red
(netmap red / c2), attack-tool user-agent source, defended host, or not previously known. **Criterion:** flags come
from known-red or plausibly-red sources (not the scoring engine); any not-previously-known source is listed and
inspected (a new red actor is a finding, a scoring-engine hit is a false positive). Then the flags become verified
facts for the model and R2 voters.

**Caveat known now:** the capture only sees traffic crossing into a team, so a team's own DCs replicating with each
other never appear — an inside-team DCSync would be invisible, exactly like PIVOT.
