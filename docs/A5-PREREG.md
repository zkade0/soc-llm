# A5 — pre-registration: verified facts as model input (written 2026-11-16, before any A5 score)

V8-PLAN A5: "Context done right ... must beat the no-context inv5 AUC or it is dropped." v7's raw day-context hurt
(0.872 → 0.856). Kaden's idea (while labelling inv4): feed the model the things we can *verify* — the same facts
the labelling page shows.

**Input (`a5.py facts`).** Event text unchanged, plus one line "[verified facts from today's logs]": for source and
destination — location (team network / outside / public), the IP owner for public IPs (offline ASN table,
iptoasn.com, downloaded 2026-11-16), the host's whole-day flow profile (flows, hosts, team networks, distinct ports,
established / failed share), attack-tool user agents and IDS alerts / Zeek notices involving it; and whether the
server name (TLS SNI / HTTP host) belongs to the organisation owning the destination IP (agree / shared CDN /
mismatch). Facts only — none of the labelling page's "leans attack / benign" judgements.

**Arms** (Qwen3.5-4B, qclassd one-token, menu D, all re-scored in the same run): **A** plain text, production
question; **F** facts, production question; **FC** facts + A3c's context paragraph.

**Primary.** inv5's 199 hand labels (made 2026-11-02, before any of these cues existed): F − A sample AUC, paired
DeLong; supported if F > A with p < 0.05. If supported, A5's criterion ("beat the no-context inv5 AUC") is met.

**Secondary.** FC − A and FC − F; non-HTTP; whole-day AUC; agreement with the cloud's call on the five A3d sets
(the cloud saw no facts, so no shared framing); and, once Kaden's inv4 labels exist, the same arms there (those
labels used the same facts as cues — reported as such).

**Known before writing.** Fact coverage (199 / 199 inv5 labels get a facts line). The inv5 scoring-engine label
correction (LABELING.md) used exactly these profile facts (teams, established share), so F hands the model the
features that rule used: a gain on inv5 partly means "the model can apply the rule when given its inputs" — a fair
deployment question, but stated. No A5 score has been computed.

**Amendment (2026-11-16, Kaden's suggestion, while the first three arms ran and before any A5 result was seen):**
arm **FD** = F + an explicit direction line (within one team / cross-team / outbound to the internet / outbound to
the competition network / inbound from the competition network / inbound from the internet / neither end in a team
network), derived from the two ends' locations already in F. Secondary: FD − F (does stating direction help beyond
the locations?) and FD − A. 144 / 199 inv5 labels get a direction (the rest have one end only). F's texts are
byte-identical to the running ones.

**Amendment 2 (2026-11-16, Kaden's host-typing idea; before any A5 result was seen):** arm **FH** = FD + each
defended end's HOSTOS type with its top evidence, the services it serves, and its Windows domain (`host_os.py`,
HOSTOS-RESULTS). 137 / 199 inv5 labels get at least one typed end. Secondary: FH − FD and FH − A. F / FD texts
unchanged (verified byte-identical).
