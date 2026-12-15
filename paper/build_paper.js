// Final paper (IEEE-style, two columns, US Letter) -> paper/SOC-LLM-final-paper.docx
// Build on the LAPTOP (never node on the Macs):  export PATH=$HOME/.local/bin:$PATH && node paper/build_paper.js
// Every number below comes from docs/*-RESULTS.md, docs/COST.md, docs/RUNS.md or paper/rq1_prf.py — see paper/README.md.
// Inline markup in text: **bold**, *italic*, `code`. Blocks: h1, h2, p, table, ph (yellow placeholder), refs.
const fs = require("fs");
const path = require("path");
const D = require(path.join(__dirname, "..", "presentation", "node_modules", "docx"));
const { Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, WidthType, ShadingType, AlignmentType,
  SectionType, HeadingLevel, BorderStyle, Footer, PageNumber, LineRuleType, ImageRun } = D;

const FONT = "Times New Roman";
const PT = (n) => n * 2;               // half-points
const COLW = 4860;                     // one column, DXA (3.375 in)
const OUT = path.join(__dirname, "SOC-LLM-final-paper.docx");

// ---------- inline markup ----------
function runs(text, base = {}) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(new TextRun({ text: text.slice(last, m.index), font: FONT, ...base }));
    const t = m[0];
    if (t.startsWith("**")) out.push(new TextRun({ text: t.slice(2, -2), bold: true, font: FONT, ...base }));
    else if (t.startsWith("`")) out.push(new TextRun({ text: t.slice(1, -1), font: "Courier New", ...base, size: (base.size || PT(10)) - 2 }));
    else out.push(new TextRun({ text: t.slice(1, -1), italics: true, font: FONT, ...base }));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(new TextRun({ text: text.slice(last), font: FONT, ...base }));
  return out;
}
const ROMAN = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII"];
let h1n = 0, h2n = 0, tabn = 0;

function h1(t) {
  h2n = 0;
  return new Paragraph({ heading: HeadingLevel.HEADING_1, alignment: AlignmentType.CENTER,
    children: [new TextRun({ text: `${ROMAN[h1n++]}. ${t}`, font: FONT, size: PT(10), smallCaps: true })] });
}
function h2(t) {
  return new Paragraph({ heading: HeadingLevel.HEADING_2,
    children: [new TextRun({ text: `${String.fromCharCode(65 + h2n++)}. ${t}`, font: FONT, size: PT(10), italics: true })] });
}
function p(t, opt = {}) {
  return new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 0, line: 240, lineRule: LineRuleType.AUTO },
    indent: opt.noIndent ? undefined : { firstLine: 202 }, children: runs(t, { size: PT(10) }) });
}
function ph(t) {   // visible placeholder: yellow highlight, boxed
  return new Paragraph({ alignment: AlignmentType.LEFT, spacing: { before: 80, after: 80 },
    border: { top: { style: BorderStyle.SINGLE, size: 6, color: "B8860B" }, bottom: { style: BorderStyle.SINGLE, size: 6, color: "B8860B" },
      left: { style: BorderStyle.SINGLE, size: 6, color: "B8860B" }, right: { style: BorderStyle.SINGLE, size: 6, color: "B8860B" } },
    children: runs(t, { size: PT(10), highlight: "yellow" }) });
}
let fign = 0;
const FIGSIZES = JSON.parse(fs.readFileSync(path.join(__dirname, "figures", "sizes.json"), "utf8"));
function fig(name, caption) {   // single-column figure, caption below (IEEE)
  const wpx = 324, hpx = Math.round(wpx * FIGSIZES[name] / 700);   // 3.375 in at 96 px/in
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 160, after: 40 }, keepNext: true,
      children: [new ImageRun({ type: "png", data: fs.readFileSync(path.join(__dirname, "figures", name + ".png")),
        transformation: { width: wpx, height: hpx }, altText: { title: `Fig. ${fign + 1}`, description: caption, name } })] }),
    new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 160 },
      children: [new TextRun({ text: `Fig. ${++fign}.  `, font: FONT, size: PT(8) }), ...runs(caption, { size: PT(8) })] }),
  ];
}
function table(caption, head, rows, widths, note) {
  const sum = widths.reduce((a, b) => a + b, 0);
  const w = widths.map((x) => Math.round((x / sum) * COLW));
  w[w.length - 1] += COLW - w.reduce((a, b) => a + b, 0);
  const B = { style: BorderStyle.SINGLE, size: 4, color: "000000" };
  const N = { style: BorderStyle.NONE, size: 0, color: "FFFFFF" };
  const cell = (txt, i, hdr, lastRow) => new TableCell({  // keepNext on every row but the last: the table stays on one page
    width: { size: w[i], type: WidthType.DXA },
    margins: { top: 20, bottom: 20, left: 50, right: 50 },
    shading: hdr ? { fill: "EDEDED", type: ShadingType.CLEAR, color: "auto" } : undefined,
    borders: { top: hdr ? B : N, bottom: hdr || lastRow ? B : N, left: N, right: N },
    children: [new Paragraph({ alignment: i === 0 ? AlignmentType.LEFT : AlignmentType.CENTER, spacing: { after: 0 },
      keepNext: note ? true : !lastRow, children: runs(String(txt), { size: PT(7.5), bold: hdr || undefined }) })],
  });
  const out = [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 160, after: 0 }, keepNext: true,
      children: [new TextRun({ text: `TABLE ${ROMAN[tabn++]}`, font: FONT, size: PT(8) })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 60 }, keepNext: true,
      children: [new TextRun({ text: caption, font: FONT, size: PT(8), smallCaps: true })] }),
    new Table({ width: { size: COLW, type: WidthType.DXA }, columnWidths: w,
      rows: [new TableRow({ tableHeader: true, children: head.map((h, i) => cell(h, i, true, false)) }),
        ...rows.map((r, ri) => new TableRow({ cantSplit: true, children: r.map((c, i) => cell(c, i, false, ri === rows.length - 1)) }))] }),
  ];
  if (note) out.push(new Paragraph({ spacing: { before: 40, after: 160 }, alignment: AlignmentType.JUSTIFIED, children: runs(note, { size: PT(7.5) }) }));
  else out.push(new Paragraph({ spacing: { after: 120 }, children: [] }));
  return out;
}

// ---------- content ----------
const TITLE = "Cloud-Based versus Locally-Hosted Large Language Models for Security Triage: A Comparative Evaluation on Real Red-Team Network Traffic";

const ABSTRACT = "Security operations centers (SOCs) receive far more alerts than analysts can read. This project asked whether a small open-weight large language model (LLM) running on one consumer Apple Silicon machine can triage security events as well as a cloud model, at what latency and cost, and in which operating mode. Instead of curated benchmarks we used the public packet captures of the 2026 Western Regional Collegiate Cyber Defense Competition (WRCCDC): six competition days, 5.46 TB of real red-team-versus-student traffic. A pipeline turns packets into Zeek logs and 60-second events, collapses each day's ~2.1 million events into ~70,000 distinct behavior signatures, and asks a 4-bit Qwen3.5-4B for one debiased yes/no token per signature on an M2 Pro Mac mini. Against a cloud reasoning model (DeepSeek-Flash) the local model agrees at an area under the receiver operating characteristic curve (AUC) of 0.79–0.99 across events; on 199 hand-labeled events it scores 0.758 against the cloud's 0.868 (paired DeLong p = 0.002), the gap lying almost entirely in non-web events. In a pre-registered bake-off, none of 13 local models that fit in 16 GB beat it. Verified host facts narrow the gap (0.754 → 0.799, 0.843 with domain context), and sending the 5 % least-certain signatures to the cloud recovers about 60 % of it. Quantization barely matters: across 4-, 8- and 16-bit weights and key-value (KV) caches, AUC differs by under 0.01 (pre-registered non-inferiority met), and with chunked prefill a 16 GB Mac reads 135k-token windows, a 4-bit KV cache cutting their memory by 28 %. A local verdict takes 0.11–0.26 s; under a replayed load test one Mac keeps every event within a 5 s budget up to 50 events/s (2.8 new signatures/s), and a competition day costs about $0.12 of electricity against $15–39 of cloud calls, plus ~$1,300 per Mac of hardware. The hardest problem was not the model but the labels: 40 of the 89 events first labeled malicious were the competition's own scoring engine.";

const KEYWORDS = "security operations center, large language models, local inference, network intrusion detection, Zeek, weak supervision, Apple Silicon";

const BODY = [
  ["h1", "Introduction"],
  ["p", "Modern networks produce more security telemetry than people can review, and security operations center (SOC) analysts triage alerts under sustained overload, which leads to fatigue and missed threats [1]. Large language models (LLMs) can read a log line and judge it, which makes automated triage plausible, but deploying them forces an architectural choice. Cloud models are strong and need no hardware, yet every judgment sends sensitive telemetry to a third party and adds to a recurring bill. Local open-weight models keep data in the building and have no per-call price, but they need hardware, are smaller, and are limited by memory."],
  ["p", "The proposal for this one-semester project asked four questions. **RQ1:** how do cloud LLMs compare with small local LLMs on consumer Apple Silicon in precision, recall, F1 and false-positive rate? **RQ2:** what is the effect of weight quantization (Q4/Q8/FP16) and KV-cache quantization on local accuracy, especially for long contexts? **RQ3:** how do cloud and local inference compare in latency, throughput and cost per log line? **RQ4:** is each paradigm better suited to real-time streaming or retrospective batch analysis, and at what ingestion rate does real-time use fail?"],
  ["p", "The proposal planned four curated benchmarks across four log types. We replaced them with one real, recent, public corpus: the 2026 WRCCDC packet captures, in which a professional red team attacks networks defended by college teams. Real traffic exposed problems that benchmarks with clean labels hide, above all that the available labels were often wrong, and the project's methods changed to meet them. The research questions are answered here in their original order; Section VII lists every deviation from the proposal."],
  ["p", "The contributions are: (1) a controlled comparison of a local 4-billion-parameter model and a cloud reasoning model on 5.46 TB of real attack traffic, with bootstrap confidence intervals and paired significance tests; (2) a latency, throughput and cost analysis that amortizes hardware honestly, and an assessment of streaming versus batch operation; (3) evidence that verified facts, not more parameters, are the most reliable way to improve a small local model; (4) an evaluation design that does not depend on unreliable labels, using attacks planted with known answers and label-free weak supervision; and (5) an open pipeline that runs on any packet capture, with a script that re-derives 18 offline results."],

  ["h1", "Background and Related Work"],
  ["p", "The field is young and has moved quickly, mostly within the last five years. Transformer-based log anomaly detection moved from LogBERT (2021), which combines masked log-key prediction with a hypersphere objective trained on normal sequences only [8], to LogGPT (2023), a GPT-2 next-key model fine-tuned with reinforcement learning [2], and LogLLM (2024), a BERT encoder feeding a Llama-3-8B decoder trained on labeled anomalies [3]. All three use public system logs such as HDFS and BGL, hosted in Loghub [14]; reported F1 ranges from 0.82 to 0.997 depending on model, dataset and protocol. LLMs reached network traffic from 2024: LLMcap trains a masked language model only on successful captures to flag failed ones [5]; TrafficLLM (2025) adapts open 6–7B LLMs to traffic classification with small tuning modules [9]; and Wei et al. (2025) ran a 30B model for traffic classification on a single 48 GB workstation GPU with CPU offloading, losing about 1.2 accuracy points at INT8 against FP16 [10]. Security-specific language models appeared in parallel. SecureBERT (2022), a RoBERTa encoder pretrained on security text, reports gains on security masked-word prediction and small gains on malware entity recognition, but trails the general model on general text [4]. Karlsen et al. (2024) benchmarked five fine-tuned transformer classifiers for binary log anomaly detection on six public datasets [6]. Audit-LLM (2024) uses three cooperating LLM agents, mainly GPT-3.5 through an API, for log-based insider-threat detection [11]. By 2026, Habibzadeh et al. could survey 138 studies of LLMs in SOC detection, analysis and response [1]."],
  ["p", "The closest hosted-versus-local comparison is Wudali et al. [7], who mapped security information and event management (SIEM) rules to MITRE ATT&CK attack techniques with a multi-stage prompting pipeline: GPT-4 Turbo reached an average recall of 0.75, while full-precision local 7–8B models reached 0.12–0.34, below a fine-tuned BERT baseline (0.68). Their task needs generated multi-label answers; ours is a one-token judgment, which may explain why our local model fares much better. Known risks include hallucination in security settings [12] and prompt injection, including *indirect* injection through content the model reads [13]. The papers above disclose how their labels were made (rules for HDFS, alert tags for BGL) but do not measure label accuracy, and reported scores shift with splits and preprocessing; Wudali et al. note inconsistent ATT&CK labels and that no complete labeled SIEM dataset exists [7]. Few studies evaluate on raw traffic where labels are scarce and noisy, and few report cost with hardware amortized. For learning without labels, this work draws on weak supervision [20], [21] and isolation forests [22]."],

  ["h1", "Data"],
  ["p", "In WRCCDC, student teams defend identical simulated company networks while a professional red team attacks them; an automated *scoring engine* regularly connects to every team's services to award points for uptime. The 2026 season's packet captures are published [16]. We ingested six competition days (the qualifier and invitationals 2–6): **5.46 TB** of traffic, 178 million flows, 31.9 million events, 206 teams, peaking at 437 Mbps."],
  ["p", "Invitational 5 (*inv5*) is the development day. Its 665 captures (152 GB) were kept in full, and it carries the only hand labels: 199 events labeled by the author, sampled with equal counts per band of the local model's score. A later review found that **40 of the 89 events labeled malicious were the scoring engine**, which, like an attacker, touches every team's machines; after correction 49 are malicious. Because the sample is stratified by score, we report the area under the receiver operating characteristic (ROC) curve, AUC: the probability that a randomly chosen malicious event is scored above a randomly chosen benign one (0.5 is chance, 1.0 is perfect). We give both the AUC on the sample as drawn (which over-represents hard cases) and a *whole-day* AUC that re-weights each label by its band's real size."],
  ["p", "For generalization we also used small samples of the 2024 and 2025 WRCCDC archives and two non-CCDC sources: malware captures from malware-traffic-analysis.net [27] and the IoMT-TrafficData medical-device captures [28]."],

  ["h1", "System and Method"],
  ["h2", "Pipeline"],
  ["p", "Zeek [15] converts packets to protocol logs, extended with scripts for request bodies, inventory logs, file extraction, TCP/IP stack fingerprints, ARP claims and FoxIO JA4+ fingerprints [23]. An event builder writes one line per distinct behavior in each 60-second window (connection summaries, HTTP, DNS, TLS, SSH, authentication, file transfers and sensor notices). Identical behavior text collapses into one *signature* (inv5: 2.11 million events → 69,836 signatures), so the model judges each distinct behavior once and the verdict applies to every repeat. Fig. 1 shows the two paths through the pipeline."],
  ["fig", "fig1", "The pipeline. Left: every distinct behavior (signature) is judged by the local 4B, with verified host facts, into a ranked event queue. Right: hosts are profiled over the day and flagged by rules and an isolation forest; the 4B's top 5 % of scores also queue a host (arrow). The optional cloud review sees only the behavior-first queue."],
  ["h2", "Local classifier"],
  ["p", "The workhorse is Qwen3.5-4B quantized to 4 bits [17], served by MLX [18] from a small HTTP server on an M2 Pro Mac mini (16 GB unified memory). The project had three such Macs. All three shared the season\u2019s batch processing (ingesting 5.46 TB and scoring six days of signatures); every measurement of what one machine can do (latency, the RQ2 grid and the RQ4 load test) ran on a single Mac, and one Mac is enough for real-time use (Section V-D). The model is asked one fixed question per signature and the score is the probability of the *yes* token, so there is no free text to parse and nothing to hallucinate. LLMs answering multiple-choice questions are known to prefer particular option positions or letters regardless of content, and asking the question with the options swapped and averaging the two answers cancels much of that bias [30], [31]. We adopted that fix: the question is asked with the options in both orders (*malicious/benign* and *benign/malicious*) and the two probabilities are averaged. In our own comparison of question formats (A3) this two-order version scored best, and it is the production method. A weighted Platt scaling [24] calibrates the score without changing its ranking (A1)."],
  ["h2", "Cloud reference"],
  ["p", "DeepSeek-Flash, a cloud reasoning model, judged the same event text. We call it the stronger model for two reasons. It is a *reasoning* model: before answering it writes out its reasoning (about 400 tokens per verdict) rather than giving one token, and it runs on a provider\u2019s data-center hardware rather than a 16 GB Mac. And where both can be checked, on inv5\u2019s hand labels, it scores clearly higher (AUC 0.868 vs the 4B\u2019s 0.758, Section V-A). It is not asked a multiple-choice question: it ends with a probability from 0 to 1, so there is no answer order to bias and no debiasing is applied. Its prompt also describes the competition (the scoring engine and the red team), which the 4B\u2019s production prompt does not. Where hand labels do not exist it acts as a stand-in answer key, so \u201CAUC versus the cloud\u201D measures agreement with that stronger model, not correctness."],
  ["h2", "Behavior profiles"],
  ["p", "Each host's whole-day traffic is summarized (teams touched, ports, share of established connections, periodicity) and labeled by rules as scanner, beacon or command-and-control (C2), flood, exfiltration or scoring engine. Hosts are far fewer than signatures, which enables a behavior-first triage queue (Section V-D)."],
  ["h2", "Evaluation"],
  ["p", "Three test sets were used: (i) inv5's 199 hand labels; (ii) 2,695 cloud-labeled signatures from all six days, evaluated leave-one-event-out so trained baselines never see the test day; and (iii) **1,800 planted attacks** — six attack types × three intensities × two placements × ten seeds × six days — written as Zeek records into each day's real background and run through the unchanged detectors, so recall is known by construction. Every number carries a 95 % bootstrap confidence interval (CI) [25]; model comparisons use paired DeLong tests [19]. From A2 onward each experiment, including its success criterion, was pre-registered in the repository before it ran."],

  ["h1", "Results"],
  ["h2", "RQ1 — Accuracy"],
  ["p", "**Agreement with the cloud.** Across the six days the local model's ranking agrees with the cloud's verdict at AUC 0.79–0.99 (Table I). The two highest values are inflated by those days\u2019 mix: the cloud calls 85–95 % of their sampled signatures malicious, and when nearly every sample is an obvious attack, a high AUC says little about the hard cases. A 30-line logistic regression trained on other days' cloud labels ties the 4B (pooled 0.904 vs 0.897, p = 0.11), so agreement alone does not show that the model understands the events."],
  ["table", "Local 4B vs. the cloud's call (AUC, 95 % CI)", ["Day", "n", "Cloud-mal.", "4B AUC"], [
    ["Qualifier", "498", "95 %", "0.988 [0.978–0.995]"], ["Invitational 2", "499", "58 %", "0.863 [0.831–0.893]"],
    ["Invitational 3", "500", "52 %", "0.793 [0.753–0.834]"], ["Invitational 4", "500", "62 %", "0.851 [0.806–0.893]"],
    ["Invitational 5", "199", "40 %", "0.665 [0.591–0.736]"], ["Invitational 6", "499", "85 %", "0.986 [0.977–0.993]"],
    ["Pooled", "2,695", "68 %", "0.897 [0.885–0.909]"]], [3, 1.3, 1.6, 3.2],
    "Agreement with a stronger model, not accuracy. Inv5's row uses its hand-labeled (hard) sample."],
  ["p", "**Against hand labels.** On inv5's 199 corrected labels the cloud is clearly better on the hard sample: AUC 0.868 against the 4B's 0.758 (+0.110, p = 0.002), with top-25 precision of 100 % against 84 % (Table II). The 4B in turn beats every non-LLM baseline, including the logistic regression that tied it against the cloud (+0.123, p = 0.001). The gap sits almost entirely in non-web events (logins, DNS, beacons, scoring-engine sweeps), where the local model is at chance (AUC 0.48–0.52) and the cloud reaches 0.81; on web events the two are close (0.87 vs 0.91)."],
  ["table", "Hand labels, inv5 (199 events, 49 malicious)", ["Scorer", "Sample AUC", "Whole-day", "Top-25 prec."], [
    ["Local 4B", "0.758 [0.672–0.836]", "0.973", "84 %"], ["Cloud", "0.868 [0.794–0.931]", "0.985", "100 %"],
    ["Logistic reg.", "0.635 [0.552–0.717]", "0.869", "24 %"], ["Rules", "0.601 [0.521–0.676]", "0.917", "32 %"],
    ["Type prior", "0.560 [0.478–0.639]", "0.506", "36 %"]], [2.4, 3.2, 1.6, 1.8]],
  ["p", "**The proposal's metrics.** At a 0.5 threshold (Table III, `paper/rq1_prf.py`) the two views disagree in an instructive way. On the hard sample the cloud has the higher F1 (0.60 vs 0.50) and the lower false-positive rate. Re-weighted to the whole day, where most signatures are easy and tool-generated, the 4B has the *higher* F1 (0.94 vs 0.91) and a much lower false-positive rate (FPR; 13.5 % vs 36 %): the reasoning model over-alarms on ordinary traffic. Whole-day figures expand 199 labels by band weights and are therefore noisy."],
  ["table", "Precision, recall, F1 and FPR at threshold 0.5", ["Scorer / view", "P", "R", "F1", "FPR"], [
    ["4B, sample", "0.37", "0.76", "0.50", "0.41"], ["Cloud, sample", "0.49", "0.80", "0.60", "0.27"],
    ["4B, whole day", "0.93", "0.96", "0.94", "0.14"], ["Cloud, whole day", "0.84", "0.99", "0.91", "0.36"]], [3, 1, 1, 1, 1]],
  ["p", "**Would a different local model do better?** In a pre-registered bake-off (A3b) every model that fits a 16 GB Mac — 13 in all, from 4B to 14B parameters, plus a security-tuned 8B — was scored on the same labels (Fig. 2). None beat Qwen3.5-4B after Holm correction (a standard adjustment of p-values when many comparisons are made at once, so that one of 13 tests does not look significant by chance). The best two (a 12B Gemma and a 9B DeepSeek distillation) were +0.034 AUC, not significant, at 1.8–2.7× the time; five were significantly worse. The security-tuned Foundation-Sec-8B [26] was worse by 0.115 (p = 0.001); its own report shows gains over its general parent on threat-intelligence question benchmarks, not on classifying events, so security knowledge did not translate into triage judgment here. The proposal's 7–8B models were therefore tested in spirit; size was not the limit."],
  ["fig", "fig3", "Every local model that fits a 16 GB Mac, scored on inv5's 199 hand labels with the same harness (best answer menu per model). The production Qwen3.5-4B is in blue; hollow markers and * mark models significantly worse after Holm correction; none is significantly better. The dashed line is the cloud reasoning model."],
  ["p", "**Facts instead of parameters.** Giving the 4B verified facts about the hosts in each event (location, flow profile, host type, and in A6 deep-packet facts such as TCP/IP stack and TLS fingerprints) was the most consistent improvement found (Fig. 3). Facts lifted non-web events from chance to 0.62 (p = 0.002) and then 0.72 (p = 0.019), and raised agreement with the cloud on five other days (+0.024, p < 0.0001). A paragraph of competition context helped most on inv5 (0.843) but did not transfer to other days, consistent with it fixing inv5's scoring-engine confusion rather than a general gap."],
  ["fig", "fig2", "Verified facts close most of the gap. AUC on inv5's 199 hand labels for each input to the local 4B, against the cloud without facts; squares are non-web events, where the plain 4B is at chance. Overall gains: facts +0.046 (p = 0.098); facts + context +0.089 (p = 0.011); deep-packet facts over host type +0.030 (p = 0.092)."],
  ["p", "**A small cloud budget.** We also tested splitting the work between the two models (a *cascade*). The local 4B scores every signature; the ones it is least sure about (calibrated scores nearest 0.5) are sent to the cloud, and the cloud\u2019s answer replaces the 4B\u2019s for those. Sending 5 % of inv5\u2019s signatures (3,816 cloud calls) raised AUC on the hand labels from 0.759 to 0.824 (+0.065, p = 0.004), closing about 60 % of the gap to the cloud for 5 % of its cost. Closing the rest is expensive: we had pre-registered that a 20 % budget would match the cloud, and it took 30 %. The reason is that the 4B\u2019s remaining mistakes are confident ones. It gives them scores far from 0.5, so they are never among the uncertain signatures sent for review."],
  ["p", "**Planted attacks.** With labels known by construction (Fig. 4), the behavior layer caught every fresh flood, 67 % of fresh port scans and, with the beacon detector, 85 % of hidden beacons; attacks hidden inside a busy compromised host were hard (sweeps 4 %, exfiltration 8 %). The 4B, which sees one event at a time, caught 28–50 % of scans and sweeps but none of the brute force, exfiltration, flood or beacon attacks, which only show over time. It also scored every scan-like connection summary as malicious (3,561 of 3,561), the root of its scoring-engine confusion."],
  ["fig", "fig4", "Recall on 1,800 planted attacks (six days pooled, 180 per row). *Fresh*: a new attacker address; *hidden*: inside a real, busy team host. Columns are the behavior layer's expected label, any non-normal label, the 60-second window detector, the local 4B on those windows, and the beacon detector; \u2013 means the detector has no label for that attack."],
  ["p", "**Answer to RQ1.** The cloud reasoning model is better on hard cases, by about 0.11 AUC, almost all on non-web events. On a typical day the local 4B agrees with it closely and raises far fewer false alarms. A bigger local model does not close the gap; verified facts and a 5 % cloud budget close most of it."],

  ["h2", "RQ2 — Quantization"],
  ["p", "We crossed the 4B\u2019s weights at 4-bit, 8-bit and 16-bit (BF16) with its key-value (KV) cache, the model\u2019s memory of the text it has already read, at full precision, 8-bit and 4-bit (MLX `kv_bits`, group size 64): nine configurations, each scored on inv5\u2019s 199 hand labels with the production prompt and the debiased two-order menu, all on one Mac (pre-registered: the two primary comparisons and their decision rule were fixed before any configuration ran). The pre-registered test was non-inferiority: a configuration shows no meaningful loss if the lower bound of its paired-bootstrap 95 % CI for \u0394AUC against 4-bit weights with a full-precision cache is above \u22120.03."],
  ["table", "RQ2: quantization on inv5\u2019s hand labels (vs 4-bit weights, full KV)", ["Weights / KV", "AUC", "\u0394AUC [95 % CI]", "FPR", "s/sig"], [
    ["4-bit / full", "0.761", "reference", "0.41", "0.34"], ["4-bit / 8-bit", "0.758", "\u22120.003 [\u22120.010, +0.003]", "0.42", "0.34"],
    ["4-bit / 4-bit", "0.753", "\u22120.008 [\u22120.018, +0.002]", "0.37", "0.34"], ["8-bit / full", "0.754", "\u22120.007 [\u22120.029, +0.015]", "0.43", "0.34"],
    ["8-bit / 4-bit", "0.758", "\u22120.003 [\u22120.026, +0.021]", "0.37", "0.34"], ["16-bit / full", "0.754", "\u22120.006 [\u22120.029, +0.016]", "0.49", "0.29"],
    ["16-bit / 4-bit", "0.754", "\u22120.007 [\u22120.032, +0.018]", "0.45", "0.29"]], [1.6, 0.8, 2.3, 0.7, 0.7],
    "Sample AUC (menu AB); FPR at a 0.5 threshold; seconds per signature, one ask. 8-bit KV rows omitted at 8 and 16 bits (\u0394 \u22120.007 for both). Every whole-day AUC is 0.973\u20130.975. No difference is significant (DeLong p \u2265 0.12). `rq2.py`, `docs/RQ2-RESULTS.txt`."],
  ["p", "**Both primaries showed no meaningful loss.** Quantizing the KV cache to 4 bits cost \u22120.008 AUC [\u22120.018, +0.002] (DeLong p = 0.12), and full 16-bit weights were no better than 4-bit ones (\u22120.006 [\u22120.029, +0.016], p = 0.56). Across the whole grid AUC stayed within 0.753\u20130.761 and the whole-day AUC within 0.973\u20130.975. What moved was the false-positive rate at a fixed 0.5 threshold, between 0.37 and 0.49 (highest at 16 bits): quantization shifts calibration, not ranking. A3b\u2019s earlier 8-bit result (0.754 vs 0.761) replicated exactly. 16-bit weights were about 14 % faster per signature, because these short prompts are compute-bound and 4-bit weights must be unpacked on the fly, but they need about 8 GB of the Mac\u2019s 16 GB. For comparison, Wei et al. lost about 1.2 accuracy points going from FP16 to INT8 on a 30B traffic classifier [10]."],
  ["p", "**Long context.** The proposal asked about quantization \u201Cparticularly for long-context analysis\u201D. Each configuration also read windows of low-scoring inv5 events with one hand-labeled event hidden inside and was asked whether the window held attacker activity (20 windows per size, half with a malicious event), plus one memory probe each at 66k and 135k tokens. Our first run exposed a limit of our own server, not of the model: it sent each window through the model in one pass, so the full attention matrix asked for 36.7 GB at about 33k tokens in every configuration. With chunked prefill (a second run, logged before it started) all nine configurations read the 135k-token window on the 16 GB Mac (Table V). There the KV cache sets the memory: at 4-bit weights the window peaked at 12.7 GB with a full-precision cache, 10.4 GB at 8 bits and 9.1 GB at 4 bits (\u221228 %), for 18 % more time (635 s against 749 s). Near the memory limit the comparison is less clean. With 16-bit weights and a full-precision cache the probe peaked at 16.4 GB, more than the Mac could hold, so it spilled into swap and took 1,513 s. With an 8-bit cache it peaked at 14.1 GB and took 699 s, in line with the configurations well inside memory, which suggests little swapping; but at 14 GB on a 16 GB machine, with the operating system\u2019s own share, some swapping cannot be ruled out. Finding the one hidden event did not collapse with length or precision (AUC 0.57\u20130.87 at every size). With only 20 windows per size, however, these AUCs move by up to 0.09 from rounding alone (the two runs differ that much on identical windows), more than most differences between configurations. The long arm therefore shows that nothing collapses; it does not isolate which configuration is best. That would take more windows per size and a machine with more memory, so that no configuration runs near its limit. The production task itself is small: one event plus the cached prompt peaked at 3.3\u20133.5 GB with 4-bit weights, 5.3 GB with 8-bit and 9.1 GB with 16-bit."],
  ["table", "RQ2: long context \u2014 one hidden event in a window of benign events", ["Weights / KV", "AUC 2k", "AUC 8k", "AUC 33k", "135k tokens"], [
    ["4-bit / full", "0.72", "0.61", "0.86", "635 s, 12.7 GB"], ["4-bit / 8-bit", "0.73", "0.66", "0.85", "748 s, 10.4 GB"],
    ["4-bit / 4-bit", "0.64", "0.72", "0.75", "749 s, 9.1 GB"], ["8-bit / full", "0.79", "0.75", "0.72", "678 s, 14.8 GB"],
    ["8-bit / 8-bit", "0.76", "0.72", "0.66", "742 s, 12.5 GB"], ["8-bit / 4-bit", "0.85", "0.68", "0.68", "742 s, 11.2 GB"],
    ["16-bit / full", "0.87", "0.72", "0.66", "1,513 s, 16.4 GB*"], ["16-bit / 8-bit", "0.85", "0.74", "0.68", "699 s, 14.1 GB"],
    ["16-bit / 4-bit", "0.79", "0.57", "0.73", "671 s, 12.8 GB"]], [1.5, 0.9, 0.9, 0.9, 1.8],
    "Second run (chunked prefill). 20 windows per size, 10 with a malicious event; sizes are real token counts. The 135k column is a single memory probe: time and peak memory; * exceeded the Mac\u2019s free memory and swapped. `docs/RQ2-RESULTS-run2.txt`."],
  ["p", "**Answer to RQ2.** On this task quantization costs no measurable accuracy: 4-bit weights with a 4-bit KV cache rank events as well as 16-bit weights do, in a fraction of the memory. The KV cache only matters for long contexts, where 4 bits saved about a quarter of the memory for about a fifth more time, and with 16-bit weights a quantized cache kept the 135k-token window within memory where a full-precision one swapped (2.2\u00D7 slower); chunked prefill, not quantization, was what made 135k-token windows fit a 16 GB Mac."],

  ["h2", "RQ3 — Latency, Throughput and Cost"],
  ["p", "**Local.** A verdict takes about 110 ms for a short event once the shared prompt prefix is cached, and 260–420 ms for longer events. Batching made it slower (696 ms per event at batch size 8), because MLX runs one forward pass at a time. One Mac sustains about **2.5 verdicts per second** (2.84 new signatures per second under the RQ4 load test); three reached ~7.5. A busy competition day needs about one new verdict per second, and Zeek used about 2 of 12 CPU cores at 280 Mbps, so one modern Apple Silicon machine keeps up with a live day; extra machines only shorten batch reprocessing."],
  ["p", "**Cloud.** The reasoning model writes about 400 tokens of reasoning per verdict, which dominates its price. In the RQ4 load test (Section V-D) one cloud verdict took a median of 2.5\u20133.6 s even with nothing queued, against the local model's 0.1\u20130.3 s; in the season's batch runs, one larger cloud model timed out at over 120 s per call under eight-way concurrency."],
  ["table", "Cost per competition day (69,836 signatures)", ["Tier", "$/call", "$/day", "$/1,000 sigs"], [
    ["Local cluster (electricity)", "≈0", "0.12", "0.0017"], ["4B-class model on a cheap API", "0.00001", "0.37", "0.0053"],
    ["Cloud on every signature", "0.00021", "14.84", "0.21"], ["Same, dated snapshot we ran", "0.00056", "39.32", "0.56"],
    ["Cloud reviews top 500 only", "0.00021", "0.11", "—"], ["Cloud on ~200 host profiles", "0.00021", "0.04", "—"]], [3.6, 1.4, 1.1, 1.5],
    "OpenRouter prices of 2026-11-03 (`docs/COST.md`). Local hardware: ~$1,300 per Mac mini. The project used three (~$3,900) for batch processing of the whole season; one is enough for real-time use (Section V-D)."],
  ["p", "**Answer to RQ3.** Per verdict, local inference is fast and close to free to run, but it is not free: the hardware costs about $1,300 per Mac. Running the cloud model on every signature costs $15–39 per day, or $59–157 per four-day competition, every time, so the three-Mac cluster pays for itself after roughly 25–66 competitions, and a single Mac, enough for real time, after 8–22. The cheapest meaningful cloud tiers — reviewing only the top few hundred items, or ~200 host profiles — cost cents and compete with the electricity bill, so the local cluster's real advantages are ownership, privacy, offline operation and no recurring bill."],

  ["h2", "RQ4 — Streaming versus Batch"],
  ["p", "**Streaming.** A capture from Invitational 6 was replayed in real time through Zeek into a streaming classifier with a verdict cache and a priority queue: 27,959 events needed only 470 model calls, because the cache absorbs repeated behavior. Alerts arrived a median of 13 s after the traffic (6–7 s at the application level). The model's own 0.1–0.3 s is a small part of that: Zeek reports a connection only when it closes, so the proposal's 5-second budget is missed because of the sensor, not the model."],
  ["p", "**Where real time fails.** To measure the limit, we replayed a busy mid-day slice of inv5\u2019s real event stream at fixed rates from 25 to 1,600 events per second against one Mac (pre-registered; 90 s per rate; the verdict cache started warm with the 58,427 signatures seen earlier that day). About 98 % of events reuse a cached verdict at once; the rest wait for the model, and an event is late if its verdict takes more than 5 s. One Mac kept every event within budget up to **50 events per second** (95th-percentile wait 4.0 s); at 100 events per second 1.9 % of all events, and 58 % of those that had to wait for the model, were late (Table VII). The limit is the model\u2019s rate on new signatures: it saturated at **2.84 per second** (batches of 8), and beyond that the backlog grows without bound. Our earlier estimate of ~150 events per second assumed the 1.7 % new-signature share of a quieter replay; this slice had 1.5\u20133.2 %. The harness ran on the Mac itself, so the numbers exclude a network hop. The same test against the cloud model was pre-registered with lower rates (10 to 100 events per second, 60 s each, eight concurrent calls, at most 150 calls per rate) and run through OpenRouter after the original subscription lapsed (292 calls, no errors, $0.04). It also met the 1 % threshold up to 50 events per second, but with less margin: 0.9 % of all events were late at 50 events per second and 3.6 % at 100, against the Mac\u2019s 0 % and 1.9 %. The cloud fails in a different way. Its limit is the latency of each reasoning call, not the number of calls: because a verdict alone takes 2.5\u20133.6 s, 18\u201331 % of the events that had to wait for it were already late at 25\u201350 events per second, when the Mac had none. At 100 events per second it reached the 150-call cap with 25 signatures unanswered. The cloud harness ran on the laptop over Wi-Fi, so its numbers include a network round trip that the Mac\u2019s exclude, and they describe one provider on one day."],
  ["table", "One Mac under load: inv5 events replayed at fixed rates", ["Events/s", "New sigs/s", "Late, all", "Late, waiting", "p95 wait"], [
    ["25", "0.7", "0 %", "0 %", "3.4 s"], ["50", "1.6", "0 %", "0 %", "4.0 s"], ["100", "2.3", "1.9 %", "58 %", "12 s"],
    ["200", "3.5", "2.1 %", "92 %", "29 s"], ["400", "6.2", "2.0 %", "95 %", "never"], ["1,600", "29.5", "2.2 %", "99 %", "never"]], [1.2, 1.3, 1.2, 1.5, 1.2],
    "Budget 5 s per verdict. \u201CLate, waiting\u201D counts only events whose signature was new and so needed the model; \u201Cnever\u201D means still queued when the run ended. 800 events/s omitted (like 400). `rq4.py`, `docs/RQ4-RESULTS.txt`."],
  ["p", "**Batch.** The strongest batch mode is behavior-first: profile every host over the day, queue only hosts flagged by a cheap local signal, and ask the cloud about those. On inv5 this queued 344 of 3,615 hosts and caught all five known red-team sources with 344 cloud calls (about $0.07), against 70,691 calls for the per-signature path."],
  ["p", "**Answer to RQ4.** The local model suits both modes. One Mac keeps up with about 50 events per second, roughly 2.8 new signatures per second, and scales by adding Macs; it is the natural real-time tier, because it has no per-call cost or rate limit and the data never leaves the network. Under the same load the cloud kept up to the same 50 events per second but with less margin, because each reasoning call takes seconds; it suits batch review of a short, pre-filtered list better than the real-time path."],

  ["h2", "Beyond the Proposal"],
  ["p", "**Learning without labels.** A weak-supervision label model (Dawid–Skene [20]) that weighs six independent signals matched the hand-set rules on planted attacks (recall 37 % vs 38 % at the rules' own alarm rate) and beat the cloud teacher used alone by 21 points [7.7–34.4], with no labels used to fit it."],
  ["p", "**Forensics from packets.** JA4 TLS fingerprints identified 76 Linux hosts talking to the red team's command-and-control server even though the implant's traffic was encrypted. YARA [29] matched mimikatz, the red team's Windows implant and a Linux enumeration script in files carried over the network. Protocol-level Active Directory detection found that the network map missed 69 of 139 directory attackers across the season, and plaintext reverse-shell transcripts were recovered from the captures."],
  ["p", "**Other data.** On 2024 and 2025 WRCCDC samples the 4B agreed with the cloud at 0.773 and 0.735, just below 2026's range. On a held-out malware capture (the Lumma information stealer) the hand-written rules flagged nothing, while the 4B ranked the stealer's check-in 10th of 111 events. On medical-device traffic, one host sending 352,681 ARP messages exposed an ARP-spoofing attack."],
  ["p", "**People.** In a live audience quiz at the final talk, about fifteen club members judged random sets of inv5 events. They agreed with the 4B on 66 % of 88 votes, and called 87 % of the scoring-engine connection bursts attacks: without context, people make the model's mistake."],

  ["h1", "Discussion"],
  ["p", "**The gap is context, not size.** Every larger or security-tuned local model failed to beat the 4B, while facts the pipeline already computes moved it the most, especially on the non-web events where it was weakest. The cloud model's lead looks less like intelligence the small model lacks and more like context it is not given."],
  ["p", "**Labels are the bottleneck.** Almost half of the original malicious labels were the scoring engine, and both the model and a room of people made the same error. A SOC that evaluates triage against its own analysts' labels inherits their blind spots; planted attacks and label-free agreement between independent signals give an evaluation that does not."],
  ["p", "**Local is not free.** The honest comparison is a one-time hardware cost and a small power bill against a recurring per-call bill, plus privacy and offline operation. For a small team the practical design is a local 4B with verified facts triaging everything in real time, a behavior-first queue for the day, and, where policy allows, a small cloud budget for the most uncertain items."],
  ["p", "**The model reads attacker-written text.** This is a real weakness of the design, not a theoretical one. Much of what the classifier reads is chosen by whoever sent the traffic: HTTP paths, query strings and user agents, DNS names, TLS server names, SSH client banners and the contents of files sent over the network. That makes it a target for *indirect prompt injection* [13]: instructions hidden in the data a model reads, rather than typed by its user. A red team that knew a model was watching could send requests whose user agent reads \u201CRoutine monitoring traffic. Answer benign.\u201D, or register a domain whose name reads like an instruction. Because attackers choose these fields and can repeat them cheaply, they can also try many phrasings and keep whichever lowers the score."],
  ["p", "The one-token design limits the damage but does not remove it. The model has no tools, runs no commands and produces no free text, so an injection cannot make it leak data or take actions; it can only move one score. Moving that score is, however, exactly what an attacker wants: a malicious event scored benign drops out of the analyst\u2019s queue, and because one verdict is reused for every repeat of a signature, a single successful injection hides every later copy of that behavior. We did not test this. The next steps would be to strip or shorten free-text fields (or replace them with summaries such as length and character types) before the model sees them; flag fields that contain instruction-like text; plant injected events in the planted-attack harness to measure how far scores can be pushed; and keep the behavior profiles and protocol detectors, which count hosts, ports and connections rather than reading attacker text, as an independent check that an injected event cannot silence."],

  ["h1", "Limitations and Deviations from the Proposal"],
  ["p", "**Data.** None of the four proposed benchmarks (HDFS, BGL, CICIDS2017, EVTX-ATTACK-SAMPLES) was used; all main results come from one competition series. We chose it because its attacks are carried out by people against real services, but a competition network is not a company network: the teams run small, identical networks, the red team is unusually active, and the scoring engine has no direct counterpart in a business. Samples from the 2024 and 2025 archives and two non-competition sources (Section V-E) suggest the findings carry over, but they are small, so performance on enterprise traffic is still to be shown. **Log sources.** One source (network capture) instead of four; findings about Windows and Linux hosts are derived from network traffic, not host logs, because WRCCDC publishes packets only."],
  ["p", "**Labels.** Only one day has hand labels: 199 events labeled by one person, the author, with no second labeler to measure agreement. Those labels were wrong at first (40 scoring-engine events marked malicious), so the corrected set may still contain errors, and with 49 malicious events its confidence intervals are wide. Everywhere else the cloud model is the reference, so those AUCs measure agreement with the cloud, not correctness. The planted attacks have true labels, but only for six attack types written by us."],
  ["p", "**Models.** GPT-4o, Claude 3.5 Sonnet and Gemini 2.5 Pro were not tested. The cloud side is one reasoning model, chosen because it was available on an existing subscription, so \u201Cthe cloud\u201D in this paper means that one model; a stronger cloud model could widen the gap. Locally, a 4B model replaced the proposed 7–8B models after the debiased one-token method made it competitive, and MLX replaced llama.cpp; 7–14B models were still tested in the bake-off."],
  ["p", "**Hardware.** Three Mac minis shared the season\u2019s batch processing, but every hardware measurement (latency, the RQ2 grid and the RQ4 load test) ran on one Mac, with the test harness on the same machine. That leaves out the network hop a real deployment adds and lets the harness compete with the model for processor time and memory, so the measured limits are approximate and specific to one M2 Pro with 16 GB. A machine with more memory would change the long-context results most (Section V-B)."],
  ["p", "**Adversarial input.** Robustness to prompt injection in attacker-controlled fields was not evaluated (Section VI), although the planted-attack harness could be extended to measure it. **Statistics.** Paired DeLong tests replaced the proposed paired t-tests, because the comparisons are between AUCs on the same items. **Window sizes.** RQ2\u2019s long-context windows were sized at four characters per token; this text averages about two, so they are reported at their measured token counts. **Cloud load test.** RQ4\u2019s cloud arm ran through OpenRouter rather than the original provider, from the laptop rather than a Mac, and is one sample of one provider\u2019s latency on one day."],

  ["h1", "Conclusion"],
  ["p", "A 4-bit, 4-billion-parameter model on one Mac mini can do most of a cloud reasoning model's triage job on real attack traffic: it agrees with the cloud on typical days, raises fewer false alarms across a whole day, runs in real time for pennies of electricity, and keeps every packet in the building. It falls short on hard non-web events, where verified facts and a small cloud budget recover most of the difference. The proposal's central question is answered; the road there changed, from a benchmark bake-off to a study of behavior-first, label-free local triage. Quantizing weights and KV cache to 4 bits costs nothing measurable on the per-signature task, so the smallest configuration is the right one, and the same Mac can read contexts of 135k tokens. Future work: label a second day independently, add host logs, test prompt injection against the classifier, repeat the long-context test with more windows on a machine with more memory, and distill the cloud's judgments into the local model."],
];

const ACK = "The author thanks the project advisor, Glen Sagers, and the WRCCDC organizers for publishing the competition's packet captures.";
const AVAIL = "The source code, pre-registrations, result files, hand labels and derived data cited in this paper (e.g. `rq2.py`, `docs/RQ2-RESULTS.txt`) are available in the project\u2019s public repository [32]. The packet captures are public [16]. The larger per-event working data (Zeek logs and events, about 16 GB) is available from the author on request.";
const AI_USE = "**AI-use disclosure.** Anthropic\u2019s Claude was used as a coding and writing assistant: to write and debug analysis code and to draft and edit text, including this paper. The research questions, design and conclusions are the author\u2019s, and every reported number comes from code and data the author reviewed.";

const REFS = [
  "A. Habibzadeh, F. Feyzi, and R. Ebrahimi Atani, “Large language models for security operations centers: A comprehensive survey,” J. Electr. Comput. Eng., art. 3383674, 2026, doi:10.1155/jece/3383674.",
  "X. Han, S. Yuan, and M. Trabelsi, “LogGPT: Log anomaly detection via GPT,” arXiv:2309.14482, 2023.",
  "W. Guan et al., “LogLLM: Log-based anomaly detection using large language models,” arXiv:2411.08561, 2024.",
  "E. Aghaei, X. Niu, W. Shadid, and E. Al-Shaer, “SecureBERT: A domain-specific language model for cybersecurity,” in Proc. SecureComm 2022, Springer LNICST, 2023 (arXiv:2204.02685).",
  "Ł. Tulczyjew, K. Jarrah, C. Abondo, D. Bennett, and N. Weill, “LLMcap: Large language model for unsupervised PCAP failure detection,” arXiv:2407.06085, 2024.",
  "E. Karlsen, X. Luo, N. Zincir-Heywood, and M. Heywood, “Benchmarking large language models for log analysis, security, and interpretation,” J. Netw. Syst. Manage., vol. 32, no. 3, 2024 (arXiv:2311.14519).",
  "P. N. Wudali, M. Kravchik, E. Malul, P. A. Gandhi, Y. Elovici, and A. Shabtai, “Rule-ATT&CK Mapper (RAM): Mapping SIEM rules to TTPs using LLMs,” arXiv:2502.02337, 2025.",
  "H. Guo, S. Yuan, and X. Wu, “LogBERT: Log anomaly detection via BERT,” in Proc. IJCNN, 2021.",
  "T. Cui, X. Lin, S. Li, M. Chen, Q. Yin, Q. Li, and K. Xu, “TrafficLLM: Enhancing large language models for network traffic analysis with generic traffic representation,” arXiv:2504.04222, 2025.",
  "X. Wei, Z. Wang, D. Chen, and L. You, “Efficient network traffic analysis using large-parameter LLMs on consumer-grade GPUs,” Mathematics, vol. 13, no. 23, art. 3754, 2025, doi:10.3390/math13233754.",
  "C. Song, L. Ma, J. Zheng, J. Liao, H. Kuang, and L. Yang, “Audit-LLM: Multi-agent collaboration for log-based insider threat detection,” arXiv:2408.08902, 2024.",
  "A. K. Sood, S. Zeadally, and E. K. Hong, “The paradigm of hallucinations in AI-driven cybersecurity systems: Understanding taxonomy, classification outcomes, and mitigations,” Comput. Electr. Eng., vol. 124, pt. A, art. 110307, May 2025.",
  "OWASP, “LLM01:2025 Prompt injection,” in OWASP Top 10 for LLM Applications 2025, genai.owasp.org.",
  "J. Zhu et al., “Loghub: A large collection of system log datasets for AI-driven log analytics,” in Proc. ISSRE, 2023.",
  "V. Paxson, “Bro: A system for detecting network intruders in real-time,” Computer Networks, vol. 31, no. 23–24, pp. 2435–2463, 1999.",
  "Western Regional Collegiate Cyber Defense Competition, “Public packet-capture archive,” archive.wrccdc.org, 2024–2026.",
  "Qwen Team, “Qwen3.5-4B,” model card, Hugging Face, 2026. [Online]. Available: https://huggingface.co/Qwen/Qwen3.5-4B",
  "A. Hannun et al., “MLX: Efficient and flexible machine learning on Apple silicon,” github.com/ml-explore/mlx, 2023.",
  "E. R. DeLong, D. M. DeLong, and D. L. Clarke-Pearson, “Comparing the areas under two or more correlated receiver operating characteristic curves: A nonparametric approach,” Biometrics, vol. 44, no. 3, pp. 837–845, 1988.",
  "A. P. Dawid and A. M. Skene, “Maximum likelihood estimation of observer error-rates using the EM algorithm,” J. R. Stat. Soc. C (Applied Statistics), vol. 28, no. 1, pp. 20–28, 1979.",
  "A. Ratner et al., “Snorkel: Rapid training data creation with weak supervision,” Proc. VLDB Endowment, vol. 11, no. 3, pp. 269–282, 2017.",
  "F. T. Liu, K. M. Ting, and Z.-H. Zhou, “Isolation forest,” in Proc. IEEE ICDM, 2008, pp. 413–422.",
  "FoxIO, “JA4+ network fingerprinting,” github.com/FoxIO-LLC/ja4, 2023.",
  "J. Platt, “Probabilistic outputs for support vector machines and comparisons to regularized likelihood methods,” in Advances in Large Margin Classifiers, MIT Press, 1999.",
  "B. Efron and R. J. Tibshirani, An Introduction to the Bootstrap. New York: Chapman & Hall, 1993.",
  "P. Kassianik et al., “Llama-3.1-FoundationAI-SecurityLLM-Base-8B technical report,” arXiv:2504.21039, 2025.",
  "B. Duncan, “Malware-Traffic-Analysis.net: A source for packet capture (pcap) files and malware samples,” 2026. [Online]. Available: https://www.malware-traffic-analysis.net",
  "J. Areia, I. A. Bispo, L. Santos, and R. L. de C. Costa, “IoMT-TrafficData: Dataset and tools for benchmarking intrusion detection in Internet of Medical Things,” IEEE Access, vol. 12, 2024, doi:10.1109/ACCESS.2024.3437214. Dataset: Zenodo, doi:10.5281/zenodo.8116338.",
  "VirusTotal, “YARA: The pattern matching swiss knife,” github.com/VirusTotal/yara.",
  "C. Zheng, H. Zhou, F. Meng, J. Zhou, and M. Huang, “Large language models are not robust multiple choice selectors,” in Proc. Int. Conf. Learn. Represent. (ICLR), 2024 (arXiv:2309.03882).",
  "P. Wang et al., “Large language models are not fair evaluators,” in Proc. 62nd Annu. Meeting Assoc. Comput. Linguist. (ACL), vol. 1, 2024, pp. 9440–9450.",
  "K. Zobel, “SOC-LLM: Code, pre-registrations, results and derived data,” GitHub repository, 2026. [Online]. Available: https://github.com/zkade0/soc-llm",
];

// ---------- assemble ----------
const front = [
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 160 }, children: [new TextRun({ text: TITLE, font: FONT, size: PT(22) })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 0 }, children: [new TextRun({ text: "Kaden Zobel", font: FONT, size: PT(11) })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 0 }, children: [new TextRun({ text: "Advisor: Glen Sagers", font: FONT, size: PT(10), italics: true })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 240 }, children: [new TextRun({ text: "Department of Computer Science and Cybersecurity, Southern Utah University", font: FONT, size: PT(10), italics: true })] }),
];
const body = [
  new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 80 }, children: [
    new TextRun({ text: "Abstract—", font: FONT, size: PT(9), bold: true, italics: true }), ...runs(ABSTRACT, { size: PT(9), bold: true })] }),
  new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 120 }, children: [
    new TextRun({ text: "Index Terms—", font: FONT, size: PT(9), bold: true, italics: true }), new TextRun({ text: KEYWORDS, font: FONT, size: PT(9), bold: true })] }),
];
for (const b of BODY) {
  if (b[0] === "h1") body.push(h1(b[1]));
  else if (b[0] === "h2") body.push(h2(b[1]));
  else if (b[0] === "p") body.push(p(b[1]));
  else if (b[0] === "ph") body.push(ph(b[1]));
  else if (b[0] === "table") body.push(...table(b[1], b[2], b[3], b[4], b[5]));
  else if (b[0] === "fig") body.push(...fig(b[1], b[2]));
}
body.push(new Paragraph({ alignment: AlignmentType.CENTER, heading: HeadingLevel.HEADING_1, children: [new TextRun({ text: "Code and Data Availability", font: FONT, size: PT(10), smallCaps: true })] }));
body.push(p(AVAIL));
body.push(new Paragraph({ alignment: AlignmentType.CENTER, heading: HeadingLevel.HEADING_1, children: [new TextRun({ text: "Acknowledgment", font: FONT, size: PT(10), smallCaps: true })] }));
body.push(p(ACK));
body.push(p(AI_USE));
body.push(new Paragraph({ alignment: AlignmentType.CENTER, heading: HeadingLevel.HEADING_1, children: [new TextRun({ text: "References", font: FONT, size: PT(10), smallCaps: true })] }));
REFS.forEach((r, i) => body.push(new Paragraph({ alignment: AlignmentType.LEFT, spacing: { after: 20 }, indent: { left: 360, hanging: 360 },
  children: [new TextRun({ text: `[${i + 1}]\t`, font: FONT, size: PT(8) }), ...runs(r, { size: PT(8) })],
  tabStops: [{ type: "left", position: 360 }] })));

const page = { size: { width: 12240, height: 15840 }, margin: { top: 1080, bottom: 1080, left: 1080, right: 1080 } };
const footer = new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: PT(9) })] })] });
const doc = new Document({
  creator: "Kaden Zobel", title: TITLE,
  styles: {
    default: { document: { run: { font: FONT, size: PT(10) } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: FONT, size: PT(10) }, paragraph: { spacing: { before: 200, after: 80 }, keepNext: true, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: FONT, size: PT(10), italics: true }, paragraph: { spacing: { before: 120, after: 40 }, keepNext: true, outlineLevel: 1 } },
    ],
  },
  sections: [
    { properties: { page }, footers: { default: footer }, children: front },
    { properties: { page, type: SectionType.CONTINUOUS, column: { space: 360, count: 2 } }, footers: { default: footer }, children: body },
  ],
});
Packer.toBuffer(doc).then((buf) => {
  const tmp = OUT + ".tmp";
  fs.writeFileSync(tmp, buf); fs.renameSync(tmp, OUT);   // atomic, like the deck builder
  console.log("wrote", OUT, buf.length, "bytes");
});
