#!/usr/bin/env python3
"""Visualise the conn.log of any pcap set: reads flow_profile.py's flow_profiles.jsonl and writes a self-contained,
offline HTML dashboard (no libraries) -- behaviour mix, a fan-out-vs-failure scatter (scanners separate out), an
egress-vs-ratio scatter (exfil candidates), and a sortable top-entities table. Open the HTML in any browser.

  ./flow_profile.py <conn.log dir> --out profiles.jsonl
  ./viz_flows.py profiles.jsonl --out flows.html --title "Inv5 conn.log"
"""
import json, os, sys, argparse

PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>__TITLE__</title>
<style>
:root{--navy:#1E2761;--teal:#028090;--ink:#15202b;--mut:#5b6b7a;--bg:#eef2f6;}
body{margin:0;background:var(--bg);font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;color:var(--ink);}
.page{max-width:1000px;margin:30px auto;padding:0 18px;}
h1{color:var(--navy);font-size:22px;margin:0 0 2px;}.sub{color:var(--mut);font-size:13px;margin:0 0 18px;}
.card{background:#fff;border-radius:14px;box-shadow:0 8px 26px rgba(30,39,97,.09);padding:20px 24px;margin-bottom:20px;}
h2{color:var(--navy);font-size:16px;margin:0 0 10px;}
.leg span{display:inline-block;font-size:12px;margin-right:14px;color:#333;}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px;vertical-align:middle;}
canvas{width:100%;height:auto;display:block;}
table{border-collapse:collapse;width:100%;font-size:12px;}
th,td{padding:5px 8px;text-align:right;border-bottom:1px solid #eef3f7;}th{color:var(--mut);cursor:pointer;text-align:right;}
td:first-child,th:first-child{text-align:left;font-family:ui-monospace,Menlo,monospace;}
.b{font-size:11px;padding:1px 6px;border-radius:6px;color:#fff;}
.axis{fill:var(--mut);font-size:11px;}
</style></head><body><div class="page">
<h1>__TITLE__</h1><p class="sub">__N__ sources profiled from conn.log flows · behavioural units, not one-off events.</p>
<div class="card"><h2>Behaviour mix</h2><div id="mix" class="leg"></div><canvas id="bar" width="900" height="120"></canvas></div>
<div class="card"><h2>Fan-out vs failure (scanners separate to the upper-right)</h2>
<div class="leg" id="leg1"></div><canvas id="sc1" width="900" height="420"></canvas>
<p class="sub">x = distinct destination hosts (log) · y = fraction of failed connections · size = flow volume</p></div>
<div class="card"><h2>Egress vs out/in ratio (exfil candidates to the upper-right)</h2>
<canvas id="sc2" width="900" height="420"></canvas>
<p class="sub">x = egress MB (log) · y = out/in byte ratio (log) · size = flow volume</p></div>
<div class="card"><h2>Top entities by flow volume</h2><table id="tbl"><thead><tr>
<th>src</th><th>flows</th><th>dsts</th><th>teams</th><th>ports</th><th>est</th><th>fail</th><th>beac</th><th>egressMB</th><th>o/i</th><th>behaviour</th>
</tr></thead><tbody></tbody></table></div>
</div>
<script>
const P = __DATA__;
const COL = {"scan?":"#d7483b","beacon/C2?":"#8e44ad","exfil?":"#e0821e","scoring-engine?":"#028090","normal":"#9fb3c0"};
const beh = {}; P.forEach(p=>beh[p.behavior]=(beh[p.behavior]||0)+1);
// legend + behaviour bar
const mix = document.getElementById('mix'); const order = Object.keys(beh).sort((a,b)=>beh[b]-beh[a]);
order.forEach(k=>{mix.innerHTML += `<span><span class="dot" style="background:${COL[k]||'#888'}"></span>${k}: ${beh[k]}</span>`;});
document.getElementById('leg1').innerHTML = mix.innerHTML;
(()=>{const c=document.getElementById('bar'),x=c.getContext('2d');const max=Math.max(...order.map(k=>beh[k]));let y=10;
 order.forEach(k=>{const w=(beh[k]/max)*720;x.fillStyle=COL[k]||'#888';x.fillRect(150,y,w,16);x.fillStyle='#333';x.font='12px sans-serif';x.textAlign='right';x.fillText(k,145,y+13);x.textAlign='left';x.fillText(beh[k],155+w,y+13);y+=22;});})();
function scatter(id,fx,fy,logx,logy,xl,yl){const c=document.getElementById(id),x=c.getContext('2d');const W=900,H=420,L=55,B=360;
 const xs=P.map(fx).filter(v=>v>0), ys=P.map(fy).filter(v=>isFinite(v));
 const xmin=Math.min(...xs),xmax=Math.max(...xs),ymin=logy?Math.max(1e-3,Math.min(...ys.filter(v=>v>0))):0,ymax=Math.max(...ys);
 const px=v=>{v=Math.max(v,logx?xmin:0);return L+ (logx?(Math.log10(v)-Math.log10(xmin))/(Math.log10(xmax)-Math.log10(xmin)):(v-xmin)/(xmax-xmin))*(W-L-20);};
 const py=v=>{return B - (logy?(Math.log10(Math.max(v,ymin))-Math.log10(ymin))/(Math.log10(ymax)-Math.log10(ymin)):(v-ymin)/(ymax-ymin||1))*(B-20);};
 x.strokeStyle='#d7e0e8';x.beginPath();x.moveTo(L,10);x.lineTo(L,B);x.lineTo(W-10,B);x.stroke();
 x.fillStyle='#5b6b7a';x.font='11px sans-serif';x.fillText(xl,W/2-30,H-6);x.save();x.translate(14,H/2);x.rotate(-Math.PI/2);x.fillText(yl,0,0);x.restore();
 P.forEach(p=>{const vx=fx(p),vy=fy(p);if(!(vx>0)||!isFinite(vy))return;const r=Math.max(2,Math.min(12,Math.sqrt(p.flows)/120));
  x.globalAlpha=.6;x.fillStyle=COL[p.behavior]||'#888';x.beginPath();x.arc(px(vx),py(vy),r,0,7);x.fill();});x.globalAlpha=1;}
scatter('sc1',p=>p.dsts,p=>p.fail_frac,true,false,'distinct destinations (log)','fail fraction');
scatter('sc2',p=>p.egress_MB,p=>p.out_in_ratio,true,true,'egress MB (log)','out/in ratio (log)');
// table
const tb=document.querySelector('#tbl tbody');let rows=[...P].sort((a,b)=>b.flows-a.flows).slice(0,40);
function draw(){tb.innerHTML='';rows.forEach(p=>{tb.innerHTML+=`<tr><td>${p.src}</td><td>${p.flows}</td><td>${p.dsts}</td><td>${p.teams}</td><td>${p.ports}</td><td>${p.est_frac}</td><td>${p.fail_frac}</td><td>${p.beacon_series}</td><td>${p.egress_MB}</td><td>${p.out_in_ratio}</td><td><span class="b" style="background:${COL[p.behavior]||'#888'}">${p.behavior}</span></td></tr>`;});}
draw();
document.querySelectorAll('#tbl th').forEach((th,i)=>{const keys=['src','flows','dsts','teams','ports','est_frac','fail_frac','beacon_series','egress_MB','out_in_ratio','behavior'];
 th.onclick=()=>{const k=keys[i];rows.sort((a,b)=>typeof a[k]==='number'?b[k]-a[k]:String(a[k]).localeCompare(b[k]));draw();};});
</script></body></html>"""


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("profiles"); ap.add_argument("--out"); ap.add_argument("--title", default="conn.log flows")
    a = ap.parse_args()
    profs = [json.loads(l) for l in open(a.profiles)]
    out = a.out or a.profiles.replace(".jsonl", ".html")
    open(out, "w").write(PAGE.replace("__TITLE__", a.title).replace("__N__", str(len(profs))).replace("__DATA__", json.dumps(profs)))
    print(f"{len(profs)} profiles -> {out}")


if __name__ == "__main__":
    sys.exit(main())
