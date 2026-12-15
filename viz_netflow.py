#!/usr/bin/env python3
"""NetFlow visualiser: the who-talks-to-whom connection graph of any pcap set, from Zeek conn.log flows. Aggregates
flows into src->dst edges (each team's hosts collapsed into one team node so it isn't a hairball), keeps the top
nodes/edges by volume, and writes a self-contained offline HTML with a force-directed graph + a top-flows table.
Node size = flow volume, edge width = flows, red = failure-dominated (scan-like), teal = team, orange = external.

  ./viz_netflow.py <dir with */conn.log.gz> --out netflow.html --title "Inv5 netflow" [--top-edges 500]
"""
import glob, gzip, json, os, sys, re, argparse, collections

EST = {"SF", "S1", "RSTR", "RSTO"}


def node_of(ip):
    m = re.match(r'10\.100\.(\d+)\.', ip or "")
    if m and 101 <= int(m.group(1)) <= 199:
        return f"team{m.group(1)}"
    return ip or "?"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("dir"); ap.add_argument("--out"); ap.add_argument("--title", default="netflow")
    ap.add_argument("--top-edges", type=int, default=500); ap.add_argument("--top-nodes", type=int, default=160)
    a = ap.parse_args()
    edges = collections.defaultdict(lambda: {"flows": 0, "bytes": 0, "est": 0})
    nflow = collections.Counter()
    for f in glob.glob(os.path.join(a.dir, "*", "conn.log.gz")):
        for l in gzip.open(f, "rt"):
            if not l.startswith("{"):
                continue
            r = json.loads(l); s = node_of(r.get("id.orig_h")); d = node_of(r.get("id.resp_h"))
            if s == d:
                continue
            e = edges[(s, d)]; e["flows"] += 1; e["bytes"] += (r.get("orig_bytes") or 0) + (r.get("resp_bytes") or 0)
            if r.get("conn_state") in EST:
                e["est"] += 1
            nflow[s] += 1; nflow[d] += 1
    # keep the busiest nodes, then the top edges among them
    keep = {n for n, _ in nflow.most_common(a.top_nodes)}
    es = sorted(((k, v) for k, v in edges.items() if k[0] in keep and k[1] in keep), key=lambda kv: -kv[1]["flows"])[:a.top_edges]
    nodes_used = {}
    for (s, d), v in es:
        for n in (s, d):
            nodes_used.setdefault(n, {"id": n, "flows": nflow[n], "team": n.startswith("team"),
                                      "ext": not n.startswith("team") and not n.startswith("10.")})
    idx = {n: i for i, n in enumerate(nodes_used)}
    N = list(nodes_used.values())
    E = [{"s": idx[s], "t": idx[d], "w": v["flows"], "fail": round(1 - v["est"] / max(1, v["flows"]), 2)} for (s, d), v in es]
    out = a.out or os.path.join(a.dir, "netflow.html")
    open(out, "w").write(PAGE.replace("__TITLE__", a.title).replace("__N__", str(len(N)))
                         .replace("__NODES__", json.dumps(N)).replace("__EDGES__", json.dumps(E)))
    print(f"{len(edges)} distinct src->dst pairs; graph = {len(N)} nodes, {len(E)} edges -> {out}")


PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>__TITLE__</title>
<style>body{margin:0;background:#0f1724;color:#dce6f0;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;}
.bar{padding:12px 18px;}.bar h1{font-size:18px;margin:0;color:#fff;}.bar .s{color:#8aa0b4;font-size:12px;}
.leg span{font-size:12px;margin-right:16px;}.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:5px;}
canvas{display:block;background:#0f1724;cursor:grab;}#tip{position:fixed;background:#1b2838;border:1px solid #2f4258;padding:6px 9px;border-radius:6px;font-size:12px;pointer-events:none;display:none;}
</style></head><body>
<div class="bar"><h1>__TITLE__ — connection graph</h1>
<div class="s">__N__ nodes (each team's hosts collapsed to one node). Node size = flow volume; edge width = flows; red edge = failure-dominated (scan-like).</div>
<div class="leg"><span><span class="dot" style="background:#028090"></span>team network</span><span><span class="dot" style="background:#e0821e"></span>external host</span><span><span class="dot" style="background:#9fb3c0"></span>other 10.x</span></div></div>
<canvas id="c"></canvas><div id="tip"></div>
<script>
const N=__NODES__, E=__EDGES__;
const c=document.getElementById('c'),x=c.getContext('2d');let W,H;
function size(){W=c.width=innerWidth;H=c.height=innerHeight-90;}size();addEventListener('resize',size);
N.forEach(n=>{n.x=W/2+(Math.random()-.5)*400;n.y=H/2+(Math.random()-.5)*400;n.vx=0;n.vy=0;n.r=Math.max(3,Math.min(22,Math.sqrt(n.flows)/90));});
const col=n=>n.team?'#028090':(n.ext?'#e0821e':'#9fb3c0');
let ticks=0;
function step(){
 for(let i=0;i<N.length;i++)for(let j=i+1;j<N.length;j++){const a=N[i],b=N[j];let dx=a.x-b.x,dy=a.y-b.y,d2=dx*dx+dy*dy+1,d=Math.sqrt(d2),f=2600/d2;a.vx+=f*dx/d;a.vy+=f*dy/d;b.vx-=f*dx/d;b.vy-=f*dy/d;}
 E.forEach(e=>{const a=N[e.s],b=N[e.t];let dx=b.x-a.x,dy=b.y-a.y,d=Math.sqrt(dx*dx+dy*dy)+1,f=(d-90)*0.008;a.vx+=f*dx/d;a.vy+=f*dy/d;b.vx-=f*dx/d;b.vy-=f*dy/d;});
 N.forEach(n=>{n.vx+=(W/2-n.x)*0.003;n.vy+=(H/2-n.y)*0.003;n.vx*=0.86;n.vy*=0.86;n.x+=Math.max(-12,Math.min(12,n.vx));n.y+=Math.max(-12,Math.min(12,n.vy));});
}
function draw(){x.clearRect(0,0,W,H);
 E.forEach(e=>{const a=N[e.s],b=N[e.t];x.strokeStyle=e.fail>=0.6?'rgba(215,72,59,'+Math.min(.7,.15+e.w/4000)+')':'rgba(120,150,180,'+Math.min(.5,.08+e.w/6000)+')';x.lineWidth=Math.max(.4,Math.min(5,Math.log(1+e.w)/2));x.beginPath();x.moveTo(a.x,a.y);x.lineTo(b.x,b.y);x.stroke();});
 N.forEach(n=>{x.fillStyle=col(n);x.beginPath();x.arc(n.x,n.y,n.r,0,7);x.fill();if(n.r>9){x.fillStyle='#cfe0ef';x.font='10px sans-serif';x.fillText(n.id,n.x+n.r+2,n.y+3);}});}
function loop(){if(ticks++<320){step();}draw();requestAnimationFrame(loop);}loop();
const tip=document.getElementById('tip');
c.onmousemove=ev=>{let hit=null;for(const n of N){const dx=ev.clientX-n.x,dy=ev.clientY-90-n.y;if(dx*dx+dy*dy<(n.r+3)*(n.r+3)){hit=n;break;}}
 if(hit){tip.style.display='block';tip.style.left=(ev.clientX+12)+'px';tip.style.top=(ev.clientY+12)+'px';tip.textContent=hit.id+' — '+hit.flows+' flows';}else tip.style.display='none';};
let drag=null;c.onmousedown=ev=>{for(const n of N){const dx=ev.clientX-n.x,dy=ev.clientY-90-n.y;if(dx*dx+dy*dy<(n.r+3)*(n.r+3)){drag=n;break;}}};
c.onmouseup=()=>drag=null;c.addEventListener('mousemove',ev=>{if(drag){drag.x=ev.clientX;drag.y=ev.clientY-90;drag.vx=drag.vy=0;ticks=Math.min(ticks,200);}});
</script></body></html>"""


if __name__ == "__main__":
    sys.exit(main())
