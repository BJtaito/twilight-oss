from __future__ import annotations

import html
import json
import secrets

from twilight.web.surface import SurfaceMap


def render_surface_map_html(surface: SurfaceMap | None, *, nonce: str | None = None) -> str:
    token = nonce or secrets.token_urlsafe(18)
    if surface is None:
        document = {"nodes": [], "edges": [], "findings": [], "limitations": []}
    else:
        document = surface.to_dict()
    payload = _safe_json(document)
    nonce_attr = html.escape(token, quote=True)
    return f"""<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="color-scheme" content="dark light">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-{nonce_attr}'; script-src 'nonce-{nonce_attr}'; img-src data:">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>TWILIGHT Surface Map</title>
  <style nonce="{nonce_attr}">
    :root {{ color-scheme:dark; --bg:#10131a; --panel:#171c26; --line:#3a4252; --text:#eef2f7; --muted:#9ca8b8; --critical:#e74c3c; --high:#f39c12; --medium:#f1c40f; --low:#3498db; --info:#7f8c8d; --selected:#8e7dff; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; background:var(--bg); color:var(--text); font-family:"Segoe UI",sans-serif; }}
    .toolbar {{ display:flex; gap:12px; align-items:center; padding:12px 14px; background:var(--panel); border-bottom:1px solid var(--line); flex-wrap:wrap; }}
    .toolbar strong {{ margin-right:auto; }}
    select {{ background:var(--bg); color:var(--text); border:1px solid var(--line); border-radius:6px; padding:6px 9px; }}
    .stats {{ color:var(--muted); }}
    .layout {{ display:grid; grid-template-columns:minmax(0,1fr) 290px; min-height:520px; }}
    .canvas {{ overflow:auto; position:relative; }}
    svg {{ display:block; min-width:760px; width:100%; height:520px; }}
    .edge {{ stroke:var(--line); stroke-width:1.5; fill:none; }}
    .edge.attack {{ stroke:var(--critical); stroke-width:2.3; }}
    .node {{ cursor:pointer; }}
    .node rect {{ fill:var(--panel); stroke:var(--line); stroke-width:1.5; rx:8; }}
    .node text {{ fill:var(--text); pointer-events:none; font-size:12px; }}
    .node .sub {{ fill:var(--muted); font-size:10px; }}
    .node[data-severity="critical"] rect {{ stroke:var(--critical); }}
    .node[data-severity="high"] rect {{ stroke:var(--high); }}
    .node[data-severity="medium"] rect {{ stroke:var(--medium); }}
    .node[data-severity="low"] rect {{ stroke:var(--low); }}
    .node.selected rect {{ stroke:var(--selected); stroke-width:3; }}
    .node.hidden, .edge.hidden {{ display:none; }}
    aside {{ padding:16px; border-left:1px solid var(--line); background:var(--panel); }}
    aside h2 {{ margin:0 0 14px; font-size:17px; }}
    .field {{ border-bottom:1px solid var(--line); padding:0 0 11px; margin:0 0 11px; }}
    .label {{ color:var(--muted); font-size:11px; margin-bottom:4px; }}
    .empty {{ color:var(--muted); padding:32px; text-align:center; }}
    @media(max-width:760px) {{ .layout {{ grid-template-columns:1fr; }} aside {{ border-left:0; border-top:1px solid var(--line); }} }}
  </style>
</head>
<body>
  <div class="toolbar">
    <strong>TWILIGHT Attack Surface</strong>
    <label>최소 위험도
      <select id="severity">
        <option value="unknown">전체</option><option value="medium">Medium 이상</option><option value="high">High 이상</option><option value="critical">Critical</option>
      </select>
    </label>
    <label>경로 그룹
      <select id="cluster"><option value="all">전체 경로</option></select>
    </label>
    <label><input id="paths" type="checkbox" checked> 취약 경로 강조</label>
    <span id="stats" class="stats"></span>
  </div>
  <div class="layout">
    <div class="canvas"><svg id="graph" role="img" aria-label="웹 공격 표면 연결 그래프"></svg><div id="empty" class="empty">Surface Map 결과가 없습니다.</div></div>
    <aside>
      <h2 id="title">노드를 선택하세요</h2>
      <div class="field"><div class="label">URL</div><div id="url">-</div></div>
      <div class="field"><div class="label">상태</div><div id="state">-</div></div>
      <div class="field"><div class="label">최고 위험도</div><div id="risk">-</div></div>
      <div class="field"><div class="label">취약 후보</div><div id="findings">-</div></div>
      <div class="field"><div class="label">발견 출처</div><div id="source">-</div></div>
    </aside>
  </div>
  <script nonce="{nonce_attr}">
    (() => {{
      const data = {payload};
      const svg = document.getElementById("graph");
      const empty = document.getElementById("empty");
      const severityFilter = document.getElementById("severity");
      const clusterFilter = document.getElementById("cluster");
      const pathToggle = document.getElementById("paths");
      const rank = {{ unknown:0, info:1, low:2, medium:3, high:4, critical:5 }};
      const findingsByNode = new Map();
      data.findings.forEach(f => {{ const values=findingsByNode.get(f.node_id)||[]; values.push(f); findingsByNode.set(f.node_id,values); }});
      const severityFor = id => (findingsByNode.get(id)||[]).reduce((best,f) => rank[f.severity] > rank[best] ? f.severity : best, "unknown");
      const clusterFor = n => {{ try {{ const parts=new URL(n.url).pathname.split("/").filter(Boolean); return parts.length?"/"+parts[0]:"/"; }} catch(_error) {{ return "기타"; }} }};
      Array.from(new Set(data.nodes.map(clusterFor))).sort().forEach(value => {{ const option=document.createElement("option"); option.value=value; option.textContent=value; clusterFilter.appendChild(option); }});
      const depth = new Map();
      data.nodes.forEach(n => {{ if(Number.isInteger(n.depth)) depth.set(n.id,n.depth+1); else if(n.kind==="origin") depth.set(n.id,0); }});
      for(let round=0;round<data.nodes.length;round++) data.edges.forEach(e => {{ if(depth.has(e.source_id)&&!depth.has(e.target_id)) depth.set(e.target_id,depth.get(e.source_id)+1); }});
      data.nodes.forEach(n => {{ if(!depth.has(n.id)) depth.set(n.id,0); }});
      const columns = new Map();
      data.nodes.forEach(n => {{ const d=Math.min(depth.get(n.id)||0,7); const list=columns.get(d)||[]; list.push(n); columns.set(d,list); }});
      const positions = new Map();
      columns.forEach((nodes,d) => nodes.forEach((n,i) => positions.set(n.id,{{x:30+d*180,y:35+i*92}})));
      const width = Math.max(760,(Math.max(0,...columns.keys())+1)*180+60);
      const height = Math.max(520,Math.max(1,...Array.from(columns.values(),v=>v.length))*92+50);
      svg.setAttribute("viewBox",`0 0 ${{width}} ${{height}}`);
      svg.style.minWidth=width+"px"; svg.style.height=height+"px";
      const ns="http://www.w3.org/2000/svg";
      const edgeElements=[];
      data.edges.forEach(e => {{
        const a=positions.get(e.source_id), b=positions.get(e.target_id); if(!a||!b)return;
        const path=document.createElementNS(ns,"path"); path.setAttribute("d",`M ${{a.x+140}} ${{a.y+29}} C ${{a.x+160}} ${{a.y+29}}, ${{b.x-20}} ${{b.y+29}}, ${{b.x}} ${{b.y+29}}`); path.setAttribute("class","edge"); path.dataset.source=e.source_id; path.dataset.target=e.target_id; svg.appendChild(path); edgeElements.push(path);
      }});
      const nodeElements=[];
      data.nodes.forEach(n => {{
        const p=positions.get(n.id); const g=document.createElementNS(ns,"g"); g.setAttribute("class","node"); g.setAttribute("transform",`translate(${{p.x}} ${{p.y}})`); g.dataset.id=n.id; g.dataset.severity=severityFor(n.id); g.dataset.cluster=clusterFor(n);
        const rect=document.createElementNS(ns,"rect"); rect.setAttribute("width","140"); rect.setAttribute("height","58"); g.appendChild(rect);
        const label=document.createElementNS(ns,"text"); label.setAttribute("x","70"); label.setAttribute("y","24"); label.setAttribute("text-anchor","middle"); label.textContent=(n.label||n.url).slice(0,22); g.appendChild(label);
        const sub=document.createElementNS(ns,"text"); sub.setAttribute("class","sub"); sub.setAttribute("x","70"); sub.setAttribute("y","43"); sub.setAttribute("text-anchor","middle"); sub.textContent=`${{n.status||"-"}} · ${{severityFor(n.id)}}`; g.appendChild(sub);
        g.addEventListener("click",()=>selectNode(n.id)); svg.appendChild(g); nodeElements.push(g);
      }});
      function selectNode(id) {{
        const n=data.nodes.find(v=>v.id===id); if(!n)return; nodeElements.forEach(g=>g.classList.toggle("selected",g.dataset.id===id));
        const fs=findingsByNode.get(id)||[]; document.getElementById("title").textContent=n.label||n.url; document.getElementById("url").textContent=n.url; document.getElementById("state").textContent=n.observed?`요청 완료 · HTTP ${{n.status||"-"}}`:`발견 후보 · 깊이 ${{n.depth??"-"}}`; document.getElementById("risk").textContent=severityFor(id); document.getElementById("findings").textContent=fs.length?fs.map(f=>`${{f.title}}${{f.score!==null?` (CVSS ${{f.score}})`:""}}`).join(" · "):"없음"; document.getElementById("source").textContent=(n.discovered_by||[]).join(", ")||"-";
      }}
      function applyFilter() {{ const minimum=rank[severityFilter.value], cluster=clusterFilter.value; let visibleCount=0; nodeElements.forEach(g=>{{ const hidden=rank[g.dataset.severity]<minimum||(cluster!=="all"&&g.dataset.cluster!==cluster); g.classList.toggle("hidden",hidden); if(!hidden)visibleCount++; }}); edgeElements.forEach(e=>{{ const visible=nodeElements.find(g=>g.dataset.id===e.dataset.source&&!g.classList.contains("hidden"))&&nodeElements.find(g=>g.dataset.id===e.dataset.target&&!g.classList.contains("hidden")); e.classList.toggle("hidden",!visible); }}); document.getElementById("stats").textContent=`${{visibleCount}}/${{data.nodes.length}} endpoints · ${{data.findings.length}} findings`; }}
      function applyPaths() {{ const risky=new Set(data.findings.filter(f=>rank[f.severity]>=4).map(f=>f.node_id)); edgeElements.forEach(e=>e.classList.toggle("attack",pathToggle.checked&&risky.has(e.dataset.target))); }}
      severityFilter.addEventListener("change",applyFilter); clusterFilter.addEventListener("change",applyFilter); pathToggle.addEventListener("change",applyPaths); empty.hidden=data.nodes.length>0; svg.hidden=data.nodes.length===0; applyFilter(); applyPaths(); if(data.nodes.length)selectNode(data.nodes[0].id);
    }})();
  </script>
</body>
</html>"""


def _safe_json(value: object) -> str:
    return (
        json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
