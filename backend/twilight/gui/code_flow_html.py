from __future__ import annotations

from bisect import bisect_right
from collections import deque
import html
import json
import secrets
from typing import Any, Mapping


DEFAULT_MAX_GRAPH_BLOCKS = 600
DEFAULT_MAX_GRAPH_EDGES = 2_000
DEFAULT_MAX_GRAPH_XREFS = 5_000
MAX_BLOCK_XREF_DETAILS = 64
MAX_CONTROL_FLOW_ROWS = 100_000


class BoundedControlFlowView(dict[str, Any]):
    """Marker for a presentation view that already passed renderer bounds."""


def build_code_flow_view(
    control_flow: dict[str, Any] | None,
    *,
    cross_references: dict[str, Any] | None = None,
    selected_function: int | None = None,
    selected_address: int | None = None,
    highlighted_blocks: tuple[str, ...] = (),
    max_blocks: int = DEFAULT_MAX_GRAPH_BLOCKS,
    max_edges: int = DEFAULT_MAX_GRAPH_EDGES,
    max_xrefs: int = DEFAULT_MAX_GRAPH_XREFS,
) -> dict[str, Any]:
    """Build a bounded presentation-only CFG without mutating source evidence."""

    if not 1 <= max_blocks <= 2_000:
        raise ValueError("max_blocks must be from 1 to 2000")
    if not 1 <= max_edges <= 10_000:
        raise ValueError("max_edges must be from 1 to 10000")
    if not 1 <= max_xrefs <= 20_000:
        raise ValueError("max_xrefs must be from 1 to 20000")
    document = control_flow if isinstance(control_flow, dict) else {}
    graphs = _mapping_rows(document.get("function_graphs"), MAX_CONTROL_FLOW_ROWS)
    requested_function = _optional_int(selected_function)
    if requested_function is None:
        requested_function = _optional_int(document.get("default_function"))
    selected_graph = next(
        (
            row
            for row in graphs
            if _optional_int(row.get("address")) == requested_function
        ),
        None,
    )

    raw_blocks = _mapping_rows(
        document.get("basic_blocks"),
        MAX_CONTROL_FLOW_ROWS,
    )
    scoped_blocks: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for row in raw_blocks:
        block_id = str(row.get("id") or "")
        if not block_id or block_id in seen_ids:
            continue
        function_address = _optional_int(row.get("function_address"))
        if (
            requested_function is not None
            and function_address != requested_function
        ):
            continue
        seen_ids.add(block_id)
        scoped_blocks.append(dict(row))
    scoped_blocks.sort(
        key=lambda row: (
            _integer(row.get("start")),
            str(row.get("id") or ""),
        )
    )
    block_starts = [_integer(row.get("start")) for row in scoped_blocks]

    def block_for_address(value: object) -> str:
        address = _optional_int(value)
        if address is None or not scoped_blocks:
            return ""
        index = bisect_right(block_starts, address) - 1
        if index < 0:
            return ""
        block = scoped_blocks[index]
        return (
            str(block.get("id") or "")
            if _integer(block.get("start"))
            <= address
            < _integer(block.get("end"))
            else ""
        )
    scoped_ids = {
        str(row.get("id") or "")
        for row in scoped_blocks
    }
    raw_edges = _mapping_rows(
        document.get("edges"),
        MAX_CONTROL_FLOW_ROWS,
    )
    scope_edges = [
        dict(row)
        for row in raw_edges
        if str(row.get("source") or "") in scoped_ids
        and str(row.get("target") or "") in scoped_ids
    ]
    edge_rows = [
        dict(row)
        for row in raw_edges
        if (
            requested_function is None
            or _optional_int(row.get("source_function"))
            == requested_function
            or _optional_int(row.get("target_function"))
            == requested_function
        )
    ]
    block_by_id = {
        str(row.get("id") or ""): row
        for row in scoped_blocks
    }
    neighbors: dict[str, set[str]] = {
        block_id: set()
        for block_id in block_by_id
    }
    for edge in scope_edges:
        source = str(edge.get("source") or "")
        target = str(edge.get("target") or "")
        neighbors[source].add(target)
        neighbors[target].add(source)

    entry_block = (
        str(selected_graph.get("entry_block") or "")
        if isinstance(selected_graph, Mapping)
        else ""
    )
    highlight_ids = tuple(
        dict.fromkeys(
            str(value)
            for value in highlighted_blocks[:128]
            if str(value) in block_by_id
        )
    )
    seeds = [
        *highlight_ids,
        *([entry_block] if entry_block in block_by_id else []),
        *block_by_id,
    ]
    included: set[str] = set()
    for seed in seeds:
        if len(included) >= max_blocks:
            break
        if seed in included:
            continue
        included.add(seed)
        queue = deque((seed,))
        while queue and len(included) < max_blocks:
            current = queue.popleft()
            for neighbor in sorted(
                neighbors[current],
                key=lambda value: (
                    _integer(block_by_id[value].get("start")),
                    value,
                ),
            ):
                if neighbor in included:
                    continue
                included.add(neighbor)
                queue.append(neighbor)
                if len(included) >= max_blocks:
                    break

    rendered_blocks = [
        row
        for row in scoped_blocks
        if str(row.get("id") or "") in included
    ]
    rendered_ids = {
        str(row.get("id") or "")
        for row in rendered_blocks
    }
    eligible_edges = [
        row
        for row in scope_edges
        if str(row.get("source") or "") in rendered_ids
        and str(row.get("target") or "") in rendered_ids
    ]
    rendered_edges = eligible_edges[:max_edges]
    call_xrefs = _mapping_rows(
        document.get("call_xrefs"),
        MAX_CONTROL_FLOW_ROWS,
    )
    if requested_function is not None:
        call_xrefs = [
            row
            for row in call_xrefs
            if _optional_int(row.get("source_function"))
            == requested_function
        ]

    raw_xrefs = _mapping_rows(
        (cross_references or {}).get("records"),
        MAX_CONTROL_FLOW_ROWS,
    )
    integrated_xrefs: list[dict[str, Any]] = []
    block_xrefs: dict[str, list[dict[str, Any]]] = {
        block_id: [] for block_id in scoped_ids
    }
    block_xref_counts = {block_id: 0 for block_id in scoped_ids}
    incoming_counts = {block_id: 0 for block_id in scoped_ids}
    outgoing_counts = {block_id: 0 for block_id in scoped_ids}
    for row in raw_xrefs:
        source = _optional_int(row.get("source"))
        target = _optional_int(row.get("target"))
        source_block = block_for_address(source)
        target_block = block_for_address(target)
        if not source_block and not target_block:
            continue
        direction = (
            "internal"
            if source_block and source_block == target_block
            else "outgoing"
            if source_block
            else "incoming"
        )
        normalized = {
            "source": source,
            "target": target,
            "kind": str(row.get("kind") or "address")[:64],
            "symbol": str(row.get("symbol") or "")[:512],
            "resolved": bool(row.get("resolved")),
            "symbol_address": _optional_int(row.get("symbol_address")),
            "symbol_offset": _optional_int(row.get("symbol_offset")),
            "encoding": str(row.get("encoding") or "")[:32],
            "forwarded_to": str(row.get("forwarded_to") or "")[:512],
            "source_block": source_block,
            "target_block": target_block,
            "direction": direction,
        }
        integrated_xrefs.append(normalized)
        touched = tuple(dict.fromkeys((source_block, target_block)))
        for block_id in touched:
            if not block_id:
                continue
            block_xref_counts[block_id] += 1
            if block_id == source_block:
                outgoing_counts[block_id] += 1
            if block_id == target_block:
                incoming_counts[block_id] += 1
            if len(block_xrefs[block_id]) < MAX_BLOCK_XREF_DETAILS:
                block_xrefs[block_id].append(normalized)

    selected_value = _optional_int(selected_address)
    selected_block = block_for_address(selected_value)
    rendered_blocks = [
        {
            **row,
            "xref_count": block_xref_counts.get(str(row.get("id") or ""), 0),
            "incoming_xref_count": incoming_counts.get(
                str(row.get("id") or ""), 0
            ),
            "outgoing_xref_count": outgoing_counts.get(
                str(row.get("id") or ""), 0
            ),
            "xref_kinds": sorted(
                {
                    str(xref.get("kind") or "address")
                    for xref in block_xrefs.get(str(row.get("id") or ""), [])
                }
            ),
            "xrefs": block_xrefs.get(str(row.get("id") or ""), []),
            "xref_details_truncated": block_xref_counts.get(
                str(row.get("id") or ""), 0
            )
            > MAX_BLOCK_XREF_DETAILS,
            "selected_address": selected_value,
        }
        for row in rendered_blocks
    ]

    selected_name = (
        str(selected_graph.get("name") or "")
        if isinstance(selected_graph, Mapping)
        else ""
    )
    scope_label = (
        f"{selected_name or f'sub_{requested_function:x}'} · "
        f"0x{requested_function:x}"
        if requested_function is not None
        else "legacy/global decoded scope"
    )
    omitted_blocks = len(scoped_blocks) - len(rendered_blocks)
    omitted_edges = len(scope_edges) - len(rendered_edges)
    return BoundedControlFlowView({
        "function_candidates": (
            [dict(selected_graph)]
            if isinstance(selected_graph, Mapping)
            else []
        ),
        "function_graphs": (
            [dict(selected_graph)]
            if isinstance(selected_graph, Mapping)
            else []
        ),
        "selected_function": requested_function,
        "basic_blocks": rendered_blocks,
        "edges": rendered_edges,
        "edge_rows": edge_rows[:max_edges],
        "call_xrefs": call_xrefs[:5_000],
        "xref_rows": integrated_xrefs[:max_xrefs],
        "graph_view": {
            "interaction_version": "1.0",
            "scope_label": scope_label,
            "entry_block": (
                entry_block
                if entry_block in rendered_ids
                else (
                    str(rendered_blocks[0].get("id") or "")
                    if rendered_blocks
                    else ""
                )
            ),
            "total_blocks": len(scoped_blocks),
            "rendered_blocks": len(rendered_blocks),
            "omitted_blocks": omitted_blocks,
            "total_edges": len(scope_edges),
            "rendered_edges": len(rendered_edges),
            "omitted_edges": omitted_edges,
            "total_edge_rows": len(edge_rows),
            "rendered_edge_rows": min(len(edge_rows), max_edges),
            "boundary_edges": sum(
                row.get("scope") == "cross-function"
                for row in edge_rows
            ),
            "omitted_edge_rows": max(0, len(edge_rows) - max_edges),
            "truncated": omitted_blocks > 0 or omitted_edges > 0,
            "table_truncated": len(edge_rows) > max_edges,
            "max_blocks": max_blocks,
            "max_edges": max_edges,
            "selection": (
                "function"
                if requested_function is not None
                else "legacy-global"
            ),
            "selected_address": selected_value,
            "selected_block": selected_block,
            "total_xrefs": len(integrated_xrefs),
            "rendered_xrefs": min(len(integrated_xrefs), max_xrefs),
            "omitted_xrefs": max(0, len(integrated_xrefs) - max_xrefs),
            "xref_truncated": len(integrated_xrefs) > max_xrefs,
            "max_xrefs": max_xrefs,
        },
    })


def render_code_flow_html(
    control_flow: dict[str, Any] | None,
    *,
    nonce: str | None = None,
    cross_references: dict[str, Any] | None = None,
    highlighted_blocks: tuple[str, ...] = (),
    selected_function: int | None = None,
    selected_address: int | None = None,
    max_blocks: int = DEFAULT_MAX_GRAPH_BLOCKS,
    max_edges: int = DEFAULT_MAX_GRAPH_EDGES,
    max_xrefs: int = DEFAULT_MAX_GRAPH_XREFS,
) -> str:
    token = nonce or secrets.token_urlsafe(18)
    document = (
        control_flow
        if isinstance(control_flow, BoundedControlFlowView)
        else build_code_flow_view(
            control_flow,
            cross_references=cross_references,
            selected_function=selected_function,
            selected_address=selected_address,
            highlighted_blocks=highlighted_blocks,
            max_blocks=max_blocks,
            max_edges=max_edges,
            max_xrefs=max_xrefs,
        )
    )
    payload = _safe_json(document)
    highlights = _safe_json(list(highlighted_blocks[:128]))
    nonce_attr = html.escape(token, quote=True)
    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-{nonce_attr}'; script-src 'nonce-{nonce_attr}'; img-src data:">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>TWILIGHT Code Flow</title>
<style nonce="{nonce_attr}">
:root {{ color-scheme:dark; --bg:#10131a; --panel:#171c26; --line:#465064; --text:#edf2f7; --muted:#9ca8b8; --taken:#e67e22; --fall:#3498db; --selected:#9b87ff; --xref:#25c2a0; }}
* {{ box-sizing:border-box }} body {{ margin:0;background:var(--bg);color:var(--text);font-family:"Segoe UI",sans-serif }}
.toolbar {{ display:flex;gap:14px;align-items:center;padding:11px 14px;background:var(--panel);border-bottom:1px solid var(--line);flex-wrap:wrap }}
.toolbar strong {{ margin-right:auto }} .stats,.scope {{ color:var(--muted) }}
.layout {{ display:grid;grid-template-columns:minmax(0,1fr) 300px;min-height:520px }} .canvas {{ overflow:auto }}
svg {{ display:block;min-width:760px;width:100%;height:520px }} .edge {{ fill:none;stroke-width:2 }}
.edge.taken {{ stroke:var(--taken) }} .edge.fallthrough {{ stroke:var(--fall) }}
.node {{ cursor:pointer }} .node rect {{ fill:var(--panel);stroke:var(--line);stroke-width:1.5;rx:8 }}
.node text {{ fill:var(--text);font-size:11px;pointer-events:none }} .node .sub {{ fill:var(--muted);font-size:10px }}
.node.xref rect {{ stroke:var(--xref) }} .node.selected rect,.node.active rect {{ stroke:var(--selected);stroke-width:3 }} .node.review rect {{ stroke:#ff4d6d;stroke-width:3;filter:drop-shadow(0 0 5px #ff4d6d) }} aside {{ padding:15px;border-left:1px solid var(--line);background:var(--panel) }}
aside h2 {{ font-size:17px;margin:0 0 14px }} .field {{ border-bottom:1px solid var(--line);padding-bottom:10px;margin-bottom:10px }}
.label {{ color:var(--muted);font-size:11px;margin-bottom:4px }} button {{ color:var(--text);background:#202838;border:1px solid var(--line);border-radius:5px;padding:5px 8px;cursor:pointer }} button:hover {{ border-color:var(--selected) }} .xref-row {{ margin:7px 0;padding:7px;border:1px solid var(--line);border-radius:6px;overflow-wrap:anywhere }} .xref-actions {{ display:flex;gap:6px;margin-top:5px }} .empty,.boundary {{ padding:20px;text-align:center;color:var(--muted) }}
.boundary {{ display:none;color:#f0c36e;border-bottom:1px solid var(--line) }}
@media(max-width:760px) {{ .layout {{ grid-template-columns:1fr }} aside {{ border-left:0;border-top:1px solid var(--line) }} }}
</style></head><body>
<div class="toolbar"><strong>TWILIGHT Control Flow Graph</strong><span id="scope" class="scope"></span><label><input id="taken" type="checkbox" checked> Taken</label><label><input id="fall" type="checkbox" checked> Fallthrough</label><span id="stats" class="stats"></span></div>
<div id="boundary" class="boundary"></div><div class="layout"><div class="canvas"><svg id="graph" role="img" aria-label="정적 제어 흐름 그래프"></svg><div id="empty" class="empty">Code Flow 결과가 없습니다.</div></div>
<aside><h2 id="title">Block을 선택하세요</h2><div class="field"><button id="open" type="button" disabled>CTF Workspace에서 열기</button></div><div class="field"><div class="label">범위</div><div id="range">-</div></div><div class="field"><div class="label">명령어</div><div id="count">-</div></div><div class="field"><div class="label">종료 유형</div><div id="terminator">-</div></div><div class="field"><div class="label">연결</div><div id="links">-</div></div><div class="field"><div class="label">통합 XREF</div><div id="xref-count">-</div><div id="xrefs"></div></div></aside></div>
<script nonce="{nonce_attr}">(() => {{
const data={payload},highlighted=new Set({highlights}),svg=document.getElementById("graph"),empty=document.getElementById("empty"),ns="http://www.w3.org/2000/svg";
const blocks=data.basic_blocks||[],edges=data.edges||[],view=data.graph_view||{{}},byId=new Map(blocks.map(b=>[b.id,b]));let selectedId="";
function hex(value){{return Number.isSafeInteger(value)?`0x${{value.toString(16)}}`:"-"}}
function navigate(address,prefer,origin){{if(!Number.isSafeInteger(address))return;window.location.href=`twilight://cfg/address/${{hex(address)}}?prefer=${{prefer?1:0}}&origin=${{encodeURIComponent(origin||"CFG")}}`}}
const outgoing=new Map(blocks.map(b=>[b.id,[]]));edges.forEach(e=>{{if(outgoing.has(e.source))outgoing.get(e.source).push(e.target)}});
outgoing.forEach(values=>values.sort((a,b)=>(byId.get(a)?.start||0)-(byId.get(b)?.start||0)||String(a).localeCompare(String(b))));
const depth=new Map(),queue=[];function visit(root,base){{if(!byId.has(root)||depth.has(root))return;depth.set(root,base);queue.push(root);for(let cursor=0;cursor<queue.length;cursor++){{const source=queue[cursor],nextDepth=depth.get(source)+1;(outgoing.get(source)||[]).forEach(target=>{{if(!depth.has(target)){{depth.set(target,nextDepth);queue.push(target)}}}})}}queue.length=0}}
visit(view.entry_block||blocks[0]?.id,0);let nextDepth=depth.size?Math.max(...depth.values())+1:0;blocks.forEach(block=>{{if(!depth.has(block.id)){{visit(block.id,nextDepth);nextDepth=Math.max(...depth.values())+1}}}});
const logical=new Map();blocks.forEach(b=>{{const d=depth.get(b.id)||0,list=logical.get(d)||[];list.push(b);logical.set(d,list)}});logical.forEach(values=>values.sort((a,b)=>(a.start||0)-(b.start||0)||String(a.id).localeCompare(String(b.id))));
const physical=[];[...logical.keys()].sort((a,b)=>a-b).forEach(d=>{{const values=logical.get(d);for(let i=0;i<values.length;i+=28)physical.push(values.slice(i,i+28))}});
const pos=new Map(),bandOffsets=[];let offsetY=30;for(let start=0;start<physical.length;start+=18){{const band=physical.slice(start,start+18),rows=Math.max(1,...band.map(column=>column.length));bandOffsets.push(offsetY);offsetY+=rows*98+90}}
physical.forEach((values,column)=>{{const band=Math.floor(column/18),xColumn=column%18;values.forEach((b,row)=>pos.set(b.id,{{x:30+xColumn*190,y:bandOffsets[band]+row*98}}))}});
const width=Math.max(760,Math.min(18,Math.max(1,physical.length))*190+60),height=Math.max(520,offsetY);
svg.setAttribute("viewBox",`0 0 ${{width}} ${{height}}`);svg.style.minWidth=width+"px";svg.style.height=height+"px";
const edgeElements=[];edges.forEach(e=>{{const a=pos.get(e.source),b=pos.get(e.target);if(!a||!b)return;const p=document.createElementNS(ns,"path");p.setAttribute("d",`M ${{a.x+150}} ${{a.y+29}} C ${{a.x+170}} ${{a.y+29}}, ${{b.x-20}} ${{b.y+29}}, ${{b.x}} ${{b.y+29}}`);p.setAttribute("class",`edge ${{e.kind}}`);p.dataset.kind=e.kind;svg.appendChild(p);edgeElements.push(p)}});
const nodes=[];blocks.forEach(b=>{{const p=pos.get(b.id),g=document.createElementNS(ns,"g");g.setAttribute("class",highlighted.has(b.id)?"node review":"node");if(b.xref_count)g.classList.add("xref");if(view.selected_block===b.id)g.classList.add("active");g.setAttribute("transform",`translate(${{p.x}} ${{p.y}})`);g.dataset.id=b.id;const r=document.createElementNS(ns,"rect");r.setAttribute("width","150");r.setAttribute("height","70");g.appendChild(r);const t=document.createElementNS(ns,"text");t.setAttribute("x","75");t.setAttribute("y","21");t.setAttribute("text-anchor","middle");t.textContent=hex(b.start);g.appendChild(t);const s=document.createElementNS(ns,"text");s.setAttribute("class","sub");s.setAttribute("x","75");s.setAttribute("y","40");s.setAttribute("text-anchor","middle");s.textContent=`${{b.instruction_count}} insn · ${{b.terminator}}`;g.appendChild(s);const x=document.createElementNS(ns,"text");x.setAttribute("class","sub");x.setAttribute("x","75");x.setAttribute("y","57");x.setAttribute("text-anchor","middle");x.textContent=b.xref_count?`${{b.xref_count}} XREF · ${{(b.xref_kinds||[]).join(", ")}}`:"no XREF";g.appendChild(x);g.addEventListener("click",()=>select(b.id));g.addEventListener("dblclick",()=>navigate(b.start,false,"CFG Block"));svg.appendChild(g);nodes.push(g)}});
function action(label,address,prefer,origin){{const button=document.createElement("button");button.type="button";button.textContent=label;button.disabled=!Number.isSafeInteger(address);button.addEventListener("click",()=>navigate(address,prefer,origin));return button}}
function select(id){{const b=byId.get(id);if(!b)return;selectedId=id;nodes.forEach(n=>n.classList.toggle("selected",n.dataset.id===id));document.getElementById("title").textContent=id;document.getElementById("range").textContent=`${{hex(b.start)}} – ${{hex(b.end)}}`;document.getElementById("count").textContent=b.instruction_count;document.getElementById("terminator").textContent=b.terminator;const related=edges.filter(e=>e.source===id||e.target===id);document.getElementById("links").textContent=related.length?related.map(e=>`${{e.source}} → ${{e.target}} (${{e.kind}})`).join(" · "):"없음";const open=document.getElementById("open");open.disabled=false;open.onclick=()=>navigate(Number.isSafeInteger(b.selected_address)?b.selected_address:b.start,false,"CFG Block");document.getElementById("xref-count").textContent=`${{b.xref_count||0}} total · ${{b.incoming_xref_count||0}} incoming · ${{b.outgoing_xref_count||0}} outgoing`;const box=document.getElementById("xrefs");box.replaceChildren();(b.xrefs||[]).slice(0,16).forEach(row=>{{const wrap=document.createElement("div");wrap.className="xref-row";const text=document.createElement("div");const details=[];if(row.encoding)details.push(row.encoding);if(Number.isSafeInteger(row.symbol_offset)&&row.symbol_offset>0)details.push(`+0x${{row.symbol_offset.toString(16)}}`);if(row.forwarded_to)details.push(`forwarder ${{row.forwarded_to}}`);text.textContent=`${{row.kind}} · ${{row.symbol||"unsymbolized"}}${{details.length?` · ${{details.join(" · ")}}`:""}}`;wrap.appendChild(text);const meta=document.createElement("div");meta.className="label";meta.textContent=`${{hex(row.source)}} → ${{hex(row.target)}} · ${{row.direction}}`;wrap.appendChild(meta);const actions=document.createElement("div");actions.className="xref-actions";actions.appendChild(action("Source",row.source,false,`CFG XREF ${{row.kind}} source`));actions.appendChild(action("Target",row.target,row.kind!=="function",`CFG XREF ${{row.kind}} target`));wrap.appendChild(actions);box.appendChild(wrap)}});if(b.xref_details_truncated){{const note=document.createElement("div");note.className="label";note.textContent="Block별 상세 상한으로 나머지 XREF를 생략했습니다.";box.appendChild(note)}}}}
function filter(){{const showTaken=document.getElementById("taken").checked,showFall=document.getElementById("fall").checked;edgeElements.forEach(e=>e.style.display=(e.dataset.kind==="taken"?!showTaken:!showFall)?"none":"")}}
document.getElementById("taken").addEventListener("change",filter);document.getElementById("fall").addEventListener("change",filter);
document.getElementById("scope").textContent=view.scope_label||"";document.getElementById("stats").textContent=`${{view.rendered_blocks??blocks.length}}/${{view.total_blocks??blocks.length}} blocks · ${{view.rendered_edges??edges.length}}/${{view.total_edges??edges.length}} edges · ${{view.rendered_xrefs||0}}/${{view.total_xrefs||0}} XREF`;
const boundary=document.getElementById("boundary"),notices=[];if(view.truncated)notices.push(`화면 상한으로 ${{view.omitted_blocks}} blocks · ${{view.omitted_edges}} edges를 생략했습니다.`);if(view.xref_truncated)notices.push(`통합 XREF ${{view.omitted_xrefs}}건을 화면에서 생략했습니다.`);if(notices.length){{boundary.style.display="block";boundary.textContent=notices.join(" ")+" 원본 CFG Evidence는 변경되지 않았습니다. 통합 XREF Evidence도 변경되지 않았습니다."}}
empty.hidden=blocks.length>0;svg.hidden=blocks.length===0;if(blocks.length)select(view.selected_block&&byId.has(view.selected_block)?view.selected_block:view.entry_block&&byId.has(view.entry_block)?view.entry_block:blocks[0].id);
}})();</script></body></html>"""


def _safe_json(value: object) -> str:
    return (
        json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
        .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    )


def _mapping_rows(value: object, limit: int) -> list[dict[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    return [
        dict(row)
        for row in value[:limit]
        if isinstance(row, Mapping)
    ]


def _optional_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        result = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return result if result >= 0 else None


def _integer(value: object) -> int:
    result = _optional_int(value)
    return result if result is not None else 0
