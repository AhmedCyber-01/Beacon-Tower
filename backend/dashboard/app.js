"use strict";
// NIGHTWATCH dashboard. API-returned text is inserted with textContent, never as HTML.

const REFRESH_MS = 15000;
const STATUS = {
  healthy:["good","Healthy"],success:["good","Success"],confirmed:["good","Confirmed"],
  degraded:["warning","Degraded"],partial:["warning","Partial"],rate_limited:["serious","Rate limited"],
  running:["neutral","Running"],failed:["critical","Failed"],blocked:["critical","Blocked"],
  misconfigured:["critical","Misconfigured"],refuted:["critical","Refuted"],disabled:["neutral","Disabled"]
};
let apiKey = "";
try { apiKey = sessionStorage.getItem("nw-key") || ""; } catch (_) {}
let timer = null;
const $ = id => document.getElementById(id);
const fmt = n => n === null || n === undefined ? "—" : Number(n).toLocaleString();
const when = iso => iso ? new Date(iso).toLocaleString() : "Never";

function el(tag,text,className){
  const node=document.createElement(tag);
  if(text!==undefined && text!==null) node.textContent=String(text);
  if(className) node.className=className;
  return node;
}
function badge(state){
  const [tone,label]=STATUS[state]||["neutral",String(state||"Unknown").replace(/_/g," ")];
  return el("span",label,`badge ${tone}`);
}
function row(cells){
  const tr=document.createElement("tr");
  for(const [value,className] of cells){
    const td=el("td",undefined,className);
    if(value instanceof Node) td.appendChild(value);
    else td.textContent=value===null||value===undefined?"—":String(value);
    tr.appendChild(td);
  }
  return tr;
}
function fill(id,rows,columns,emptyText){
  const body=$(id); body.replaceChildren(...rows);
  if(!rows.length){
    const td=el("td",emptyText,"empty-cell");td.colSpan=columns;
    const tr=document.createElement("tr");tr.appendChild(td);body.appendChild(tr);
  }
}
async function api(path,options={}){
  const response=await fetch(`/api/v1${path}`,{
    ...options,headers:{"X-API-Key":apiKey,...(options.headers||{})},cache:"no-store"
  });
  const body=await response.json().catch(()=>({}));
  if(!response.ok){const error=new Error(body.detail||`HTTP ${response.status}`);error.status=response.status;throw error;}
  return body;
}
function tile(label,value,note,small=false){
  const node=el("article",undefined,"tile");
  node.append(el("div",label,"label"),el("div",value,small?"value small":"value"));
  if(note) node.append(el("div",note,"note"));
  return node;
}
function renderTiles(t){
  $("tiles").replaceChildren(
    tile("Active sources",fmt(t.active_sources),`${fmt(t.configured_sources)} configured`),
    tile("Failed sources",fmt(t.failed_sources),`${fmt(t.degraded_sources)} degraded / rate limited`),
    tile("Successful jobs",fmt(t.successful_jobs),`${fmt(t.successful_jobs_24h)} in the last 24 hours`),
    tile("Partial / failed jobs",`${fmt(t.partial_jobs)} / ${fmt(t.failed_jobs)}`,`${fmt(t.running_jobs)} currently running`),
    tile("Total records",fmt(t.total_records),`${fmt(t.unique_records)} unique · ${fmt(t.duplicate_records)} duplicates`),
    tile("Raw documents",fmt(t.raw_documents),"Stored separately"),
    tile("Errors · 24 hours",fmt(t.errors_24h),"Collector diagnostics"),
    tile("Latest collection",when(t.latest_collection_at),"Last successful or partial job",true)
  );
}
function renderHealth(sources){
  const count=(test)=>sources.filter(test).length;
  const enabled=sources.filter(s=>s.enabled);
  const healthy=count(s=>s.enabled&&s.health==="healthy");
  const degraded=count(s=>s.enabled&&["degraded","rate_limited"].includes(s.health));
  const failed=count(s=>s.enabled&&["failed","blocked","misconfigured"].includes(s.health));
  const disabled=sources.length-enabled.length;
  $("health-summary").replaceChildren(
    healthStat(healthy,"Healthy sources"),healthStat(degraded,"Degraded / limited"),
    healthStat(failed,"Failed sources"),healthStat(disabled,"Disabled sources")
  );
}
function healthStat(value,label){
  const box=el("div",undefined,"health-stat");box.append(el("strong",fmt(value)),el("span",label));return box;
}
function rateText(q={}){
  const parts=[];
  if(q.rate_limit_remaining!==null&&q.rate_limit_remaining!==undefined) parts.push(`${fmt(q.rate_limit_remaining)} of ${fmt(q.rate_limit)} left`);
  if(q.cooling_down_until) parts.push(`Paused until ${when(q.cooling_down_until)}`);
  return parts.join(" · ")||"Not reported";
}
function runButton(source){
  const button=el("button","Run now","run-button");
  button.type="button";button.disabled=!source.enabled;
  button.addEventListener("click",async()=>{
    button.disabled=true;button.textContent="Queuing…";
    try{
      await api(`/sources/${source.id}/collect`,{method:"POST"});
      setMessage(`Collection queued for ${source.source_name}.`,"success");
      button.textContent="Queued";setTimeout(load,1800);
    }catch(error){
      setMessage(`Could not queue ${source.source_name}: ${error.message}`,"error");
      button.disabled=!source.enabled;button.textContent="Run now";
    }
  });
  return button;
}
function renderSources(sources){
  const sorted=[...sources].sort((a,b)=>(b.enabled-a.enabled)||a.source_name.localeCompare(b.source_name));
  fill("sources",sorted.map(s=>{
    const q=s.quota||{};
    const quota=q.daily_quota?`${fmt(q.requests_today)} / ${fmt(q.daily_quota)}`:fmt(q.requests_today);
    return row([[s.source_name],[badge(s.enabled?s.health:"disabled")],[fmt(s.records),"num"],
      [Number(s.reliability_rating??0).toFixed(2),"num"],[when(s.last_successful_run),"nowrap"],
      [quota,"num"],[rateText(q)],[s.last_error_message?`${s.last_error_type||"Error"}: ${s.last_error_message}`:"None","wrap"],
      [runButton(s)]]);
  }),9,"No sources are configured.");
  const withData=sources.filter(s=>Number(s.records)>0).sort((a,b)=>b.records-a.records);
  const max=Math.max(1,...withData.map(s=>Number(s.records)||0));
  $("bars").replaceChildren();
  if(!withData.length){$("bars").append(el("p","No records collected yet.","panel-sub"));return;}
  withData.slice(0,7).forEach(s=>{
    const line=el("div",undefined,"bar-row");
    const name=el("span",s.source_name);name.title=s.source_name;
    const track=el("div",undefined,"bar-track");
    const fillBar=el("div",undefined,"bar-fill");
    fillBar.style.width=`${Math.max(1,(Number(s.records)/max)*100)}%`;
    track.appendChild(fillBar);
    line.append(name,track,el("span",fmt(s.records),"num"));$("bars").appendChild(line);
  });
}
function renderRuns(runs){
  fill("runs",runs.map(r=>row([[r.id,"num"],[r.source_name],[badge(r.status)],[when(r.started_at),"nowrap"],
    [fmt(r.fetched),"num"],[fmt(r.new),"num"],[fmt(r.updated),"num"],[fmt(r.unchanged),"num"],
    [fmt(r.duplicates),"num"],[fmt(r.rejected),"num"],[r.attempt,"num"]])),
    11,"No collection jobs have run yet.");
}
function renderErrors(errors){
  fill("errors",errors.map(e=>row([[when(e.occurred_at),"nowrap"],[e.source_name],
    [String(e.error_type||"").replace(/_/g," ")],[e.item_ref?`${e.message} (${e.item_ref})`:e.message,"wrap"],
    [e.retryable?"Yes":"No"]])),5,"No collection errors recorded.");
}
function renderRecords(items){
  fill("records",items.map(r=>{
    const link=el("a",r.title,"record-link");
    if(/^https?:\/\//i.test(r.source_url||"")){
      link.href=r.source_url;link.target="_blank";link.rel="noopener noreferrer";
    }
    return row([[link,"wrap"],[r.source_name],[r.published_at?when(r.published_at):"Unknown","nowrap"],
      [badge(r.claim_status)],[r.extraction_status]]);
  }),5,"No intelligence records yet.");
}
function setMessage(message,tone=""){
  const box=$("message");box.className=`notice ${tone}`.trim();
  box.replaceChildren(el("span",undefined,"notice-dot"),document.createTextNode(message));
}
async function load(){
  clearTimeout(timer);
  if(!apiKey)return;
  try{
    const [summary,records]=await Promise.all([api("/dashboard/summary"),api("/records?limit=15")]);
    renderTiles(summary.totals);renderHealth(summary.sources);renderSources(summary.sources);
    renderRuns(summary.recent_runs);renderErrors(summary.recent_errors);renderRecords(records.items);
    $("content").hidden=false;
    $("updated").textContent=`Updated ${when(summary.generated_at)} · refreshes every 15 sec`;
    setMessage("Connected to the NIGHTWATCH collection engine.","success");
  }catch(error){
    if(error.status===401){
      apiKey="";try{sessionStorage.removeItem("nw-key");}catch(_){}
      $("content").hidden=true;setMessage("API key rejected. Check your read or admin key.","error");return;
    }
    setMessage(`Connection issue: ${error.message}. The dashboard will retry automatically.`,"error");
  }
  timer=setTimeout(load,REFRESH_MS);
}
$("key-form").addEventListener("submit",event=>{
  event.preventDefault();apiKey=$("api-key").value.trim();$("api-key").value="";
  try{sessionStorage.setItem("nw-key",apiKey);}catch(_){}
  load();
});
if(apiKey) load();
