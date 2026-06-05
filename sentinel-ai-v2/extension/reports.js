/**
 * Sentinel AI - Reports Page
 * Daily 7/30-day threat chart + incident table + export.
 */
function esc(t){return String(t||"").replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;")}
function n(v){return Number(v||0)}
function fmt(v){return n(v).toLocaleString()}
function byId(id){return document.getElementById(id)}
function localDayKey(ms){
  const d=new Date(ms||Date.now());
  const y=d.getFullYear(),m=String(d.getMonth()+1).padStart(2,"0"),day=String(d.getDate()).padStart(2,"0");
  return `${y}-${m}-${day}`;
}
function dayKey(ms){return localDayKey(ms)}
function dateFromKey(d){
  const [y,m,day]=String(d||"").split("-").map(Number);
  return new Date(y||1970,(m||1)-1,day||1);
}
function dayLabel(d){return dateFromKey(d).toLocaleDateString("en-US",{weekday:"short"})}
function dayLabelFull(d){return dateFromKey(d).toLocaleDateString("en-US",{weekday:"long",month:"short",day:"numeric"})}
function dateShort(d){return dateFromKey(d).toLocaleDateString("en-US",{month:"short",day:"numeric"})}

let currentDays=7, allStats={}, currentFilter="all", visibleRows=25, chartDrillWeekIndex=null;

function getDateRange(days){
  const out=[];
  for(let i=days-1;i>=0;i--) out.push(localDayKey(Date.now()-i*864e5));
  return out;
}

function aggregatePeriod(ad,days){
  const dates=getDateRange(days);
  const agg={scans:0,safe:0,threat:0,malware:0,phishing:0,suspicious:0,ads:0,trackers:0,data_saved_mb:0};
  const daily=dates.map(d=>{
    const e=ad?.[d]||{};
    const r={
      date:d,scans:n(e.scans),safe:n(e.safe),threat:n(e.threat),malware:n(e.malware),
      phishing:n(e.phishing),suspicious:n(e.suspicious),ads:n(e.ads),trackers:n(e.trackers),data_saved_mb:n(e.data_saved_mb)
    };
    for(const k of Object.keys(agg)) agg[k]+=r[k];
    return r;
  });
  return {agg,daily};
}

function mondayStart(dateObj){
  const d=new Date(dateObj.getFullYear(),dateObj.getMonth(),dateObj.getDate());
  const day=d.getDay(); // 0 Sun ... 6 Sat
  const diff=(day+6)%7; // Monday-based offset
  d.setDate(d.getDate()-diff);
  return d;
}

function addDays(dateObj,days){
  const d=new Date(dateObj.getFullYear(),dateObj.getMonth(),dateObj.getDate());
  d.setDate(d.getDate()+days);
  return d;
}

function aggregateCalendarWeeksFromDaily(daily, periodDays){
  const byDate=new Map((daily||[]).map((d)=>[d.date,d]));
  const end=new Date();
  const start=addDays(end,-(periodDays-1));
  const firstWeekStart=mondayStart(start);
  const weeks=[];
  let cursor=new Date(firstWeekStart);
  let index=0;

  while(cursor<=end){
    const weekDays=[];
    const sum={safe:0,malicious:0,malware:0};
    for(let i=0;i<7;i++){
      const dayObj=addDays(cursor,i);
      const key=localDayKey(dayObj.getTime());
      const inRange=dayObj>=start&&dayObj<=end;
      const src=byDate.get(key)||{};
      const item={
        date:key,
        safe:inRange?n(src.safe):0,
        suspicious:inRange?n(src.suspicious):0,
        phishing:inRange?n(src.phishing):0,
        malware:inRange?n(src.malware):0,
        inRange
      };
      weekDays.push(item);
      sum.safe+=item.safe;
      sum.malicious+=item.suspicious+item.phishing;
      sum.malware+=item.malware;
    }

    const first=weekDays[0], last=weekDays[6];
    weeks.push({
      index:index++,
      label:`Week ${index}`,
      full:`${dayLabelFull(first.date)} - ${dayLabelFull(last.date)}`,
      start:first.date,
      end:last.date,
      safe:sum.safe,
      malicious:sum.malicious,
      malware:sum.malware,
      items:weekDays
    });
    cursor=addDays(cursor,7);
  }

  return weeks.filter(w=>{
    const ws=dateFromKey(w.start).getTime();
    const we=dateFromKey(w.end).getTime();
    return we>=start.getTime()&&ws<=end.getTime();
  });
}

function aggregateFallbackWeeks(daily){
  const weeks=[];
  for(let i=0;i<daily.length;i+=7){
    const chunk=daily.slice(i,i+7);
    if(!chunk.length) continue;
    const first=chunk[0],last=chunk[chunk.length-1];
    let safe=0,malicious=0,malware=0;
    chunk.forEach(d=>{
      safe+=n(d.safe);
      malicious+=n(d.suspicious)+n(d.phishing);
      malware+=n(d.malware);
    });
    weeks.push({
      index:weeks.length,
      label:`Week ${weeks.length+1}`,
      full:`${dayLabelFull(first.date)} - ${dayLabelFull(last.date)}`,
      start:first.date,
      end:last.date,
      safe,malicious,malware,items:chunk.map(d=>({...d,inRange:true}))
    });
  }
  return weeks;
}

function filterHistory(h,days){
  const cut=Math.floor((Date.now()-days*864e5)/1000);
  return (h||[]).filter(i=>n(i.timestamp)>=cut);
}

function filterAdBlockLog(log,days){
  const cut=Math.floor((Date.now()-days*864e5)/1000);
  return (log||[])
    .filter(i=>n(i.timestamp)>=cut)
    .map(i=>({
      url: `${i.kind==="tracker"?"Tracker":"Ad"} blocked: ${i.domain||"unknown"} (${i.resourceType||"other"})`,
      label: i.kind==="tracker"?"tracker":"ad",
      risk: 0,
      timestamp: n(i.timestamp),
      action: "Blocked",
      source: i.source||"network",
    }));
}

function mergedIncidentRows(days){
  return [
    ...filterHistory(allStats.scan_history||[],days),
    ...filterAdBlockLog(allStats.ad_block_log||[],days),
  ].sort((a,b)=>n(b.timestamp)-n(a.timestamp));
}

function fmtDate(ts){
  if(!ts) return "-";
  const d=new Date(ts*1000);
  return d.toLocaleDateString("en-US",{month:"short",day:"numeric",year:"numeric"})+" · "+
    d.toLocaleTimeString("en-US",{hour:"2-digit",minute:"2-digit",second:"2-digit"});
}

function renderStats(a){
  byId("rpt-total-scans").textContent=fmt(a.scans);
  byId("rpt-safe-count").textContent=fmt(a.safe);
  byId("rpt-threats-count").textContent=fmt(a.malware+a.phishing);
  byId("rpt-suspicious-count").textContent=fmt(a.suspicious);
  byId("rpt-ads-count").textContent=fmt(a.ads);
  byId("rpt-trackers-count").textContent=fmt(a.trackers);
  const p=currentDays===7?"past 7 days":"past 30 days";
  byId("rpt-total-scans-sub").textContent="In the "+p;
  byId("rpt-safe-sub").textContent="Clean ("+p+")";
  byId("rpt-threats-sub").textContent="Malware: "+fmt(a.malware)+" · Malicious: "+fmt(a.phishing);
  byId("rpt-suspicious-sub").textContent="Flagged ("+p+")";
  byId("rpt-ads-sub").textContent="Ads blocked ("+p+")";
  byId("rpt-trackers-sub").textContent="Trackers stopped ("+p+")";
}

// Daily bars for both 7 and 30 days.
// Color mapping required by user:
// Safe = green, Malicious = orange, Malware = red.
function renderBarChart(daily){
  const c=byId("daily-bar-chart");
  if(!c) return;
  const backBtn=byId("btn-chart-back");
  const show30Weekly=currentDays===30&&chartDrillWeekIndex===null;
  let bars=[];

  if(show30Weekly){
    const weeks=aggregateCalendarWeeksFromDaily(daily,30);
    const source=weeks.length?weeks:aggregateFallbackWeeks(daily);
    bars=source.map(w=>({
      date:w.start,
      label:w.label,
      full:w.full,
      safe:w.safe,
      malicious:w.malicious,
      malware:w.malware,
      weekIndex:w.index,
      clickable:true
    }));
  }else if(currentDays===30&&chartDrillWeekIndex!==null){
    const weeksRaw=aggregateCalendarWeeksFromDaily(daily,30);
    const weeks=weeksRaw.length?weeksRaw:aggregateFallbackWeeks(daily);
    const selected=weeks[chartDrillWeekIndex]||weeks[0];
    if(selected){
      bars=selected.items.map((d,i)=>({
        date:d.date,
        label:dayLabel(d.date),
        dateText:dateShort(d.date),
        full:dayLabelFull(d.date),
        safe:n(d.safe),
        malicious:n(d.suspicious)+n(d.phishing),
        malware:n(d.malware),
        i,
        dim:!d.inRange
      }));
    }
  }else{
    bars=daily.map((d,i)=>({
      date:d.date,
      label:dayLabel(d.date),
      full:dayLabelFull(d.date),
      safe:n(d.safe),
      malicious:n(d.suspicious)+n(d.phishing),
      malware:n(d.malware),
      i
    }));
  }

  const totals=bars.map(b=>b.safe+b.malicious+b.malware);
  const mx=Math.max(1,...totals);
  const minPx=4;
  const maxPx=132;

  c.innerHTML=bars.map((b,idx)=>{
    const total=b.safe+b.malicious+b.malware;
    const h=Math.max(minPx,Math.round((total/mx)*maxPx));
    const safeH=total>0?Math.max(1,Math.round((b.safe/total)*h)):0;
    const maliciousH=total>0?Math.max(1,Math.round((b.malicious/total)*h)):0;
    const malwareH=Math.max(0,h-safeH-maliciousH);
    const showLabel=true;
    const barWidth=show30Weekly?"w-[26px]":(currentDays===30?"w-[12px]":"w-full");
    const clickableClass=b.clickable?"cursor-pointer hover:brightness-110":"";
    const dimStyle=b.dim?"opacity:0.35;":"";

    return `<div class="flex-1 h-full flex flex-col justify-end items-center self-end">
      <div class="${barWidth} max-w-[30px] rounded-t-sm overflow-hidden bg-white/5 relative group ${clickableClass}" style="height:${h}px;${dimStyle}" data-week-index="${b.weekIndex ?? ""}"
        title="${b.full}\nSafe: ${b.safe}\nMalicious: ${b.malicious}\nMalware: ${b.malware}">
        <div style="height:${safeH}px;background:#39ff14;"></div>
        <div style="height:${maliciousH}px;background:#ff9800;"></div>
        <div style="height:${malwareH}px;background:#ff4444;"></div>
      </div>
      <div class="pt-2 pb-0 flex flex-col items-center gap-1 min-h-[36px]">
        <span class="text-xs font-semibold text-outline h-4 leading-none">${showLabel?esc(b.label):""}</span>
        ${b.dateText?`<span class="text-[10px] text-outline/90 leading-none font-medium">${esc(b.dateText)}</span>`:""}
      </div>
    </div>`;
  }).join("");

  if(show30Weekly){
    Array.from(c.querySelectorAll("[data-week-index]")).forEach((el)=>{
      const idx=n(el.getAttribute("data-week-index"));
      if(Number.isFinite(idx)){
        el.addEventListener("click",()=>{
          chartDrillWeekIndex=idx;
          renderAll();
        });
      }
    });
  }

  const pl=byId("chart-period-label");
  if(pl){
    if(currentDays===7) pl.textContent="Daily Summary (7 Days)";
    else if(show30Weekly) pl.textContent="Weekly Summary (30 Days)";
    else pl.textContent=`Week ${chartDrillWeekIndex+1} Daily Breakdown`;
  }
  if(backBtn){
    backBtn.classList.toggle("hidden", !(currentDays===30&&chartDrillWeekIndex!==null));
  }
}

function renderDonut(a){
  const canvas=byId("donut-canvas"),legend=byId("donut-legend");
  if(!canvas||!legend) return;
  const ctx=canvas.getContext("2d"),dpr=window.devicePixelRatio||1,sz=160;
  canvas.width=sz*dpr;canvas.height=sz*dpr;
  canvas.style.width=sz+"px";canvas.style.height=sz+"px";
  ctx.setTransform(dpr,0,0,dpr,0,0);

  const segs=[
    {l:"Malware",v:a.malware,c:"#ff4444"},
    {l:"Malicious",v:a.phishing,c:"#ff9800"},
    {l:"Suspicious",v:a.suspicious,c:"#ff9800"},
    {l:"Ads",v:a.ads,c:"#00d2ff"},
    {l:"Trackers",v:a.trackers,c:"#c084fc"},
    {l:"Safe",v:a.safe,c:"#39ff14"}
  ];
  const tot=segs.reduce((s,x)=>s+x.v,0)||1;
  const cx=sz/2,cy=sz/2,r=62,lw=14;
  ctx.clearRect(0,0,sz,sz);
  ctx.beginPath();ctx.arc(cx,cy,r,0,Math.PI*2);ctx.strokeStyle="rgba(255,255,255,0.05)";ctx.lineWidth=lw;ctx.stroke();
  let ang=-Math.PI/2;
  segs.forEach(s=>{
    if(s.v<=0) return;
    const sw=(s.v/tot)*Math.PI*2;
    ctx.beginPath();ctx.arc(cx,cy,r,ang,ang+sw);ctx.strokeStyle=s.c;ctx.lineWidth=lw;ctx.lineCap="round";ctx.stroke();
    ang+=sw;
  });
  ctx.fillStyle="#dfe2ef";ctx.font="bold 20px Inter,sans-serif";ctx.textAlign="center";
  ctx.fillText(fmt(tot),cx,cy+2);
  ctx.fillStyle="#859399";ctx.font="600 8px Inter,sans-serif";ctx.fillText("TOTAL",cx,cy+14);

  legend.innerHTML=segs.filter(s=>s.v>0).map(s=>{
    const pct=((s.v/tot)*100).toFixed(1);
    return `<div class="flex items-center justify-between">
      <div class="flex items-center gap-2"><span class="w-2 h-2 rounded-full" style="background:${s.c}"></span>
      <span class="text-xs text-on-surface-variant">${s.l}</span></div>
      <span class="text-xs font-bold">${pct}%</span></div>`;
  }).join("");
}

function sevInfo(l){
  if(l==="ad") return {t:"Blocked",i:"block",c:"text-[#00d2ff]"};
  if(l==="tracker") return {t:"Blocked",i:"visibility_off",c:"text-[#c084fc]"};
  if(l==="malware") return {t:"High",i:"error",c:"text-error"};
  if(l==="phishing") return {t:"Med",i:"warning",c:"text-[#ff9800]"};
  if(l==="suspicious") return {t:"Med",i:"info",c:"text-[#ff9800]"};
  return {t:"Low",i:"check_circle",c:"text-[#39ff14]"};
}

function renderTable(hist){
  const tbody=byId("incident-tbody"),cl=byId("table-count-label"),fi=byId("table-footer-info"),bm=byId("btn-load-more");
  if(!tbody) return;
  let items=hist;
  if(currentFilter!=="all") items=items.filter(i=>(i.label||"safe")===currentFilter);
  const search=(byId("report-search")?.value||"").toLowerCase().trim();
  if(search) items=items.filter(i=>(i.url||"").toLowerCase().includes(search)||(i.label||"").toLowerCase().includes(search));
  const total=items.length, visible=items.slice(0,visibleRows);
  if(cl) cl.textContent="Showing "+visible.length+" of "+total+" Nodes";
  if(fi) fi.textContent=total+" incidents in the last "+currentDays+" days";
  if(bm) bm.style.display=visibleRows<total?"inline":"none";
  if(!visible.length){
    tbody.innerHTML='<tr><td colspan="5" class="px-8 py-12 text-center text-outline text-sm">No incidents found for the selected period.</td></tr>';
    return;
  }
  tbody.innerHTML=visible.map(item=>{
    const l=item.label||"safe",sv=sevInfo(l),ts=fmtDate(item.timestamp);
    const action=item.action || (l==="safe"?"Allowed":"Detected");
    const dotColor=l==="malware"?"bg-[#ff4444] animate-pulse":(l==="phishing"||l==="suspicious"?"bg-[#ff9800]":(l==="ad"||l==="tracker"?"bg-[#00d2ff]":"bg-[#39ff14]"));
    const badge=l==="malware"?"bg-error-container/10 border-error-container/20 text-error-container":
      (l==="phishing"||l==="suspicious"?"bg-[#ff9800]/10 border-[#ff9800]/30 text-[#ffcc80]":(l==="ad"||l==="tracker"?"bg-[#00d2ff]/10 border-[#00d2ff]/30 text-[#a5e7ff]":"bg-[#39ff14]/10 border-[#39ff14]/30 text-[#b9ff9f]"));
    return `<tr class="hover:bg-surface-container-highest/40 transition-colors">
      <td class="px-8 py-5"><div class="flex items-center gap-3">
        <div class="w-2 h-2 rounded-full ${dotColor}"></div>
        <span class="font-mono text-xs text-on-surface tracking-tight">${esc((item.url||"-").slice(0,80))}</span>
      </div></td>
      <td class="px-6 py-5"><span class="px-2 py-1 ${badge} text-[10px] font-bold rounded uppercase border">${esc(l)}</span></td>
      <td class="px-6 py-5"><div class="flex items-center gap-1.5 ${sv.c}">
        <span class="material-symbols-outlined text-sm" style="font-variation-settings:'FILL' 1;">${sv.i}</span>
        <span class="text-xs font-bold">${sv.t}</span></div></td>
      <td class="px-6 py-5"><span class="text-xs font-medium py-1 px-3 bg-surface-container-highest rounded-full border border-outline-variant/10">${action}</span></td>
      <td class="px-8 py-5 text-right"><span class="text-xs text-outline tabular-nums">${esc(ts)}</span></td>
    </tr>`;
  }).join("");
}

function pdfEsc(s){return String(s||"").replace(/[\\()]/g,m=>"\\"+m).replace(/[^\x09\x0A\x0D\x20-\x7E]/g," ")}
function splitText(text,max){
  const words=String(text||"").split(/\s+/),lines=[];let line="";
  words.forEach(w=>{if((line+" "+w).trim().length>max){if(line)lines.push(line);line=w}else line=(line+" "+w).trim();});
  if(line)lines.push(line);
  return lines.length?lines:[""];
}
function makePdfLine(text,x,y,size=10,font="F1"){
  return `BT /${font} ${size} Tf ${x} ${y} Td (${pdfEsc(text)}) Tj ET\n`;
}
function genPdf(agg,hist,daily){
  const p=currentDays===7?"Last 7 Days":"Last 30 Days",now=new Date().toLocaleString();
  const pages=[];let stream="",y=780;
  const add=(text,x=48,size=10,font="F1")=>{stream+=makePdfLine(text,x,y,size,font);y-=size+6;};
  const newPage=()=>{pages.push(stream);stream="";y=780;};
  const line=()=>{stream+=`0.78 0.86 0.92 RG 48 ${y} m 548 ${y} l S\n`;y-=18;};
  add("Sentinel AI - Intelligence Report",48,22,"F2");
  add(`Period: ${p}    Generated: ${now}`,48,10);
  line();
  add("Summary",48,15,"F2");
  [
    ["Total Scans",agg.scans],["Safe",agg.safe],["Malware",agg.malware],["Malicious",agg.phishing],
    ["Suspicious",agg.suspicious],["Ads Blocked",agg.ads],["Trackers Blocked",agg.trackers]
  ].forEach((r,idx)=>{
    const x=48+(idx%2)*245;if(idx%2===0&&idx>0)y-=8;
    stream+=`0.07 0.09 0.13 rg ${x} ${y-18} 220 30 re f\n`;
    stream+=makePdfLine(r[0],x+10,y,9,"F2");
    stream+=makePdfLine(fmt(r[1]),x+150,y,12,"F2");
    if(idx%2===1)y-=36;
  });
  y-=42;add("Daily Breakdown",48,15,"F2");
  add("Day        Scans   Safe   Malware   Malicious   Suspicious   Ads   Trackers",48,9,"F2");
  daily.forEach(d=>{
    if(y<70)newPage();
    add(`${dayLabelFull(d.date).padEnd(12)} ${String(d.scans).padStart(5)} ${String(d.safe).padStart(6)} ${String(d.malware).padStart(8)} ${String(d.phishing).padStart(11)} ${String(d.suspicious).padStart(12)} ${String(d.ads).padStart(6)} ${String(d.trackers).padStart(9)}`,48,8);
  });
  y-=14;add("Incident Log",48,15,"F2");
  add("Type          Severity   Action     Date",48,9,"F2");
  hist.slice(0,140).forEach(i=>{
    if(y<90)newPage();
    const l=i.label||"safe",sv=sevInfo(l),action=i.action||(l==="safe"?"Allowed":"Detected");
    add(`${l.toUpperCase().padEnd(13)} ${sv.t.padEnd(10)} ${action.padEnd(10)} ${fmtDate(i.timestamp)}`,48,8,"F2");
    splitText(i.url||"-",96).slice(0,2).forEach(part=>add(part,64,7));
    y-=4;
  });
  if(hist.length>140)add(`More incidents available in Excel export: ${hist.length-140}`,48,9);
  newPage();
  const objects=[
    "<< /Type /Catalog /Pages 2 0 R >>",
    `<< /Type /Pages /Kids [${pages.map((_,i)=>`${3+i*2} 0 R`).join(" ")}] /Count ${pages.length} >>`
  ];
  pages.forEach((content,i)=>{
    const pageObj=3+i*2,contentObj=pageObj+1;
    objects.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> /F2 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> >> >> /Contents ${contentObj} 0 R >>`);
    objects.push(`<< /Length ${content.length} >>\nstream\n${content}endstream`);
  });
  let pdf="%PDF-1.4\n",offsets=[0];
  objects.forEach((obj,i)=>{offsets.push(pdf.length);pdf+=`${i+1} 0 obj\n${obj}\nendobj\n`;});
  const xref=pdf.length;
  pdf+=`xref\n0 ${objects.length+1}\n0000000000 65535 f \n`;
  offsets.slice(1).forEach(o=>{pdf+=String(o).padStart(10,"0")+" 00000 n \n";});
  pdf+=`trailer\n<< /Size ${objects.length+1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF`;
  return pdf;
}

function genCsv(agg,hist,daily){
  let c="\uFEFF";const p=currentDays===7?"Last 7 Days":"Last 30 Days";
  c+=`Sentinel AI Report - ${p}\nGenerated,${new Date().toLocaleString()}\n\n`;
  c+="SUMMARY\nMetric,Value\n";
  c+=`Total Scans,${agg.scans}\nSafe,${agg.safe}\nMalware,${agg.malware}\nMalicious,${agg.phishing}\n`;
  c+=`Suspicious,${agg.suspicious}\nAds Blocked,${agg.ads}\nTrackers,${agg.trackers}\n\n`;
  c+="DAILY BREAKDOWN\nDate,Scans,Safe,Threats,Malware,Malicious,Suspicious,Ads,Trackers\n";
  daily.forEach(d=>{c+=`${d.date},${d.scans},${d.safe},${d.threat},${d.malware},${d.phishing},${d.suspicious},${d.ads},${d.trackers}\n`;});
  c+="\nINCIDENT LOG\nURL,Type,Severity,Action,Risk,Date\n";
  hist.forEach(i=>{
    const l=i.label||"safe";
    c+=`\"${String(i.url||"-").replace(/\"/g,'\"\"')}\",${l.toUpperCase()},${sevInfo(l).t},${i.action||(l==="safe"?"Allowed":"Detected")},${n(i.risk)},${fmtDate(i.timestamp)}\n`;
  });
  return c;
}

function downloadFile(content,name,type){
  const b=new Blob([content],{type});const u=URL.createObjectURL(b);
  const a=document.createElement("a");a.href=u;a.download=name;a.click();URL.revokeObjectURL(u);
}

function renderAll(){
  const ad=allStats.activity_daily||{};
  const {agg,daily}=aggregatePeriod(ad,currentDays);
  const hist=mergedIncidentRows(currentDays);
  renderStats(agg);renderBarChart(daily);renderDonut(agg);renderTable(hist);
  byId("btn-download-pdf").onclick=()=>downloadFile(genPdf(agg,hist,daily),`sentinel_report_${currentDays}d_${dayKey()}.pdf`,"application/pdf");
  byId("btn-download-excel").onclick=()=>downloadFile(genCsv(agg,hist,daily),`sentinel_report_${currentDays}d_${dayKey()}.csv`,"text/csv;charset=utf-8");
}

function setDays(d){
  currentDays=d;visibleRows=25;chartDrillWeekIndex=null;
  const b7=byId("btn-7d"),b30=byId("btn-30d");
  if(d===7){
    b7.className="px-4 py-1.5 text-xs font-semibold rounded-md bg-surface-variant text-primary shadow-sm transition-all cursor-pointer";
    b30.className="px-4 py-1.5 text-xs font-semibold rounded-md text-on-surface-variant hover:text-on-surface transition-all cursor-pointer";
  } else {
    b30.className="px-4 py-1.5 text-xs font-semibold rounded-md bg-surface-variant text-primary shadow-sm transition-all cursor-pointer";
    b7.className="px-4 py-1.5 text-xs font-semibold rounded-md text-on-surface-variant hover:text-on-surface transition-all cursor-pointer";
  }
  renderAll();
}

document.addEventListener("DOMContentLoaded",async()=>{
  allStats=await SentinelUI.getStats();
  byId("btn-7d").addEventListener("click",()=>setDays(7));
  byId("btn-30d").addEventListener("click",()=>setDays(30));
  byId("btn-chart-back")?.addEventListener("click",()=>{chartDrillWeekIndex=null;renderAll();});
  const dd=byId("download-dropdown"),dt=byId("btn-download-toggle");
  if(dt&&dd){
    dt.addEventListener("click",e=>{e.stopPropagation();dd.classList.toggle("open");});
    document.addEventListener("click",()=>dd.classList.remove("open"));
    dd.querySelector(".download-dropdown-menu")?.addEventListener("click",()=>dd.classList.remove("open"));
  }
  byId("table-filter-type").addEventListener("change",e=>{currentFilter=e.target.value;visibleRows=25;renderTable(mergedIncidentRows(currentDays));});
  byId("btn-load-more").addEventListener("click",()=>{visibleRows+=25;renderTable(mergedIncidentRows(currentDays));});
  const se=byId("report-search");
  if(se){
    let debounce;
    se.addEventListener("input",()=>{clearTimeout(debounce);debounce=setTimeout(()=>renderTable(mergedIncidentRows(currentDays)),300);});
  }
  renderAll();
  setInterval(async()=>{allStats=await SentinelUI.getStats();renderAll();},5000);
  if(typeof chrome!=="undefined"&&chrome.storage?.onChanged){
    chrome.storage.onChanged.addListener((ch,ar)=>{
      if(ar!=="local")return;
      if(ch.scan_history||ch.activity_daily||ch.total_scans||ch.ad_block_log){
        SentinelUI.getStats().then(s=>{allStats=s;renderAll();});
      }
    });
  }
});
