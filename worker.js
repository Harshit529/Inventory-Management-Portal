const COOKIE = "fc_session";
const DAY = 86400;

const headers = {"content-type":"application/json; charset=utf-8","cache-control":"no-store"};
const json = (data, status=200, extra={}) => new Response(JSON.stringify(data), {status, headers:{...headers,...extra}});
const page = () => new Response(HTML, {headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store"}});
const n = v => { const x=Number(v); return Number.isFinite(x) && x>=0 ? x : 0; };
const today = () => new Date().toISOString().slice(0,10);

function getCookie(req) {
  const s=req.headers.get("Cookie")||"";
  const p=s.split(";").map(x=>x.trim()).find(x=>x.startsWith(COOKIE+"="));
  return p ? decodeURIComponent(p.slice(COOKIE.length+1)) : "";
}
async function isAuthed(req,env) {
  const token=getCookie(req);
  if(!token) return false;
  return !!(await env.DB.prepare("SELECT token FROM sessions WHERE token=? AND expires_at>?")
    .bind(token,Math.floor(Date.now()/1000)).first());
}
async function auth(req,env) {
  return await isAuthed(req,env) ? null : json({error:"Please login first."},401);
}
async function api(req,env) {
  const u=new URL(req.url), p=u.pathname, method=req.method;
  if(p==="/api/login" && method==="POST") {
    if(!env.APP_PASSWORD) return json({error:"Worker secret APP_PASSWORD is not configured."},500);
    const b=await req.json().catch(()=>({}));
    if(b.password!==env.APP_PASSWORD) return json({error:"Incorrect password."},401);
    const token=crypto.randomUUID(), exp=Math.floor(Date.now()/1000)+7*DAY;
    await env.DB.prepare("INSERT INTO sessions(token,expires_at) VALUES(?,?)").bind(token,exp).run();
    return json({ok:true},200,{"set-cookie":`${COOKIE}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${7*DAY}`});
  }
  if(p==="/api/logout" && method==="POST") {
    const token=getCookie(req);
    if(token) await env.DB.prepare("DELETE FROM sessions WHERE token=?").bind(token).run();
    return json({ok:true},200,{"set-cookie":`${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`});
  }
  const denied=await auth(req,env); if(denied) return denied;

  if(p==="/api/materials" && method==="GET") {
    return json((await env.DB.prepare("SELECT * FROM materials ORDER BY name").all()).results);
  }
  if(p==="/api/materials" && method==="POST") {
    const b=await req.json().catch(()=>({}));
    if(!b.name?.trim() || !b.unit?.trim()) return json({error:"Material name and unit are required."},400);
    try {
      const r=await env.DB.prepare("INSERT INTO materials(name,unit,default_rate) VALUES(?,?,?)")
        .bind(b.name.trim(),b.unit.trim(),n(b.rate)).run();
      return json({ok:true,id:r.meta.last_row_id});
    } catch(e) { return json({error:"Material already exists, or could not be saved."},400); }
  }
  if(p==="/api/issues" && method==="GET") {
    const d=u.searchParams.get("date")||today();
    return json((await env.DB.prepare(`SELECT i.*,m.name material_name FROM issues i
      JOIN materials m ON m.id=i.material_id WHERE i.for_date=? ORDER BY i.issue_date DESC,i.id DESC`)
      .bind(d).all()).results);
  }
  if(p==="/api/issues" && method==="POST") {
    const b=await req.json().catch(()=>({}));
    if(!b.issue_date || !b.for_date || !Number(b.material_id) || n(b.quantity)<=0)
      return json({error:"Enter issue date, production date, material and quantity greater than zero."},400);
    const r=await env.DB.prepare(`INSERT INTO issues(issue_date,for_date,material_id,quantity,unit,rate,notes)
      VALUES(?,?,?,?,?,?,?)`).bind(b.issue_date,b.for_date,Number(b.material_id),n(b.quantity),
      b.unit||"",n(b.rate),b.notes||"").run();
    return json({ok:true,id:r.meta.last_row_id});
  }
  if(p==="/api/batches" && method==="GET") {
    const d=u.searchParams.get("date")||today();
    return json((await env.DB.prepare(`SELECT b.*,
      (SELECT COALESCE(SUM(amount),0) FROM consumption c WHERE c.batch_id=b.id) cost,
      (SELECT COALESCE(SUM(people_served),0) FROM batch_food f WHERE f.batch_id=b.id) people
      FROM batches b WHERE production_date=? ORDER BY id DESC`).bind(d).all()).results);
  }
  if(p==="/api/batches" && method==="POST") {
    const b=await req.json().catch(()=>({}));
    if(!b.production_date || !b.session_name?.trim() || !b.food_name?.trim())
      return json({error:"Production date, session and food item are required."},400);
    const items=Array.isArray(b.consumption)?b.consumption:[];
    for(const x of items) if(x.name?.trim() && n(x.quantity)>0 && (!x.unit || x.rate===undefined))
      return json({error:"Consumption format needs material, quantity, unit and rate."},400);
    const r=await env.DB.prepare("INSERT INTO batches(production_date,session_name,notes) VALUES(?,?,?)")
      .bind(b.production_date,b.session_name.trim(),b.notes||"").run();
    const id=r.meta.last_row_id;
    const stmts=[env.DB.prepare(`INSERT INTO batch_food(batch_id,food_name,prepared_qty,unit,packets,people_served,
      leftover_qty,wastage_qty,wastage_unit,wastage_reason) VALUES(?,?,?,?,?,?,?,?,?,?)`)
      .bind(id,b.food_name.trim(),n(b.prepared_qty),b.unit||"kg",Math.floor(n(b.packets)),
        Math.floor(n(b.people_served)),n(b.leftover_qty),n(b.wastage_qty),b.wastage_unit||b.unit||"kg",b.wastage_reason||"")];
    for(const x of items.filter(x=>x.name?.trim()&&n(x.quantity)>0)) {
      const q=n(x.quantity), rate=n(x.rate);
      stmts.push(env.DB.prepare("INSERT INTO consumption(batch_id,material_name,quantity,unit,rate,amount) VALUES(?,?,?,?,?,?)")
        .bind(id,x.name.trim(),q,x.unit||"",rate,q*rate));
    }
    await env.DB.batch(stmts);
    return json({ok:true,id});
  }
  if(p==="/api/report" && method==="GET") {
    const d=u.searchParams.get("date")||today();
    const [issues,batches,foods,consumptions]=await Promise.all([
      env.DB.prepare(`SELECT i.*,m.name material_name FROM issues i JOIN materials m ON m.id=i.material_id WHERE i.for_date=? ORDER BY i.id`).bind(d).all(),
      env.DB.prepare(`SELECT b.*,(SELECT COALESCE(SUM(amount),0) FROM consumption c WHERE c.batch_id=b.id) cost FROM batches b WHERE production_date=? ORDER BY id`).bind(d).all(),
      env.DB.prepare(`SELECT f.*,b.session_name FROM batch_food f JOIN batches b ON b.id=f.batch_id WHERE b.production_date=? ORDER BY f.id`).bind(d).all(),
      env.DB.prepare(`SELECT c.*,b.session_name FROM consumption c JOIN batches b ON b.id=c.batch_id WHERE b.production_date=? ORDER BY c.id`).bind(d).all()
    ]);
    const sum=(a,k)=>a.reduce((s,x)=>s+n(x[k]),0);
    return json({date:d,issues:issues.results,batches:batches.results,foods:foods.results,consumptions:consumptions.results,
      totals:{issued_value:issues.results.reduce((s,x)=>s+n(x.quantity)*n(x.rate),0),
        cost:sum(consumptions.results,"amount"),people:sum(foods.results,"people_served"),
        packets:sum(foods.results,"packets"),prepared:sum(foods.results,"prepared_qty"),
        leftover:sum(foods.results,"leftover_qty"),wastage:sum(foods.results,"wastage_qty")}});
  }
  if(p==="/api/export" && method==="GET") {
    const d=u.searchParams.get("date")||today();
    const report=await (await api(new Request(new URL("/api/report?date="+d,req.url),{headers:req.headers}),env)).json();
    const esc=x=>'"'+String(x??"").replace(/"/g,'""')+'"';
    const t=report.totals;
    const rows=[["Food Costing Report",d],[],["SUMMARY","VALUE"],
      ["Actual material consumption cost (INR)",t.cost],["People served",t.people],["Packets prepared",t.packets],
      ["Prepared quantity (mixed units; see food detail)",t.prepared],["Leftover quantity (mixed units; see food detail)",t.leftover],
      ["Wastage quantity (mixed units; see food detail)",t.wastage],[],
      ["RATION ISSUES"],["Issue date","For production date","Material","Quantity","Unit","Rate INR","Value INR","Notes"],
      ...report.issues.map(x=>[x.issue_date,x.for_date,x.material_name,x.quantity,x.unit,x.rate,n(x.quantity)*n(x.rate),x.notes]),
      [],["PRODUCTION"],["Session","Food item","Prepared quantity","Unit","Packets","People served","Leftover","Wastage","Wastage unit","Wastage reason"],
      ...report.foods.map(x=>[x.session_name,x.food_name,x.prepared_qty,x.unit,x.packets,x.people_served,x.leftover_qty,x.wastage_qty,x.wastage_unit,x.wastage_reason]),
      [],["ACTUAL CONSUMPTION"],["Session","Material","Quantity","Unit","Rate INR","Amount INR"],
      ...report.consumptions.map(x=>[x.session_name,x.material_name,x.quantity,x.unit,x.rate,x.amount])];
    const csv="\uFEFF"+rows.map(row=>row.map(esc).join(",")).join("\r\n");
    return new Response(csv,{headers:{"content-type":"text/csv; charset=utf-8",
      "content-disposition":`attachment; filename="food-costing-${d}.csv"`}});
  }
  return json({error:"Route not found."},404);
}

const HTML = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Food Costing Manager</title><style>
*{box-sizing:border-box}body{margin:0;background:#f4f6fa;color:#172033;font:15px system-ui,Arial}.wrap{max-width:1150px;margin:auto;padding:20px}
.card{background:#fff;border:1px solid #e5e9f1;border-radius:14px;padding:17px;margin:12px 0}.top,.line{display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap}
h1{font-size:23px;margin:0}.muted{color:#697586;font-size:13px}.tabs{display:flex;gap:8px;flex-wrap:wrap;margin:18px 0}
button{border:0;border-radius:9px;padding:11px 14px;background:#e9edf5;color:#233047;font-weight:650;cursor:pointer}
.primary{background:#2459d6;color:#fff}.tab.active{background:#2459d6;color:#fff}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px}
.form{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:11px}label{display:block;font-size:12px;color:#687386;margin-bottom:5px}
input,select,textarea{width:100%;border:1px solid #d7deea;border-radius:8px;padding:10px;font:inherit;background:#fff}textarea{min-height:75px}
.stat{font-size:25px;font-weight:800;margin-top:4px}.hidden{display:none!important}.msg{font-size:13px;margin-top:8px;color:#a12620}.ok{color:#087443}
.scroll{overflow:auto}table{border-collapse:collapse;width:100%;min-width:550px;font-size:13px}td,th{text-align:left;padding:9px;border-bottom:1px solid #edf0f5}th{background:#f8f9fb;color:#667085}
.login{max-width:400px;margin:12vh auto}.section-title{font-size:18px;font-weight:750;margin:2px 0 13px}
</style></head><body>
<div id="login" class="wrap login card"><h1>🍲 Food Costing Manager</h1><p class="muted">Daily ration, production, consumption and wastage records.</p>
<label>App password</label><input id="password" type="password" placeholder="Enter app password">
<button class="primary" style="width:100%;margin-top:12px" onclick="login()">Login</button><div id="loginMsg" class="msg"></div></div>
<div id="app" class="wrap hidden"><div class="top"><div><h1>🍲 Food Costing Manager</h1><div class="muted">Issue → Production → Consumption → Leftover → Wastage</div></div>
<div class="line"><input id="date" type="date"><button onclick="loadAll()">Load date</button><button onclick="logout()">Logout</button></div></div>
<div class="tabs"><button class="tab active" data-tab="dashboard" onclick="tab('dashboard')">Dashboard</button><button class="tab" data-tab="issue" onclick="tab('issue')">Ration Issue</button><button class="tab" data-tab="production" onclick="tab('production')">Production</button><button class="tab" data-tab="materials" onclick="tab('materials')">Materials</button><button class="tab" data-tab="reports" onclick="tab('reports')">Reports & Excel</button></div>
<section id="dashboard"><div id="stats" class="grid"></div><div class="card"><div class="section-title">Daily activity</div><div id="activity" class="muted"></div></div><div class="card"><div class="section-title">Suggestions</div><div id="tips" class="muted">Add records to generate suggestions.</div></div></section>
<section id="issue" class="hidden"><div class="card"><div class="section-title">Issue ration / raw material</div><div class="form">
<div><label>Issue date</label><input id="issueDate" type="date"></div><div><label>For production date</label><input id="forDate" type="date"></div>
<div><label>Material</label><select id="issueMaterial"></select></div><div><label>Quantity</label><input id="issueQty" type="number" min="0.001" step="any"></div>
<div><label>Unit</label><input id="issueUnit" placeholder="kg / litre / pcs"></div><div><label>Rate per unit (₹)</label><input id="issueRate" type="number" min="0" step="any"></div></div>
<label style="margin-top:10px">Notes</label><input id="issueNotes" placeholder="Optional"><button class="primary" style="margin-top:12px" onclick="saveIssue()">Save issue entry</button><div id="issueMsg" class="msg"></div></div>
<div class="card"><div class="section-title">Issues for selected production date</div><div id="issuesTable" class="scroll"></div></div></section>
<section id="production" class="hidden"><div class="card"><div class="section-title">Add one food item in one production session</div><div class="muted">Same session mein multiple food items ke liye har item ki separate entry save karein.</div>
<div class="form" style="margin-top:12px"><div><label>Production date</label><input id="prodDate" type="date"></div><div><label>Session / time</label><select id="session"><option>Morning</option><option>Breakfast</option><option>Lunch</option><option>Afternoon</option><option>Evening</option><option>Dinner</option><option>Night</option><option>Extra session</option></select></div>
<div><label>Food item</label><input id="foodName" placeholder="Rice / Dal / Sabzi / Roti"></div><div><label>Prepared quantity</label><input id="preparedQty" type="number" min="0" step="any"></div>
<div><label>Unit</label><input id="foodUnit" value="kg"></div><div><label>Packets prepared</label><input id="packets" type="number" min="0" step="1"></div>
<div><label>People served / ate</label><input id="people" type="number" min="0" step="1"></div><div><label>Leftover quantity</label><input id="leftover" type="number" min="0" step="any"></div>
<div><label>Wastage quantity</label><input id="wastage" type="number" min="0" step="any"></div><div><label>Wastage unit</label><input id="wasteUnit" value="kg"></div></div>
<label style="margin-top:10px">Wastage reason</label><input id="wasteReason" placeholder="Over-preparation / spoilage / serving loss">
<label style="margin-top:10px">Actual raw materials consumed (one per line: Material, quantity, unit, rate)</label>
<textarea id="consumption" placeholder="Rice, 12, kg, 50&#10;Dal, 5, kg, 110&#10;Oil, 2, litre, 140"></textarea>
<div class="muted">Yahan actual consumption enter karein, issue quantity nahi. Cost = quantity × rate.</div>
<label style="margin-top:10px">Notes</label><input id="prodNotes" placeholder="Optional">
<button class="primary" style="margin-top:12px" onclick="saveBatch()">Save production entry</button><div id="prodMsg" class="msg"></div></div>
<div class="card"><div class="section-title">Production sessions for selected date</div><div id="batchesTable" class="scroll"></div></div></section>
<section id="materials" class="hidden"><div class="card"><div class="section-title">Add material</div><div class="form"><div><label>Material name</label><input id="matName" placeholder="Rice"></div><div><label>Unit</label><input id="matUnit" placeholder="kg"></div><div><label>Default rate (₹)</label><input id="matRate" type="number" min="0" step="any"></div></div><button class="primary" style="margin-top:12px" onclick="saveMaterial()">Add material</button><div id="matMsg" class="msg"></div></div><div class="card"><div class="section-title">Saved materials</div><div id="materialsTable" class="scroll"></div></div></section>
<section id="reports" class="hidden"><div class="card"><div class="section-title">Selected date report</div><p class="muted">Export downloads an Excel-compatible CSV file that opens in Microsoft Excel.</p><button class="primary" onclick="exportExcel()">⬇ Export selected date</button><div id="reportView" style="margin-top:15px"></div></div></section>
</div>
<script>
const $=id=>document.getElementById(id);let mats=[];const localToday=()=>{const d=new Date();return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,10)};
const d0=localToday();['date','issueDate','forDate','prodDate'].forEach(id=>$(id).value=d0);
async function req(path,opt={}){const r=await fetch(path,{...opt,headers:{'content-type':'application/json',...(opt.headers||{})}});if(!r.ok){const e=await r.json().catch(()=>({error:'Request failed'}));throw Error(e.error||'Request failed')}return r}
async function login(){try{await req('/api/login',{method:'POST',body:JSON.stringify({password:$('password').value})});$('login').classList.add('hidden');$('app').classList.remove('hidden');await loadAll()}catch(e){$('loginMsg').textContent=e.message}}
async function logout(){await req('/api/logout',{method:'POST'});location.reload()}
function tab(id){document.querySelectorAll('section').forEach(x=>x.classList.add('hidden'));$(id).classList.remove('hidden');document.querySelectorAll('.tab').forEach(x=>x.classList.toggle('active',x.dataset.tab===id))}
const money=x=>'₹'+Number(x||0).toLocaleString('en-IN',{maximumFractionDigits:2});
function makeTable(rows,cols){if(!rows.length)return '<p class="muted">No entries yet.</p>';return '<table><thead><tr>'+cols.map(c=>'<th>'+c[1]+'</th>').join('')+'</tr></thead><tbody>'+rows.map(r=>'<tr>'+cols.map(c=>'<td>'+String(r[c[0]]??'—').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')+'</td>').join('')+'</tr>').join('')+'</tbody></table>'}
async function loadMaterials(){mats=await(await req('/api/materials')).json();$('issueMaterial').innerHTML=mats.map(m=>'<option value="'+m.id+'" data-unit="'+m.unit+'" data-rate="'+m.default_rate+'">'+m.name+'</option>').join('');$('materialsTable').innerHTML=makeTable(mats,[['name','Material'],['unit','Unit'],['default_rate','Default rate ₹']]);if(mats.length){$('issueUnit').value=mats[0].unit;$('issueRate').value=mats[0].default_rate}}
$('issueMaterial').addEventListener('change',()=>{const o=$('issueMaterial').selectedOptions[0];if(o){$('issueUnit').value=o.dataset.unit;$('issueRate').value=o.dataset.rate}});
async function saveMaterial(){try{await req('/api/materials',{method:'POST',body:JSON.stringify({name:$('matName').value,unit:$('matUnit').value,rate:$('matRate').value})});$('matMsg').textContent='Material saved.';$('matMsg').className='msg ok';['matName','matUnit','matRate'].forEach(x=>$(x).value='');await loadMaterials()}catch(e){$('matMsg').textContent=e.message}}
async function saveIssue(){try{await req('/api/issues',{method:'POST',body:JSON.stringify({issue_date:$('issueDate').value,for_date:$('forDate').value,material_id:$('issueMaterial').value,quantity:$('issueQty').value,unit:$('issueUnit').value,rate:$('issueRate').value,notes:$('issueNotes').value})});$('issueMsg').textContent='Issue entry saved.';$('issueMsg').className='msg ok';$('issueQty').value='';await loadAll()}catch(e){$('issueMsg').textContent=e.message}}
async function saveBatch(){try{const consumption=$('consumption').value.split('\\n').map(s=>s.trim()).filter(Boolean).map(line=>{const p=line.split(',').map(x=>x.trim());return{name:p[0],quantity:p[1],unit:p[2],rate:p[3]}});if(consumption.some(x=>!x.name||!x.quantity||!x.unit||x.rate===undefined))throw Error('Format: Material, quantity, unit, rate');await req('/api/batches',{method:'POST',body:JSON.stringify({production_date:$('prodDate').value,session_name:$('session').value,food_name:$('foodName').value,prepared_qty:$('preparedQty').value,unit:$('foodUnit').value,packets:$('packets').value,people_served:$('people').value,leftover_qty:$('leftover').value,wastage_qty:$('wastage').value,wastage_unit:$('wasteUnit').value,wastage_reason:$('wasteReason').value,consumption,notes:$('prodNotes').value})});$('prodMsg').textContent='Production entry saved.';$('prodMsg').className='msg ok';['foodName','preparedQty','packets','people','leftover','wastage','wasteReason','consumption','prodNotes'].forEach(x=>$(x).value='');await loadAll()}catch(e){$('prodMsg').textContent=e.message}}
async function loadAll(){const d=$('date').value||d0;try{await loadMaterials();const r=await(await req('/api/report?date='+encodeURIComponent(d))).json(),t=r.totals;
$('stats').innerHTML=[['Actual consumption cost',money(t.cost)],['People served',t.people],['Packets prepared',t.packets],['Prepared quantity',t.prepared],['Leftover quantity',t.leftover],['Wastage quantity',t.wastage]].map(x=>'<div class="card"><div class="muted">'+x[0]+'</div><div class="stat">'+x[1]+'</div></div>').join('');
$('activity').textContent=r.issues.length+' ration issue entries · '+r.batches.length+' production entries · '+r.consumptions.length+' consumption lines';
let tips=[];if(t.wastage>0)tips.push('Wastage recorded. Review the batch size and serving estimate before the next ration issue.');if(t.leftover>0)tips.push('Leftover recorded. Track safe reuse or disposal separately as per department policy.');if(t.people>t.packets&&t.packets>0)tips.push('People served exceed packet count. Check whether food was served in bulk or packet count is incomplete.');if(!tips.length)tips.push('Add more daily records; suggestions become more useful when you compare dates.');$('tips').innerHTML=tips.map(x=>'• '+x).join('<br>');
$('issuesTable').innerHTML=makeTable(r.issues,[['issue_date','Issue date'],['material_name','Material'],['quantity','Quantity'],['unit','Unit'],['rate','Rate ₹'],['notes','Notes']]);
$('batchesTable').innerHTML=makeTable(r.batches,[['session_name','Session'],['production_date','Date'],['cost','Cost ₹'],['people','People']]);
$('reportView').innerHTML='<h3>Summary</h3>'+makeTable([{cost:money(t.cost),people:t.people,packets:t.packets,prepared:t.prepared,leftover:t.leftover,wastage:t.wastage}], [['cost','Consumption cost'],['people','People served'],['packets','Packets'],['prepared','Prepared qty'],['leftover','Leftover'],['wastage','Wastage']])+'<h3>Food-wise details</h3>'+makeTable(r.foods,[['session_name','Session'],['food_name','Food'],['prepared_qty','Prepared'],['unit','Unit'],['packets','Packets'],['people_served','People'],['leftover_qty','Leftover'],['wastage_qty','Wastage']]);
}catch(e){alert(e.message)}}
function exportExcel(){location.href='/api/export?date='+encodeURIComponent($('date').value||d0)}
(async()=>{try{await req('/api/materials');$('login').classList.add('hidden');$('app').classList.remove('hidden');await loadAll()}catch(e){/* login screen remains visible until sign-in */}})();
</script></body></html>`;

export default {
 async fetch(request,env) {
  const url=new URL(request.url);
  if(url.pathname.startsWith("/api/")) {
   try { return await api(request,env); }
   catch(e) { return json({error:"Server error: "+e.message},500); }
  }
  return page();
 }
};
