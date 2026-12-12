const $ = s => document.querySelector(s);
const fmt = n => new Intl.NumberFormat("fa-IR").format(Number(n || 0));
const money = n => fmt(n) + " تومان";

// تبدیل تاریخ میلادی دریافتی از سرور به تاریخ شمسی برای نمایش
function toJalali(date) {
  if (!date) return "";

  // تاریخ‌های DATE در PostgreSQL به شکل YYYY-MM-DD برمی‌گردند؛
  // ساعت ظهر مانع جابه‌جایی روز به‌علت اختلاف منطقه زمانی می‌شود.
  const value = String(date).slice(0, 10);
  const d = /^\d{4}-\d{2}-\d{2}$/.test(value)
    ? new Date(`${value}T12:00:00`)
    : new Date(date);

  if (Number.isNaN(d.getTime())) return "";

  return new Intl.DateTimeFormat("fa-IR-u-ca-persian", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).format(d);
}
let me = null, events = [];
async function api(url, opts={}) {
  const r = await fetch(url, { credentials:"same-origin", ...opts, headers:{ ...(opts.body instanceof FormData ? {} : {"Content-Type":"application/json"}), ...(opts.headers||{}) }});
  const data = r.headers.get("content-type")?.includes("json") ? await r.json() : r;
  if (!r.ok) throw new Error(data.error || "خطا در ارتباط با سرور");
  return data;
}
function toast(msg){const t=$("#toast");t.textContent=msg;t.classList.add("show");setTimeout(()=>t.classList.remove("show"),2600)}
function showLogin(){ $("#login").classList.remove("hidden");$("#app").classList.add("hidden");$("#logout").classList.add("hidden"); }
async function boot(){
 try { const x=await api("/api/auth/me"); if(x.user){me=x.user; await showApp()} else showLogin(); } catch {showLogin();}
}
async function showApp(){
 $("#login").classList.add("hidden");$("#app").classList.remove("hidden");$("#logout").classList.remove("hidden");
 $("#hello").textContent="سلام، "+me.name;$("#subtitle").textContent=me.role==="admin"?"به پنل مدیریت خوش آمدید.":"گزارش وضعیت حساب و بدهی‌های شما";
 $("#changeBox").classList.toggle("hidden",!me.mustChangePassword);
 if(me.role==="admin"){ $("#adminView").classList.remove("hidden");$("#userView").classList.add("hidden");await loadAdmin();}
 else {$("#userView").classList.remove("hidden");$("#adminView").classList.add("hidden");await loadUser();}
}
$("#loginForm").addEventListener("submit",async e=>{e.preventDefault();$("#loginError").textContent="";const f=new FormData(e.target);try{const x=await api("/api/auth/login",{method:"POST",body:JSON.stringify({phone:f.get("phone"),password:f.get("password")})});me=x.user;e.target.reset();await showApp()}catch(err){$("#loginError").textContent=err.message}});
$("#logout").onclick=async()=>{await api("/api/auth/logout",{method:"POST"});me=null;showLogin()};
$("#changeForm").addEventListener("submit",async e=>{e.preventDefault();const p=new FormData(e.target).get("password");try{await api("/api/auth/change-password",{method:"POST",body:JSON.stringify({password:p})});me.mustChangePassword=false;$("#changeBox").classList.add("hidden");toast("رمز عبور با موفقیت تغییر کرد.")}catch(err){$("#changeError").textContent=err.message}});
async function loadUser(){const d=await api("/api/dashboard");$("#userTotal").textContent=fmt(d.total);$("#debtCount").textContent=fmt(d.count)+" مورد";$("#userDebts").innerHTML=d.debts.length?d.debts.map(x=>`<div class="item"><div><strong>${esc(x.title)}</strong><small>${toJalali(x.event_date)} · ${esc(x.note||"")}</small></div><div class="money">${money(x.remaining)}<small>از ${money(x.amount)} · پرداخت: ${money(x.paid_amount)}</small></div></div>`).join(""):'<div class="item muted">در حال حاضر بدهی ثبت‌شده‌ای ندارید.</div>'}
async function loadAdmin(){
 const d=await api("/api/dashboard");$("#adminTotal").textContent=fmt(d.total);$("#peopleCount").textContent=fmt(d.peopleCount);$("#eventCount").textContent=fmt(d.eventCount);
 $("#topDebtors").innerHTML=d.topDebtors.map((p,i)=>`<div class="item"><div><strong>${i+1}. ${esc(p.full_name)}</strong><small>${esc(p.phone)}</small></div><b class="money">${money(p.total)}</b></div>`).join("")||'<p class="muted">هنوز بدهی ثبت نشده است.</p>';
 await Promise.all([loadDebts(),loadEvents(),loadPeople(),loadAdmins(),loadLoginHistory()]);
}
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
async function loadDebts(){const rows=await api("/api/admin/debts");$("#debtRows").innerHTML=rows.map(d=>`<tr><td>${esc(d.full_name)}</td><td>${esc(d.phone)}</td><td>${esc(d.title)}</td><td>${fmt(d.amount)}</td><td>${fmt(d.paid_amount)}</td><td class="money">${fmt(d.remaining)}</td><td><button class="btn secondary" onclick="payment(${d.id},${d.paid_amount})">ثبت پرداخت</button> <button class="btn primary" onclick="settleDebt(${d.id})">تسویه کامل</button> <button class="btn ghost" onclick="removeDebt(${d.id})">حذف</button></td></tr>`).join("")||'<tr><td colspan="7">موردی وجود ندارد.</td></tr>'}
async function payment(id,current){const v=prompt("مجموع پرداخت‌شده تا این لحظه (تومان):",current);if(v===null)return;try{await api(`/api/admin/debts/${id}/payment`,{method:"PATCH",body:JSON.stringify({paidAmount:v})});toast("پرداخت ثبت شد");await loadAdmin()}catch(e){toast(e.message)}}
async function removeDebt(id){if(!confirm("این بدهی حذف شود؟"))return;await api(`/api/admin/debts/${id}`,{method:"DELETE"});toast("بدهی حذف شد");await loadAdmin()}
async function loadEvents(){events=await api("/api/events");$("#eventList").innerHTML=events.map(e=>`<div class="item"><div><strong>${esc(e.title)}</strong><small>${toJalali(e.event_date)}</small></div><div><b>${money(e.default_amount)}</b> <button class="btn danger" onclick="deleteEvent(${e.id})">حذف برنامه</button></div></div>`).join("")||'<p class="muted">برنامه‌ای تعریف نشده است.</p>';$("#eventSelect").innerHTML='<option value="">انتخاب برنامه...</option>'+events.map(e=>`<option value="${e.id}" data-amount="${e.default_amount}">${esc(e.title)} — ${money(e.default_amount)}</option>`).join("")}
$("#eventForm").addEventListener("submit", async e => {
  e.preventDefault();
  const f = new FormData(e.target);
  const gregorianDate = f.get("date");

  if (!gregorianDate) {
    toast("لطفاً تاریخ را از تقویم شمسی انتخاب کنید.");
    return;
  }

  try {
    await api("/api/events", {
      method: "POST",
      body: JSON.stringify({
        title: f.get("title"),
        date: gregorianDate,
        amount: f.get("amount"),
        description: f.get("description")
      })
    });

    e.target.reset();
    $("#eventDateGregorian").value = "";
    toast("برنامه ثبت شد");
    await loadAdmin();
  } catch (err) {
    toast(err.message);
  }
});
$("#eventSelect").onchange=()=>{$("#debtForm [name=amount]").value=$("#eventSelect").selectedOptions[0]?.dataset.amount||""};
let searchTimer;$("#personSearch").addEventListener("input",()=>{clearTimeout(searchTimer);const term=$("#personSearch").value.trim();$("#personId").value="";if(!term){$("#suggestions").innerHTML="";return}searchTimer=setTimeout(async()=>{try{const people=await api("/api/people/search?q="+encodeURIComponent(term));$("#suggestions").innerHTML=people.map(p=>`<div class="suggestion" data-id="${p.id}" data-name="${esc(p.full_name)}" data-phone="${esc(p.phone)}">${esc(p.full_name)} — ${esc(p.phone)}</div>`).join("")||'<div class="suggestion">فردی پیدا نشد.</div>';document.querySelectorAll(".suggestion[data-id]").forEach(el=>el.onclick=()=>{$("#personId").value=el.dataset.id;$("#personSearch").value=el.dataset.name+" — "+el.dataset.phone;$("#suggestions").innerHTML=""})}catch(e){toast(e.message)}},220)});
$("#debtForm").addEventListener("submit",async e=>{e.preventDefault();const f=new FormData(e.target);if(!f.get("personId"))return toast("ابتدا یک فرد را از پیشنهادها انتخاب کنید.");try{await api("/api/debts",{method:"POST",body:JSON.stringify({personId:f.get("personId"),eventId:f.get("eventId"),amount:f.get("amount"),note:f.get("note")})});toast("بدهی ثبت شد");e.target.reset();$("#personId").value="";await loadAdmin()}catch(err){toast(err.message)}});
document.querySelectorAll(".tab").forEach(b=>b.onclick=()=>{document.querySelectorAll(".tab").forEach(x=>x.classList.toggle("active",x===b));document.querySelectorAll(".tab-panel").forEach(x=>x.classList.add("hidden"));$("#tab-"+b.dataset.tab).classList.remove("hidden")});
$("#excelForm").addEventListener("submit",async e=>{e.preventDefault();const fd=new FormData(e.target);try{const x=await api("/api/admin/import-people",{method:"POST",body:fd});$("#excelMsg").textContent=`انجام شد؛ جدید: ${fmt(x.inserted)}، به‌روزرسانی: ${fmt(x.updated)}، ردشده: ${fmt(x.skipped)} از ${fmt(x.total)} ردیف.`;e.target.reset();toast("اطلاعات اکسل پردازش شد");await loadAdmin()}catch(err){$("#excelMsg").textContent=err.message}});

async function settleDebt(id){if(!confirm("این بدهی به‌طور کامل تسویه شود؟"))return;try{await api(`/api/admin/debts/${id}/settle`,{method:"POST"});toast("بدهی به‌طور کامل تسویه شد");await loadAdmin()}catch(e){toast(e.message)}}
async function deleteEvent(id){if(!confirm("برنامه حذف شود؟ این عملیات فقط در صورت تسویه تمام بدهی‌ها انجام می‌شود."))return;try{await api(`/api/events/${id}`,{method:"DELETE"});toast("برنامه حذف شد");await loadAdmin()}catch(e){toast(e.message)}}
function dateTime(v){if(!v)return "هنوز وارد نشده";return new Intl.DateTimeFormat("fa-IR",{dateStyle:"short",timeStyle:"short",timeZone:"Asia/Tehran"}).format(new Date(v))}
async function loadPeople(){const rows=await api("/api/admin/people");$("#peopleRows").innerHTML=rows.map(p=>`<tr><td>${esc(p.full_name)}</td><td>${esc(p.phone)}</td><td>${money(p.total_amount)}</td><td>${money(p.paid_amount)}</td><td class="money">${money(p.remaining)}</td><td>${p.active?"فعال":"غیرفعال"}</td><td>${p.active?`<button class="btn secondary" onclick="editPerson(${p.id},'${encodeURIComponent(p.full_name)}','${encodeURIComponent(p.phone)}')">ویرایش</button> <button class="btn danger" onclick="deactivatePerson(${p.id})">حذف</button>`:"—"}</td></tr>`).join("")||'<tr><td colspan="7">فردی ثبت نشده است.</td></tr>'}
async function editPerson(id,name,phone){name=decodeURIComponent(name);phone=decodeURIComponent(phone);const n=prompt("نام و نام خانوادگی:",name);if(n===null)return;const p=prompt("شماره موبایل:",phone);if(p===null)return;try{await api(`/api/admin/people/${id}`,{method:"PUT",body:JSON.stringify({name:n,phone:p})});toast("اطلاعات فرد ویرایش شد");await loadAdmin()}catch(e){toast(e.message)}}
async function deactivatePerson(id){if(!confirm("حساب این فرد غیرفعال شود؟ سوابق بدهی و پرداخت حذف نخواهد شد."))return;try{await api(`/api/admin/people/${id}`,{method:"DELETE"});toast("حساب فرد غیرفعال شد");await loadAdmin()}catch(e){toast(e.message)}}
async function loadAdmins(){const rows=await api("/api/admin/admins");$("#adminRows").innerHTML=rows.map(p=>`<div class="item"><div><strong>${esc(p.full_name)}</strong><small>${esc(p.phone)} · آخرین ورود: ${dateTime(p.last_login_at)}</small></div><b>${p.active?"فعال":"غیرفعال"}</b>${Number(p.id)!==Number(me.id)?`<button class="btn secondary" onclick="toggleAdmin(${p.id},${!p.active})">${p.active?"غیرفعال‌سازی":"فعال‌سازی"}</button>`:"<small>حساب فعلی</small>"}</div>`).join("")}
async function toggleAdmin(id,active){if(!confirm(active?"این مدیر فعال شود؟":"این مدیر غیرفعال شود؟"))return;try{await api(`/api/admin/admins/${id}/status`,{method:"PATCH",body:JSON.stringify({active})});toast("وضعیت مدیر تغییر کرد");await loadAdmins();await loadLoginHistory()}catch(e){toast(e.message)}}
async function loadLoginHistory(){const rows=await api("/api/admin/login-history");$("#loginRows").innerHTML=rows.map(p=>`<tr><td>${esc(p.full_name)}</td><td>${esc(p.phone)}</td><td>${p.role==="admin"?"مدیر":"کاربر"}</td><td>${dateTime(p.login_at)}</td><td>${p.active?"فعال":"غیرفعال"}</td></tr>`).join("")}
$("#personForm").addEventListener("submit",async e=>{e.preventDefault();const f=new FormData(e.target);try{await api("/api/admin/people",{method:"POST",body:JSON.stringify({name:f.get("name"),phone:f.get("phone"),password:f.get("password")})});e.target.reset();toast("مخاطب با موفقیت اضافه شد");await loadAdmin()}catch(err){toast(err.message)}});
$("#adminForm").addEventListener("submit",async e=>{e.preventDefault();const f=new FormData(e.target);try{await api("/api/admin/admins",{method:"POST",body:JSON.stringify({name:f.get("name"),phone:f.get("phone"),password:f.get("password")})});e.target.reset();toast("حساب مدیر ایجاد شد");await loadAdmins();await loadLoginHistory()}catch(err){toast(err.message)}});
$("#export").onclick=()=>{window.location.href="/api/admin/export-debts"};
boot();
