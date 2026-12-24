const $ = (id) => document.getElementById(id);
let token = localStorage.getItem("nwa_token") || "";
let user = JSON.parse(localStorage.getItem("nwa_user") || "null");
let language = localStorage.getItem("nwa_language") || "ar";
let authMode = "login";
let dashboardData = null;

const words = {
  ar: {
    tagline:"منصة ذكية لمراقبة الشبكات",login:"تسجيل الدخول",register:"إنشاء حساب",name:"الاسم",email:"البريد الإلكتروني",password:"كلمة المرور",firstAdmin:"أول حساب يتم إنشاؤه يحصل على صلاحية المدير.",
    workspace:"مساحة العمل",dashboard:"لوحة التحكم",devices:"الأجهزة",alerts:"التنبيهات",assistant:"المساعد الذكي",logout:"تسجيل الخروج",overview:"نظرة عامة على الشبكة",liveMonitoring:"المراقبة نشطة",
    networkHealth:"صحة الشبكة",networkHealthDesc:"حالة البنية التحتية وأداء الأجهزة في الوقت الحالي.",pollNow:"فحص الأجهزة الآن",totalDevices:"إجمالي الأجهزة",onlineDevices:"متصلة",offlineDevices:"غير متصلة",openAlerts:"التنبيهات المفتوحة",registered:"الأجهزة المسجلة",reachable:"تستجيب للمراقبة",needAttention:"تحتاج إلى متابعة",unresolved:"تحتاج إلى معالجة",traffic:"حركة البيانات",trafficDesc:"متوسط حركة المرور المسجلة خلال آخر ساعة",download:"تنزيل",upload:"رفع",deviceStatus:"حالة الأجهزة",deviceStatusDesc:"التوزيع الحالي",online:"متصل",offline:"غير متصل",recentDevices:"الأجهزة الأخيرة",recentDevicesDesc:"آخر الأجهزة المضافة وحالتها",viewAll:"عرض الكل ←",device:"الجهاز",type:"النوع",location:"الموقع",status:"الحالة",latency:"زمن الاستجابة",recentAlerts:"آخر التنبيهات",recentAlertsDesc:"الأحداث التي تحتاج إلى انتباه",
    deviceInventory:"سجل أجهزة الشبكة",deviceInventoryDesc:"إضافة وإدارة أجهزة الشبكة ومعلومات الوصول إليها.",addDevice:"إضافة جهاز",vendor:"الشركة",newDevice:"إضافة جهاز جديد",deviceName:"اسم الجهاز",snmpCommunity:"SNMP Community (v2c)",description:"الوصف",saveDevice:"حفظ الجهاز",alertsCenter:"مركز التنبيهات",alertsCenterDesc:"متابعة الأعطال والتنبيهات المسجلة.",aiTitle:"مساعد NETWATCH AFRICA الذكي",aiDesc:"اسأل عن حالة الشبكة والتنبيهات واطلب شرحاً للمؤشرات.",howCanHelp:"كيف يمكنني مساعدتك؟",aiDisclaimer:"يحلل المساعد بيانات المنصة المتاحة، ولا ينفذ تغييرات على الأجهزة.",askQuestion:"اكتب سؤالك عن الشبكة...",send:"إرسال",footer:"منصة مراقبة الشبكات الذكية",noData:"لا توجد بيانات بعد.",resolved:"تم الحل",resolve:"حل التنبيه",unknown:"غير معروف",deviceAdded:"تمت إضافة الجهاز بنجاح",pollDone:"اكتمل فحص الأجهزة"
  },
  en: {
    tagline:"Intelligent Network Monitoring Platform",login:"Sign in",register:"Create account",name:"Name",email:"Email",password:"Password",firstAdmin:"The first account created receives administrator access.",
    workspace:"WORKSPACE",dashboard:"Dashboard",devices:"Devices",alerts:"Alerts",assistant:"AI Assistant",logout:"Log out",overview:"NETWORK OVERVIEW",liveMonitoring:"Monitoring active",
    networkHealth:"Network health",networkHealthDesc:"Current infrastructure status and device performance.",pollNow:"Poll devices now",totalDevices:"Total devices",onlineDevices:"Online",offlineDevices:"Offline",openAlerts:"Open alerts",registered:"Registered devices",reachable:"Responding to monitoring",needAttention:"Need attention",unresolved:"Require action",traffic:"Network traffic",trafficDesc:"Average recorded traffic over the last hour",download:"Download",upload:"Upload",deviceStatus:"Device status",deviceStatusDesc:"Current distribution",online:"Online",offline:"Offline",recentDevices:"Recent devices",recentDevicesDesc:"Recently added devices and their status",viewAll:"View all →",device:"Device",type:"Type",location:"Location",status:"Status",latency:"Latency",recentAlerts:"Recent alerts",recentAlertsDesc:"Events that need attention",
    deviceInventory:"Device inventory",deviceInventoryDesc:"Add and manage network devices and access details.",addDevice:"Add device",vendor:"Vendor",newDevice:"Add new device",deviceName:"Device name",snmpCommunity:"SNMP Community (v2c)",description:"Description",saveDevice:"Save device",alertsCenter:"Alerts center",alertsCenterDesc:"Monitor recorded incidents and alerts.",aiTitle:"NETWATCH AFRICA AI Assistant",aiDesc:"Ask about network health, alerts and metrics.",howCanHelp:"How can I help you?",aiDisclaimer:"The assistant analyzes available platform data and does not make device changes.",askQuestion:"Ask a question about your network...",send:"Send",footer:"Intelligent network monitoring platform",noData:"No data yet.",resolved:"Resolved",resolve:"Resolve",unknown:"Unknown",deviceAdded:"Device added successfully",pollDone:"Monitoring cycle completed"
  }
};
const t = (key) => words[language][key] || key;
function applyLanguage() {
  document.documentElement.lang = language;
  document.documentElement.dir = language === "ar" ? "rtl" : "ltr";
  document.body.dir = language === "ar" ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach(el => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll("[data-placeholder]").forEach(el => el.placeholder = t(el.dataset.placeholder));
  $("langBtn").querySelector("span").textContent = language === "ar" ? "English" : "العربية";
  $("authSubmit").textContent = authMode === "login" ? t("login") : t("register");
  $("nameLabel").textContent = t("name");
}
function setAuthMode(mode) {
  authMode = mode;
  $("loginTab").classList.toggle("active", mode === "login");
  $("registerTab").classList.toggle("active", mode === "register");
  $("nameInput").classList.toggle("hidden", mode === "login");
  $("nameLabel").classList.toggle("hidden", mode === "login");
  $("authSubmit").textContent = mode === "login" ? t("login") : t("register");
  $("authError").textContent = "";
}
async function api(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(options.headers || {}) }
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}
function showApp() {
  $("authView").classList.add("hidden"); $("appView").classList.remove("hidden");
  $("userName").textContent = user?.name || "Admin";
  navigate("dashboard"); loadDashboard();
}
function logout() {
  token = ""; user = null; localStorage.removeItem("nwa_token"); localStorage.removeItem("nwa_user");
  $("appView").classList.add("hidden"); $("authView").classList.remove("hidden");
}
function navigate(page) {
  document.querySelectorAll(".page").forEach(p => p.classList.add("hidden"));
  $(`${page}Page`).classList.remove("hidden");
  document.querySelectorAll(".nav[data-page]").forEach(n => n.classList.toggle("active", n.dataset.page === page));
  const title = document.querySelector(`.nav[data-page="${page}"] span`)?.textContent || t("dashboard");
  $("pageTitle").textContent = title;
  if (page === "devices") loadDevices();
  if (page === "alerts") loadAlerts();
}
function statusBadge(status) {
  const label = status === "online" ? t("online") : status === "offline" ? t("offline") : t("unknown");
  return `<span class="status-badge ${status || "unknown"}"><i></i>${label}</span>`;
}
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
}
// سطر صغير تحت اسم الجهاز يعرض استخدام المعالج والذاكرة
function usageLine(d) {
  if (d.status !== "online") return "";
  const parts = [["CPU", d.cpu_usage], ["RAM", d.memory_usage]]
    .filter(([, v]) => v != null)
    .map(([label, v]) => `${label} ${Math.round(Number(v))}%`);
  return parts.length ? `<br><small dir="ltr">${parts.join(" · ")}</small>` : "";
}
function renderDevices(rows, target) {
  if (!rows.length) { $(target).innerHTML = `<tr><td colspan="${target === "deviceRows" ? 7 : 6}" class="empty">${t("noData")}</td></tr>`; return; }
  $(target).innerHTML = rows.map(d => `<tr><td><strong>${esc(d.name)}</strong>${usageLine(d)}</td><td>${esc(d.ip_address)}</td><td>${esc(d.type)}</td>${target === "deviceRows" ? `<td>${esc(d.vendor || "—")}</td>` : ""}<td>${esc(d.location || "—")}</td><td>${statusBadge(d.status)}</td><td>${target === "deviceRows" ? `<button class="text-btn delete-device" data-id="${d.id}">×</button>` : d.latency_ms != null ? `${Number(d.latency_ms)} ms` : "—"}</td></tr>`).join("");
}
function renderAlerts(rows, target, limit) {
  const list = limit ? rows.slice(0, limit) : rows;
  if (!list.length) { $(target).innerHTML = `<div class="empty">${t("noData")}</div>`; return; }
  $(target).innerHTML = list.map(a => `<div class="alert-item"><div class="alert-symbol ${a.severity}">⚑</div><div><strong>${esc(a.title)} ${a.device_name ? "· "+esc(a.device_name) : ""}</strong><p>${esc(a.message)}</p><small>${new Date(a.created_at).toLocaleString(language === "ar" ? "ar" : "en")}</small></div>${!a.is_resolved && target === "allAlertList" ? `<button class="resolve-btn" data-resolve="${a.id}">${t("resolve")}</button>` : ""}</div>`).join("");
}
async function loadDashboard() {
  try {
    dashboardData = await api("/api/dashboard");
    const c = dashboardData.counts;
    $("totalCount").textContent = c.total; $("onlineCount").textContent = c.online;
    $("offlineCount").textContent = c.offline; $("alertCount").textContent = c.open_alerts;
    const percent = c.total ? Math.round(c.online / c.total * 100) : 0;
    $("onlinePercent").textContent = `${percent}%`;
    $("donut").style.background = `conic-gradient(var(--green) ${percent*3.6}deg, var(--red) ${percent*3.6}deg 360deg)`;
    renderDevices(dashboardData.devices, "recentDeviceRows");
    renderAlerts(dashboardData.alerts, "recentAlertList", 4);
    drawTraffic(dashboardData.traffic);
  } catch (e) { console.error(e); if (e.message.includes("Authentication")) logout(); }
}
function drawTraffic(points) {
  const canvas = $("trafficChart"), ctx = canvas.getContext("2d"), dpr = window.devicePixelRatio || 1;
  const width = canvas.clientWidth || 600, height = 220;
  canvas.width = width*dpr; canvas.height = height*dpr; ctx.scale(dpr,dpr); ctx.clearRect(0,0,width,height);
  const pad = {l:12,r:12,t:16,b:24}, w=width-pad.l-pad.r, h=height-pad.t-pad.b;
  ctx.strokeStyle="#1d3554"; ctx.lineWidth=1;
  for(let i=0;i<4;i++){let y=pad.t+i*h/3;ctx.beginPath();ctx.moveTo(pad.l,y);ctx.lineTo(width-pad.r,y);ctx.stroke();}
  const max = Math.max(1,...points.flatMap(p=>[Number(p.download_bps)||0,Number(p.upload_bps)||0]));
  function line(key,color){ctx.beginPath();ctx.strokeStyle=color;ctx.lineWidth=2.5;points.forEach((p,i)=>{const x=pad.l+(points.length<2?w/2:i*w/(points.length-1));const y=pad.t+h-(Number(p[key])||0)/max*h;if(i===0)ctx.moveTo(x,y);else ctx.lineTo(x,y);});ctx.stroke();}
  if(points.length){line("download_bps","#4388f5");line("upload_bps","#21c6b7");}
  else {ctx.fillStyle="#7890ad";ctx.font="12px sans-serif";ctx.textAlign="center";ctx.fillText(t("noData"),width/2,height/2);}
}
async function loadDevices() {
  try {
    const rows = await api("/api/devices");
    // آخر قراءة لكل جهاز
    const full = await Promise.all(rows.map(async d => {
      const [last] = await api(`/api/devices/${d.id}/metrics`).catch(() => []);
      return { ...d, cpu_usage: last?.cpu_usage, memory_usage: last?.memory_usage };
    }));
    renderDevices(full, "deviceRows");
  }
  catch(e) { $("deviceRows").innerHTML = `<tr><td colspan="7">${esc(e.message)}</td></tr>`; }
}
async function loadAlerts() {
  try { renderAlerts(await api("/api/alerts"), "allAlertList"); } catch(e) { $("allAlertList").textContent=e.message; }
}
async function submitAuth(event) {
  event.preventDefault(); $("authError").textContent="";
  const body = { email:$("emailInput").value, password:$("passwordInput").value };
  if(authMode==="register") body.name=$("nameInput").value;
  try {
    const data=await api(`/api/auth/${authMode}`,{method:"POST",body:JSON.stringify(body)});
    token=data.token;user=data.user;localStorage.setItem("nwa_token",token);localStorage.setItem("nwa_user",JSON.stringify(user));showApp();
  } catch(e) {$("authError").textContent=e.message;}
}
async function saveDevice(event) {
  event.preventDefault(); $("deviceError").textContent="";
  const body=Object.fromEntries(new FormData(event.target).entries());
  try { await api("/api/devices",{method:"POST",body:JSON.stringify(body)}); event.target.reset(); $("deviceFormPanel").classList.add("hidden"); await loadDevices(); await loadDashboard(); }
  catch(e){$("deviceError").textContent=e.message;}
}
async function pollNow() {
  $("pollBtn").disabled=true;
  try { await api("/api/monitoring/poll-now",{method:"POST",body:"{}"}); await loadDashboard(); if(!$("devicesPage").classList.contains("hidden"))loadDevices(); }
  catch(e){alert(e.message);} finally {$("pollBtn").disabled=false;}
}
async function sendChat(event) {
  event.preventDefault(); const input=$("chatInput"), message=input.value.trim(); if(!message)return;
  addBubble(message,"user");input.value="";
  const wait=addBubble(language==="ar"?"جارٍ تحليل البيانات...":"Analyzing network data...","bot");
  try { const data=await api("/api/ai/chat",{method:"POST",body:JSON.stringify({message,language})});wait.textContent=data.reply; }
  catch(e){wait.textContent=e.message;}
}
function addBubble(text,who){const div=document.createElement("div");div.className=`bubble ${who}`;div.textContent=text;$("chatMessages").appendChild(div);$("chatMessages").scrollTop=$("chatMessages").scrollHeight;return div;}

$("loginTab").addEventListener("click",()=>setAuthMode("login"));
$("registerTab").addEventListener("click",()=>setAuthMode("register"));
$("authForm").addEventListener("submit",submitAuth);
$("logoutBtn").addEventListener("click",logout);
$("langBtn").addEventListener("click",()=>{language=language==="ar"?"en":"ar";localStorage.setItem("nwa_language",language);applyLanguage();});
document.querySelectorAll(".nav[data-page]").forEach(n=>n.addEventListener("click",()=>navigate(n.dataset.page)));
document.querySelectorAll("[data-goto]").forEach(n=>n.addEventListener("click",()=>navigate(n.dataset.goto)));
$("refreshBtn").addEventListener("click",loadDashboard);
$("pollBtn").addEventListener("click",pollNow);
$("addDeviceBtn").addEventListener("click",()=>$("deviceFormPanel").classList.remove("hidden"));
$("closeDeviceForm").addEventListener("click",()=>$("deviceFormPanel").classList.add("hidden"));
$("deviceForm").addEventListener("submit",saveDevice);
$("deviceRows").addEventListener("click",async e=>{const b=e.target.closest(".delete-device");if(!b)return;if(confirm(language==="ar"?"هل تريد حذف هذا الجهاز؟":"Delete this device?")){try{await api(`/api/devices/${b.dataset.id}`,{method:"DELETE"});loadDevices();loadDashboard();}catch(err){alert(err.message);}}});
$("allAlertList").addEventListener("click",async e=>{const b=e.target.closest("[data-resolve]");if(!b)return;try{await api(`/api/alerts/${b.dataset.resolve}/resolve`,{method:"PATCH",body:"{}"});loadAlerts();loadDashboard();}catch(err){alert(err.message);}});
$("chatForm").addEventListener("submit",sendChat);
window.addEventListener("resize",()=>{if(dashboardData)drawTraffic(dashboardData.traffic);});
applyLanguage();setAuthMode("login");
if(token&&user)showApp();