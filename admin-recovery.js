(() => {
"use strict";
const origin = "https://larhqwbppmmklrkmmzze.supabase.co";
const key = "sb_publishable_C42sfjuT79i07LMvBEcHpg_2MoLhITc";
const $ = (id) => document.getElementById(id);
const message = (s) => { $("status").textContent = s; };
const fragment = new URLSearchParams(location.hash.slice(1));
let tokenHash = fragment.get("type") === "recovery" ? fragment.get("token_hash") : null;
let access = null;
history.replaceState(null, "", location.pathname);
if (tokenHash && !/^[A-Za-z0-9_-]{20,200}$/.test(tokenHash)) tokenHash = null;

let busy = false;
async function call(path, method, body, bearer) {
  const headers = {apikey: key, "Content-Type": "application/json"};
  if (bearer) headers.Authorization = "Bearer " + bearer;
  const response = await fetch(origin + "/auth/v1/" + path, {method,headers,body:body===undefined?undefined:JSON.stringify(body),cache:"no-store",credentials:"omit",redirect:"error",referrerPolicy:"no-referrer",signal:AbortSignal.timeout(25000)});
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const e = new Error("Auth request rejected");
    e.code = data.error_code || data.code || "";
    e.status = response.status;
    throw e;
  }
  return data;
}
function show() {
  $("request-panel").hidden = Boolean(tokenHash || access);
  $("link-panel").hidden = Boolean(tokenHash || access);
  $("reset-panel").hidden = !Boolean(tokenHash || access);
}
function readRecoveryLink(raw) {
  try {
    const u = new URL(raw.trim());
    if (u.origin !== origin || u.username || u.password || u.pathname !== "/auth/v1/verify") return null;
    if (u.searchParams.get("type") !== "recovery") return null;
    const token = u.searchParams.get("token");
    return token && /^[A-Za-z0-9_-]{20,200}$/.test(token) ? token : null;
  } catch { return null; }
}
$("link-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (busy) return;
  const raw=$("recovery-link").value;
  $("recovery-link").value="";
  tokenHash=readRecoveryLink(raw);
  if (!tokenHash) {message("الرابط غير صالح لهذا المشروع. انسخ رابط Reset password الأصلي من رسالة Supabase الجديدة، دون فتحه."); return;}
  access=null;show();message("تم التعرف على رابط الاستعادة. اختر كلمة مرور جديدة ثم احفظها.");
});
function lock(on) { busy = on; $("send").disabled=on; $("save").disabled=on; }
$("request-form").addEventListener("submit", async (event) => {
  event.preventDefault(); if (busy) return;
  const email = $("email").value.trim();
  lock(true); message("جارٍ إرسال الطلب...");
  try {
    await call("recover", "POST", {email});
    message("إذا كان الحساب مسجلاً ومسموحاً بالإرسال، ستصلك رسالة استعادة جديدة. انسخ رابط Reset password في الرسالة الجديدة دون فتحه، ثم الصقه في الحقل أدناه.");
  } catch(e) { message(e.status===429 ? "تم تجاوز حد الإرسال مؤقتاً. استخدم أحدث رسالة أو حاول لاحقاً." : "لم يكتمل الإرسال. تحقق من الاتصال أو اطلب رسالة جديدة من لوحة Supabase."); }
  finally { lock(false); }
});
$("reset-form").addEventListener("submit", async (event) => {
  event.preventDefault(); if (busy || (!tokenHash && !access)) return;
  const password = $("password").value;
  if (password.length<12 || new TextEncoder().encode(password).length>72 || password!==$("confirm").value) {
    message("اختر كلمة مرور من 12 حرفاً على الأقل وبحد أقصى 72 بايت، وتأكد من تطابق الحقلين.");return;
  }
  lock(true);message("جارٍ التحقق وتحديث كلمة المرور...");
  try {
    if (!access) {
      const session=await call("verify","POST",{token_hash:tokenHash,type:"recovery"});
      if (!session.access_token) throw new Error("No recovery session");
      access=session.access_token;tokenHash=null;
    }
    await call("user","PUT",{password},access);
    try { await call("logout?scope=global","POST",undefined,access); } catch {}
    access=null;tokenHash=null;
    $("password").value="";$("confirm").value="";
    $("reset-panel").hidden=true;$("request-panel").hidden=true;$("link-panel").hidden=true;$("success").hidden=false;
    message("تم تحديث كلمة المرور بنجاح. افتح تطبيق الإدارة وسجل الدخول بكلمة المرور الجديدة.");
  } catch(e) {
    if (e.code==="otp_expired" || e.status===401 || e.code==="bad_jwt") {access=null;tokenHash=null;show();message("انتهت صلاحية الرابط أو استُخدم سابقاً. اطلب رسالة جديدة.");}
    else if (e.code==="weak_password" || e.code==="same_password") message("لم يقبل الخادم كلمة المرور. اختر كلمة مرور مختلفة وقوية.");
    else message("لم يتم تحديث كلمة المرور. تحقق من الاتصال وحاول مرة أخرى؛ إن انتهت صلاحية الرابط فاطلب رسالة جديدة.");
  } finally {lock(false);}
});
show();
})();