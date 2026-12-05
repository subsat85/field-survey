/* تسجيل دخول الموظفين — مسح ميداني (نظام محلي بالكامل)
 *
 * - لا يوجد أي خادم أو خدمة خارجية: لا Firebase ولا غيره. لا يُرسل أي شيء من هذا الملف إلى الإنترنت.
 * - قائمة الموظفين (الرقم والاسم) في employees.js. أي رقم غير موجود فيها لا يدخل.
 * - لكل موظف كلمة مرور مستقلة على كل جهاز. تُخزَّن على هذا الجهاز فقط كبصمة PBKDF2-SHA256
 *   (salt عشوائي لكل كلمة) عبر Web Crypto — لا تُخزَّن كنص ولا بتشفير قابل للعكس، ولا تُزامَن بين الأجهزة.
 * - أول استخدام على الجهاز: الموظف الموجود بالقائمة واللي ما إله كلمة مرور محفوظة على هذا الجهاز ينشئها بنفسه
 *   (كلمة جديدة + تأكيد)، ثم يرجع لصفحة الدخول ويدخل بها. بعدها لا تُنشأ من جديد إلا بالماستر.
 * - كلمة الماستر (للمسؤول، لاستعادة كلمة منسية): تُكتب في خانة كلمة المرور العادية بعد الرقم الوظيفي. لا تُدخل التطبيق،
 *   بل تفتح شاشة «تعيين كلمة مرور جديدة» لهذا الموظف على هذا الجهاز فقط. يُقارن التطبيق بصمتها
 *   (MASTER_CHECK في employees.js) ولا يعرف الكلمة نفسها.
 * - حدود الحماية (بصراحة): كل شيء يعمل داخل المتصفح بدون خادم. بصمة الماستر موجودة في ملفات التطبيق المنشورة،
 *   فمن يحصل عليها يستطيع تجربة تخمين الماستر على جهازه بدون حد (PBKDF2 يبطّئ التخمين فقط، لا يمنعه) —
 *   لذلك يجب أن تكون الماستر طويلة وعشوائية. وصاحب الجهاز يستطيع بأدوات المطوّر تعديل التخزين المحلي
 *   (مثلاً حذف/استبدال بصمات كلمات المرور أو الجلسة) — هذه ليست حماية خادمية.
 * - لا تُكتب كلمات المرور ولا الماستر في Console أو أي سجل.
 */
import { EMPLOYEES, MASTER_CHECK } from "./employees.js?v=1";

// عند تغيير auth.js: ارفع ?v= في index.html ورقم VERSION في sw.js معاً.
window.fsAuthReady = true;
document.addEventListener("DOMContentLoaded", () => { const b = document.getElementById("fs-boot-fail"); if (b) b.remove(); });
{ const b = document.getElementById("fs-boot-fail"); if (b) b.remove(); }

const PW_STORE = "fs:local:pw:v1";          // { "<id>": { alg, iter, salt, hash, at } } — بصمات فقط، على هذا الجهاز
const SESSION = "fs:local:session:v1";      // { employeeId, at } — الجلسة المحلية (بدون أي سر)
const FAILS = "fs:local:fails:v1";          // { n, until } — إبطاء المحاولات الخاطئة على هذا الجهاز
const MSG = "fs:auth:msg";                  // رسالة تظهر على شاشة الدخول بعد إعادة التحميل (sessionStorage)
const MIN_PW = 8;
const PW_ITER = 310000;                     // كلمات مرور الموظفين (PBKDF2-SHA256)
const FREE_TRIES = 5, LOCK_FIRST = 30 * 1000, LOCK_MAX = 15 * 60 * 1000;
const RESET_WINDOW = 5 * 60 * 1000;         // شاشة تعيين كلمة مرور بالماستر تُغلق تلقائياً بعد 5 دقائق

/* ---------- الموظفون ---------- */
const ROSTER = new Map();
for (const e of Array.isArray(EMPLOYEES) ? EMPLOYEES : []) {
  const id = e && String(e.id == null ? "" : e.id).trim();
  if (!id || !/^\d+$/.test(id) || ROSTER.has(id)) { console.warn("employees.js: سطر غير صالح أو رقم مكرر تم تجاهله"); continue; }
  ROSTER.set(id, typeof e.name === "string" ? e.name.trim().slice(0, 100) : "");
}
const empOf = id => ROSTER.has(id) ? Object.freeze({ employeeId: id, employeeName: ROSTER.get(id) }) : null;

const toLatinDigits = s => String(s || "").replace(/[٠-٩]/g, d => "٠١٢٣٤٥٦٧٨٩".indexOf(d)).replace(/[۰-۹]/g, d => "۰۱۲۳۴۵۶۷۸۹".indexOf(d)).trim();
const labelOf = e => e ? (e.employeeName ? e.employeeName + " — الرقم الوظيفي " + e.employeeId : "الرقم الوظيفي " + e.employeeId) : "";
const nameOf = e => e ? (e.employeeName || "الموظف " + e.employeeId) : "";

const ls = {
  get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); return true; } catch (e) { return false; } },
  del(k) { try { localStorage.removeItem(k); } catch (e) {} }
};
const readJSON = k => { try { const v = JSON.parse(ls.get(k) || "null"); return v && typeof v === "object" ? v : null; } catch (e) { return null; } };
const setMsg = m => { try { sessionStorage.setItem(MSG, m); } catch (e) {} };
const takeMsg = () => { let m = null; try { m = sessionStorage.getItem(MSG); sessionStorage.removeItem(MSG); } catch (e) {} return m; };

/* ---------- PBKDF2 (Web Crypto) ---------- */
const HAS_CRYPTO = !!(window.crypto && crypto.subtle && crypto.getRandomValues);
const b64 = bytes => { let s = ""; for (const x of bytes) s += String.fromCharCode(x); return btoa(s); };
const unb64 = s => { try { const t = atob(String(s)); const u = new Uint8Array(t.length); for (let i = 0; i < t.length; i++) u[i] = t.charCodeAt(i); return u; } catch (e) { return null; } };
async function derive(password, salt, iter) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, key, 256));
}
const sameBytes = (a, b) => { if (!a || !b || a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; };
const validRec = r => !!(r && r.alg === "PBKDF2-SHA256" && Number.isInteger(r.iter) && r.iter >= 100000 && r.iter <= 5000000 && unb64(r.salt) && unb64(r.hash) && unb64(r.salt).length >= 16 && unb64(r.hash).length === 32);
async function matches(password, rec) {
  if (!validRec(rec) || !password) return false;
  return sameBytes(await derive(password, unb64(rec.salt), rec.iter), unb64(rec.hash));
}
async function makeRec(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return { alg: "PBKDF2-SHA256", iter: PW_ITER, salt: b64(salt), hash: b64(await derive(password, salt, PW_ITER)), at: Date.now() };
}
const MASTER = validRec(MASTER_CHECK) ? Object.freeze({ ...MASTER_CHECK }) : null;
if (!MASTER) console.warn("employees.js: بصمة الماستر غير مُعدّة — استعادة كلمات المرور المنسية معطّلة.");

// بصمات كلمات المرور على هذا الجهاز
const pwStore = () => readJSON(PW_STORE) || {};
const pwRecOf = id => { const r = pwStore()[id]; return validRec(r) ? r : null; };
function savePwRec(id, rec) { const all = pwStore(); all[id] = rec; return ls.set(PW_STORE, JSON.stringify(all)); }

// إبطاء التخمين من الواجهة (على هذا الجهاز): 5 محاولات حرّة، بعدها انتظار يتضاعف من 30 ثانية حتى 15 دقيقة
function lockLeft() { const f = readJSON(FAILS); return f && f.until > Date.now() ? f.until - Date.now() : 0; }
function noteFail() {
  const f = readJSON(FAILS) || { n: 0, until: 0 }; f.n = (f.n || 0) + 1;
  if (f.n >= FREE_TRIES) f.until = Date.now() + Math.min(LOCK_FIRST * Math.pow(2, f.n - FREE_TRIES), LOCK_MAX);
  ls.set(FAILS, JSON.stringify(f));
}
const clearFails = () => ls.del(FAILS);
const waitText = ms => { const s = Math.ceil(ms / 1000); return s >= 60 ? Math.ceil(s / 60) + " دقيقة" : s + " ثانية"; };

/* ---------- الحالة والواجهة العامة (بدون متغيرات عامة قابلة للكتابة) ---------- */
// ملاحظة صريحة: هذا يمنع التعديل من واجهة التطبيق ومن كود الصفحة العادي، لكنه لا يمنع صاحب الجهاز من التلاعب
// بأدوات المطوّر (تعديل التخزين المحلي أو إيقاف الكود أثناء التشغيل).
const state = { ok: false, employee: null };
const lockGlobal = (name, value) => Object.defineProperty(window, name, { value, writable: false, configurable: false, enumerable: false });
Object.defineProperty(window, "fsAuthState", { get: () => Object.freeze({ ok: state.ok }), configurable: false, enumerable: false });

/* هوية الموظف لنتيجة المسح: النتيجة الجديدة تأخذ الموظف الحالي؛
   تعديل نتيجة موجودة يحافظ على هويتها كما هي (ولا يضيف هوية لنتيجة قديمة بدونها). */
lockGlobal("fsResultIdentity", prev => {
  if (prev && prev.status) {
    const o = {};
    ["employeeId", "employeeName", "recordedAt"].forEach(k => { if (prev[k] !== undefined) o[k] = prev[k]; });
    return o;
  }
  const e = state.employee;
  return e ? { employeeId: e.employeeId, employeeName: e.employeeName, recordedAt: new Date().toISOString() } : {};
});

/* ---------- الواجهة ---------- */
const css = `
#fs-auth{position:fixed;inset:0;z-index:100000;background:#f3f7fc;color:#17304f;font-family:"SF Arabic","Noto Kufi Arabic","Segoe UI",Tahoma,system-ui,sans-serif;direction:rtl;overflow:auto;-webkit-text-size-adjust:100%}
#fs-auth[hidden]{display:none}
#fs-auth .box{max-width:400px;margin:0 auto;padding:calc(36px + env(safe-area-inset-top)) 20px 40px}
#fs-auth .logo{width:64px;height:64px;border-radius:16px;display:block;margin:0 auto 12px}
#fs-auth h1{font-size:22px;text-align:center;margin:0 0 4px}
#fs-auth .sub{text-align:center;color:#55708f;font-size:14px;margin:0 0 22px;line-height:1.7}
#fs-auth form{background:#fff;border:1px solid #d3e2f1;border-radius:16px;padding:18px;box-shadow:0 2px 10px rgba(23,48,79,.06)}
#fs-auth label{display:block;font-size:14px;font-weight:600;margin:0 0 6px}
#fs-auth .fld{margin-bottom:14px}
#fs-auth .pw{display:flex;gap:6px}
#fs-auth input,#fs-auth button{font-family:inherit}
#fs-auth input{box-sizing:border-box;width:100%;min-height:46px;font-size:17px;padding:10px 12px;border:1px solid #b9cde3;border-radius:12px;background:#fff;color:#17304f;direction:ltr;text-align:left}
#fs-auth input:focus{outline:2px solid #1f5fa8;outline-offset:0;border-color:#1f5fa8}
#fs-auth .eye{flex:0 0 auto;min-width:64px;min-height:46px;border:1px solid #b9cde3;border-radius:12px;background:#eef4fb;color:#1f5fa8;font-size:14px}
#fs-auth .go{width:100%;min-height:48px;border:0;border-radius:12px;background:#1f5fa8;color:#fff;font-size:17px;font-weight:700;margin-top:4px}
#fs-auth .go[disabled]{opacity:.6}
#fs-auth .sec{width:100%;min-height:44px;border:1px solid #b9cde3;border-radius:12px;background:#fff;color:#17304f;font-size:15px;margin-top:10px}
#fs-auth .err{display:none;background:#fdeaea;color:#8a1f1f;border:1px solid #e0a8a8;border-radius:10px;padding:10px 12px;font-size:14px;line-height:1.7;margin-bottom:14px}
#fs-auth .err.on{display:block}
#fs-auth .ok{background:#e8f5e9;color:#1b5e20;border:1px solid #a5d6a7;border-radius:10px;padding:10px 12px;font-size:14px;line-height:1.7;margin-bottom:14px}
#fs-auth .note{font-size:13px;color:#55708f;line-height:1.8;margin-top:16px;text-align:center}
#fs-auth .who{background:#eef4fb;border-radius:10px;padding:10px 12px;font-size:14px;margin-bottom:14px;line-height:1.7}
#fs-auth .spin{text-align:center;padding-top:30vh;font-size:16px;color:#55708f;line-height:1.9}
#fs-auth-toast{position:fixed;left:50%;transform:translateX(-50%);bottom:calc(28px + env(safe-area-inset-bottom));z-index:100001;background:#17304f;color:#fff;padding:12px 18px;border-radius:12px;font:600 15px "SF Arabic","Noto Kufi Arabic","Segoe UI",Tahoma,system-ui,sans-serif;direction:rtl;box-shadow:0 4px 16px rgba(0,0,0,.25);max-width:90vw;text-align:center}
`;
const st = document.createElement("style"); st.textContent = css; document.head.appendChild(st);
const root = document.createElement("div"); root.id = "fs-auth"; root.setAttribute("role", "dialog"); root.setAttribute("aria-modal", "true");
document.body.appendChild(root);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function toast(msg, ms = 3500) {
  let t = document.getElementById("fs-auth-toast");
  if (!t) { t = document.createElement("div"); t.id = "fs-auth-toast"; t.setAttribute("role", "status"); document.body.appendChild(t); }
  t.textContent = msg; t.hidden = false;
  clearTimeout(toast._t); toast._t = setTimeout(() => { t.hidden = true; }, ms);
}

let resetTimer = null;
function show(html) { clearTimeout(resetTimer); root.innerHTML = '<div class="box">' + html + "</div>"; root.hidden = false; }
function hide() { clearTimeout(resetTimer); root.hidden = true; root.innerHTML = ""; }
const header = sub => '<img class="logo" src="./icon-192.png" alt=""><h1>مسح ميداني</h1><p class="sub">' + sub + "</p>";
const pwField = (id, label, ac) => '<div class="fld"><label for="' + id + '">' + label + '</label><div class="pw"><input id="' + id + '" type="password" autocomplete="' + ac + '" autocapitalize="off" spellcheck="false" required><button type="button" class="eye" data-eye="' + id + '" aria-label="إظهار كلمة المرور" aria-pressed="false">إظهار</button></div></div>';
function wireEyes() {
  root.querySelectorAll("[data-eye]").forEach(b => b.addEventListener("click", () => {
    const inp = document.getElementById(b.dataset.eye), on = inp.type === "password";
    inp.type = on ? "text" : "password"; b.textContent = on ? "إخفاء" : "إظهار";
    b.setAttribute("aria-pressed", on ? "true" : "false"); b.setAttribute("aria-label", on ? "إخفاء كلمة المرور" : "إظهار كلمة المرور");
  }));
}
function setErr(msg) { const e = root.querySelector(".err"); if (e) { e.textContent = msg || ""; e.classList.toggle("on", !!msg); } }
function busy(btn, on, txt) { btn.disabled = on; if (txt) btn.textContent = txt; }
const tooMany = () => { const l = lockLeft(); return l ? "محاولات كثيرة غير ناجحة على هذا الجهاز. انتظر " + waitText(l) + " ثم حاول مرة ثانية." : null; };

function showFatal(msg) { show(header("تعذّر تشغيل تسجيل الدخول") + '<form novalidate><div class="err on" role="alert">' + esc(msg) + '</div><button class="go" type="button" data-act="retry">إعادة المحاولة</button></form>'); root.querySelector('[data-act="retry"]').addEventListener("click", () => location.reload()); }

function showLogin(errMsg, okMsg, presetId) {
  show(header("تسجيل دخول الموظف") +
    '<form novalidate>' + (okMsg ? '<div class="ok" role="status">' + esc(okMsg) + "</div>" : "") + '<div class="err" role="alert"></div>' +
    '<div class="fld"><label for="fs-emp">الرقم الوظيفي</label><input id="fs-emp" inputmode="numeric" autocomplete="username" autocapitalize="off" spellcheck="false" required></div>' +
    pwField("fs-pw", "كلمة المرور", "current-password") +
    '<button class="go" type="submit">تسجيل الدخول</button></form>' +
    '<p class="note">كلمة المرور خاصة بهذا الجهاز فقط ولا تحتاج إنترنت. أول مرة على هذا الجهاز؟ اكتب رقمك الوظيفي واضغط «تسجيل الدخول» لإنشاء كلمة مرورك. إذا نسيتها، راجع المسؤول.</p>');
  wireEyes(); setErr(errMsg);
  const f = root.querySelector("form"), btn = f.querySelector(".go"), empI = f.querySelector("#fs-emp"), pwI = f.querySelector("#fs-pw");
  if (presetId) { empI.value = presetId; pwI.focus(); } else empI.focus();
  f.addEventListener("submit", async ev => {
    ev.preventDefault(); setErr("");
    const id = toLatinDigits(empI.value), pw = pwI.value;
    if (!id) { setErr("أدخل الرقم الوظيفي."); empI.focus(); return; }
    if (!/^\d+$/.test(id)) { setErr("الرقم الوظيفي يتكوّن من أرقام فقط."); empI.focus(); return; }
    const wait = tooMany(); if (wait) { setErr(wait); return; }
    const emp = empOf(id);
    if (!emp) { noteFail(); setErr("الرقم الوظيفي غير موجود في قائمة الموظفين."); empI.focus(); return; }
    if (!pw && pwRecOf(id)) { setErr("أدخل كلمة المرور."); pwI.focus(); return; }
    if (!pw) { showSetPassword(emp, "create"); return; }                   // أول استخدام على هذا الجهاز
    busy(btn, true, "جارٍ التحقق…");
    let result = "bad";
    try {
      const rec = pwRecOf(id);
      if (rec && await matches(pw, rec)) result = "ok";
      else if (MASTER && await matches(pw, MASTER)) result = "master";
      else if (!rec) result = "create";
    } catch (e) { result = "error"; }
    pwI.value = "";
    if (result === "ok") { clearFails(); startSession(emp); enterApp(); toast("أهلاً " + nameOf(emp)); return; }
    if (result === "master") { clearFails(); showSetPassword(emp, "master"); return; }
    if (result === "create") { showSetPassword(emp, "create"); return; }
    busy(btn, false, "تسجيل الدخول");
    if (result === "error") { setErr("تعذّر التحقق من كلمة المرور على هذا المتصفح. حاول مرة ثانية."); return; }
    noteFail();
    setErr("كلمة المرور غير صحيحة.");
    pwI.focus();
  });
}

function pwProblem(nw, cur, id) {
  if (nw.length < MIN_PW) return "كلمة المرور الجديدة لازم تكون " + MIN_PW + " خانات على الأقل.";
  if (!/[A-Za-z]/.test(nw) || !/[0-9]/.test(nw)) return "كلمة المرور الجديدة لازم تحتوي على حرف إنجليزي ورقم على الأقل.";
  if (id && nw.includes(id)) return "لا تستخدم الرقم الوظيفي داخل كلمة المرور.";
  if (cur != null && nw === cur) return "كلمة المرور الجديدة لازم تكون مختلفة عن الحالية.";
  return null;
}
const RULES = MIN_PW + " خانات على الأقل، فيها حرف إنجليزي ورقم، وبدون الرقم الوظيفي.";

// mode "create": أول استخدام (لا توجد كلمة محفوظة لهذا الموظف على هذا الجهاز) — الموظف ينشئها بنفسه.
// mode "master": بعد التعرّف على الماستر — تعيين كلمة جديدة بدل المنسية.
// في الحالتين: الحفظ على هذا الجهاز فقط، ثم الرجوع لصفحة الدخول بدون دخول تلقائي.
function showSetPassword(emp, mode) {
  const create = mode === "create";
  show(header(create ? "إنشاء كلمة مرور" : "تعيين كلمة مرور جديدة") +
    '<form novalidate><div class="err" role="alert"></div>' +
    '<div class="who">' + esc(labelOf(emp)) + (create ? "<br>لا توجد كلمة مرور لهذا الرقم على هذا الجهاز. أنشئ كلمة مرورك؛ تُحفظ على هذا الجهاز فقط." : "<br>تُحفظ على هذا الجهاز فقط ولا تتغيّر على أي جهاز آخر.") + "</div>" +
    pwField("fs-new", "كلمة المرور الجديدة", "new-password") +
    pwField("fs-new2", "تأكيد كلمة المرور الجديدة", "new-password") +
    '<button class="go" type="submit">حفظ كلمة المرور</button>' +
    '<button class="sec" type="button" data-act="cancel">إلغاء</button></form>' +
    '<p class="note">' + RULES + "</p>");
  wireEyes();
  resetTimer = setTimeout(() => showLogin("انتهت مهلة تعيين كلمة المرور. أعد المحاولة."), RESET_WINDOW);
  const f = root.querySelector("form"), btn = f.querySelector(".go"), nw = f.querySelector("#fs-new"), nw2 = f.querySelector("#fs-new2");
  nw.focus();
  f.querySelector('[data-act="cancel"]').addEventListener("click", () => showLogin(null, null, emp.employeeId));
  f.addEventListener("submit", async ev => {
    ev.preventDefault(); setErr("");
    if (!nw.value) { setErr("أدخل كلمة المرور الجديدة."); nw.focus(); return; }
    const prob = pwProblem(nw.value, null, emp.employeeId);
    if (prob) { setErr(prob); nw.focus(); return; }
    if (nw.value !== nw2.value) { setErr("كلمة المرور الجديدة وتأكيدها غير متطابقين."); nw2.value = ""; nw2.focus(); return; }
    busy(btn, true, "جارٍ الحفظ…");
    // الإنشاء الذاتي لا يكتب فوق كلمة موجودة (مثلاً أُنشئت من تبويب آخر بنفس الوقت) — الاستبدال بالماستر فقط
    if (create && pwRecOf(emp.employeeId)) { nw.value = nw2.value = ""; showLogin("يوجد كلمة مرور لهذا الرقم على هذا الجهاز. سجّل الدخول بها، أو راجع المسؤول إذا نسيتها.", null, emp.employeeId); return; }
    let saved = false;
    try { saved = savePwRec(emp.employeeId, await makeRec(nw.value)); } catch (e) { saved = false; }
    nw.value = nw2.value = "";
    if (!saved) { busy(btn, false, "حفظ كلمة المرور"); setErr("تعذّر حفظ كلمة المرور على هذا الجهاز (التخزين غير متاح؟)."); return; }
    showLogin(null, (create ? "تم إنشاء كلمة المرور للرقم " : "تم حفظ كلمة المرور الجديدة للرقم ") + emp.employeeId + " على هذا الجهاز. سجّل الدخول بها.", emp.employeeId);
  });
}

function showChangePassword() {
  const e = state.employee;
  show(header("تغيير كلمة المرور") +
    '<form novalidate><div class="err" role="alert"></div>' +
    '<div class="who">' + esc(labelOf(e)) + "</div>" +
    pwField("fs-cur", "كلمة المرور الحالية", "current-password") +
    pwField("fs-new", "كلمة المرور الجديدة", "new-password") +
    pwField("fs-new2", "تأكيد كلمة المرور الجديدة", "new-password") +
    '<button class="go" type="submit">حفظ كلمة المرور الجديدة</button>' +
    '<button class="sec" type="button" data-act="cancel">إلغاء</button></form>' +
    '<p class="note">' + RULES + " التغيير يخص هذا الجهاز فقط.</p>");
  wireEyes();
  const f = root.querySelector("form"), btn = f.querySelector(".go");
  const cur = f.querySelector("#fs-cur"), nw = f.querySelector("#fs-new"), nw2 = f.querySelector("#fs-new2");
  cur.focus();
  f.querySelector('[data-act="cancel"]').addEventListener("click", hide);
  f.addEventListener("submit", async ev => {
    ev.preventDefault(); setErr("");
    if (!cur.value) { setErr("أدخل كلمة المرور الحالية."); cur.focus(); return; }
    if (!nw.value) { setErr("أدخل كلمة المرور الجديدة."); nw.focus(); return; }
    const prob = pwProblem(nw.value, cur.value, e.employeeId);
    if (prob) { setErr(prob); nw.focus(); return; }
    if (nw.value !== nw2.value) { setErr("كلمة المرور الجديدة وتأكيدها غير متطابقين."); nw2.value = ""; nw2.focus(); return; }
    const wait = tooMany(); if (wait) { setErr(wait); return; }
    busy(btn, true, "جارٍ الحفظ…");
    let res = "bad";
    try {
      if (await matches(cur.value, pwRecOf(e.employeeId))) res = savePwRec(e.employeeId, await makeRec(nw.value)) ? "ok" : "store";
    } catch (err) { res = "error"; }
    if (res === "ok") { clearFails(); cur.value = nw.value = nw2.value = ""; hide(); toast("تم تغيير كلمة المرور على هذا الجهاز"); return; }
    busy(btn, false, "حفظ كلمة المرور الجديدة");
    if (res === "bad") { noteFail(); setErr("كلمة المرور الحالية غير صحيحة."); cur.value = ""; cur.focus(); }
    else if (res === "store") setErr("تعذّر حفظ كلمة المرور على هذا الجهاز (التخزين غير متاح؟).");
    else setErr("تعذّر تغيير كلمة المرور على هذا المتصفح. حاول مرة ثانية.");
  });
}

function confirmLogout() {
  show(header("تسجيل الخروج") +
    '<form novalidate><div class="who">' + esc(labelOf(state.employee)) + "</div>" +
    '<p style="margin:0 0 14px;line-height:1.8;font-size:15px">تسجيل الخروج <b>ما بيمسح</b> أي ملفات أو نتائج مسح أو صور من الجهاز.<br>للدخول مرة ثانية تحتاج رقمك الوظيفي وكلمة مرورك على هذا الجهاز.</p>' +
    '<button class="go" type="button" data-act="out" style="background:#8a1f1f">تسجيل الخروج</button>' +
    '<button class="sec" type="button" data-act="stay">إلغاء</button></form>');
  root.querySelector('[data-act="out"]').addEventListener("click", () => endSession(null));
  root.querySelector('[data-act="stay"]').addEventListener("click", hide);
}

/* ---------- الجلسة المحلية ---------- */
function startSession(emp) { state.employee = emp; ls.set(SESSION, JSON.stringify({ employeeId: emp.employeeId, at: Date.now() })); }
function endSession(msg) {
  state.ending = true;
  if (msg) setMsg(msg);
  ls.del(SESSION);
  location.reload();             // يعيد فتح الصفحة على شاشة الدخول؛ بيانات المسح والصور على الجهاز لا تُلمس
}
function enterApp() {
  state.ok = true;
  hide();
  if (typeof window.fsMountApp === "function") window.fsMountApp();
}

/* واجهة صغيرة يستخدمها تطبيق المسح (قسم «حساب الموظف» في معلومات الورشة) */
lockGlobal("fsAuth", Object.freeze({
  employee: () => state.employee ? Object.freeze({ employeeId: state.employee.employeeId, employeeName: state.employee.employeeName }) : null,
  label: () => labelOf(state.employee),
  verifiedText: () => "دخول محلي — كلمة المرور خاصة بهذا الجهاز فقط",
  openChangePassword: () => { if (state.employee) showChangePassword(); },
  logout: () => { if (state.employee) confirmLogout(); }
}));

/* ---------- التشغيل ---------- */
(function boot() {
  if (!HAS_CRYPTO) { showFatal("هذا المتصفح لا يدعم التحقق الآمن من كلمة المرور (Web Crypto). افتح التطبيق من Safari أو Chrome حديث وعبر رابطه الرسمي (https)."); return; }
  const s = readJSON(SESSION);
  if (s && typeof s.employeeId === "string") {
    const emp = empOf(s.employeeId);
    if (emp && pwRecOf(s.employeeId)) { state.employee = emp; enterApp(); return; }   // الجلسة المحفوظة — بدون إنترنت
    ls.del(SESSION);
    if (!emp) { showLogin("الرقم الوظيفي " + s.employeeId + " لم يعد موجوداً في قائمة الموظفين. راجع المسؤول."); return; }
  }
  showLogin(takeMsg());
})();
