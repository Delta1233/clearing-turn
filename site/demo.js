// Clearing Turn test version: a pretend database kept in this browser, used for the preview inside Claude.
// It does nothing unless config.js sets demo: true. The real app uses Supabase, whose row-level security
// enforces the same rules this file imitates (who sees which students, office/maintenance/student limits).
(() => {
  const CFG = window.CKR_CONFIG || {};
  // The public demo: any copy of the app opened with ?demo=1 runs on sample data in this browser tab only.
  // Its saved data lives under its own prefix, so it never touches a real account's data on the same device.
  let URLDEMO = false;
  try { URLDEMO = /[?&]demo(=1)?(&|$)/.test(location.search) || (sessionStorage.getItem("ct:urldemo") === "1" && !/[?&](student|join|renter)=/.test(location.search));
    if (!URLDEMO) sessionStorage.removeItem("ct:urldemo"); } catch (e) {}
  if (!CFG.demo && !URLDEMO) return;
  // On a real release the demo is private: it needs the demo username and password (config.js demoLogin = SHA-256 of
  // "username:password"). Without demoLogin set, ?demo does nothing and the normal sign-in shows.
  if (URLDEMO && !CFG.demo) {
    let okd = false; try { okd = sessionStorage.getItem("ct:demoOK") === "1"; } catch (e) {}
    if (!okd) {
      try { sessionStorage.removeItem("ct:urldemo"); } catch (e) {}
      const logins = [CFG.demoLogin, ...(CFG.demoLogins || [])].filter(Boolean).map(z => String(z).toLowerCase());
      if (!logins.length) return;
      const inp = "padding:10px;font-size:16px;border-radius:8px;border:1px solid #9994", lab = "display:grid;gap:4px;font-size:14px";
      const gate = () => { const d = document.createElement("div"); d.id = "demoGate";
        d.innerHTML = `<div style="max-width:380px;margin:8vh auto;padding:24px;border-radius:16px;background:var(--sheet,#fff);color:inherit;box-shadow:0 10px 40px rgba(0,0,0,.25);display:grid;gap:12px;font:16px system-ui,sans-serif">
          <p style="margin:0;font-size:12px;font-weight:800;letter-spacing:.12em;color:#b45309">CLEARING TURN DEMO</p>
          <form id="dgIn" style="display:grid;gap:10px"><h2 style="margin:0;font-size:22px">Sign in to the demo</h2><p style="margin:0;opacity:.75;font-size:14px">The demo is only for flight schools we've given access to. Use the username and password we sent you.</p>
          <label style="${lab}">Username<input name="u" autocomplete="username" required style="${inp}"></label>
          <label style="${lab}">Password<input name="p" type="password" autocomplete="current-password" required style="${inp}"></label>
          <button style="padding:12px;font-size:16px;border-radius:10px;border:0;background:#b45309;color:#fff;font-weight:600">Open the demo</button><p id="dgMsg" style="margin:0;color:#c0392b;font-size:14px;min-height:1em"></p></form>
          <details id="dgReq"><summary style="cursor:pointer;font-size:15px;font-weight:600">Don't have access? Ask for it</summary>
          <form id="dgAsk" style="display:grid;gap:8px;margin-top:8px"><label style="${lab}">Your name<input name="n" required maxlength="80" style="${inp}"></label><label style="${lab}">Flight school<input name="s" required maxlength="120" style="${inp}"></label>
          <label style="${lab}">Email<input name="e" type="email" required maxlength="120" style="${inp}"></label><label style="${lab}">Phone (optional)<input name="ph" type="tel" maxlength="30" style="${inp}"></label>
          <label style="${lab}">Anything we should know (optional)<textarea name="x" rows="2" maxlength="600" style="${inp}"></textarea></label><input name="hp" tabindex="-1" autocomplete="off" aria-hidden="true" style="position:absolute;left:-9999px;width:1px;height:1px;opacity:0">
          <button style="padding:10px;font-size:15px;border-radius:10px;border:1px solid #b45309;background:#fff;color:#b45309;font-weight:600">Ask for access</button><p id="dgAskMsg" style="margin:0;font-size:14px;min-height:1em"></p></form></details>
          <a href="${location.pathname}" style="font-size:14px">Back to sign-in</a></div>`;
        Object.assign(d.style, { position: "fixed", inset: "0", zIndex: "9999", background: "rgba(40,24,6,.6)", overflow: "auto" }); document.body.appendChild(d);
        const f = d.querySelector("#dgIn"); f.u.focus();
        f.onsubmit = async e => { e.preventDefault(); const raw = String(f.u.value).trim().toLowerCase() + ":" + String(f.p.value);
          let h = ""; try { const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw)); h = [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join(""); } catch (err) {}
          if (h && logins.includes(h)) { try { sessionStorage.setItem("ct:demoOK", "1"); sessionStorage.setItem("ct:urldemo", "1"); } catch (err) {} location.reload(); }
          else d.querySelector("#dgMsg").textContent = "That username and password don't match."; };
        const a = d.querySelector("#dgAsk"); a.onsubmit = async e => { e.preventDefault(); const m = d.querySelector("#dgAskMsg"), b = a.querySelector("button"); b.disabled = true; m.style.color = "inherit"; m.textContent = "Sending…";
          try { const cl = window.supabase && CFG.supabaseUrl && !/PASTE/.test(CFG.supabaseUrl) ? window.supabase.createClient(CFG.supabaseUrl, CFG.supabaseAnonKey, { auth: { persistSession: false } }) : null; if (!cl) throw new Error("Requests aren't set up here. Email us instead.");
            const { error } = await cl.rpc("request_demo", { p_name: a.n.value, p_school: a.s.value, p_email: a.e.value, p_phone: a.ph.value, p_note: a.x.value, p_hp: a.hp.value }); if (error) throw new Error(error.message);
            a.innerHTML = `<p style="margin:0"><b>Thanks!</b> We'll email you a demo username and password.</p>`; } catch (err) { b.disabled = false; m.style.color = "#c0392b"; m.textContent = /email|check constraint/i.test(err.message) ? "Check the email address." : err.message; } }; };
      if (document.body) gate(); else document.addEventListener("DOMContentLoaded", gate);
      return;
    }
  }
  if (URLDEMO && !CFG.demo) {
    try { sessionStorage.setItem("ct:urldemo", "1"); } catch (e) {}
    const real = window.localStorage, P = "ctdemo:";
    const mine = () => { const out = []; for (let i = 0; i < real.length; i++) { const k = real.key(i); if (k && k.startsWith(P)) out.push(k.slice(P.length)); } return out; };
    const api = { getItem: k => real.getItem(P + k), setItem: (k, v) => real.setItem(P + k, String(v)), removeItem: k => real.removeItem(P + k), key: i => mine()[i] ?? null, clear: () => mine().forEach(k => real.removeItem(P + k)) };
    const box = new Proxy(api, { get: (t, k) => k === "length" ? mine().length : k in t ? t[k] : (typeof k === "string" ? t.getItem(k) ?? undefined : undefined), set: (t, k, v) => { t.setItem(k, v); return true; },
      ownKeys: () => mine(), getOwnPropertyDescriptor: (t, k) => mine().includes(k) ? { value: t.getItem(k), enumerable: true, configurable: true, writable: true } : undefined, deleteProperty: (t, k) => { t.removeItem(k); return true; } });
    try { Object.defineProperty(window, "localStorage", { value: box, configurable: true }); } catch (e) {}
    window.__CKR_PUBLIC_DEMO = true;
    if ("serviceWorker" in navigator) { const r0 = navigator.serviceWorker.register; navigator.serviceWorker.register = () => Promise.resolve(null); }
  }
  const K = "ckr:demoDB25", UK = "ckr:demoUser";
  const now = () => new Date().toISOString();
  const id = () => (crypto.randomUUID ? crypto.randomUUID() : "d" + Math.random().toString(36).slice(2) + Date.now().toString(36));
  const ls = { get(k, d) { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } }, set(k, v) { localStorage.setItem(k, JSON.stringify(v)); } };
  const clone = v => JSON.parse(JSON.stringify(v));
  // sample data, moved so its dates line up with today
  function loadSeed() {
    const x = new XMLHttpRequest(); x.open("GET", "demo-seed.json", false); x.send();
    const raw = x.responseText, base = JSON.parse(raw).base, b = new Date(base + "T12:00:00"), t = new Date(); t.setHours(12, 0, 0, 0);
    const delta = Math.round((t - b) / 864e5);
    const shift = s => { const d = new Date(s + "T12:00:00"); d.setDate(d.getDate() + delta); return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0"); };
    return JSON.parse(delta ? raw.replace(/(?<![\d-])(\d{4}-\d{2}-\d{2})(?![\d])/g, (m, d) => shift(d)) : raw);
  }
  const SEED = loadSeed(), PEOPLE = SEED.people;
  let DB = ls.get(K, null);
  // sample data saved by an older test version (someone in the role list it doesn't know): start over from the new sample
  if (DB && (!DB.users || PEOPLE.some(p => !DB.users[p.id]))) { DB = null; try { localStorage.removeItem(UK); } catch (e) {} }
  if (!DB) { DB = SEED.db; try { ls.set(K, DB); } catch (e) {} }
  // sample prospect page design (once, also for test versions saved before it existed)
  try { const sc0 = (DB.schools || [])[0]; if (sc0 && (!window.__CKR_TEST || window.__CKR_SAMPLE) && sc0.settings && !sc0.settings.pubDesign && !sc0.settings.pubDesignSample) { const st0 = sc0.settings;
    st0.pubDesign = { preset: "sky", layout: "split", stats: [{ n: "1998", label: "teaching since" }, { n: "250+", label: "pilots trained" }], faq: [{ q: "Do I need a medical before I start?", a: "Not for a discovery flight. You'll need one before your first solo, and we'll help you book it." }, { q: "How old do I have to be?", a: "You can start lessons at any age. Solo at 16, private pilot certificate at 17." }, { q: "What if the weather is bad?", a: "We reschedule for free. Safety first, always." }], contact: { address: "Republic Airport, 7100 Republic Airport, Farmingdale NY", hours: "Every day 8 AM – 6 PM", email: "fly@skyhawkclub.example" } };
    st0.pubDesignSample = true; try { ls.set(K, DB); } catch (e) {} } } catch (e) {}
  // sample time off for the demo school (once): one approved vacation and one request waiting
  try { const sc0 = (DB.schools || [])[0]; if (sc0 && (!window.__CKR_TEST || window.__CKR_SAMPLE) && !DB.time_off) { const mm = (DB.members || []).filter(m => m.school_id === sc0.id), ins = mm.find(m => m.role === "instructor"), mx = mm.find(m => m.role === "maintenance"), d0 = new Date(), dd = n => { const x = new Date(d0); x.setDate(x.getDate() + n); return x.getFullYear() + "-" + String(x.getMonth() + 1).padStart(2, "0") + "-" + String(x.getDate()).padStart(2, "0"); };
    DB.time_off = []; if (ins) DB.time_off.push({ id: "to-1", school_id: sc0.id, user_id: ins.user_id, starts: dd(9), ends: dd(12), part: "all", kind: "vacation", note: "Family trip", status: "approved", decided_by: null, decided_at: null, reply: "", created_at: new Date().toISOString() });
    if (mx) DB.time_off.push({ id: "to-2", school_id: sc0.id, user_id: mx.user_id, starts: dd(16), ends: dd(16), part: "am", kind: "training", note: "Avionics course", status: "pending", decided_by: null, decided_at: null, reply: "", created_at: new Date().toISOString() });
    try { ls.set(K, DB); } catch (e) {} } } catch (e) {}
  // sample prospect page for the demo school (once; the page itself stays off until the owner turns it on)
  try { const sc0 = (DB.schools || [])[0]; if (sc0 && (!window.__CKR_TEST || window.__CKR_SAMPLE) && !(sc0.settings || {}).pubSample) { const st0 = sc0.settings = sc0.settings || {};
    st0.pub = { on: false, slug: "skyhawk-flying", ...(st0.pub || {}), intro: (st0.pub || {}).intro || "A small, friendly club at Republic Airport. Three well-kept Cessnas, instructors who fly every day, and lessons that fit around work and family.",
      programs: (st0.pub || {}).programs && st0.pub.programs.length ? st0.pub.programs : [{ name: "Private pilot", price: "about $14,500", desc: "Fly yourself and passengers anywhere in good weather." }, { name: "Instrument rating", price: "about $11,000", desc: "Fly in clouds and low visibility, safely." }, { name: "Commercial pilot", price: "about $9,000 after instrument", desc: "Get paid to fly." }],
      discovery: (st0.pub || {}).discovery || { price: "$129", desc: "About 45 minutes: a short briefing, then 30 minutes at the controls of a Cessna 172 with an instructor." } };
    if (!st0.prospect) st0.prospect = { show: { cost: true, time: true, compare: true, bring: true, expect: true }, source: "own", own: { cost: "about $14,500", time: "4 to 6 months", text: "Most of our students fly twice a week." },
      compare: { ratings: ["ppl", "ir"], paces: ["part", "accel"], cols: ["time", "reqs"], partTime: "8 to 12 months", accelTime: "6 to 10 weeks" },
      pay: { mode: "link", url: "https://example.com/pay", order: "signup,lesson", plan: "lesson", methods: "cards and checks", text: "Sign up online, then book your first lesson." },
      disclaimers: ["Cost and time are typical ranges, not quotes. Weather, schedule and how often you fly change both."] };
    if (!st0.firstFlight) st0.firstFlight = { bring: ["A photo ID", "Sunglasses and comfortable shoes", "Questions!"], expect: "We'll meet in the lobby, go over the airplane together, and you'll take the controls once we're in the air. Plan on about an hour in all." };
    st0.pubSample = true; try { ls.set(K, DB); } catch (e) {} } } catch (e) {}
  const save = () => { try { ls.set(K, DB); return true; } catch (e) { return false; } };
  const myInstr = u => { const st = DB.students.find(x => x.id === acct(u).student_id); return st ? [st.created_by, ...(st.shared_with || [])] : []; };
  const balOf = sid => T("charges").filter(c => c.student_id === sid && !c.voided).reduce((n, c) => n + +c.amount, 0) - T("payments").filter(p => p.student_id === sid && !p.voided).reduce((n, p) => n + +p.amount, 0);
  const unpaidOf = sid => { let n = T("bookings").filter(b => b.student_id === sid && b.status === "done" && b.kind !== "maintenance" && !b.billed_at && !T("charges").some(c => c.booking_id === b.id && !c.voided)).length, bal = balOf(sid), acc = 0;
    if (bal > 0.005) for (const b of T("bookings").filter(b => b.student_id === sid && b.status === "done" && T("charges").some(c => c.booking_id === b.id && !c.voided)).sort((x, y) => y.starts.localeCompare(x.starts))) { if (acc >= bal - 0.005) break; acc += T("charges").filter(c => c.booking_id === b.id && !c.voided).reduce((m, c) => m + +c.amount, 0); n++; } return n; };
  const schoolShows = (sid, k) => { const sc = DB.schools.find(x => x.id === sid), v = ((sc && sc.settings) || {}).stuShow || {}; return k === "account" ? v.account === true : v[k] !== false; };
  const T = t => (DB[t] = DB[t] || []);
  const mem = (u, s) => DB.members.find(m => m.school_id === s && m.user_id === u && m.active !== false);
  const role = (u, s) => (mem(u, s) || {}).role;
  const hasRole = (u, s, r) => { const m = mem(u, s); return !!m && (m.role === "admin" || m.role === r || (m.also || []).includes(r)); };
  const isMember = (u, s) => hasRole(u, s, "instructor");
  const isStaff = (u, s) => !!mem(u, s);
  const roleCan = (r, cap, st) => { const v = (((st || {}).grants || {})[r] || {})[cap]; return typeof v === "boolean" ? v : (r === "office" && (cap === "office" || cap === "billing")) || (r === "maintenance" && cap === "maint"); };
  const canDo = (u, s, cap) => { const m = mem(u, s); if (!m) return false; if (m.role === "admin") return true; const st = (DB.schools.find(x => x.id === s) || {}).settings || {}; return [m.role, ...(m.also || [])].some(r => r !== "admin" && roleCan(r, cap, st)); };
  const isOffice = (u, s) => canDo(u, s, "office");
  const isMaint = (u, s) => canDo(u, s, "maint");
  const isBilling = (u, s) => canDo(u, s, "billing");
  const isAdmin = (u, s) => role(u, s) === "admin";
  const canGroup = (u, s, g) => { const m = DB.members.find(x => x.school_id === s && x.user_id === u && x.active !== false); if (!m) return false; if (m.role === "admin") return true; const roles = ((((DB.schools.find(x => x.id === s) || {}).settings || {}).perms || {})[g]) || (g === "prospects" ? ["office"] : []); return roles.includes(m.role) || (m.also || []).some(z => roles.includes(z)) || (roles.includes("chief") && !!m.can_edit_syllabus); };
  // Part 24: the owner decides who edits the syllabus (chief instructors only, or every instructor; owners in or out)
  const canSyl = (u, s) => { const st = ((DB.schools.find(x => x.id === s) || {}).settings) || {}; return DB.members.some(m => m.school_id === s && m.user_id === u && m.active !== false && (m.can_edit_syllabus || (m.role === "admin" && st.ownerSyl !== false) || (st.sylEdit === "all" && (m.role === "instructor" || (m.also || []).includes("instructor"))))); };
  const shareOk = (st, u) => { const x = (st.share_until || {})[u]; if (!x) return true; if (x.end && Date.parse(x.end) <= Date.now()) return false; if (x.lid && T("student_plans").some(p => p.student_id === st.id && ["done", "credit"].includes((((p.data || {}).L || {})[x.lid] || {}).st))) return false; return true; };
  const canSee = (u, st) => isAdmin(u, st.school_id) || !!(mem(u, st.school_id) || {}).can_edit_syllabus || (isMember(u, st.school_id) && (st.created_by === u || st.shared_all || ((st.shared_with || []).includes(u) && shareOk(st, u))));
  const stuOk = (u, sid) => DB.students.some(s => s.id === sid && canSee(u, s));
  const acct = u => T("student_accounts").find(a => a.user_id === u) || {};
  // people directory (2.2): profiles, ID numbers, files, renters
  const renterTagged = pid => { const p = T("people").find(x => x.id === pid); return !!p && p.status === "active" && (p.tags || []).some(t => String(t).trim().toLowerCase() === "renter"); };
  const rentAcct = u => T("renter_accounts").find(a => a.user_id === u) || {};
  const myPerson = u => { const sid = acct(u).student_id; const p = sid && T("people").find(x => x.student_id === sid); return p ? p.id : (rentAcct(u).person_id || null); };
  const renterSchool = u => { const a = rentAcct(u); return a.person_id && renterTagged(a.person_id) ? a.school_id : null; };
  const canViewIds = (u, sid) => isAdmin(u, sid) || (isOffice(u, sid) && ((DB.schools.find(x => x.id === sid) || {}).settings || {}).idView !== "admins");
  const blind = (u, x) => { const sc = DB.schools.find(z => z.id === x.school_id), m = mem(u, x.school_id); return !!m && m.role === "admin" && ((sc || {}).settings || {}).ownerPrivate !== false && !((m.also || []).includes("instructor") || m.can_edit_syllabus || x.created_by === u || (x.shared_with || []).includes(u) || x.shared_all); };
  const reqsMissing = pid => { const pp = T("people").find(x => x.id === pid); if (!pp) return []; const sc = DB.schools.find(x => x.id === pp.school_id); return (((sc || {}).settings || {}).renterReqs || []).filter(r => r.on !== false).filter(r => { const z = (pp.reqs || {})[r.k] || {}; return !(z.ok && (!z.exp || z.exp >= dayOfIso(now()))); }).map(r => r.label); };
  const SELF_F = ["name", "nickname", "birthday", "email", "phone", "phone2", "address", "emergency", "billing"], ALL_F = [...SELF_F, "other", "tags", "status"];
  const cardRx = /(\d[ -]?){13,19}/;
  const personFor = (s, by) => { if (T("people").some(x => x.student_id === s.id)) return; T("people").push({ id: id(), school_id: s.school_id, student_id: s.id, user_id: null, name: s.name, nickname: "", birthday: null, email: "", phone: "", phone2: "", address: {}, emergency: {}, billing: {}, other: "", tags: ["Student"], status: s.archived ? "former" : "active", needs_check: [], locked: [], created_by: by, created_at: now(), updated_by: by, updated_at: now() }); };
  const hist = (p, by, changed) => T("people_history").push({ id: T("people_history").length + 1, person_id: p.id, school_id: p.school_id, at: now(), by_user: by, changed, before: (() => { const o = clone(p); ["needs_check", "updated_at", "updated_by", "created_at", "created_by"].forEach(k => delete o[k]); return o; })() });
  const notify = (sc, to, kind, title, body, ref, by) => { if (!to || to === by) return; T("notifications").push({ id: id(), school_id: sc, user_id: to, kind, title: String(title).slice(0, 160), body: String(body || "").slice(0, 500), ref: ref || {}, created_at: now(), read_at: null }); };
  const bkPeople = b => [b.instructor_id, (T("student_accounts").find(a => a.student_id === b.student_id) || {}).user_id, (T("renter_accounts").find(a => a.person_id === b.person_id) || {}).user_id].filter(Boolean);
  const bkWhat = b => (b.lesson_title || (b.kind[0].toUpperCase() + b.kind.slice(1))) + ((T("aircraft").find(a => a.id === b.aircraft_id) || { data: {} }).data.tail ? " in " + T("aircraft").find(a => a.id === b.aircraft_id).data.tail : "");
  const bkNotify = (o, n, by) => { if (!o) { if (n.status === "booked") bkPeople(n).forEach(x => notify(n.school_id, x, "booked", "Booked: " + bkWhat(n), "", { booking: n.id, starts: n.starts }, by)); return; }
    if (n.status === "cancelled" && o.status !== "cancelled") bkPeople(o).forEach(x => notify(n.school_id, x, "cancelled", "Cancelled: " + bkWhat(n), "", { booking: n.id, starts: o.starts }, by));
    else if (n.status === "booked" && (n.starts !== o.starts || n.ends !== o.ends || n.aircraft_id !== o.aircraft_id || n.instructor_id !== o.instructor_id)) [...new Set([...bkPeople(n), ...bkPeople(o)])].forEach(x => notify(n.school_id, x, "changed", "Changed: " + bkWhat(n), "", { booking: n.id, starts: n.starts, was: o.starts }, by)); };
  const LOGK = ["from", "to", "via", "ldg", "nldg", "night", "xc", "act", "sim", "appr", "apprType", "hold", "track", "pic", "sic", "ftd", "gnd", "rmk", "covered", "endorse", "cat", "cx", "hp", "tw"];
  const logOk = l => l && typeof l === "object" && Object.entries(l).every(([k, v]) => LOGK.includes(k) && (["from", "to"].includes(k) ? typeof v === "string" && v.length <= 6 : ["via", "apprType", "cat"].includes(k) ? typeof v === "string" && v.length <= 80 : ["rmk", "covered", "endorse"].includes(k) ? typeof v === "string" && v.length <= 600 : ["hold", "track", "cx", "hp", "tw"].includes(k) ? typeof v === "boolean" : typeof v === "number" && v >= 0 && (["ldg", "nldg", "appr"].includes(k) ? v <= 99 && Number.isInteger(v) : v <= 24)));
  const PRIK = ["total", "pic", "sic", "dual", "solo", "xcDual", "xcSolo", "xcPic", "inst", "nightDual", "nightLdg", "nightPic", "nightLdgPic", "flights", "note"];
  const priorOk = l => l && typeof l === "object" && Object.entries(l).every(([k, v]) => PRIK.includes(k) && (k === "note" ? typeof v === "string" && v.length <= 300 : typeof v === "number" && v >= 0 && v <= 30000));
  const addDayIso = (d, n) => { const x = new Date(d + "T12:00:00"); x.setDate(x.getDate() + n); return dayOfIso(x.toISOString()); };
  const dayOfIso = iso => { const d = new Date(iso); return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0"); };
  const fleetFor = sc => T("aircraft").filter(a => a.school_id === sc && !a.archived && (a.data || {}).tail && !(a.data || {}).hiddenMarker && !(a.data || {}).noRent);
  const visible = (t, u, r) => {
    switch (t) {
      case "schools": return isStaff(u, r.id);
      case "audit_log": return isAdmin(u, r.school_id);
      case "members": return isStaff(u, r.school_id) || r.user_id === u;
      case "aircraft_holds": case "squawks": return isStaff(u, r.school_id);
      case "hold_requests": return r.requested_by === u || isOffice(u, r.school_id) || (isMaint(u, r.school_id) && r.kind === "maintenance");
      case "office_notes": return isOffice(u, r.school_id) || r.by_user === u;
      case "instructor_records": return r.user_id === u || isAdmin(u, r.school_id);
      case "bookings": return isStaff(u, r.school_id) || (!!r.student_id && r.student_id === acct(u).student_id && schoolShows(r.school_id, "schedule"));
      case "rates": return isOffice(u, r.school_id);
      case "charges": case "payments": return isBilling(u, r.school_id) || (r.student_id === acct(u).student_id && schoolShows(r.school_id, "account"));
      case "students": return canSee(u, r);
      case "progress": case "student_plans": return stuOk(u, r.student_id) && !(DB.students.find(x => x.id === r.student_id) && blind(u, DB.students.find(x => x.id === r.student_id)));
      case "instructor_prefs": return r.user_id === u || DB.members.some(a => a.user_id === u && ["admin", "instructor"].includes(a.role) && DB.members.some(b => b.user_id === r.user_id && b.school_id === a.school_id));
      case "syllabi": case "topic_questions": case "checkrides": return isMember(u, r.school_id);
      case "aircraft": return isStaff(u, r.school_id);
      case "student_views": return r.student_id === acct(u).student_id || stuOk(u, r.student_id);
      case "student_accounts": return r.user_id === u || stuOk(u, r.student_id);
      case "student_invites": return stuOk(u, r.student_id);
      case "cover_points": return isMember(u, r.school_id);
      case "resources": return isMember(u, r.school_id) || (r.school_id === acct(u).school_id && (r.scope === "school" || (r.scope === "mine" && myInstr(u).includes(r.owner)) || (r.scope === "student" && r.student_id === acct(u).student_id)));
      case "documents": return (isMember(u, r.school_id) && ((r.scope || "school") === "school" || r.owner === u || isAdmin(u, r.school_id))) || (r.shared && r.school_id === acct(u).school_id && ((r.scope || "school") === "school" || myInstr(u).includes(r.owner)));
      case "practice_results": return r.student_id === acct(u).student_id || stuOk(u, r.student_id);
      case "student_log": return r.student_id === acct(u).student_id || stuOk(u, r.student_id);
      case "homework_done": return r.student_id === acct(u).student_id || stuOk(u, r.student_id);
      case "problem_reports": return r.user_id === u || isAdmin(u, r.school_id);
      case "requests": return isStaff(u, r.school_id) || r.from_user === u || (!!r.student_id && r.student_id === acct(u).student_id);
      case "photos": return isStaff(u, r.school_id) || r.by_user === u;
      case "hour_fixes": return stuOk(u, r.student_id) || r.student_id === acct(u).student_id;
      case "time_off": return isStaff(u, r.school_id);
      case "pub_assets": return isMember(u, r.school_id);
      case "signups": return r.user_id === u || isOffice(u, r.school_id) || isAdmin(u, r.school_id);
      case "role_invites": return isOffice(u, r.school_id) || isAdmin(u, r.school_id) || r.created_by === u;
      case "office_views": return isOffice(u, r.school_id) || stuOk(u, r.student_id);
      case "availability": return isStaff(u, r.school_id);
      case "prospects": return isOffice(u, r.school_id) || (r.instructor === u && isMember(u, r.school_id));
      case "flight_requests": return isOffice(u, r.school_id) || isMember(u, r.school_id);
      case "people": return isOffice(u, r.school_id) || r.id === myPerson(u);
      case "people_history": return isOffice(u, r.school_id);
      case "person_files": return isOffice(u, r.school_id) || (r.person_id === myPerson(u) && r.uploaded_by === u);
      case "renter_accounts": return r.user_id === u || isOffice(u, r.school_id);
      case "renter_invites": return isOffice(u, r.school_id);
      case "office_requests": return isOffice(u, r.school_id) || r.person_id === myPerson(u);
      case "notifications": return r.user_id === u;
      case "flight_log_history": return isOffice(u, r.school_id) || (T("bookings").find(b => b.id === r.booking_id) || {}).instructor_id === u;
      case "student_prior": return r.student_id === acct(u).student_id || stuOk(u, r.student_id);
      case "booking_requests": return r.from_user === u || r.to_user === u || isOffice(u, r.school_id) || (r.kind === "swap" && isMember(u, r.school_id));
    }
    return false;
  };
  const err = m => ({ data: null, error: { message: m } }), RLS = t => err(`new row violates row-level security policy for table "${t}"`);
  const ok = d => ({ data: d === undefined ? null : d, error: null });
  const slogOk = h => { if (!h || typeof h !== "object") return false; for (const [k, v] of Object.entries(h)) { if (!["total", "dual", "solo", "xc", "soloxc", "night", "inst", "ldg", "nldg", "appr", "hold", "track"].includes(k) || typeof v !== "number" || v < 0) return false; if (["ldg", "nldg", "appr"].includes(k) ? (v > 99 || !Number.isInteger(v)) : ["hold", "track"].includes(k) ? ![0, 1].includes(v) : v > 24) return false; }
    const t = h.total || 0; return t > 0 && (h.dual || 0) + (h.solo || 0) <= t + 0.05 && ["xc", "soloxc", "night", "inst"].every(k => (h[k] || 0) <= t + 0.05); };
  const audit = (sid, action, actor, target, detail) => T("audit_log").push({ id: T("audit_log").length + 1, school_id: sid, at: new Date().toISOString(), actor, action, target: target || null, detail: detail || {} });
  function run(op) {
    const u = ls.get(UK, null), t = op.table; if (!u) return err("Not signed in");
    const rows = T(t), match = r => op.filters.every(([c, v, o]) => !o ? r[c] === v : o === "in" ? (v || []).includes(r[c]) : o === "gte" ? String(r[c] ?? "") >= String(v) : String(r[c] ?? "") < String(v));
    if (op.op === "select") {
      const out = rows.filter(r => visible(t, u, r) && match(r)).map(clone);
      if (t === "members" && /schools\(/.test(op.cols)) out.forEach(r => r.schools = clone(DB.schools.find(s => s.id === r.school_id) || null));
      return ok(op.single || op.maybe ? (out[0] || null) : out);
    }
    if (op.op === "insert") {
      let r = clone(op.row);
      if (t === "students") { if (!isMember(u, r.school_id) || r.created_by !== u) return RLS(t); r = { id: id(), goal: "", shared_all: false, shared_with: [], last_route: "r1", last_by: null, routes: {}, archived: false, notes: {}, share_until: {}, created_at: now(), ...r }; personFor(r, u); }
      else if (t === "people") { if (!isOffice(u, r.school_id) || r.student_id || r.user_id) return RLS(t); if ((r.tags || []).length > 12 || (r.tags || []).some(x => !String(x).trim() || String(x).length > 30)) return err("Tags are 1 to 30 characters"); if (cardRx.test(JSON.stringify(r.billing || {}) + " " + (r.other || ""))) return err("Don't store card or bank account numbers here. Keep them in your payment system.");
        r = { id: id(), student_id: null, user_id: null, nickname: "", birthday: null, email: "", phone: "", phone2: "", address: {}, emergency: {}, billing: {}, other: "", tags: [], status: "active", locked: [], created_by: u, created_at: now(), updated_by: u, updated_at: now(), ...r, needs_check: [] }; }
      else if (t === "photos") { if (r.by_user !== u || !/^data:image\/jpeg;base64,/.test(r.data || "") || String(r.data).length > 900000 || !(isStaff(u, r.school_id) || (["hobbs", "renter", "squawk"].includes(r.kind) && renterSchool(u) === r.school_id) || (r.kind === "renter" && T("signups").some(z => z.user_id === u && z.school_id === r.school_id && z.status === "pending" && String(r.ref || "").startsWith(z.id + ":"))))) return RLS(t); r = { id: id(), ref: "", at: now(), hidden: false, ...r }; }
      else if (t === "time_off") { if (r.user_id !== u || !isMember(u, r.school_id)) return RLS(t); if (!r.starts || !r.ends || r.ends < r.starts) return err("The end is before the start.");
        const st0 = ((DB.schools.find(x => x.id === r.school_id) || {}).settings || {}).timeOff || {}, req = !!st0.require && r.ends >= dayOfIso(now()), td = dayOfIso(now());
        if (req && /^\d{1,3}$/.test(String(st0.notice || "")) && r.kind !== "sick" && r.starts < addDayIso(td, +st0.notice)) return err(`The school asks for ${st0.notice} days' notice for time off (sick days excepted).`);
        r = { id: id(), part: "all", kind: "away", note: "", reply: "", decided_by: null, decided_at: null, created_at: now(), ...r, status: req ? "pending" : "approved" };
        if (req) { const nm = (mem(u, r.school_id) || {}).display_name || "Someone", who = st0.approver || "owner", chiefs = DB.members.filter(c => c.school_id === r.school_id && c.active !== false && c.can_edit_syllabus);
          DB.members.filter(m => m.school_id === r.school_id && m.active !== false && m.user_id !== u && ((m.role === "admin" && (["owner", "either"].includes(who) || !chiefs.length)) || (m.can_edit_syllabus && ["chief", "either"].includes(who))))
            .forEach(m => notify(r.school_id, m.user_id, "timeoff", nm + " asks for time off", r.starts + (r.ends > r.starts ? " – " + r.ends : "") + (r.note ? " · " + r.note : ""), { timeoff: r.id }, u)); } }
      else if (t === "hour_fixes") { const st0 = T("students").find(x => x.id === r.student_id), m0 = mem(u, r.school_id); if (r.by_user !== u || !st0 || !stuOk(u, r.student_id) || !m0 || !(m0.can_edit_syllabus || (m0.role === "admin" && (m0.also || []).includes("instructor")))) return RLS(t);
        if (!(String(r.reason || "").length >= 3) || !(Math.abs(+r.delta) <= 3000)) return err("violates check constraint"); r = { id: T(t).length + 1, at: now(), ...r }; }
      else if (t === "student_prior") { const ac = acct(u); if (r.student_id !== ac.student_id || r.school_id !== ac.school_id) return RLS(t); if (!priorOk(r.data)) return err('violates check constraint "student_prior_ok"'); if (T(t).some(x => x.student_id === r.student_id)) return err("duplicate key"); r = { updated_at: now(), ...r }; }
      else if (t === "office_requests") { const pp = T("people").find(x => x.id === r.person_id), OK = ["name", "nickname", "birthday", "email", "phone", "phone2", "address", "emergency", "billing", "id_passport", "id_license"];
        if (!pp || r.person_id !== myPerson(u) || pp.school_id !== r.school_id || (r.status && r.status !== "pending") || !(r.fields || []).length || r.fields.some(f => !OK.includes(f)) || (r.kind === "update" && r.fields.length !== 1) || !["update", "removal"].includes(r.kind)) return RLS(t);
        if (T("office_requests").some(o => o.person_id === r.person_id && o.status === "pending" && o.kind === r.kind && o.fields.some(f => r.fields.includes(f)))) return RLS(t);
        r = { id: id(), details: {}, note: "", status: "pending", created_by: u, created_at: now(), decided_by: null, decided_at: null, decision_note: "", done_fields: [], ...r }; }
      else if (t === "person_files") { const pp = T("people").find(x => x.id === r.person_id); const parts = String(r.path || "").split("/");
        if (r.uploaded_by !== u || r.hidden || !pp || pp.school_id !== r.school_id || parts[0] !== r.school_id || parts[1] !== r.person_id || !(isOffice(u, r.school_id) || (r.person_id === myPerson(u) && ["id", "medical", "certificate", "other"].includes(r.category || "other")))) return RLS(t);
        r = { id: id(), category: "other", note: "", mime: "", size_bytes: 0, backup_path: null, uploaded_at: now(), hidden: false, hidden_by: null, hidden_at: null, ...r }; }
      else if (t === "syllabi") { if (!((!r.owner && canSyl(u, r.school_id)) || (r.owner === u && isMember(u, r.school_id)))) return RLS(t); r = { id: id(), archived: false, created_at: now(), updated_at: now(), ...r }; }
      else if (t === "checkrides") { const d = r.data || {}; if (!isMember(u, r.school_id) || r.created_by !== u) return RLS(t); if (!d.title || !["ground", "flight"].includes(d.kind)) return err("violates check constraint"); r = { id: id(), archived: false, created_at: now(), updated_at: now(), ...r }; }
      else if (t === "topic_questions") { const d = r.data || {}; if (!isMember(u, r.school_id) || r.created_by !== u) return RLS(t); if (!d.q || !d.src) return err("violates check constraint"); r = { id: id(), created_at: now(), updated_at: now(), ...r }; }
      else if (t === "aircraft") { if (!isAdmin(u, r.school_id)) return RLS(t); r = { id: id(), archived: false, mx: {}, created_at: now(), updated_at: now(), ...r }; }
      else if (t === "cover_points") { if (!(isMember(u, r.school_id) && r.created_by === u && (r.scope !== "school" || canSyl(u, r.school_id)))) return RLS(t); if (!Array.isArray(r.points) || !r.points.length || r.points.length > 20) return err("violates check constraint"); if (T("cover_points").some(x => x.school_id === r.school_id && x.topic === r.topic && x.scope === r.scope && x.created_by === u)) return err("duplicate key value violates unique constraint"); r = { id: id(), created_at: now(), updated_at: now(), scope: "mine", ...r }; }
      else if (t === "resources") { if (!(isMember(u, r.school_id) && r.owner === u && (r.scope !== "school" || canSyl(u, r.school_id)) && (!r.student_id || stuOk(u, r.student_id)))) return RLS(t); if (r.url && !/^https?:\/\//i.test(r.url)) return err("Links must start with https://"); if (!r.url && !r.doc_id) return err("violates check constraint"); r = { id: id(), created_at: now(), ...r }; }
      else if (t === "documents") { if (!(isMember(u, r.school_id) && r.owner === u && ((r.scope || "school") === "mine" || canSyl(u, r.school_id)))) return RLS(t); if ((r.ratings || []).some(x => !["private", "instrument", "commercial", "cfi", "cfii", "multi"].includes(x))) return err("documents_ratings_ok"); r = { id: id(), created_at: now(), folder: "", rating: "private", aircraft: "", shared: false, scope: "school", ratings: [], ...r }; }
      else if (t === "homework_done") { if (r.student_id !== acct(u).student_id) return RLS(t); if (!r.item || String(r.item).length > 200) return err("violates check constraint"); if (T("homework_done").some(x => x.student_id === r.student_id && x.item === r.item)) return err("duplicate key value violates unique constraint"); r = { done_at: now(), ...r }; }
      else if (t === "practice_results") { if (r.student_id !== acct(u).student_id) return RLS(t); if (r.mode && !["quiz", "cards"].includes(r.mode)) return err("violates check constraint"); r = { id: id(), at: now(), mode: "quiz", detail: {}, ...r }; }
      else if (t === "student_log") { const ac = acct(u); if (r.student_id !== ac.student_id || r.school_id !== ac.school_id || (r.status && r.status !== "pending")) return RLS(t); if (!slogOk(r.hrs) || String(r.day) > new Date(Date.now() + 864e5).toISOString().slice(0, 10)) return err('violates check constraint "student_log_hrs_check"');
        r = { id: id(), entered_by: u, status: "pending", aircraft: "", remarks: "", review_note: "", reviewed_by: null, reviewed_at: null, created_at: now(), ...r }; }
      else if (t === "bookings") {
        if (!(isOffice(u, r.school_id) || (isMember(u, r.school_id) && r.instructor_id === u && (!r.student_id || stuOk(u, r.student_id))) || (isMaint(u, r.school_id) && r.kind === "maintenance" && !r.instructor_id && !r.student_id))) return RLS(t);
        if (!(r.ends > r.starts)) return err("The end is before the start.");
        { const lim = +(((DB.schools.find(x => x.id === r.school_id) || {}).settings || {}).holdAfter || 0); if (r.student_id && lim > 0 && (r.status || "booked") === "booked" && r.kind !== "maintenance" && !isBilling(u, r.school_id)) { const n = unpaidOf(r.student_id); if (n >= lim) return err(`Billing hold: ${n} unpaid flight(s). The student needs to pay before booking more (the office can still book).`); } }
        const clash = T("bookings").find(x => ["booked", "done"].includes(x.status) && x.starts < r.ends && x.ends > r.starts && ((r.aircraft_id && x.aircraft_id === r.aircraft_id) || (r.instructor_id && x.instructor_id === r.instructor_id)));
        if (clash) return err(clash.aircraft_id === r.aircraft_id && r.aircraft_id ? "conflicting key value violates exclusion constraint \"bookings_no_double_ac\"" : "conflicting key value violates exclusion constraint \"bookings_no_double_cfi\"");
        if (r.aircraft_id && r.kind !== "maintenance" && T("aircraft_holds").some(h => h.aircraft_id === r.aircraft_id && !h.lifted && h.starts <= r.ends.slice(0, 10) && (!h.ends || h.ends >= r.starts.slice(0, 10)))) return err("That airplane is on hold then. Ask the office.");
        r = { id: id(), status: "booked", who: "", notes: "", lesson_id: null, lesson_title: "", created_by: u, created_at: now(), ...r }; bkNotify(null, r, u); }
      else if (t === "rates") { if (!isOffice(u, r.school_id)) return RLS(t); r = { id: id(), basis: "hobbs", ...r }; }
      else if (t === "charges" || t === "payments") { if (!isBilling(u, r.school_id)) return RLS(t); if (t === "payments" && !(+r.amount > 0)) return err("Enter an amount."); r = { id: id(), voided: false, created_at: now(), day: now().slice(0, 10), ...r }; if (t === "charges" && !r.part) r.part = /^Instruction: /.test(r.description || "") ? "instructor" : r.booking_id ? "aircraft" : "other"; if (t === "payments") { DB.rcpt = (DB.rcpt || 100) + 1; r.receipt_no = DB.rcpt; r.method = r.method || "cash"; r.ref = r.ref || ""; } }
      else if (t === "aircraft_holds") { if (!((isOffice(u, r.school_id) || (isMaint(u, r.school_id) && r.kind === "maintenance")) && r.placed_by === u)) return RLS(t); r = { id: id(), placed_at: now(), lifted: false, lifted_by: null, lifted_at: null, starts: now().slice(0, 10), ends: null, reason: "", student_id: null, request_id: null, ...r }; }
      else if (t === "hold_requests") { if (!(isMember(u, r.school_id) && r.requested_by === u) || (r.student_id && !stuOk(u, r.student_id))) return RLS(t); r = { id: id(), requested_at: now(), status: "pending", decided_by: null, decided_at: null, note: "", seen: false, starts: now().slice(0, 10), ends: null, aircraft_id: null, student_id: null, reason: "", ...r }; }
      else if (t === "squawks") { if (!(isStaff(u, r.school_id) && r.reported_by === u)) return RLS(t); if (String(r.text || "").trim().length < 3) return err("Describe the problem in a few words."); r = { id: id(), reported_at: now(), status: "open", note: "", closed_by: null, closed_at: null, ...r }; }
      else if (t === "office_notes") { if (!(r.by_user === u && stuOk(u, r.student_id))) return RLS(t); r = { id: id(), at: now(), done: false, ...r }; }
      else if (t === "prospects") { if (r.student_id || !(isOffice(u, r.school_id) || (isMember(u, r.school_id) && r.instructor === u))) return RLS(t); r = { id: id(), created_at: now(), status: "new", phone: "", email: "", goal: "", times: "", source: "", notes: "", instructor: null, student_id: null, next_at: null, created_by: u, ...r }; }
      else if (t === "flight_requests") { if (!isOffice(u, r.school_id)) return RLS(t); if (r.start_time && !/^([01]\d|2[0-3]):[0-5]\d$/.test(r.start_time)) return err("violates check constraint"); r = { id: id(), created_at: now(), status: "open", taken_by: null, aircraft: "", notes: "", kind: "lesson", created_by: u, ...r }; }
      else return RLS(t);
      if (t === "prospects" && !r.fu_token) Object.assign(r, { fu_token: id(), answer: "", answer_at: null });
      if (t === "squawks") r = { system: "", safe: "", tach: null, parts: "", parts_eta: null, ...r };
      rows.push(r); save(); return ok(op.single ? clone(r) : [clone(r)]);
    }
    if (op.op === "upsert") {
      const r = clone(op.row); let ex = null;
      if (t === "instructor_prefs") { if (r.user_id !== u) return RLS(t); ex = rows.find(x => x.user_id === u); }
      else if (t === "student_views" || t === "office_views") { if (!stuOk(u, r.student_id)) return RLS(t); ex = rows.find(x => x.student_id === r.student_id); }
      else if (t === "instructor_records") { if (r.user_id !== u || (r.school_id && !isMember(u, r.school_id))) return RLS(t); ex = rows.find(x => x.user_id === u && x.kind === r.kind && x.student_id === r.student_id && x.ref === r.ref); if (!ex) r.id = id(); }
      else if (t === "availability") { if (r.user_id !== u || !isMember(u, r.school_id)) return RLS(t); ex = rows.find(x => x.user_id === u && x.school_id === r.school_id); }
      else if (t === "pub_assets") { if (!canGroup(u, r.school_id, "prospects")) return RLS(t); if (!/^data:image\/(jpeg|png|webp);base64,/.test(r.data || "") || String(r.data).length > 700000 || !["hero", "g1", "g2", "g3", "g4"].includes(r.k)) return err("violates check constraint"); ex = rows.find(x => x.school_id === r.school_id && x.k === r.k); }
      else if (t === "progress" || t === "student_plans") {
        if (!stuOk(u, r.student_id)) return RLS(t);
        if (t === "student_plans" && !DB.syllabi.some(y => y.id === r.syllabus_id && DB.students.some(s => s.id === r.student_id && s.school_id === y.school_id))) return err("That syllabus belongs to a different school");
        const kk = t === "progress" ? "route" : "syllabus_id"; ex = rows.find(x => x.student_id === r.student_id && x[kk] === r[kk]);
      } else return RLS(t);
      if (ex) Object.assign(ex, r); else rows.push(r); save(); return ok();
    }
    if (op.op === "update") {
      for (const r of rows) {
        if (!visible(t, u, r) || !match(r)) continue;
        if (t === "students" && "staff_ok" in op.row && !!op.row.staff_ok !== !!r.staff_ok && !isAdmin(u, r.school_id)) return err("Only an administrator can allow staff access");
        if (t === "problem_reports" && !isAdmin(u, r.school_id)) continue;
        if (t === "schools" && !isAdmin(u, r.id)) continue;
        if (t === "syllabi" && !((!r.owner && canSyl(u, r.school_id)) || r.owner === u)) continue;
        if ((t === "topic_questions" || t === "checkrides") && !(r.created_by === u || isAdmin(u, r.school_id))) continue;
        if (t === "aircraft" && !isAdmin(u, r.school_id)) continue;
        if ((t === "resources" || t === "documents") && !(r.owner === u || isAdmin(u, r.school_id))) continue;
        if (t === "cover_points" && !(r.created_by === u || isAdmin(u, r.school_id))) continue;
        if (["practice_results", "student_accounts", "student_invites", "homework_done", "requests"].includes(t)) continue;
        if (t === "time_off") { if (r.user_id !== u) continue; if ("status" in op.row && ![r.status, "cancelled"].includes(op.row.status)) return err("Only an approver can decide time off."); if (["decided_by", "decided_at", "reply"].some(k => k in op.row)) return err("Only an approver can decide time off.");
          const req = !!((((DB.schools.find(x => x.id === r.school_id) || {}).settings || {}).timeOff || {}).require); if (req && r.status === "approved" && op.row.status !== "cancelled" && ["starts", "ends", "part"].some(k => k in op.row && op.row[k] !== r[k])) op.row = { ...op.row, status: "pending" }; }
        if (t === "student_log") { const row = op.row;
          if (r.student_id === acct(u).student_id) { if (r.status !== "pending" || ["status", "reviewed_by", "review_note"].some(k => k in row)) return err("Only an instructor can accept or decline a logbook entry"); if ("hrs" in row && !slogOk(row.hrs)) return err('violates check constraint "student_log_hrs_check"'); }
          else if (stuOk(u, r.student_id)) { if (["day", "aircraft", "hrs", "remarks"].some(k => k in row)) return err("Only the student can change what they entered"); if ((row.status || r.status) === "pending") return err("Accept or decline the entry"); Object.assign(r, clone(row), { reviewed_by: u, reviewed_at: now() }); continue; }
          else continue; }
        if (t === "people" && "checkouts" in op.row && JSON.stringify(op.row.checkouts || []) !== JSON.stringify(r.checkouts || []) && !isOffice(u, r.school_id)) return err("Only the office marks checkouts");
        if (t === "people") { const row = op.row, off = isOffice(u, r.school_id);
          if ("school_id" in row || "student_id" in row || "created_by" in row) return err("That can't be changed");
          const ch = ALL_F.filter(k => k in row && JSON.stringify(row[k]) !== JSON.stringify(r[k])); if ("user_id" in row && row.user_id !== r.user_id) ch.push("login");
          let nc = r.needs_check || [];
          if (!off) { if (["other", "tags", "status", "user_id", "locked", "needs_check"].some(k => k in row && JSON.stringify(row[k]) !== JSON.stringify(r[k]))) return err("Only the office can change that");
            const lk = ch.find(k => (r.locked || []).includes(k)); if (lk) return err(`The office has checked your ${lk === "phone2" ? "second phone" : lk} and locked it. Ask the office if it needs to change.`); nc = [...new Set([...nc, ...ch])]; }
          else { if ("locked" in row && JSON.stringify(row.locked) !== JSON.stringify(r.locked)) ch.push("locks"); nc = "needs_check" in row && JSON.stringify(row.needs_check) !== JSON.stringify(r.needs_check) ? row.needs_check : nc.filter(k => !ch.includes(k)); }
          const nr = { ...r, ...clone(row) }; if (nr.birthday && (nr.birthday > now().slice(0, 10) || nr.birthday < "1906-01-01")) return err("Check the birthday");
          if ((nr.tags || []).length > 12 || (nr.tags || []).some(x => !String(x).trim() || String(x).length > 30)) return err("Tags are 1 to 30 characters");
          if (cardRx.test(JSON.stringify(nr.billing || {}) + " " + (nr.other || ""))) return err("Don't store card or bank account numbers here. Keep them in your payment system.");
          if (ch.length || JSON.stringify(nc) !== JSON.stringify(r.needs_check)) hist(r, u, ch);
          Object.assign(r, clone(row), { needs_check: nc, updated_at: now(), updated_by: u }); continue; }
        if (t === "person_files") { if (!isOffice(u, r.school_id)) continue; if (["path", "backup_path", "person_id", "school_id", "uploaded_by", "uploaded_at", "size_bytes"].some(k => k in op.row && op.row[k] !== r[k])) return err("A saved file can't be replaced. Upload a new one instead.");
          if ("hidden" in op.row && op.row.hidden !== r.hidden) Object.assign(r, { hidden_by: u, hidden_at: now() }); Object.assign(r, clone(op.row)); continue; }
        if (t === "students" && "archived" in op.row && op.row.archived !== r.archived) T("people").forEach(pp => { if (pp.student_id === r.id) { pp.status = op.row.archived ? "former" : "active"; pp.updated_at = now(); } });
        if (t === "flight_requests" && !isOffice(u, r.school_id)) continue;
        if (t === "prospects" && !(isOffice(u, r.school_id) || (r.instructor === u && isMember(u, r.school_id)))) continue;
        if ((t === "office_views" || t === "student_views") && !stuOk(u, r.student_id)) continue;
        if (t === "students" && ["shared_all", "shared_with", "archived", "share_until"].some(k => k in op.row) && !(r.created_by === u || isAdmin(u, r.school_id))) return err("Only the instructor who added this student, or a school admin, can change sharing");
        if (t === "students" && (op.row.shared_with || []).some(w => !isMember(w, r.school_id))) return err("Students can only be shared with instructors");
        if (t === "aircraft_holds" && !(isOffice(u, r.school_id) || (isMaint(u, r.school_id) && r.kind === "maintenance"))) continue;
        if (t === "hold_requests" || t === "instructor_records") continue;
        if (t === "bookings" && !(isOffice(u, r.school_id) || (r.instructor_id === u && isMember(u, r.school_id)) || (isMaint(u, r.school_id) && r.kind === "maintenance"))) continue;
        if (["rates", "charges", "payments"].includes(t) && !isBilling(u, r.school_id)) continue;
        if (t === "student_prior") { if (r.student_id !== acct(u).student_id) continue; if ("data" in op.row && !priorOk(op.row.data)) return err('violates check constraint "student_prior_ok"'); Object.assign(r, clone(op.row), { updated_at: now() }); continue; }
        if (t === "notifications") { if (Object.keys(op.row).some(k => k !== "read_at")) return err("Only read or unread can change"); Object.assign(r, clone(op.row)); continue; }
        if (t === "bookings" && ("billed_at" in op.row || "billed_by" in op.row)) return err("Only the office marks flights billed");
        if (t === "bookings" && ("hobbs_checked_at" in op.row || "hobbs_checked_by" in op.row)) return err("Only the office checks Hobbs times");
        if (t === "bookings" && r.hobbs_checked_at && ["hobbs_out", "hobbs_in", "tach_out", "tach_in", "instr_hours"].some(k => k in op.row && op.row[k] !== r[k])) return err("The office has already checked this flight's times. Ask the office to change them.");
        if (t === "bookings") { const o = clone(r); Object.assign(r, clone(op.row)); bkNotify(o, r, u); continue; }
        if ((t === "charges" || t === "payments") && ("amount" in op.row || (r.voided && op.row.voided === false))) return err("Void it and add a new one instead.");
        if (t === "squawks" && !(isMaint(u, r.school_id) || isOffice(u, r.school_id))) continue;
        if (t === "squawks" && op.row.status && op.row.status !== r.status && ["fixed", "deferred", "inwork"].includes(op.row.status)) { const tl = ((T("aircraft").find(x => x.id === r.aircraft_id) || {}).data || {}).tail || "Airplane"; notify(r.school_id, r.reported_by, "squawk", tl + ": your squawk is " + (op.row.status === "fixed" ? "fixed" : op.row.status === "deferred" ? "deferred" : "being worked on"), String(r.text).slice(0, 120) + (op.row.note ? " — " + String(op.row.note).slice(0, 200) : ""), { aircraft: r.aircraft_id }, u); }
        if (t === "office_notes" && !isOffice(u, r.school_id)) continue;
        if (t === "students" && "notes" in op.row && !isOffice(u, r.school_id)) { const o = (r.notes || {}).hold || {}, nw = (op.row.notes || {}).hold || {}, fin = h => h.reason === "Financial" && h.on; if (fin(nw) !== fin(o)) return err("Only the office or an admin can place or lift a financial hold. Ask them from the student page."); }
        if (t === "members") {
          if (["role", "can_edit_syllabus", "also", "active"].some(k => k in op.row) && !isAdmin(u, r.school_id)) return err("Only an admin can change roles, access or syllabus permissions");
          if (op.row.active === false && r.user_id === u) return err("You can't remove yourself. Use Leave school instead.");
          if (r.user_id !== u && !isAdmin(u, r.school_id)) continue;
          if (r.role === "admin" && op.row.role && op.row.role !== "admin" && DB.members.filter(m => m.school_id === r.school_id && m.role === "admin").length <= 1) return err("A school needs at least one admin");
        }
        if (t === "members") { const nr = { ...r, ...op.row };
          if ((nr.active !== false) !== (r.active !== false)) audit(r.school_id, nr.active !== false ? "reinstated" : "removed", u, r.user_id, { name: r.display_name });
          if (nr.role !== r.role || JSON.stringify(nr.also || []) !== JSON.stringify(r.also || [])) audit(r.school_id, "role", u, r.user_id, { name: r.display_name, from: r.role, to: nr.role, also_from: r.also || [], also_to: nr.also || [] }); }
        if (t === "schools") {
          if ("logo" in op.row && op.row.logo !== null && !(typeof op.row.logo === "string" && op.row.logo.length <= 60000 && /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(op.row.logo))) return err('new row for relation "schools" violates check constraint "schools_logo_check"');
          if ("settings" in op.row) { const se = op.row.settings || {}; if ((se.sylEdit != null && !["chief", "all"].includes(se.sylEdit)) || (se.ownerSyl != null && typeof se.ownerSyl !== "boolean")) return err('new row for relation "schools" violates check constraint "schools_syledit_ok"'); const ha = (op.row.settings || {}).holdAfter; if (ha != null && !(Number.isInteger(ha) && ha >= 1 && ha <= 20)) return err('new row for relation "schools" violates check constraint "schools_holdafter_ok"'); }
          if ("settings" in op.row) { const g = (op.row.settings || {}).grants, cl = (op.row.settings || {}).colors;
            if (g != null && (typeof g !== "object" || Object.keys(g).some(k => !["instructor", "office", "maintenance"].includes(k)) || Object.values(g).some(v => !v || typeof v !== "object" || Object.entries(v).some(([k2, v2]) => !["office", "billing", "billview", "maint"].includes(k2) || typeof v2 !== "boolean")))) return err('new row for relation "schools" violates check constraint "schools_grants_ok"');
            if (cl != null && (typeof cl !== "object" || Object.keys(cl).some(k => !["ac", "kind", "ins"].includes(k)) || Object.values(cl).some(v => !v || typeof v !== "object" || Object.values(v).some(c => !/^#[0-9a-fA-F]{6}$/.test(c))))) return err('new row for relation "schools" violates check constraint "schools_colors_ok"'); }
          if ("settings" in op.row) { const ss = (op.row.settings || {}).stuShow; if (ss != null && (typeof ss !== "object" || Object.keys(ss).some(k => !["account", "schedule", "docs", "practice", "logbook", "myinfo"].includes(k)) || Object.values(ss).some(v => typeof v !== "boolean"))) return err('new row for relation "schools" violates check constraint "schools_stushow_ok"'); }
          if ("settings" in op.row) { const th = (op.row.settings || {}).theme; if (th != null && (typeof th !== "object" || !["classic", "sky", "navy", "teal", "forest", "crimson", "sunset", "violet", "slate", "custom"].includes(th.preset || "classic") || (th.accent != null && !/^#[0-9a-fA-F]{6}$/.test(th.accent)) || Object.keys(th).some(k => !["preset", "accent"].includes(k)))) return err('new row for relation "schools" violates check constraint "schools_theme_ok"'); }
          if ("logo" in op.row) audit(r.id, "logo", u);
          if ("name" in op.row && op.row.name !== r.name) audit(r.id, "renamed", u, null, { from: r.name, to: op.row.name });
          if ("settings" in op.row && JSON.stringify(op.row.settings) !== JSON.stringify(r.settings)) { const o = r.settings || {}, n = op.row.settings || {}; audit(r.id, "settings", u, null, { kind_from: o.kind, kind_to: n.kind, changed: [...new Set([...Object.keys(o), ...Object.keys(n)])].filter(k => JSON.stringify(o[k]) !== JSON.stringify(n[k])) }); } }
        Object.assign(r, clone(op.row)); if (t === "syllabi") { r.updated_at = now(); r.updated_by = u; }
      }
      save(); return ok();
    }
    if (op.op === "delete") {
      const gone = rows.filter(r => visible(t, u, r) && match(r) && (() => {
        if (t === "students" || t === "topic_questions" || t === "checkrides") return r.created_by === u || isAdmin(u, r.school_id);
        if (t === "syllabi") return isAdmin(u, r.school_id) || r.owner === u;
        if (t === "resources" || t === "documents") return r.owner === u || isAdmin(u, r.school_id);
        if (t === "cover_points") return r.created_by === u || isAdmin(u, r.school_id);
        if (t === "student_log") return r.student_id === acct(u).student_id && r.status === "pending";
        if (t === "homework_done") return r.student_id === acct(u).student_id;
        if (t === "practice_results" || t === "aircraft") return t === "aircraft" && isAdmin(u, r.school_id);
        if (["student_accounts", "student_invites", "student_views", "office_views"].includes(t)) return stuOk(u, r.student_id);
        if (t === "prospects" || t === "flight_requests") return isOffice(u, r.school_id);
        if (t === "pub_assets") return canGroup(u, r.school_id, "prospects");
        if (t === "time_off") return r.user_id === u && (r.status !== "approved" || r.ends < dayOfIso(now()) || !((((DB.schools.find(x => x.id === r.school_id) || {}).settings || {}).timeOff || {}).require));
        if (t === "members") return r.user_id === u || isAdmin(u, r.school_id);
        if (t === "office_notes") return r.by_user === u;
        if (t === "rates") return isOffice(u, r.school_id);
        if (t === "availability") return r.user_id === u;
        if (t === "notifications") return r.user_id === u;
        return false; })());
      if (t === "students") { const keep = gone.find(x => T("charges").some(c => c.student_id === x.id) || T("payments").some(c => c.student_id === x.id) || T("person_files").some(f => (T("people").find(pp => pp.id === f.person_id) || {}).student_id === x.id)); if (keep) return err("This student has billing records or files, so they can't be erased. Archive them instead: everything is kept.");
        if (gone.some(x => T("student_plans").some(p => p.student_id === x.id && Object.keys((p.data || {}).L || {}).length) || T("progress").some(p => p.student_id === x.id) || T("student_log").some(p => p.student_id === x.id) || T("bookings").some(b => b.student_id === x.id && b.status === "done"))) return err("Training records are always kept, so this student can't be erased. Archive them instead: everything is kept.");
        gone.forEach(x => T("people").forEach(pp => { if (pp.student_id === x.id) { hist(pp, u, ["student record erased"]); Object.assign(pp, { student_id: null, status: "former", updated_at: now() }); } })); }
      if (t === "members" && gone.some(m => m.role === "admin" && DB.members.filter(x => x.school_id === m.school_id && x.role === "admin").length <= 1 && DB.members.some(x => x.school_id === m.school_id && x.user_id !== m.user_id))) return err("A school needs at least one admin");
      DB[t] = rows.filter(r => !gone.includes(r)); const ids = new Set(gone.map(r => r.id));
      if (t === "students") { DB.progress = T("progress").filter(p => !ids.has(p.student_id)); DB.student_plans = T("student_plans").filter(p => !ids.has(p.student_id)); }
      save(); return ok();
    }
    return err("Unknown request");
  }
  function rpc(fn, a) {
    a = a || {}; const u = ls.get(UK, null);
    // the public school page and its discovery-flight form work without signing in
    if (fn === "prospect_followup_page" || fn === "prospect_followup") {
      const pr = T("prospects").find(x => x.fu_token === a.p_token); if (!pr) return fn === "prospect_followup_page" ? ok(null) : err("This link isn't right.");
      const sc = DB.schools.find(x => x.id === pr.school_id);
      if (fn === "prospect_followup_page") { const ff = (sc.settings || {}).firstFlight || {}, ip = pr.instructor && T("instructor_prefs").find(x => x.user_id === pr.instructor); return ok({ name: pr.name.split(" ")[0], school: sc.name, logo: sc.logo || null, answered: !!pr.answer, q: ((sc.settings || {}).prospect || {}).fu || {}, expect: { ...ff, ...(ff.perCfi && ip && ip.data && ip.data.expect ? { expect: ip.data.expect } : {}) } }); }
      if (!["lessons", "again", "no"].includes(a.p_choice)) return err("Pick an answer");
      Object.assign(pr, { answer: a.p_choice, answer_at: now(), status: a.p_choice === "no" ? "closed" : pr.status, next_at: a.p_choice === "no" ? null : dayOfIso(now()) });
      DB.members.filter(m => m.school_id === pr.school_id && m.active !== false && (["admin", "office"].includes(m.role) || (m.also || []).includes("office"))).forEach(m => notify(pr.school_id, m.user_id, "prospect", pr.name + (a.p_choice === "lessons" ? " wants to start lessons" : a.p_choice === "again" ? " wants to fly again" : " isn't interested for now"), "From the discovery-flight follow-up.", { prospect: pr.id }, null));
      save(); return ok();
    }
    if (fn === "request_demo") { if (a.p_hp) return ok(); if (String(a.p_name || "").trim().length < 2 || String(a.p_school || "").trim().length < 2 || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(a.p_email || "")) return err("Add your name, school and email."); T("demo_requests").push({ id: T("demo_requests").length + 1, name: a.p_name, school: a.p_school, email: a.p_email, phone: a.p_phone || "", note: a.p_note || "", created_at: now() }); save(); return ok(); }
    if (fn === "public_school_page" || fn === "request_discovery") {
      const sc = DB.schools.find(x => (((x.settings || {}).pub || {}).on) && ((x.settings || {}).pub || {}).slug === String(a.p_slug || "").toLowerCase() && String(a.p_slug || "").length >= 3);
      if (fn === "public_school_page") { if (!sc) return ok(null); const pb = sc.settings.pub, th = sc.settings.theme; return ok({ name: sc.name, logo: sc.logo || null, phone: sc.settings.officePhone || null, home: sc.home_airport || null, intro: pb.intro || "", programs: pb.programs || [], prospect: (({ fu, ...r }) => r)(sc.settings.prospect || {}), firstFlight: (({ cfi, ...r }) => r)(sc.settings.firstFlight || {}), discovery: pb.discovery || {}, design: clone(sc.settings.pubDesign || {}), assets: Object.fromEntries(T("pub_assets").filter(x => x.school_id === sc.id).map(x => [x.k, x.data])), counts: { aircraft: T("aircraft").filter(x => x.school_id === sc.id && !x.archived).length, instructors: DB.members.filter(m => m.school_id === sc.id && m.active !== false && (m.role === "instructor" || (m.also || []).includes("instructor"))).length }, theme: th && typeof th === "object" ? { preset: th.preset || null, accent: th.accent || null } : null }); }
      if (a.p_hp) return ok(true); if (!sc) return err("This page isn't available.");
      const nm = String(a.p_name || "").replace(/[<>]/g, "").trim().slice(0, 60); if (nm.length < 2) return err("Please add your name.");
      if (String(a.p_phone || "").trim().length < 7 && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(a.p_email || "")) return err("Add a phone number or an email so the school can reach you.");
      const pid = id(); T("prospects").push({ id: pid, fu_token: id(), answer: "", answer_at: null, school_id: sc.id, name: nm, phone: String(a.p_phone || "").slice(0, 30), email: String(a.p_email || "").toLowerCase().slice(0, 120), goal: "Discovery flight", times: String(a.p_times || "").slice(0, 200), source: "Website", status: "new", next_at: null, notes: String(a.p_note || "").slice(0, 1000), instructor: null, student_id: null, created_by: null, created_at: now() });
      DB.members.filter(m => m.school_id === sc.id && ["admin", "office"].includes(m.role) && m.active !== false).forEach(m => notify(sc.id, m.user_id, "prospect", "Discovery flight request: " + nm, String(a.p_times || "").slice(0, 200), { prospect: pid }, null));
      save(); return ok(true);
    }
    if (!u) return err("Sign in first");
    const code = n => Array.from({ length: n }, () => "0123456789ABCDEF"[Math.floor(Math.random() * 16)]).join("");
    const st = sid => DB.students.find(z => z.id === sid);
    switch (fn) {
      case "create_school": { const nm = String(a.p_name || "").trim(); if (!nm) return err("Give the school a name"); const s = { id: id(), name: nm, join_code: code(8), home_airport: null, radius_nm: 150, created_by: u, created_at: now() }; DB.schools.push(s); DB.members.push({ school_id: s.id, user_id: u, role: "admin", display_name: a.p_display, can_edit_syllabus: false, also: ["instructor"], active: true }); s.settings = {}; save(); return ok(s); }
      case "my_school_brand": { const sc = DB.schools.find(x => x.id === (acct(u).school_id || renterSchool(u))); const th = sc && (sc.settings || {}).theme; return ok(sc ? { show: Object.fromEntries(["account", "schedule", "docs", "practice", "logbook", "myinfo"].map(k => [k, schoolShows(sc.id, k)])), name: sc.name, logo: sc.logo || null, phone: (sc.settings || {}).officePhone || null, home: sc.home_airport || null, theme: th && typeof th === "object" ? { preset: th.preset || null, accent: th.accent || null } : null, cancelHours: (sc.settings || {}).cancelHours ?? 24, payInfo: (sc.settings || {}).payInfo || "", mins: (sc.settings || {}).mins || null, solo: (sc.settings || {}).kind === "cfi" || !!(sc.settings || {}).personal, chief: DB.members.some(m => m.school_id === sc.id && m.active !== false && m.can_edit_syllabus), notify: ((sc.settings || {}).messaging || {}).provider || "", clubRules: (sc.settings || {}).clubRules || "", renterRules: (sc.settings || {}).renterRules || null, ui: (sc.settings || {}).ui || null, rules: (sc.settings || {}).rules || null, renterReqs: (sc.settings || {}).renterReqs || null, reqs: ((T("people").find(x => x.id === myPerson(u)) || {}).reqs) || {}, hobbsCheck: (sc.settings || {}).hobbsCheck || "tins", clubPdf: (sc.settings || {}).clubPdf || null, cfiPhone: (() => { const st0 = T("students").find(x => x.id === acct(u).student_id); const pr = st0 && T("instructor_prefs").find(x => x.user_id === st0.created_by); return (pr && pr.data && pr.data.phone) || null; })() } : null); }
      case "withdraw_office_request": { const r = T("office_requests").find(x => x.id === a.p_id && x.person_id === myPerson(u) && x.status === "pending"); if (!r) return err("That request has already been answered."); r.status = "withdrawn"; r.decided_at = now(); save(); return ok(); }
      case "decide_office_request": { const r = T("office_requests").find(x => x.id === a.p_id); if (!r || !isOffice(u, r.school_id)) return err("Not allowed"); if (r.status !== "pending") return err("Someone already answered that request.");
        const pp = T("people").find(x => x.id === r.person_id), done = [];
        if (a.p_ok) (a.p_fields ? a.p_fields.filter(f => r.fields.includes(f)) : r.fields).forEach(f => {
          if (r.kind === "update") { if (f.startsWith("id_")) { T("person_ids").forEach(z => { if (z.person_id === pp.id && z.kind === f.slice(3)) Object.assign(z, { verified: false, verified_by: null, verified_at: null }); }); pp.locked = (pp.locked || []).filter(x => x !== f); }
            else { hist(pp, u, [f]); const v = (r.details || {})[f]; pp[f] = f === "birthday" ? (v || null) : ["address", "emergency", "billing"].includes(f) ? (v || {}) : String(v == null ? "" : v); pp.needs_check = (pp.needs_check || []).filter(x => x !== f); pp.updated_at = now(); } }
          else { if (f.startsWith("id_")) DB.person_ids = T("person_ids").filter(z => !(z.person_id === pp.id && z.kind === f.slice(3))); else { pp[f] = f === "birthday" ? null : ["address", "emergency", "billing"].includes(f) ? {} : ""; pp.locked = (pp.locked || []).filter(x => x !== f); pp.needs_check = (pp.needs_check || []).filter(x => x !== f); }
            T("people_history").forEach(h => { if (h.person_id === pp.id && h.before) delete h.before[f]; }); }
          done.push(f); });
        Object.assign(r, { status: a.p_ok ? "approved" : "declined", decided_by: u, decided_at: now(), decision_note: String(a.p_note || "").slice(0, 500), done_fields: done }); if (r.kind === "update" && a.p_ok) r.details = {};
        audit(r.school_id, (r.kind === "removal" ? "removal_" : "update_") + (a.p_ok ? "approved" : "declined"), u, r.person_id, { fields: done, asked: r.fields }); save(); return ok(); }
      case "export_school": { const sid = a.p_school; if (!isAdmin(u, sid)) return err("Only an admin can export the whole school"); const sc = { ...DB.schools.find(x => x.id === sid) }; delete sc.logo; const out = { exported_at: now(), school: sc }, ids = new Set(DB.students.filter(x => x.school_id === sid).map(x => x.id));
        ["members", "students", "syllabi", "aircraft", "aircraft_holds", "hold_requests", "squawks", "bookings", "rates", "charges", "payments", "prospects", "flight_requests", "office_notes", "documents", "student_log", "people", "person_files", "people_history", "topic_questions", "checkrides", "audit_log"].forEach(t2 => { out[t2] = clone(T(t2).filter(r => r.school_id === sid)); });
        out.instructor_prefs = clone(T("instructor_prefs").filter(r => DB.members.some(m => m.school_id === sid && m.user_id === r.user_id)).map(r => ({ user_id: r.user_id, data: r.data })));
        ["student_plans", "progress"].forEach(t2 => { out[t2] = clone(T(t2).filter(r => ids.has(r.student_id))); }); return ok(out); }
      case "move_student": { const x = st(a.p_student); if (!x) return err("Student not found"); const to = a.p_to, old = x.school_id; if (to === old) return err("The student is already there");
        if (!((x.created_by === u && isMember(u, old)) || isAdmin(u, old))) return err("Only the student's primary instructor or an admin can move a student");
        if (!isMember(u, to)) return err("You need to be an instructor at the workspace you are moving the student to");
        const fut = T("bookings").filter(b => b.student_id === x.id && !["cancelled", "done", "noshow"].includes(b.status) && String(b.starts) > now()); if (fut.length) return err(`Cancel ${fut.length} upcoming booking(s) for this student first`);
        Object.assign(x, { school_id: to, created_by: u, shared_all: false, shared_with: [], share_until: {} });
        T("student_plans").filter(p => p.student_id === x.id).forEach(p => { const y = T("syllabi").find(z => z.id === p.syllabus_id); if (y && y.school_id === old) { const ny = { ...clone(y), id: id(), school_id: to, name: y.name.slice(0, 70) + " (moved)" }; DB.syllabi.push(ny); p.syllabus_id = ny.id; } });
        ["student_accounts", "student_views", "practice_results", "resources", "student_log"].forEach(t2 => T(t2).forEach(r => { if (r.student_id === x.id) r.school_id = to; }));
        DB.student_invites = T("student_invites").filter(r => !(r.student_id === x.id && !r.used_by)); DB.office_views = T("office_views").filter(r => r.student_id !== x.id);
        const nm = i => (DB.schools.find(z => z.id === i) || {}).name || ""; audit(old, "student_moved_out", u, x.id, { name: x.name, to: nm(to) }); audit(to, "student_moved_in", u, x.id, { name: x.name, from: nm(old) }); save(); return ok(); }
      case "join_school": { const c = String(a.p_code || "").toUpperCase().replace(/[^A-Z0-9]/g, ""), s = DB.schools.find(x => x.join_code === c); if (!s) return err("No school matches that code. Check it with your chief instructor."); if (acct(u).student_id && !((DB.students.find(x => x.id === acct(u).student_id) || {}).staff_ok && (DB.students.find(x => x.id === acct(u).student_id) || {}).school_id === s.id)) return err("This is a student account. Instructors need their own account."); if (!DB.members.some(m => m.school_id === s.id && m.user_id === u)) { DB.members.push({ school_id: s.id, user_id: u, role: "instructor", display_name: a.p_display, can_edit_syllabus: false, also: [], active: true }); audit(s.id, "joined", u, u, { name: a.p_display, role: "instructor" }); } save(); return ok(s); }
      case "update_school_settings": { const m0 = mem(u, a.p_school), sc = DB.schools.find(x => x.id === a.p_school); if (!m0 || !sc) return err("Not allowed");
        const GRP = k => ["durations", "cancelHours", "dutyBuffer", "dutyWarn"].includes(k) ? "schedule" : ["msgTemplates", "msgGroups"].includes(k) ? "messages" : ["mxMode", "mxChecklists"].includes(k) ? "maintenance" : ["clubRules", "clubPdf", "renterRules", "renterReqs"].includes(k) ? "renters" : ["pub", "prospect", "firstFlight", "pubDesign"].includes(k) ? "prospects" : ["mins", "rules"].includes(k) ? "safety" : ["signupForm", "hobbsCheck", "docItems"].includes(k) ? "office" : ["part", "reqs141"].includes(k) ? "training" : null;
        if (m0.role !== "admin") for (const k of Object.keys(a.p_patch || {})) { const g = GRP(k); if (!g) return err("Only an owner can change that setting."); const roles = ((sc.settings || {}).perms || {})[g] || (g === "prospects" ? ["office"] : []); if (!(roles.includes(m0.role) || (m0.also || []).some(z => roles.includes(z)) || (roles.includes("chief") && m0.can_edit_syllabus))) return err("The owner hasn't let your role change " + g + " settings."); }
        sc.settings = { ...(sc.settings || {}), ...a.p_patch }; T("audit_log").push({ id: T("audit_log").length + 1, school_id: sc.id, at: now(), actor: u, action: "settings_changed", target: null, detail: { keys: Object.keys(a.p_patch || {}) } }); save(); return ok(clone(sc.settings)); }
      case "training_summary": { if (!isStaff(u, a.p_school) || !(isAdmin(u, a.p_school) || isMember(u, a.p_school))) return ok([]);
        return ok(T("students").filter(x => x.school_id === a.p_school && !x.archived && (isAdmin(u, a.p_school) || isOffice(u, a.p_school) || canSee(u, x))).map(x => { const L = T("student_plans").filter(p => p.student_id === x.id).flatMap(p => Object.values((p.data || {}).L || {})), done = L.filter(r => r && ["done", "credit"].includes(r.st)).length, gs = L.flatMap(r => Object.values((r && r.g) || {})).filter(g => /^[1-5]$/.test(String(g))).map(Number);
          const bk = T("bookings").filter(b => b.student_id === x.id && b.status === "done"), ck = (((x.notes || {}).ckr) || []).filter(c => !c.del && c.result === "pass" && c.date).map(c => c.date).sort();
          return { student_id: x.id, instructor: x.created_by, done, last_day: bk.length ? bk.map(b => dayOfIso(b.starts)).sort().pop() : null, avg_grade: blind(u, x) || !canSee(u, x) ? null : gs.length ? Math.round(100 * gs.reduce((p, q) => p + q, 0) / gs.length) / 100 : null, hours: bk.filter(b => b.kind !== "ground").reduce((n, b) => n + (b.hobbs_in != null && b.hobbs_out != null ? b.hobbs_in - b.hobbs_out : (Date.parse(b.ends) - Date.parse(b.starts)) / 36e5), 0), started: dayOfIso(x.created_at), finished: ck.pop() || null }; })); }
      case "renter_reqs_missing": return ok(reqsMissing(a.p_person));
      case "renter_save_req": { const me = myPerson(u), sc = renterSchool(u); if (!me || !sc) return err("Not allowed"); if (!/^[a-z0-9_]{1,30}$/.test(a.p_key || "")) return err("Bad item"); const pp = T("people").find(x => x.id === me); pp.reqs = pp.reqs || {}; const cur = { ...(pp.reqs[a.p_key] || {}) }; delete cur.ok; delete cur.by; delete cur.okAt;
        pp.reqs[a.p_key] = { ...cur, detail: String(a.p_detail || "").slice(0, 120), ...(a.p_exp ? { exp: a.p_exp } : {}), ...(a.p_photo ? { photo: a.p_photo } : {}), at: now() };
        DB.members.filter(m => m.school_id === sc && m.active !== false && (m.role === "admin" || m.role === "office" || (m.also || []).includes("office"))).forEach(m => notify(sc, m.user_id, "renter", "A renter sent a document to check", pp.name, { person: me }, u)); save(); return ok(); }
      case "renter_ask_cfi": { const sc = renterSchool(u), me = myPerson(u); if (!sc || !me) return err("Your renter access is off. Ask the office."); if (!["flight review", "IPC", "checkout", "other"].includes(a.p_for)) return err("Pick what it's for");
        if (T("requests").filter(r => r.person_id === me && r.kind === "cfi" && r.status === "open").length >= 3) return err("You already have open requests. The office will be in touch.");
        const nm = (T("people").find(x => x.id === me) || {}).name || "", rid = id(); T("requests").push({ id: rid, school_id: sc, kind: "cfi", student_id: null, booking_id: null, from_user: u, from_name: nm.slice(0, 80), via: "app", to_role: "instructor", to_user: a.p_instructor || null, person_id: me, note: String(a.p_note || "").slice(0, 1000), meta: { for: a.p_for, times: String(a.p_times || "").slice(0, 200), any: !a.p_instructor }, status: "open", reply: "", done_by: null, done_at: null, created_at: now() });
        DB.members.filter(m => m.school_id === sc && m.active !== false && (["admin", "office"].includes(m.role) || (m.also || []).includes("office") || (!a.p_instructor && (m.role === "instructor" || (m.also || []).includes("instructor"))) || m.user_id === a.p_instructor)).forEach(m => notify(sc, m.user_id, "request", nm + " asks for an instructor: " + a.p_for, a.p_times || "", { request: rid }, u)); save(); return ok(rid); }
      case "take_request": { const r = T("requests").find(x => x.id === a.p_id); if (!r || !isMember(u, r.school_id)) return err("Not allowed"); if (r.kind !== "cfi" || r.status !== "open") return err("Someone already took this one."); if (r.to_user && r.to_user !== u && !(r.meta || {}).any) return err("This request is for another instructor.");
        const nm = ((DB.members.find(m => m.school_id === r.school_id && m.user_id === u)) || {}).display_name || "An instructor"; Object.assign(r, { to_user: u, status: "done", done_by: u, done_at: now(), reply: "Accepted by " + nm + ". They will set up a time with you." });
        const ra = r.from_user ? { user_id: r.from_user } : T("renter_accounts").find(x => x.person_id === r.person_id); if (ra) notify(r.school_id, ra.user_id, "request", nm + " will fly with you", "For your " + ((r.meta || {}).for || "request") + ".", { request: r.id }, u); save(); return ok(); }
      case "renter_my_requests": { const me = myPerson(u); return ok(T("requests").filter(r => r.person_id === me && r.kind === "cfi").sort((x, y) => y.created_at.localeCompare(x.created_at)).slice(0, 20)); }
      case "pass_request": { if (!isStaff(u, a.p_school)) return err("Not allowed"); const to = mem(a.p_to, a.p_school); if (!to) return err("Pick who it goes to"); if (String(a.p_note || "").trim().length < 3) return err("Add a short note");
        const nm = (mem(u, a.p_school) || {}).display_name || "The office", rid = id(); T("requests").push({ id: rid, school_id: a.p_school, kind: "handoff", student_id: a.p_student || null, booking_id: null, from_user: u, from_name: nm, via: "app", to_role: to.role === "admin" ? "owner" : "instructor", to_user: a.p_to, person_id: a.p_person || null, note: String(a.p_note).slice(0, 1000), meta: {}, status: "open", reply: "", done_by: null, done_at: null, created_at: now() });
        notify(a.p_school, a.p_to, "request", nm + " passed you a question", String(a.p_note).slice(0, 300), { request: rid }, u); save(); return ok(rid); }
      case "make_role_invite": { const sc = DB.schools.find(x => x.id === a.p_school), kind = ((sc || {}).settings || {}).kind; if (!["student", "renter", "instructor", "office", "maintenance"].includes(a.p_role)) return err("Pick a role");
        if (["student", "renter"].includes(a.p_role) ? !(isOffice(u, a.p_school) || isAdmin(u, a.p_school) || (["cfi", "group"].includes(kind) && isMember(u, a.p_school))) : !(isAdmin(u, a.p_school) || (a.p_role === "instructor" && kind === "group" && isMember(u, a.p_school)) || (isOffice(u, a.p_school) && ["instructor", "maintenance", "office"].includes(a.p_role)))) return err(["student", "renter"].includes(a.p_role) ? "Not allowed" : "Only an owner can invite that role.");
        const c = Math.random().toString(36).slice(2, 12).toUpperCase().padEnd(10, "X"); T("role_invites").push({ code: c, school_id: a.p_school, role: a.p_role, created_by: u, created_at: now(), expires: new Date(Date.now() + 30 * 864e5).toISOString(), uses: 0 }); save(); return ok(c); }
      case "peek_role_invite": { const i = T("role_invites").find(x => x.code === String(a.p_code || "").trim().toUpperCase() && x.expires > now()); if (!i) return ok(null); const sc = DB.schools.find(x => x.id === i.school_id); return ok({ role: i.role, school: sc.name, form: (((sc.settings || {}).signupForm || {})[i.role]) || [] }); }
      case "redeem_role_invite": { const i = T("role_invites").find(x => x.code === String(a.p_code || "").trim().toUpperCase() && x.expires > now()); if (!i) return err("That link has expired or isn't right. Ask for a new one."); if (String(a.p_name || "").trim().length < 2) return err("Add your name"); i.uses++;
        if (["instructor", "office", "maintenance"].includes(i.role)) { if (!mem(u, i.school_id)) DB.members.push({ school_id: i.school_id, user_id: u, role: i.role, display_name: String(a.p_name).trim().slice(0, 60), active: true, also: [], can_edit_syllabus: false, created_at: now() }); save(); return ok("joined"); }
        if (T("signups").some(x => x.school_id === i.school_id && x.user_id === u && x.status === "pending")) return err("Your sign-up is already waiting for the office.");
        const sid = id(); T("signups").push({ id: sid, school_id: i.school_id, user_id: u, role: i.role, name: String(a.p_name).trim().slice(0, 80), answers: a.p_answers || {}, status: "pending", note: "", person_id: null, decided_by: null, decided_at: null, created_at: now() });
        DB.members.filter(m => m.school_id === i.school_id && m.active !== false && (["admin", "office"].includes(m.role) || (m.also || []).includes("office"))).forEach(m => notify(i.school_id, m.user_id, "request", "New " + i.role + " sign-up: " + a.p_name, "Check it on the Office page.", { signup: sid }, u)); save(); return ok("pending"); }
      case "decide_signup": { const sg = T("signups").find(x => x.id === a.p_id); if (!sg || !(isOffice(u, sg.school_id) || isAdmin(u, sg.school_id))) return err("Not allowed"); if (sg.status !== "pending") return err("Already decided"); let pid = null;
        if (a.p_ok) { if (sg.role === "student") { const st0 = { id: id(), school_id: sg.school_id, name: sg.name, goal: String((sg.answers || {}).goal || "").slice(0, 80), created_by: u, shared_all: false, shared_with: [], last_route: "r1", last_by: null, routes: {}, archived: false, notes: {}, share_until: {}, created_at: now() }; T("students").push(st0); personFor(st0, u); T("student_accounts").push({ user_id: sg.user_id, student_id: st0.id, school_id: sg.school_id, created_at: now() }); pid = (T("people").find(x => x.student_id === st0.id) || {}).id; }
          else { pid = id(); T("people").push({ id: pid, school_id: sg.school_id, student_id: null, user_id: sg.user_id, name: sg.name, nickname: "", birthday: null, email: "", phone: "", phone2: "", address: {}, emergency: {}, billing: {}, other: "", tags: ["Renter"], status: "active", locked: [], reqs: {}, created_by: u, created_at: now(), updated_by: u, updated_at: now(), needs_check: [] }); T("renter_accounts").push({ user_id: sg.user_id, person_id: pid, school_id: sg.school_id, created_at: now() }); }
          const pp = T("people").find(x => x.id === pid); if (pp) { pp.email = String((sg.answers || {}).email || pp.email || "").toLowerCase().slice(0, 120); pp.phone = String((sg.answers || {}).phone || pp.phone || "").slice(0, 30); } }
        Object.assign(sg, { status: a.p_ok ? "approved" : "declined", note: String(a.p_note || "").slice(0, 300), person_id: pid, decided_by: u, decided_at: now() }); notify(sg.school_id, sg.user_id, "request", a.p_ok ? "You're in! Open the app to get started." : "Your sign-up wasn't approved", a.p_note || "", {}, u); save(); return ok(); }
      case "message_group": { const m0 = mem(u, a.p_school); if (!m0) return err("Not allowed"); const sc = DB.schools.find(x => x.id === a.p_school), g = a.p_group;
        if (m0.role !== "admin") { const al = (((sc.settings || {}).msgGroups) || {})[m0.role]; if (al ? !al.includes(g) : !((m0.role === "office" || (m0.also || []).includes("office")) || (m0.role === "instructor" && ["one", "insToday", "insStudents"].includes(g)) || (m0.role === "maintenance" && ["one", "staff"].includes(g)))) return err("You can't send to that group."); if (m0.role === "instructor" && ["insToday", "insStudents"].includes(g) && a.p_instructor !== u) return err("Only your own students."); }
        const day = a.p_day || dayOfIso(now()), bk = T("bookings").filter(b => b.school_id === a.p_school && b.status === "booked" && dayOfIso(b.starts) === day), out = [];
        const stu = T("students").filter(x => x.school_id === a.p_school && !x.archived).map(x => ({ x, ac: T("student_accounts").find(z => z.student_id === x.id) })).filter(z => z.ac);
        const ren = T("renter_accounts").filter(z => z.school_id === a.p_school).map(z => ({ z, p: T("people").find(q => q.id === z.person_id) })).filter(z => z.p && z.p.status === "active");
        const mems = DB.members.filter(z => z.school_id === a.p_school && z.active !== false);
        if (g === "students") stu.forEach(z => out.push([z.ac.user_id, z.x.name])); if (g === "renters") ren.forEach(z => out.push([z.z.user_id, z.p.name]));
        if (g === "staff") mems.forEach(z => out.push([z.user_id, z.display_name])); if (g === "instructors") mems.filter(z => z.role === "instructor" || (z.also || []).includes("instructor")).forEach(z => out.push([z.user_id, z.display_name]));
        if (g === "insStudents") stu.filter(z => z.x.created_by === a.p_instructor).forEach(z => out.push([z.ac.user_id, z.x.name]));
        if (g === "today" || g === "insToday") bk.filter(b => g === "today" || b.instructor_id === a.p_instructor).forEach(b => { const s0 = stu.find(z => z.x.id === b.student_id); if (s0) out.push([s0.ac.user_id, s0.x.name]); if (g === "today") { const r0 = ren.find(z => z.p.id === b.person_id); if (r0) out.push([r0.z.user_id, r0.p.name]); const m1 = mems.find(z => z.user_id === b.instructor_id); if (m1) out.push([m1.user_id, m1.display_name]); } });
        const seen = new Set(); return ok(out.filter(([x]) => x && !seen.has(x) && seen.add(x)).map(([user_id, name]) => ({ user_id, name }))); }
      case "send_message": { if (!isStaff(u, a.p_school)) return err("Not allowed"); if (String(a.p_title || "").trim().length < 2) return err("Add a subject"); let n = 0;
        const mm = mem(u, a.p_school) || {}, sc0 = DB.schools.find(z => z.id === a.p_school) || {}, al = ((sc0.settings || {}).msgGroups || {})[mm.role], wide = mm.role === "admin" || mm.role === "office" || (mm.also || []).includes("office") || (al && ["students", "renters", "today"].some(g => al.includes(g)));
        (a.p_users || []).forEach((x, i) => { const nm = (a.p_names || [])[i] || "", f = t => String(t || "").split("{first}").join(nm.split(" ")[0]).split("{name}").join(nm);
          if (!wide && !mem(x, a.p_school) && !T("student_accounts").some(z => z.user_id === x && z.school_id === a.p_school && (s0 => !!s0 && canSee(u, s0))(st(z.student_id)))) return; if (mem(x, a.p_school) || T("student_accounts").some(z => z.user_id === x && z.school_id === a.p_school) || T("renter_accounts").some(z => z.user_id === x && z.school_id === a.p_school)) { T("notifications").push({ id: id(), school_id: a.p_school, user_id: x, kind: "message", title: f(a.p_title).slice(0, 160), body: f(a.p_body).slice(0, 500), ref: { from: u }, created_at: now(), read_at: null }); n++; } });
        T("audit_log").push({ id: T("audit_log").length + 1, school_id: a.p_school, at: now(), actor: u, action: "message_sent", target: null, detail: { to: n, title: String(a.p_title).slice(0, 80) } }); save(); return ok(n); }
      case "decide_time_off": { const t0 = T("time_off").find(x => x.id === a.p_id); if (!t0) return err("Not allowed"); const st0 = ((DB.schools.find(x => x.id === t0.school_id) || {}).settings || {}).timeOff || {}, who = st0.approver || "owner", m0 = mem(u, t0.school_id) || {}, chiefs = DB.members.some(c => c.school_id === t0.school_id && c.active !== false && c.can_edit_syllabus);
        const okA = (m0.role === "admin" && (["owner", "either"].includes(who) || !chiefs)) || (m0.can_edit_syllabus && ["chief", "either"].includes(who)); if (!okA) return err("Not allowed"); if (t0.user_id === u) return err("Someone else approves your own time off."); if (t0.status !== "pending") return err("Already decided.");
        Object.assign(t0, { status: a.p_ok ? "approved" : "declined", decided_by: u, decided_at: now(), reply: String(a.p_reply || "").slice(0, 200) }); notify(t0.school_id, t0.user_id, "timeoff", a.p_ok ? "Time off approved" : "Time off declined", t0.starts + (t0.ends > t0.starts ? " – " + t0.ends : "") + (a.p_reply ? " · " + a.p_reply : ""), { timeoff: t0.id }, u);
        audit(t0.school_id, a.p_ok ? "timeoff_approved" : "timeoff_declined", u, t0.user_id, { from: t0.starts, to: t0.ends }); save(); return ok(); }
      case "set_staff_roles": { if (!isAdmin(u, a.p_school)) return err("Only the owner can give staff roles."); if (a.p_user === u) return err("Change your own role from the staff list.");
        const r = [...new Set((a.p_roles || []).filter(x => ["instructor", "office", "maintenance"].includes(x)))].sort(), sa = T("student_accounts").find(z => z.user_id === a.p_user && z.school_id === a.p_school), ra = T("renter_accounts").find(z => z.user_id === a.p_user && z.school_id === a.p_school), m = DB.members.find(z => z.school_id === a.p_school && z.user_id === a.p_user);
        if (!sa && !ra && !m) return err("They need to sign in to the app first (send their student or renter link)."); if (m && m.role === "admin") return err("That person is an owner.");
        if (sa) { const s0 = DB.students.find(z => z.id === sa.student_id); if (s0) s0.staff_ok = r.length > 0; }
        if (!r.length) { if (m) m.active = false; } else if (m) Object.assign(m, { role: r[0], also: r.slice(1), active: true });
        else DB.members.push({ school_id: a.p_school, user_id: a.p_user, role: r[0], also: r.slice(1), display_name: String(a.p_name || "Staff").slice(0, 80), active: true, can_edit_syllabus: false, created_at: now() });
        audit(a.p_school, "staff_roles", u, a.p_user, { roles: r }); save(); return ok(); }
      case "add_person_role": { const pp = T("people").find(x => x.id === a.p_person); if (!pp || !(isOffice(u, pp.school_id) || isAdmin(u, pp.school_id))) return err("Not allowed"); const uu = pp.user_id || (T("renter_accounts").find(z => z.person_id === pp.id) || {}).user_id || (T("student_accounts").find(z => z.student_id === pp.student_id) || {}).user_id;
        if (a.p_role === "student") { if (pp.student_id) return err("Already a student."); const st0 = { id: id(), school_id: pp.school_id, name: pp.name, goal: "", created_by: (m0 => m0 && (m0.role === "admin" || m0.role === "instructor" || (m0.also || []).includes("instructor")) ? u : ((DB.members.find(z => z.school_id === pp.school_id && z.role === "admin" && z.active !== false) || {}).user_id || u))(mem(u, pp.school_id)), shared_all: false, shared_with: [], last_route: "r1", last_by: null, routes: {}, archived: false, notes: {}, share_until: {}, created_at: now() }; T("students").push(st0); pp.student_id = st0.id; if (uu) T("student_accounts").push({ user_id: uu, student_id: st0.id, school_id: pp.school_id, created_at: now() }); }
        else if (a.p_role === "renter") { pp.tags = [...new Set([...(pp.tags || []), "Renter"])]; if (uu && !T("renter_accounts").some(z => z.person_id === pp.id)) T("renter_accounts").push({ user_id: uu, person_id: pp.id, school_id: pp.school_id, created_at: now() }); } else return err("Pick student or renter");
        save(); return ok(); }
      case "log_export": { if (!isStaff(u, a.p_school)) return err("Not allowed"); T("audit_log").push({ id: T("audit_log").length + 1, school_id: a.p_school, at: now(), actor: u, action: "records_exported", target: null, detail: { what: String(a.p_what || "").slice(0, 120) } }); save(); return ok(); }
      case "make_request": { const sc = a.p_school, staff = isStaff(u, sc), KND = ["reschedule", "cancel", "instructor", "records", "billing", "question", "squawk", "other", ...(staff ? ["approval"] : [])]; let sid = a.p_student || null, dest = a.p_to || "office", via = a.p_via || "app", nm = String(a.p_name || "").trim().slice(0, 80);
        if (!KND.includes(a.p_kind)) return err("violates check constraint");
        if (!staff) { if (acct(u).school_id !== sc) return err("Not allowed"); sid = acct(u).student_id; if (a.p_kind === "squawk") return err("Tell your instructor or the office about a squawk."); via = "app"; nm = ""; dest = a.p_kind === "instructor" ? "chief" : dest === "chief" ? "office" : dest; }
        const note = String(a.p_note || "").trim(); if (note.length < 2 && ["question", "other", "billing", "squawk"].includes(a.p_kind)) return err("Say what it's about in a few words.");
        const st0 = T("students").find(x => x.id === sid), rid = id(); T("requests").push({ id: rid, school_id: sc, kind: a.p_kind, student_id: sid, booking_id: a.p_booking || null, from_user: u, from_name: nm, via, to_role: dest, note: note.slice(0, 1000), status: "open", reply: "", done_by: null, done_at: null, created_at: now() });
        const who = nm || (st0 || {}).name || (mem(u, sc) || {}).display_name || "Someone", W = { reschedule: "reschedule", cancel: "cancel a flight", instructor: "change of instructor", records: "copy of records", billing: "billing question", squawk: "squawk", question: "question", other: "request" };
        DB.members.filter(m => m.school_id === sc && m.active !== false && ((dest === "office" && ["admin", "office"].includes(m.role)) || (dest === "chief" && (m.can_edit_syllabus || m.role === "admin")) || (dest === "instructor" && st0 && m.user_id === st0.created_by))).forEach(m => notify(sc, m.user_id, "request", who + ": " + W[a.p_kind], note.slice(0, 300), { request: rid }, u));
        if (!T("notifications").some(n => (n.ref || {}).request === rid)) DB.members.filter(m => m.school_id === sc && m.role === "admin" && m.active !== false).forEach(m => notify(sc, m.user_id, "request", who + ": request", note.slice(0, 300), { request: rid }, u));
        save(); return ok(rid); }
      case "close_request": { const r = T("requests").find(x => x.id === a.p_id); if (!r || !isStaff(u, r.school_id)) return err("Not allowed"); if (r.kind === "approval" && a.p_done && !isAdmin(u, r.school_id)) return err("Only an owner decides approvals.");
        Object.assign(r, { status: a.p_done ? "done" : "open", reply: String(a.p_reply || "").slice(0, 500), done_by: a.p_done ? u : null, done_at: a.p_done ? now() : null });
        if (a.p_done) notify(r.school_id, (T("student_accounts").find(z => z.student_id === r.student_id) || {}).user_id || r.from_user, "request", "Your request is done", String(a.p_reply || "").trim() || "The school has taken care of it.", { request: r.id }, u);
        save(); return ok(); }
      case "student_cancel_booking": { const b = T("bookings").find(x => x.id === a.p_id); if (!b || !b.student_id || b.student_id !== acct(u).student_id) return err("Not allowed"); if (b.status !== "booked") return err("That flight isn't booked any more.");
        const h = +((((DB.schools.find(x => x.id === b.school_id) || {}).settings || {}).cancelHours) ?? 24); if (new Date(b.starts) < new Date(Date.now() + h * 36e5)) return err(`It's less than ${h} hours away. Ask the office to cancel it.`);
        const o = clone(b); b.status = "cancelled"; b.notes = (String(b.notes || "") + " Cancelled by the student" + (String(a.p_why || "").trim() ? ": " + String(a.p_why).trim() : "") + ".").trim().slice(0, 300);
        const nm = (T("students").find(x => x.id === b.student_id) || {}).name || "Your student"; notify(b.school_id, b.instructor_id, "booking", nm + " cancelled", "", { booking: b.id, starts: b.starts }, u);
        DB.members.filter(m => m.school_id === b.school_id && m.role === "office" && m.active !== false).forEach(m => notify(b.school_id, m.user_id, "booking", nm + " cancelled", "", { booking: b.id, starts: b.starts }, u)); save(); return ok(); }
      case "report_problem": { const note = String(a.p_note || "").trim(); if (note.length < 3) return err("Say a few words about what went wrong."); let sc = a.p_school || null;
        if (sc && !(isMember(u, sc) || acct(u).school_id === sc || T("renter_accounts").some(x => x.user_id === u && x.school_id === sc))) sc = null;
        const rid = id(); T("problem_reports").push({ id: rid, school_id: sc, user_id: u, page: String(a.p_page || "").slice(0, 120), note: note.slice(0, 2000), info: a.p_info || {}, status: "new", created_at: now() });
        if (sc) DB.members.filter(m => m.school_id === sc && m.role === "admin" && m.active !== false && m.user_id !== u).forEach(m => T("notifications").push({ id: id(), school_id: sc, user_id: m.user_id, kind: "problem", title: "Problem reported", body: note.slice(0, 300), ref: { report: rid }, created_at: now(), read_at: null }));
        save(); return ok(rid); }
      case "new_join_code": { if (!isAdmin(u, a.p_school)) return err("Only an admin can change the join code"); const s = DB.schools.find(x => x.id === a.p_school); s.join_code = code(8); save(); return ok(s.join_code); }
      case "school_milestones": { if (!isMember(u, a.p_school)) return ok([]); return ok(DB.students.filter(s => s.school_id === a.p_school && !s.archived).map(s => { const pl = T("student_plans").filter(p => p.student_id === s.id).pop(), d = (pl || {}).data || {}, n = s.notes || {};
        return { student_id: s.id, name: s.name, created_by: s.created_by, info: { hold: n.hold, holds: n.holds, avail: n.avail, ckrDate: n.ckrDate, mode: n.mode }, syllabus_id: pl && pl.syllabus_id, lessons: Object.fromEntries(Object.entries(d.L || {}).map(([k, v]) => [k, { st: v.st, date: v.date, prior: v.prior }])), plan_order: d.order, next: d.next, custom: (d.C || []).map(c => { const { items, hours, objective, notes, ...rest } = c; return rest; }) }; })); }
      case "hand_off_student": { const s = st(a.p_student); if (!s || !(s.created_by === u || isAdmin(u, s.school_id))) return err("Only the primary instructor or an admin can hand off a student"); if (!isMember(a.p_to, s.school_id)) return err("That instructor isn't at this school"); const old = s.created_by; s.created_by = a.p_to; s.shared_with = (s.shared_with || []).filter(x => x !== a.p_to).concat(a.p_keep && old !== a.p_to ? [old] : []); const su = { ...(s.share_until || {}) }; delete su[a.p_to]; delete su[old]; s.share_until = su; save(); return ok(); }
      case "set_aircraft_mx": { const r = T("aircraft").find(z => z.id === a.p_id); if (!r || !isStaff(u, r.school_id)) return err("Not allowed");
        { const strip = o => JSON.stringify(Object.fromEntries(Object.entries(o || {}).filter(([k]) => !["tach", "log", "lastFlight"].includes(k)).sort())); if (!isMaint(u, r.school_id) && strip(a.p_mx) !== strip(r.mx)) return err("Only maintenance can change inspections. You can still log tach."); } const tc = (a.p_mx || {}).tach; if (tc != null && (tc < 0 || tc > 99999)) return err("Tach time must be between 0 and 99,999"); r.mx = clone(a.p_mx); save(); return ok(r.mx); }
      case "delete_my_account": return err("The test version doesn't delete accounts. In the real app this removes your account and moves your students to another instructor.");
      case "create_student_invite": { const s = st(a.p_student); if (!s || !canSee(u, s)) return err("Not allowed"); DB.student_invites = T("student_invites").filter(i => !(i.student_id === s.id && !i.used_by)); const c = code(12); DB.student_invites.push({ code: c, student_id: s.id, school_id: s.school_id, created_by: u, created_at: now(), expires_at: new Date(Date.now() + 7 * 864e5).toISOString(), used_by: null }); save(); return ok(c); }
      case "redeem_student_invite": { const c = String(a.p_code || "").toUpperCase().replace(/[^A-Z0-9]/g, ""), i = T("student_invites").find(x => x.code === c);
        if (!i) return err("That invite link isn't valid. Ask your instructor for a new one."); if (i.used_by && i.used_by !== u) return err("That invite link has already been used. Ask your instructor for a new one."); if (i.expires_at < now()) return err("That invite link has expired (they last 7 days). Ask your instructor for a new one.");
        if (DB.members.some(m => m.user_id === u)) return err("This is an instructor account. Sign up with a different email for the student app."); if (rentAcct(u).person_id) return err("This is a renter account. Sign up with a different email for the student app."); if (T("student_accounts").some(x => x.student_id === i.student_id && x.user_id !== u)) return err("This student already has an account. Ask your instructor if you need it reset.");
        if (!acct(u).student_id) DB.student_accounts.push({ user_id: u, student_id: i.student_id, school_id: i.school_id, created_at: now() }); i.used_by = u; save(); return ok(i.student_id); }
      case "decide_hold_request": { const r = T("hold_requests").find(x => x.id === a.p_id); if (!r || !(isOffice(u, r.school_id) || (isMaint(u, r.school_id) && r.kind === "maintenance"))) return err("Not allowed"); if (r.status !== "pending") return err("Someone already answered that request.");
        if (a.p_ok && r.target === "aircraft") T("aircraft_holds").push({ id: id(), school_id: r.school_id, aircraft_id: r.aircraft_id, kind: r.kind === "financial" ? "other" : r.kind, reason: r.reason, student_id: r.student_id, starts: r.starts > now().slice(0, 10) ? r.starts : now().slice(0, 10), ends: r.ends, lifted: false, placed_by: u, placed_at: now(), request_id: r.id });
        if (a.p_ok && r.target === "student") { const x = st(r.student_id); const n = x.notes || {}; if (n.hold && n.hold.on) n.holds = [...(n.holds || []), { ...n.hold, on: false, to: now().slice(0, 10) }]; n.hold = { on: true, reason: "Financial", note: r.reason, from: now().slice(0, 10), back: r.ends || "", by: u, id: id(), at: Date.now() }; x.notes = n; }
        Object.assign(r, { status: a.p_ok ? "approved" : "declined", decided_by: u, decided_at: now(), note: String(a.p_note || "").slice(0, 300), seen: false }); save(); return ok(clone(r)); }
      case "hold_request_seen": { T("hold_requests").forEach(r => { if (r.id === a.p_id && r.requested_by === u) r.seen = true; }); save(); return ok(); }
      case "withdraw_hold_request": { T("hold_requests").forEach(r => { if (r.id === a.p_id && r.requested_by === u && r.status === "pending") r.status = "withdrawn"; }); save(); return ok(); }
      case "set_student_hold": { const x = st(a.p_student); if (!x || !isOffice(u, x.school_id)) return err("Not allowed"); const n = x.notes || {}; if (n.hold && n.hold.on) n.holds = [...(n.holds || []), { ...n.hold, on: false, to: now().slice(0, 10) }]; n.hold = { ...a.p_hold, by: u, at: Date.now(), id: id() }; x.notes = n; save(); return ok(); }
      case "my_signed_records": return ok(DB.students.filter(x => DB.members.some(m => m.school_id === x.school_id && m.user_id === u)).map(x => { const n = x.notes || {}, ends = (n.end || []).filter(e => e.by === u && !e.del), ls = [];
          T("student_plans").filter(p => p.student_id === x.id).forEach(p => Object.entries((p.data || {}).L || {}).forEach(([k, v]) => { if ((((v || {}).log || {}).signed || {}).by === u) ls.push({ id: k, date: v.date, hrs: v.hrs, text: v.log.text, signed: v.log.signed }); }));
          return { school_id: x.school_id, school_name: (DB.schools.find(z => z.id === x.school_id) || {}).name || "", student_id: x.id, student_name: x.name, endorsements: ends, lessons: ls }; }).filter(z => z.endorsements.length || z.lessons.length));
      case "note_time_est": { const b = T("bookings").find(x => x.id === a.p_id); if (!b || !(isOffice(u, b.school_id) || (b.instructor_id === u && isMember(u, b.school_id)))) return err("Not allowed"); const h = a.p_hours; if (h != null && (h < 0 || h > 24)) return err("The timer estimate must be 0 to 24 hours."); b.time_est = h == null ? null : Math.round(h * 10) / 10; save(); return ok(); }
      case "complete_booking": { const b = T("bookings").find(x => x.id === a.p_id); if (!b || !(isOffice(u, b.school_id) || (b.instructor_id === u && isMember(u, b.school_id)))) return err("Not allowed"); const bOn = (() => { const st = (DB.schools.find(x => x.id === b.school_id) || {}).settings || {}; return ((st.features || {}).billing != null) ? !!(st.features || {}).billing : ["school", "full"].includes(st.kind || "full"); })();
        if (b.status === "done" && b.hobbs_checked_at && !((isBilling(u, b.school_id) || !bOn) && !b.billed_at && !T("charges").some(c => c.booking_id === b.id && !c.voided))) return err("The office has already checked this flight. Ask the office to change it."); if (!["booked", "done"].includes(b.status)) return err("That booking can't be finished."); const checker = isBilling(u, b.school_id) || !bOn || ((DB.schools.find(x => x.id === b.school_id) || {}).settings || {}).hobbsCheck === "trust", was = b.status;
        const ho = a.p_hobbs_out, hi = a.p_hobbs_in, to = a.p_tach_out, ti = a.p_tach_in; if ((ho == null) !== (hi == null) || (to == null) !== (ti == null)) return err("Enter both the out and in numbers."); if ((hi != null && hi < ho) || (ti != null && ti < to)) return err("The \"in\" number can't be lower than the \"out\" number.");
        if (!b.instructor_id && a.p_instr > 0) { if (!isMember(u, b.school_id)) return err("Only an instructor can add dual time."); if (T("bookings").some(x => x.id !== b.id && ["booked", "done"].includes(x.status) && x.instructor_id === u && x.starts < b.ends && x.ends > b.starts)) return err("You're booked on another flight then."); b.instructor_id = u; }
        const hrs = hi != null ? hi - ho : ti != null ? ti - to : null, dur = (new Date(b.ends) - new Date(b.starts)) / 36e5, ih = a.p_instr != null ? a.p_instr : (b.instructor_id && !["solo", "rental", "maintenance"].includes(b.kind) ? (hrs != null ? hrs : dur) : 0);
        Object.assign(b, { status: "done", hobbs_out: ho, hobbs_in: hi, tach_out: to, tach_in: ti, instr_hours: ih, completed_by: checker || was !== "done" ? u : b.completed_by, completed_at: b.completed_at || now(), hobbs_checked_at: checker ? now() : null, hobbs_checked_by: checker ? u : null });
        if (b.aircraft_id && ti != null) { const ac = T("aircraft").find(x => x.id === b.aircraft_id); const mx = ac.mx || {}; if ((+mx.tach || 0) <= ti) ac.mx = { ...mx, tach: ti, log: [...(mx.log || []), { tach: ti, day: b.starts.slice(0, 10), at: Date.now(), by: u, src: "booking" }] }; }
        const sc = DB.schools.find(x => x.id === b.school_id) || {}, stt = sc.settings || {}, billing = ((stt.features || {}).billing != null) ? (stt.features || {}).billing : ["school", "full"].includes(stt.kind || "full");
        if (checker && billing && b.student_id && !T("charges").some(c => c.booking_id === b.id && !c.voided)) { const day = b.starts.slice(0, 10); let r = b.aircraft_id && T("rates").find(x => x.school_id === b.school_id && x.kind === "aircraft" && x.ref_id === b.aircraft_id);
          if (r && hrs != null) { const q = r.basis === "tach" && ti != null ? ti - to : hrs; T("charges").push({ id: id(), part: "aircraft", school_id: b.school_id, student_id: b.student_id, booking_id: b.id, day, description: r.name + (r.basis === "tach" ? " (tach)" : " (Hobbs)"), qty: q, rate: r.per_hour, amount: Math.round(r.per_hour * q * 100) / 100, voided: false, created_by: u, created_at: now() }); }
          r = T("rates").find(x => x.school_id === b.school_id && x.kind === "instructor" && x.ref_id === b.instructor_id) || T("rates").find(x => x.school_id === b.school_id && x.kind === "instructor" && !x.ref_id);
          if (r && b.instructor_id && ih) T("charges").push({ id: id(), part: "instructor", school_id: b.school_id, student_id: b.student_id, booking_id: b.id, day, description: "Instruction: " + r.name, qty: ih, rate: r.per_hour, amount: Math.round(r.per_hour * ih * 100) / 100, voided: false, created_by: u, created_at: now() }); }
        save(); return ok(); }
      case "my_student_balances": { const sc = a.p_school, full = isBilling(u, sc), view = canDo(u, sc, "billview"); if (!full && !view) return ok([]); const lim = +(((DB.schools.find(x => x.id === sc) || {}).settings || {}).holdAfter || 0);
        return ok(DB.students.filter(x => x.school_id === sc && (full || x.created_by === u || (x.shared_with || []).includes(u))).map(x => { const bal = balOf(x.id), n = unpaidOf(x.id); return { student_id: x.id, name: x.name, balance: bal, unpaid: n, last_payment: (T("payments").filter(p => p.student_id === x.id && !p.voided).map(p => p.day).sort().pop()) || null, on_hold: lim > 0 && n >= lim }; })); }
      case "balances": { if (!isBilling(u, a.p_school)) return ok([]); return ok(DB.students.filter(x => x.school_id === a.p_school).map(x => { const ch = T("charges").filter(c => c.student_id === x.id && !c.voided).reduce((n, c) => n + +c.amount, 0), pd = T("payments").filter(c => c.student_id === x.id && !c.voided), paid = pd.reduce((n, c) => n + +c.amount, 0);
        return { student_id: x.id, name: x.name, charged: ch, paid, balance: Math.round((ch - paid) * 100) / 100, last_payment: pd.map(c => c.day).sort().pop() || null }; })); }
      case "docs_usage": return ok(isMember(u, a.p_school) ? T("documents").filter(d => d.school_id === a.p_school).reduce((n, d) => n + (d.size_bytes || 0), 0) : 0);
      case "office_roster": { if (!isOffice(u, a.p_school)) return ok([]); return ok(DB.students.filter(s => s.school_id === a.p_school && !s.archived).map(s => { const n = s.notes || {}, v = T("office_views").find(x => x.student_id === s.id), h = n.hold || {};
        return { student_id: s.id, name: s.name, instructor: s.created_by, shared_with: s.shared_with || [], created_at: s.created_at, last_at: s.last_at, docs: clone(n.docs || {}), hold: h.on ? { on: true, back: h.back } : null, ckr_date: n.ckrDate || null, summary: v ? clone(v.data) : null, summary_at: v ? v.updated_at : null }; })); }
      case "set_student_docs": { const s = st(a.p_student); if (!s || !(isOffice(u, s.school_id) || canSee(u, s))) return err("Not allowed"); s.notes = { ...(s.notes || {}), docs: clone(a.p_docs) }; save(); return ok(a.p_docs); }
      case "convert_prospect": { const p = T("prospects").find(x => x.id === a.p_id); if (!p || !(isOffice(u, p.school_id) || (p.instructor === u && a.p_instructor === u && isMember(u, p.school_id)))) return err("Not allowed"); if (p.student_id) return ok(p.student_id); if (!isMember(a.p_instructor, p.school_id)) return err("Pick an instructor at this school");
        const s = { id: id(), school_id: p.school_id, created_by: a.p_instructor, name: p.name, goal: "", shared_all: false, shared_with: [], last_route: "r1", last_by: null, routes: {}, archived: false, notes: {}, share_until: {}, created_at: now() }; DB.students.push(s); personFor(s, u); T("people").forEach(pp => { if (pp.student_id === s.id) { pp.phone = pp.phone || String(p.phone || "").slice(0, 30); pp.email = pp.email || String(p.email || "").slice(0, 120); if (!pp.tags.includes("Discovery")) pp.tags.push("Discovery"); } }); Object.assign(p, { student_id: s.id, status: "converted", instructor: a.p_instructor }); save(); return ok(s.id); }
      case "my_person": return ok(myPerson(u));
      case "set_billing_merge": { if (!isOffice(u, a.p_school)) return err("Only the office or an admin can change billing settings"); const sc = DB.schools.find(x => x.id === a.p_school); sc.settings = { ...(sc.settings || {}), billing: { ...((sc.settings || {}).billing || {}), merge: a.p_on !== false } }; audit(sc.id, "settings", u, null, { changed: ["billing"] }); save(); return ok(); }
      case "person_contact": { const x = st(a.p_student); if (!x || !canSee(u, x)) return ok(null); const pp = T("people").find(z => z.student_id === x.id); return ok(pp ? { name: pp.name, nickname: pp.nickname, phone: pp.phone, phone2: pp.phone2, email: pp.email, emergency: clone(pp.emergency || {}) } : null); }
      case "person_ids_list": { const pp = T("people").find(z => z.id === a.p_person); if (!pp || !(isOffice(u, pp.school_id) || pp.id === myPerson(u))) return err("Not allowed");
        return ok(T("person_ids").filter(z => z.person_id === pp.id).sort((x, y) => x.kind.localeCompare(y.kind)).map(z => ({ kind: z.kind, masked: "•••• " + z.number.slice(-4), issuer: z.issuer, expires: z.expires, verified: z.verified, updated_at: z.updated_at }))); }
      case "reveal_person_id": { const pp = T("people").find(z => z.id === a.p_person); if (!pp || !canViewIds(u, pp.school_id)) return err("Only people the school allows can see full ID numbers"); const z = T("person_ids").find(q => q.person_id === pp.id && q.kind === a.p_kind); if (!z) return ok(null); audit(pp.school_id, "id_viewed", u, pp.id, { kind: a.p_kind, name: pp.name }); save(); return ok(z.number); }
      case "set_person_id": { const pp = T("people").find(z => z.id === a.p_person); if (!pp) return err("Not allowed"); const off = isOffice(u, pp.school_id); if (!off && pp.id !== myPerson(u)) return err("Not allowed"); if (!["passport", "license"].includes(a.p_kind)) return err("Pick passport or driver's license");
        const v = String(a.p_number || "").replace(/[^A-Za-z0-9]/g, "").toUpperCase(), ex = T("person_ids").find(z => z.person_id === pp.id && z.kind === a.p_kind); if (!off && ex && ex.verified) return err("The office has checked this against your document and locked it. Ask the office if it needs to change.");
        if (!v) DB.person_ids = T("person_ids").filter(z => z !== ex); else { if (v.length < 5 || v.length > 20) return err("That number doesn't look right. Check it against the document."); if (a.p_expires && a.p_expires < "2000-01-01") return err("Check the expiry date");
          const row = { person_id: pp.id, kind: a.p_kind, number: v, issuer: String(a.p_issuer || "").trim().slice(0, 60), expires: a.p_expires || null, verified: false, verified_by: null, verified_at: null, entered_by: u, updated_at: now() }; if (ex) Object.assign(ex, row); else T("person_ids").push(row); }
        const k = "id_" + a.p_kind; pp.needs_check = off || !v ? (pp.needs_check || []).filter(z => z !== k) : [...new Set([...(pp.needs_check || []), k])]; audit(pp.school_id, "id_changed", u, pp.id, { kind: a.p_kind, removed: !v, by_self: !off }); save(); return ok(); }
      case "verify_person_id": { const pp = T("people").find(z => z.id === a.p_person); if (!pp || !isOffice(u, pp.school_id)) return err("Not allowed"); const z = T("person_ids").find(q => q.person_id === pp.id && q.kind === a.p_kind); if (!z) return err("There is no number to check");
        Object.assign(z, { verified: !!a.p_ok, verified_by: a.p_ok ? u : null, verified_at: a.p_ok ? now() : null }); pp.needs_check = (pp.needs_check || []).filter(q => q !== "id_" + a.p_kind); audit(pp.school_id, a.p_ok ? "id_verified" : "id_unlocked", u, pp.id, { kind: a.p_kind }); save(); return ok(); }
      case "create_renter_invite": { const pp = T("people").find(z => z.id === a.p_person); if (!pp || !isOffice(u, pp.school_id)) return err("Not allowed"); if (!renterTagged(pp.id)) return err("Tag this person Renter first (and keep them active)."); if (T("renter_accounts").some(z => z.person_id === pp.id)) return err("This renter already has a login.");
        DB.renter_invites = T("renter_invites").filter(i => !(i.person_id === pp.id && !i.used_by)); const c = code(12); DB.renter_invites.push({ code: c, person_id: pp.id, school_id: pp.school_id, created_by: u, created_at: now(), expires_at: new Date(Date.now() + 7 * 864e5).toISOString(), used_by: null }); save(); return ok(c); }
      case "redeem_renter_invite": { const c = String(a.p_code || "").toUpperCase().replace(/[^A-Z0-9]/g, ""), i = T("renter_invites").find(x => x.code === c);
        if (!i) return err("That invite link isn't valid. Ask the office for a new one."); if (i.used_by && i.used_by !== u) return err("That invite link has already been used. Ask the office for a new one."); if (i.expires_at < now()) return err("That invite link has expired (they last 7 days). Ask the office for a new one.");
        if (DB.members.some(m => m.user_id === u)) return err("This is a staff account. Sign up with a different email to rent."); if (acct(u).student_id) return err("This is a student account. Ask the office to book rentals for you, or sign up with a different email.");
        if (!renterTagged(i.person_id)) return err("The office hasn't set you up as a renter yet."); if (!rentAcct(u).person_id) T("renter_accounts").push({ user_id: u, person_id: i.person_id, school_id: i.school_id, created_at: now() }); i.used_by = u; i.used_at = now(); T("people").forEach(pp => { if (pp.id === i.person_id) pp.user_id = u; }); save(); return ok(i.person_id); }
      case "renter_school": return ok(renterSchool(u));
      case "ground_aircraft": case "return_to_service": { const ac = T("aircraft").find(x => x.id === a.p_aircraft); if (!ac || !(isMaint(u, ac.school_id) || isOffice(u, ac.school_id) || isAdmin(u, ac.school_id))) return err("Not allowed"); const tl = (ac.data || {}).tail || "The airplane", td = dayOfIso(now());
        if (fn === "return_to_service") { T("aircraft_holds").filter(h => h.aircraft_id === ac.id && h.kind === "maintenance" && !h.lifted && h.starts <= td).forEach(h => Object.assign(h, { lifted: true, lifted_by: u, lifted_at: now() })); DB.members.filter(m => m.school_id === ac.school_id && m.active !== false).forEach(m => notify(ac.school_id, m.user_id, "changed", tl + " is back in service", "", { aircraft: ac.id }, u)); save(); return ok(); }
        if (!T("aircraft_holds").some(h => h.aircraft_id === ac.id && !h.lifted && h.kind === "maintenance" && h.starts <= td && (!h.ends || h.ends >= td))) T("aircraft_holds").push({ id: id(), school_id: ac.school_id, aircraft_id: ac.id, kind: "maintenance", reason: String(a.p_reason || "Grounded").slice(0, 200) || "Grounded", student_id: null, starts: td, ends: null, lifted: false, placed_by: u, placed_at: now(), lifted_by: null, lifted_at: null, request_id: null });
        const bks = T("bookings").filter(b => b.aircraft_id === ac.id && b.status === "booked" && b.ends > now() && b.kind !== "maintenance"); bks.forEach(b => bkPeople(b).forEach(x => notify(ac.school_id, x, "changed", tl + " is grounded", "Your booking needs another airplane. The office will be in touch.", { booking: b.id }, u)));
        DB.members.filter(m => m.school_id === ac.school_id && m.active !== false && (["admin", "office"].includes(m.role) || (m.also || []).includes("office"))).forEach(m => notify(ac.school_id, m.user_id, "changed", tl + " grounded: " + bks.length + " booking" + (bks.length === 1 ? "" : "s") + " to move", String(a.p_reason || ""), { aircraft: ac.id }, u)); save(); return ok(bks.length); }
      case "renter_report_squawk": { const sc = renterSchool(u); if (!sc) return err("Not allowed"); if (!T("aircraft").some(x => x.id === a.p_aircraft && x.school_id === sc)) return err("Pick an airplane"); if (String(a.p_text || "").trim().length < 3) return err("Describe the problem in a few words.");
        const sid = id(); T("squawks").push({ id: sid, school_id: sc, aircraft_id: a.p_aircraft, text: String(a.p_text).trim().slice(0, 500), reported_by: u, reported_at: now(), status: "open", note: "", closed_by: null, closed_at: null, system: String(a.p_system || "").slice(0, 40), safe: ["yes", "no", "unsure"].includes(a.p_safe) ? a.p_safe : "", tach: a.p_tach ?? null, parts: "", parts_eta: null });
        DB.members.filter(m => m.school_id === sc && m.active !== false && (["admin", "office", "maintenance"].includes(m.role) || (m.also || []).some(z => ["office", "maintenance"].includes(z)))).forEach(m => notify(sc, m.user_id, "squawk", "New squawk from a renter", String(a.p_text).slice(0, 200), { aircraft: a.p_aircraft }, u)); save(); return ok(sid); }
      case "renter_fleet_status": { const sc = renterSchool(u), co = ((T("people").find(x => x.id === myPerson(u)) || {}).checkouts) || [], td = dayOfIso(now()); if (!sc) return ok([]);
        return ok(fleetFor(sc).filter(x => co.includes(x.id)).map(x => ({ aircraft_id: x.id, tail: x.data.tail, mx: (({ entries, ...r }) => r)((x.data || {}).mx || {}), held: T("aircraft_holds").some(h => h.aircraft_id === x.id && !h.lifted && h.kind === "maintenance" && h.starts <= td && (!h.ends || h.ends >= td)), squawks: T("squawks").filter(q => q.aircraft_id === x.id && q.status !== "fixed").map(q => ({ text: q.text, status: q.status, system: q.system || "", safe: q.safe || "", note: q.note || "", at: q.reported_at })) }))); }
      case "renter_fleet": { const sc = renterSchool(u), co = ((T("people").find(x => x.id === myPerson(u)) || {}).checkouts) || []; return ok(sc ? fleetFor(sc).filter(x => co.includes(x.id)).map(x => ({ aircraft_id: x.id, tail: x.data.tail, model: x.data.model || "" })).sort((x, y) => x.tail.localeCompare(y.tail)) : []); }
      case "outside_busy": { const sc = a.p_school; if (!isStaff(u, sc)) return ok([]); if ((new Date(a.p_to) - new Date(a.p_from)) / 864e5 > 62) return ok([]); const ids = new Set(DB.members.filter(m => m.school_id === sc && m.active !== false).map(m => m.user_id));
        return ok(T("bookings").filter(b => b.school_id !== sc && ["booked", "done"].includes(b.status) && b.starts < a.p_to && b.ends > a.p_from && ids.has(b.instructor_id)).map(b => ({ user_id: b.instructor_id, starts: b.starts, ends: b.ends }))); }
      case "renter_status": { const sc = renterSchool(u), me = myPerson(u); if (!sc || !me) return err("Not allowed"); const mineB = T("bookings").filter(b => b.person_id === me && b.school_id === sc), done = mineB.filter(b => b.status === "done");
        return ok({ toFinish: mineB.filter(b => b.status === "booked" && new Date(b.ends) < new Date() && new Date(b.ends) > new Date(Date.now() - 30 * 864e5)).sort((x, y) => x.starts.localeCompare(y.starts)).map(b => ({ booking_id: b.id, starts: b.starts, ends: b.ends, aircraft_id: b.aircraft_id, tail: ((T("aircraft").find(x => x.id === b.aircraft_id) || {}).data || {}).tail || "" })),
          waiting: done.filter(b => !b.hobbs_checked_at).length, lastFlight: done.map(b => b.starts.slice(0, 10)).sort().pop() || null, lastCheckout: done.filter(b => b.kind === "checkout").map(b => b.starts.slice(0, 10)).sort().pop() || null }); }
      case "renter_finish_booking": { const me = myPerson(u), b = T("bookings").find(x => x.id === a.p_id); if (!b || !me || b.person_id !== me || b.school_id !== renterSchool(u)) return err("Not allowed"); if (b.status !== "booked") return err("That rental is already finished.");
        if (new Date(b.ends) > new Date(Date.now() + 18e5)) return err("Finish it after you land."); const ho = a.p_hobbs_out, hi = a.p_hobbs_in, to = a.p_tach_out, ti = a.p_tach_in;
        if (ho == null || hi == null) return err("Enter the Hobbs out and in."); if ((to == null) !== (ti == null)) return err("Enter both tach numbers, or neither."); if (hi < ho || (ti != null && ti < to)) return err("The \"in\" number can't be lower than the \"out\" number."); if (hi - ho > 24) return err("That's more than 24 hours. Check the numbers.");
        Object.assign(b, { status: "done", hobbs_out: ho, hobbs_in: hi, tach_out: to, tach_in: ti, instr_hours: 0, completed_by: u, completed_at: now(), hobbs_checked_at: null, hobbs_checked_by: null });
        const sq = String(a.p_squawk || "").trim(), nm = (T("people").find(x => x.id === me) || {}).name || "A renter"; if (sq.length >= 3 && b.aircraft_id) T("squawks").push({ id: id(), school_id: b.school_id, aircraft_id: b.aircraft_id, text: sq.slice(0, 500), reported_by: u, reported_at: now(), status: "open", note: "", closed_by: null, closed_at: null });
        DB.members.filter(m => m.school_id === b.school_id && ["admin", "office", "maintenance"].includes(m.role) && m.active !== false).forEach(m => notify(b.school_id, m.user_id, "hobbs", nm + " finished a rental", sq.length >= 3 ? "Squawk: " + sq.slice(0, 200) : `Hobbs ${ho}–${hi} to check`, { booking: b.id }, u));
        save(); return ok(); }
      case "import_students": { const sc = a.p_school; if (!isAdmin(u, sc)) return err("Only an owner can import."); const rows = a.p_rows || []; if (rows.length > 500) return err("Import up to 500 students at a time.");
        const stt = (DB.schools.find(x => x.id === sc) || {}).settings || {}, billing = ((stt.features || {}).billing != null) ? !!stt.features.billing : ["school", "full"].includes(stt.kind || "full"); let n = 0;
        for (const r of rows) { if (String(r.name || "").trim().length < 2) return err(`Row ${n + 1}: every student needs a name.`);
          const ins = DB.members.find(m => m.school_id === sc && m.active !== false && String(m.display_name).toLowerCase() === String(r.instructor || "").trim().toLowerCase()), sid = id();
          T("students").push({ id: sid, school_id: sc, name: String(r.name).trim().slice(0, 80), goal: String(r.goal || "").slice(0, 80), created_by: ins ? ins.user_id : u, created_at: now(), shared_all: false, shared_with: [], last_route: "r1", routes: {}, archived: false, notes: {}, share_until: {} });
          T("people").push({ id: id(), school_id: sc, student_id: sid, user_id: null, name: String(r.name).trim().slice(0, 80), nickname: "", email: String(r.email || "").toLowerCase().slice(0, 120), phone: String(r.phone || "").slice(0, 30), phone2: "", address: {}, emergency: {}, billing: {}, other: "", tags: ["Student"], status: "active", needs_check: [], locked: [], created_by: u, created_at: now(), updated_at: now() });
          const h = {}; ["total", "pic", "dual", "solo", "xcDual", "xcSolo", "xcPic", "inst", "nightDual", "nightLdg", "nightPic", "flights"].forEach(k => { const v = parseFloat(r[k]); if (v > 0) h[k] = Math.min(v, 30000); }); if (r.note) h.note = String(r.note).slice(0, 300);
          if (Object.keys(h).length) T("student_prior").push({ student_id: sid, school_id: sc, data: h, updated_at: now() });
          const bal = parseFloat(r.balance); if (billing && bal > 0) T("charges").push({ id: id(), school_id: sc, student_id: sid, booking_id: null, day: now().slice(0, 10), description: "Opening balance (imported)", qty: 1, rate: bal, amount: bal, voided: false, created_by: u, created_at: now() });
          n++; }
        save(); return ok(n); }
      case "renter_busy": { const sc = renterSchool(u), me = myPerson(u); if (!sc) return err("Not allowed"); const f = a.p_from, t2 = a.p_to; if (t2 < f || (new Date(t2) - new Date(f)) / 864e5 > 62) return err("Pick up to two months at a time");
        const hi = new Date(t2 + "T00:00"); hi.setDate(hi.getDate() + 1); const lo = new Date(f + "T00:00");
        const co = ((T("people").find(x => x.id === me) || {}).checkouts) || [];
        const out = T("bookings").filter(b => b.school_id === sc && b.aircraft_id && (co.includes(b.aircraft_id) || (b.person_id === me && b.kind === "rental")) && ["booked", "done"].includes(b.status) && new Date(b.starts) < hi && new Date(b.ends) > lo).map(b => { const mine = b.person_id === me && b.kind === "rental"; return { aircraft_id: b.aircraft_id, starts: b.starts, ends: b.ends, mine, booking_id: mine ? b.id : null, hold: false }; });
        T("aircraft_holds").filter(h => h.school_id === sc && co.includes(h.aircraft_id) && !h.lifted && h.starts <= t2 && (!h.ends || h.ends >= f)).forEach(h => { const e = new Date((h.ends && h.ends < t2 ? h.ends : t2) + "T00:00"); e.setDate(e.getDate() + 1); out.push({ aircraft_id: h.aircraft_id, starts: new Date((h.starts > f ? h.starts : f) + "T00:00").toISOString(), ends: e.toISOString(), mine: false, booking_id: null, hold: true }); });
        return ok(out); }
      case "renter_book": { const sc = renterSchool(u), me = myPerson(u); if (!sc) return err("Your renter access is off. Ask the office."); { const miss = reqsMissing(me); if (miss.length) return err("Before you can book, the office needs to approve: " + miss.join(", ")); } if (!fleetFor(sc).some(x => x.id === a.p_aircraft)) return err("Pick one of the rental airplanes");
        const rs = (DB.schools.find(x => x.id === sc).settings || {}).renter || {}, maxh = +rs.maxH || 8, days = +rs.days || 60, s0 = new Date(a.p_starts), e0 = new Date(a.p_ends);
        if (!(e0 > s0)) return err("The end has to be after the start"); if (s0 < new Date()) return err("That time has already passed"); if ((e0 - s0) / 36e5 > maxh) return err(`Rentals here are up to ${maxh} hours. Call the office for longer trips.`); if (s0 > new Date(Date.now() + days * 864e5)) return err(`You can book up to ${days} days ahead.`);
        const S = s0.toISOString(), E = e0.toISOString();
        if (T("bookings").some(x => ["booked", "done"].includes(x.status) && x.aircraft_id === a.p_aircraft && x.starts < E && x.ends > S)) return err("That airplane is already booked then. Pick another time.");
        if (T("aircraft_holds").some(h => h.aircraft_id === a.p_aircraft && !h.lifted && h.starts <= E.slice(0, 10) && (!h.ends || h.ends >= S.slice(0, 10)))) return err("That airplane is on hold then. Ask the office.");
        const b = { id: id(), school_id: sc, kind: "rental", aircraft_id: a.p_aircraft, person_id: me, instructor_id: null, student_id: null, who: ((T("people").find(z => z.id === me) || {}).name || "").slice(0, 60), starts: S, ends: E, status: "booked", notes: "", created_by: u, created_at: now() }; T("bookings").push(b); bkNotify(null, b, u); save(); return ok(b.id); }
      case "renter_cancel": { const me = myPerson(u), sc = renterSchool(u), b = T("bookings").find(x => x.id === a.p_booking && x.person_id === me && x.kind === "rental" && x.status === "booked" && new Date(x.starts) > new Date() && x.school_id === sc); if (!b) return err("That booking can't be cancelled here. Call the office."); const o = clone(b); b.status = "cancelled"; bkNotify(o, b, u); save(); return ok(); }
      case "request_booking_change": { const b = T("bookings").find(x => x.id === a.p_booking); if (!b || !isMember(u, b.school_id)) return err("Not allowed"); if (!b.instructor_id || b.instructor_id === u) return err("Ask the office about bookings without another instructor."); if (b.status !== "booked" || new Date(b.ends) < new Date()) return err("That booking has already happened or was cancelled.");
        if (a.p_student && !stuOk(u, a.p_student)) return err("Pick one of your students"); if (T("booking_requests").some(r => r.booking_id === b.id && r.from_user === u && r.status === "pending")) return err("You already asked about this flight.");
        const r = { id: id(), school_id: b.school_id, booking_id: b.id, kind: "swap", from_user: u, to_user: b.instructor_id, student_id: a.p_student || null, note: String(a.p_note || "").slice(0, 300), status: "pending", reply: "", created_at: now(), answered_at: null }; T("booking_requests").push(r);
        notify(b.school_id, b.instructor_id, "swap", ((mem(u, b.school_id) || {}).display_name || "An instructor") + " asks about your flight", r.note, { request: r.id, booking: b.id, starts: b.starts }, u); save(); return ok(r.id); }
      case "answer_booking_request": { const r = T("booking_requests").find(x => x.id === a.p_id); if (!r) return err("Not allowed"); const nt = String(a.p_note || "").slice(0, 300);
        if (a.p_answer === "withdraw") { if (r.from_user !== u || r.status !== "pending") return err("Not allowed"); r.status = "withdrawn"; r.answered_at = now(); save(); return ok(); }
        if (r.to_user !== u) return err("Only the instructor asked can answer"); if (!["pending", "countered"].includes(r.status)) return err("That request has already been answered."); const b = T("bookings").find(x => x.id === r.booking_id);
        if (a.p_answer === "give" && r.kind === "swap") { const o = clone(b); b.status = "cancelled"; bkNotify(o, b, u); r.status = "accepted"; }
        else if (a.p_answer === "moved" && r.kind === "swap") r.status = "accepted";
        else if (a.p_answer === "accept" && r.kind === "renter") { if (T("bookings").some(x => x.id !== b.id && ["booked", "done"].includes(x.status) && x.instructor_id === u && x.starts < b.ends && x.ends > b.starts)) return err("You're already booked then."); const o = clone(b); b.instructor_id = u; bkNotify(o, b, u); r.status = "accepted"; }
        else if (a.p_answer === "counter") { if (!nt.trim()) return err("Say which other time works."); r.status = "countered"; }
        else if (a.p_answer === "decline") r.status = "declined"; else return err("Unknown answer");
        r.reply = nt; r.answered_at = now(); const wh = (mem(u, r.school_id) || {}).display_name || "The instructor";
        notify(r.school_id, r.from_user, "answer", wh + ({ give: " gave you the slot", moved: " moved their flight", accept: " will fly with you", counter: " suggests another time" }[a.p_answer] || " can't do it"), nt, { request: r.id, booking: r.booking_id, starts: b.starts }, u); save(); return ok(); }
      case "renter_instructors": { const sc = renterSchool(u); return ok(sc ? DB.members.filter(m => m.school_id === sc && m.active !== false && (["admin", "instructor"].includes(m.role) || (m.also || []).includes("instructor"))).map(m => ({ user_id: m.user_id, name: m.display_name })).sort((x, y) => x.name.localeCompare(y.name)) : []); }
      case "renter_request_instructor": { const sc = renterSchool(u), me = myPerson(u), b = T("bookings").find(x => x.id === a.p_booking && x.person_id === me && x.kind === "rental" && x.status === "booked" && x.school_id === sc); if (!b) return err("Not allowed");
        if (!DB.members.some(m => m.school_id === sc && m.user_id === a.p_instructor && m.active !== false && (["admin", "instructor"].includes(m.role) || (m.also || []).includes("instructor")))) return err("Pick an instructor"); if (T("booking_requests").some(r => r.booking_id === b.id && r.status === "pending")) return err("You already asked an instructor for this rental.");
        const r = { id: id(), school_id: sc, booking_id: b.id, kind: "renter", from_user: u, to_user: a.p_instructor, student_id: null, note: String(a.p_note || "").slice(0, 300), status: "pending", reply: "", created_at: now(), answered_at: null }; T("booking_requests").push(r);
        notify(sc, a.p_instructor, "renter", ((T("people").find(z => z.id === me) || {}).name || "A renter") + " asks you to fly with them", r.note, { request: r.id, booking: b.id, starts: b.starts }, u); save(); return ok(r.id); }
      case "renter_requests": { const me = myPerson(u); return ok(T("booking_requests").filter(r => r.kind === "renter" && (T("bookings").find(b => b.id === r.booking_id) || {}).person_id === me).map(r => ({ id: r.id, booking_id: r.booking_id, instructor: (DB.members.find(m => m.user_id === r.to_user && m.school_id === r.school_id) || {}).display_name || "", status: r.status, reply: r.reply, created_at: r.created_at }))); }
      case "mark_billed": { const ids = a.p_ids || []; if (T("bookings").some(b => ids.includes(b.id) && !isOffice(u, b.school_id))) return err("Only the office can bill"); if (a.p_on && T("bookings").some(b => ids.includes(b.id) && b.status === "done" && !b.hobbs_checked_at)) return err("Check the Hobbs times first. Nothing is billed until it's checked."); let n = 0; T("bookings").forEach(b => { if (ids.includes(b.id) && b.status === "done") { b.billed_at = a.p_on ? now() : null; b.billed_by = a.p_on ? u : null; n++; } }); save(); return ok(n); }
      case "set_flight_log": { const b = T("bookings").find(x => x.id === a.p_id); if (!b || !(isOffice(u, b.school_id) || (b.instructor_id === u && isMember(u, b.school_id)))) return err("Only the instructor on the flight or the office can change its logbook entry");
        if (!logOk(a.p_log || {})) return err("Check the logbook numbers (hours 0 to 24, landings and approaches whole numbers).");
        if (b.log && Object.keys(b.log).length && JSON.stringify(b.log) !== JSON.stringify(a.p_log)) T("flight_log_history").push({ id: T("flight_log_history").length + 1, booking_id: b.id, school_id: b.school_id, at: now(), by_user: u, before: clone(b.log) }); b.log = clone(a.p_log || {}); save(); return ok(); }
      case "my_flights": { const me = myPerson(u), ms = acct(u).student_id, rs = renterSchool(u), f = a.p_from || "1950-01-01", t2 = a.p_to || "2100-01-01";
        return ok(T("bookings").filter(b => b.status === "done" && dayOfIso(b.starts) >= f && dayOfIso(b.starts) <= t2 && (b.instructor_id === u || (b.student_id && b.student_id === ms) || (b.person_id && b.person_id === me && rs))).sort((x, y) => x.starts.localeCompare(y.starts)).map(b => { const ac = T("aircraft").find(z => z.id === b.aircraft_id) || { data: {} };
          return { id: b.id, kind: b.kind, starts: b.starts, ends: b.ends, aircraft: ac.data.tail || null, model: ac.data.model || null, instructor: (DB.members.find(m => m.school_id === b.school_id && m.user_id === b.instructor_id) || {}).display_name || null, student: b.who || (DB.students.find(x => x.id === b.student_id) || {}).name || (T("people").find(x => x.id === b.person_id) || {}).name || null,
            lesson: b.lesson_title || "", hobbs_out: b.hobbs_out, hobbs_in: b.hobbs_in, tach_out: b.tach_out, tach_in: b.tach_in, instr_hours: b.instr_hours, log: clone(b.log || {}), role: b.instructor_id === u ? "given" : b.student_id && b.student_id === ms ? "received" : "own" }; })); }
      case "accept_flight": { const f = T("flight_requests").find(x => x.id === a.p_id); if (!f || !isMember(u, f.school_id)) return err("Not allowed"); if (f.status !== "open") return err("Someone already took that flight."); Object.assign(f, { status: "taken", taken_by: u, taken_at: now() }); save(); return ok(clone(f)); }
    }
    return err("Unknown action");
  }
  function builder(table) {
    const st = { table, op: "select", filters: [], cols: "*", single: false, maybe: false };
    const b = { select(c) { if (st.op === "select") st.cols = c || "*"; return b; }, eq(c, v) { st.filters.push([c, v]); return b; }, gte(c, v) { st.filters.push([c, v, "gte"]); return b; }, lt(c, v) { st.filters.push([c, v, "lt"]); return b; }, in(c, v) { st.filters.push([c, v, "in"]); return b; }, insert(r) { st.op = "insert"; st.row = r; return b; }, update(p) { st.op = "update"; st.row = p; return b; }, upsert(r) { st.op = "upsert"; st.row = r; return b; }, delete() { st.op = "delete"; return b; },
      order() { return b; }, limit() { return b; }, single() { st.single = true; return b; }, maybeSingle() { st.maybe = true; return b; }, then(res, rej) { let out; try { out = run(st); } catch (e) { out = err(String(e.message || e)); } return Promise.resolve(out).then(res, rej); } };
    return b;
  }
  const listeners = [], userObj = uid => { const x = DB.users[uid]; return x ? { id: x.id, email: x.email, user_metadata: x.user_metadata } : null; };
  const client = {
    from: builder,
    rpc: (fn, a) => Promise.resolve(rpc(fn, a)),
    storage: { from: bucket => ({
      async upload(path, f) { const u = ls.get(UK, null), parts = path.split("/"), ppl = bucket === "people" || bucket === "people-backup";
        if (ppl ? !(isOffice(u, parts[0]) || parts[1] === myPerson(u)) : !isMember(u, parts[0])) return RLS("objects");
        if (DB.storage && DB.storage[bucket + ":" + path]) return err("The resource already exists");
        if (bucket === "people-backup") { DB.backups = DB.backups || {}; DB.backups[path] = { at: now(), by: u, size: (f && f.size) || 0 }; DB.storage = DB.storage || {}; DB.storage[bucket + ":" + path] = "copy"; save(); return ok({ path }); }
        if ((f && f.size || 0) > 3e6) return err(ppl ? "The test version keeps files in this browser, so it only takes files up to 3 MB. The real app takes up to 25 MB." : "The test version keeps files in this browser, so it only takes PDFs up to 3 MB. The real app takes up to 50 MB.");
        const data = await new Promise(r => { const fr = new FileReader(); fr.onload = () => r(fr.result); fr.onerror = () => r(""); fr.readAsDataURL(f); }); DB.storage = DB.storage || {}; DB.storage[(ppl ? bucket + ":" : "") + path] = data; if (!save()) { delete DB.storage[(ppl ? bucket + ":" : "") + path]; return err("This browser's test storage is full. Remove a test file first, or tap TEST > Reset sample data."); } return ok({ path }); },
      async createSignedUrl(path) { const u = ls.get(UK, null);
        if (bucket === "people") { const d = T("person_files").find(x => x.path === path), data = (DB.storage || {})["people:" + path]; if (!d || !visible("person_files", u, d)) return err("That file isn't available."); if (!data) return err("This sample file has no real document behind it in the test version."); return ok({ signedUrl: data }); }
        const d = T("documents").find(x => x.path === path); if (!d || !visible("documents", u, d) || !(DB.storage || {})[path]) return err("That document isn't available."); return ok({ signedUrl: DB.storage[path] }); },
      async remove(paths) { const u = ls.get(UK, null); if (bucket !== "docs") return ok([]); paths.forEach(p => { const d = T("documents").find(x => x.path === p); if (d && (d.owner === u || isAdmin(u, d.school_id))) delete (DB.storage || {})[p]; }); save(); return ok([]); } }) },
    auth: {
      onAuthStateChange(cb) { listeners.push(cb); return { data: { subscription: { unsubscribe() {} } } }; },
      async getSession() { const u = ls.get(UK, null); return { data: { session: u && DB.users[u] ? { user: userObj(u) } : null } }; },
      async signUp({ email, password, options }) { if (Object.values(DB.users).some(x => x.email === email)) return { data: {}, error: { message: "User already registered" } }; const u = { id: id(), email, pw: password, user_metadata: { name: (options && options.data && options.data.name) || "" } }; DB.users[u.id] = u; save(); ls.set(UK, u.id); return { data: { user: userObj(u.id), session: { user: userObj(u.id) } }, error: null }; },
      async signInWithPassword({ email, password }) { const u = Object.values(DB.users).find(x => x.email === email && x.pw === password); if (!u) return { data: {}, error: { message: "Invalid login credentials" } }; ls.set(UK, u.id); { const m = ls.get("ckr:demoAal", {}) || {}; delete m[u.id]; ls.set("ckr:demoAal", m); } return { data: { user: userObj(u.id), session: { user: userObj(u.id) } }, error: null }; },
      async signOut() { localStorage.removeItem(UK); listeners.forEach(f => f("SIGNED_OUT", null)); return { error: null }; },
      async resetPasswordForEmail() { return { error: null }; },
      mfa: (() => { const F = () => (DB.mfa = DB.mfa || {}), cu = () => ls.get(UK, null), AK = "ckr:demoAal";
        const aal = () => (ls.get(AK, {}) || {})[cu()] || "aal1", setAal = v => { const m = ls.get(AK, {}) || {}; m[cu()] = v; ls.set(AK, m); };
        return {
          async listFactors() { const f = F()[cu()] || []; return { data: { totp: clone(f), all: clone(f) }, error: null }; },
          async enroll() { const f = F()[cu()] = F()[cu()] || [], z = { id: id(), status: "unverified", factor_type: "totp" }; f.push(z); save();
            return { data: { id: z.id, totp: { qr_code: "data:image/svg+xml;utf8," + encodeURIComponent("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 29 29'><rect width='29' height='29' fill='#fff'/><path d='M2 2h7v7H2zM20 2h7v7h-7zM2 20h7v7H2zM12 4h2v2h-2zM14 12h3v3h-3zM20 14h2v6h-2zM11 21h5v2h-5z' fill='#111'/></svg>"), secret: "TESTVERSION123456" } }, error: null }; },
          async challengeAndVerify({ factorId, code }) { if (code !== "123456") return { data: null, error: { message: "Invalid TOTP code entered" } }; (F()[cu()] || []).forEach(z => { if (z.id === factorId) z.status = "verified"; }); save(); setAal("aal2"); return { data: {}, error: null }; },
          async unenroll({ factorId }) { const f = F()[cu()] || []; if (aal() !== "aal2" && f.some(z => z.id === factorId && z.status === "verified")) return { error: { message: "AAL2 required" } }; F()[cu()] = f.filter(z => z.id !== factorId); save(); return { data: {}, error: null }; },
          async getAuthenticatorAssuranceLevel() { const v = (F()[cu()] || []).some(z => z.status === "verified"); return { data: { currentLevel: aal(), nextLevel: v ? "aal2" : "aal1" }, error: null }; }
        }; })(),
      async updateUser(p) { const u = ls.get(UK, null); if (u && DB.users[u]) { if (p.password) DB.users[u].pw = p.password; if (p.data) DB.users[u].user_metadata = { ...DB.users[u].user_metadata, ...p.data }; save(); } return { error: null }; }
    }
  };
  window.supabase = { createClient: () => client }; window.__CKR_DEMO = true;
  if (!ls.get(UK, null) || !DB.users[ls.get(UK, null)]) ls.set(UK, PEOPLE[0].id);

  // Made-up weather so Get WX works in the preview (live weather can't load inside Claude).
  const realFetch = window.fetch.bind(window);
  let APT = null;
  window.fetch = async (url, opt) => {
    const s = String(url);
    if (/\/wx\/metar|aviationweather\.gov\/api\/data\/metar/.test(s)) {
      if (!APT) APT = await (await realFetch("airports.json")).json();
      const bb = (new URL(s, location.href).searchParams.get("bbox") || "").split(",").map(Number);
      const n = new Date(), dd = String(n.getUTCDate()).padStart(2, "0"), hh = String(n.getUTCHours()).padStart(2, "0"), seed = n.getUTCDate() * 24 + n.getUTCHours();
      const pick = APT.filter(a => a[3] >= bb[0] && a[3] <= bb[2] && a[4] >= bb[1] && a[4] <= bb[3]).filter((a, i) => (i * 7 + seed) % 3 === 0).slice(0, 120);
      const lines = pick.map((a, i) => { const r = ((i + seed) * 9301 + 49297) % 233280 / 233280, q = ((i + 7 + seed) * 7919) % 1000 / 1000; const dir = String(Math.round(r * 35 + 1) * 10).padStart(3, "0"), spd = Math.round(q * 18), gust = q > 0.75 ? "G" + (spd + 8 + Math.round(r * 6)) : ""; const t = Math.round(4 + r * 22), dp = t - Math.round(q * 12), ceil = q < 0.1 ? "BKN011" : q < 0.22 ? "OVC028" : r < 0.5 ? "FEW055" : "SCT075"; return `${a[0]} ${dd}${hh}53Z ${spd ? dir + String(spd).padStart(2, "0") + gust : "00000"}KT ${q < 0.06 ? "4SM BR" : "10SM"} ${ceil} ${t < 0 ? "M" : ""}${String(Math.abs(t)).padStart(2, "0")}/${dp < 0 ? "M" : ""}${String(Math.abs(dp)).padStart(2, "0")} A${2990 + Math.round(r * 40)}`; });
      return new Response(lines.join("\n") + "\n", { status: 200, headers: { "Content-Type": "text/plain" } });
    }
    return realFetch(url, opt);
  };


  // TEST tab: switch roles, reset the sample data
  addEventListener("DOMContentLoaded", () => {
    const bar = document.createElement("div"); bar.id = "demoBar";
    const me = ls.get(UK, null), open = ls.get("ckr:demobar", "closed") === "open";
    const extra = Object.values(DB.users).filter(u => !PEOPLE.some(p => p.id === u.id));
    bar.className = open ? "" : "min";
    bar.innerHTML = `<button id="demoTab" aria-expanded="${open}" title="Test version tools">TEST ${open ? "▾" : "▴"}</button><b>${window.__CKR_PUBLIC_DEMO ? "DEMO" : "TEST VERSION"}</b><span>${window.__CKR_PUBLIC_DEMO ? "A sample flight school to try every feature. Nothing here is real, and nothing you do reaches a real school or account. Pick who to be: " : ""}Sample data, saved only in this browser. Weather is made up. Downloads don't work inside Claude.</span>
      <label>See the app as <select id="demoWho">${PEOPLE.map(p => `<option value="${p.id}" ${p.id === me ? "selected" : ""}>${p.label}</option>`).join("")}${extra.map(u => `<option value="${u.id}" ${u.id === me ? "selected" : ""}>${(u.user_metadata || {}).name || u.email} (you made this account)</option>`).join("")}</select></label>
      ${(window.CKR_CONFIG || {}).lite && !window.__CKR_PUBLIC_DEMO ? `<label title="Office, owner, maintenance and renter tools that are built but not in the current release"><input type="checkbox" id="demoFull" ${ls.get("ckr:fullApp", false) ? "checked" : ""}> Show everything (not just this release)</label>` : ""}
      <button id="demoReset">Reset sample data</button><button id="demoHide">Hide</button>${window.__CKR_PUBLIC_DEMO ? `<button id="demoLeave">Leave the demo</button>` : ""}`;
    document.body.appendChild(bar);
    const st = document.createElement("style");
    if (window.__CKR_PUBLIC_DEMO) document.body.classList.add("ctdemo");
    st.textContent = `body.ctdemo{padding-top:24px}body.ctdemo::before{content:"DEMO · a sample flight school, not real data";position:fixed;top:0;left:0;right:0;height:24px;z-index:250;display:flex;align-items:center;justify-content:center;font:700 12px/1 system-ui,sans-serif;letter-spacing:.08em;color:#3b2405;background:repeating-linear-gradient(135deg,#f6c453 0 14px,#f0b429 14px 28px)}body.ctdemo .top{top:24px}
      #demoBar{position:fixed;left:0;right:0;bottom:0;z-index:30;display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;padding:8px 14px;background:#111d;backdrop-filter:blur(6px);color:#fff;font:14px/1.3 Barlow,system-ui,sans-serif}
      #demoBar b{background:#f0c674;color:#222;border-radius:5px;padding:2px 8px}#demoBar span{opacity:.85;flex:1 1 260px}#demoBar select,#demoBar button{font:inherit;min-height:40px;border-radius:8px;border:1px solid #fff6;background:#fff;color:#111;padding:4px 10px;max-width:100%}
      body{padding-bottom:110px}
      #demoTab{display:none}#demoBar.min{left:8px;right:auto;bottom:8px;padding:0;background:none;backdrop-filter:none}#demoBar.min>*:not(#demoTab){display:none}
      #demoBar.min #demoTab{display:inline-flex;align-items:center;min-height:30px;padding:2px 10px;border-radius:999px;background:#f0c674;color:#222;border:1px solid #0003;font-weight:800;font-size:12px;opacity:.9;box-shadow:0 2px 6px #0004}
      body:has(#demoBar.min){padding-bottom:0}
      #demoBar{z-index:200}@media(max-width:700px){#demoBar{bottom:calc(64px + env(safe-area-inset-bottom))}#demoBar.min{bottom:calc(72px + env(safe-area-inset-bottom))}}`;
    document.head.appendChild(st);
    const setOpen = o => { ls.set("ckr:demobar", o ? "open" : "closed"); bar.className = o ? "" : "min"; const t = document.getElementById("demoTab"); t.textContent = (window.__CKR_PUBLIC_DEMO ? "DEMO " : "TEST ") + (o ? "▾" : "▴"); t.setAttribute("aria-expanded", o); };
    document.getElementById("demoTab").onclick = () => setOpen(true);
    { const lv = document.getElementById("demoLeave"); if (lv) lv.onclick = () => { try { sessionStorage.removeItem("ct:urldemo"); sessionStorage.removeItem("ct:demoOK"); } catch (e) {} location.href = location.pathname; }; }
    if (window.__CKR_PUBLIC_DEMO) { const t = document.getElementById("demoTab"); if (t) t.textContent = "DEMO " + (bar.className === "min" ? "▴" : "▾"); document.title = "Clearing Turn · Demo"; }
    document.getElementById("demoHide").onclick = () => setOpen(false);
    const fresh = () => Object.keys(localStorage).filter(k => k.startsWith("ckr:") && ![K, UK, "ckr:demobar", "ckr:ckrStage", "ckr:fullApp"].includes(k)).forEach(k => localStorage.removeItem(k));
    { const fu = document.getElementById("demoFull"); if (fu) fu.onchange = () => { ls.set("ckr:fullApp", fu.checked); location.hash = ""; location.reload(); }; }
    document.getElementById("demoWho").onchange = e => { ls.set(UK, e.target.value); fresh(); location.hash = ""; location.reload(); };
    document.getElementById("demoReset").onclick = e => { if (e.target.dataset.sure !== "1") { e.target.dataset.sure = "1"; e.target.textContent = "Tap again to reset everything"; return; } Object.keys(localStorage).filter(k => k.startsWith("ckr:") || k.startsWith("ct:")).forEach(k => localStorage.removeItem(k)); location.hash = ""; location.reload(); };
  });
})();
