// Clearing Turn: card and bank payments through each school's own Stripe account (Stripe Connect, direct charges).
// Money goes straight to the school's Stripe account and Stripe takes its own fee from it. Clearing Turn adds no fee and
// never holds the money. The school's other ways to pay (Zelle, Venmo, check, cash, its own link) don't use this.
//
// Deploy:  supabase functions deploy payments --no-verify-jwt
//   (--no-verify-jwt because Stripe's webhook has no Supabase sign-in; every other call is checked below with the
//    person's own sign-in, through database functions that decide who may do what.)
// Secrets: STRIPE_SECRET_KEY (your platform's secret key), STRIPE_WEBHOOK_SECRET (from the Connect webhook below),
//          SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY (set by Supabase).
// Stripe dashboard: turn on Connect; add a webhook endpoint for "Events on connected accounts" pointing at
//   https://<project>.supabase.co/functions/v1/payments?webhook=1 with the events checkout.session.completed,
//   checkout.session.async_payment_succeeded and account.updated.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const SK = Deno.env.get("STRIPE_SECRET_KEY") || "";
const WH = Deno.env.get("STRIPE_WEBHOOK_SECRET") || "";
const URL0 = Deno.env.get("SUPABASE_URL")!;
const admin = createClient(URL0, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type", "Access-Control-Allow-Methods": "POST, OPTIONS" };
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { ...CORS, "Content-Type": "application/json" } });
const PREVIEW = "2026-04-22.preview"; // automatic surcharge on Checkout (credit cards only) is a Stripe preview feature

// form-encode nested objects the way Stripe's API expects (a[b][c]=v)
function form(o: Record<string, unknown>, pre = "", out = new URLSearchParams()) {
  for (const [k, v] of Object.entries(o)) {
    if (v === undefined || v === null) continue;
    const key = pre ? `${pre}[${k}]` : k;
    if (Array.isArray(v)) v.forEach((x, i) => typeof x === "object" ? form(x as Record<string, unknown>, `${key}[${i}]`, out) : out.append(`${key}[${i}]`, String(x)));
    else if (typeof v === "object") form(v as Record<string, unknown>, key, out);
    else out.append(key, String(v));
  }
  return out;
}
async function stripe(path: string, body?: Record<string, unknown>, account?: string, version?: string) {
  const h: Record<string, string> = { Authorization: "Bearer " + SK };
  if (account) h["Stripe-Account"] = account;
  if (version) h["Stripe-Version"] = version;
  if (body) h["Content-Type"] = "application/x-www-form-urlencoded";
  const r = await fetch("https://api.stripe.com/v1/" + path, { method: body ? "POST" : "GET", headers: h, body: body ? form(body) : undefined });
  const d = await r.json();
  if (!r.ok) throw new Error(d?.error?.message || "Stripe said no.");
  return d;
}
const safeReturn = (u: unknown) => typeof u === "string" && /^https:\/\/[^\s"<>]+$/.test(u) ? u : null;

async function verify(req: Request, raw: string) {
  const sig = req.headers.get("stripe-signature") || "";
  const parts = Object.fromEntries(sig.split(",").map(p => p.split("=")).filter(p => p.length === 2)) as Record<string, string>;
  const t = parts.t; const v1s = sig.split(",").filter(p => p.startsWith("v1=")).map(p => p.slice(3));
  if (!t || !v1s.length || Math.abs(Date.now() / 1000 - Number(t)) > 300) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(WH), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${t}.${raw}`)));
  const hex = [...mac].map(b => b.toString(16).padStart(2, "0")).join("");
  return v1s.some(v => v.length === hex.length && [...v].every((c, i) => c === hex[i]));
}

async function saveAccount(school: string, acct: Record<string, unknown>, by: string | null) {
  await admin.rpc("stripe_save_account", { p_school: school, p_account: acct.id, p_enabled: !!acct.charges_enabled, p_submitted: !!acct.details_submitted, p_by: by });
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (!SK) return json({ error: "Stripe isn't set up on this server yet." }, 503);
  const url = new URL(req.url);

  // ---- Stripe's webhook: a payment finished, or a school's account changed
  if (url.searchParams.get("webhook")) {
    const raw = await req.text();
    if (!WH || !(await verify(req, raw))) return new Response("bad signature", { status: 400 });
    const ev = JSON.parse(raw);
    const o = ev.data?.object || {};
    try {
      if (ev.type === "account.updated") {
        const { data: row } = await admin.from("stripe_accounts").select("school_id").eq("account_id", o.id).maybeSingle();
        if (row) await saveAccount(row.school_id, o, null);
      } else if ((ev.type === "checkout.session.completed" && o.payment_status === "paid") || ev.type === "checkout.session.async_payment_succeeded") {
        const m = o.metadata || {};
        const { data: row } = await admin.from("stripe_accounts").select("school_id").eq("account_id", ev.account).maybeSingle();
        if (row && row.school_id === m.school_id && m.kind === "deposit" && m.prospect_id) {
          await admin.rpc("deposit_paid", { p_school: m.school_id, p_prospect: m.prospect_id, p_amount: (o.amount_total || 0) / 100, p_ref: String(o.payment_intent || o.id) });
        } else if (row && row.school_id === m.school_id && m.student_id) {
          const fee = (o.total_details?.amount_surcharge || 0) / 100;
          await admin.rpc("stripe_record_payment", { p_school: m.school_id, p_student: m.student_id, p_amount: (o.amount_total || 0) / 100,
            p_ref: String(o.payment_intent || o.id), p_method: ev.type === "checkout.session.async_payment_succeeded" ? "stripe_bank" : "stripe", p_fee: fee });
        }
      }
    } catch (_e) { return new Response("retry", { status: 500 }); } // Stripe tries again later
    return new Response("ok");
  }

  // ---- a discovery-flight deposit, paid from the prospect's own link (no sign-in: the link's token decides)
  if (url.searchParams.get("deposit")) {
    let d: Record<string, unknown> = {};
    try { d = await req.json(); } catch (_e) { return json({ error: "Bad request" }, 400); }
    if (!/^[0-9a-f-]{20,40}$/i.test(String(d.token || ""))) return json({ error: "This link isn't right." }, 400);
    const { data: p, error } = await admin.rpc("deposit_start", { p_token: d.token });
    if (error) return json({ error: error.message }, 403);
    const back = safeReturn(d.return_url); if (!back) return json({ error: "Bad return address" }, 400);
    const meta = { school_id: p.school_id, prospect_id: p.prospect_id, kind: "deposit" };
    try {
      const s = await stripe("checkout/sessions", { mode: "payment", success_url: back + (back.includes("?") ? "&" : "?") + "paid=1", cancel_url: back,
        payment_method_types: ["card"], ...(p.email ? { customer_email: p.email } : {}),
        line_items: [{ quantity: 1, price_data: { currency: "usd", unit_amount: p.cents, product_data: { name: `Discovery flight deposit: ${p.school}`, description: String(p.name || "") } } }],
        metadata: meta, payment_intent_data: { metadata: meta, description: `${p.school}: deposit for ${p.name}` } }, p.account);
      return json({ url: s.url });
    } catch (e) { return json({ error: (e as Error).message }, 502); }
  }

  // ---- calls from the app, as the signed-in person
  const auth = req.headers.get("Authorization") || "";
  const user = createClient(URL0, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: auth } } });
  const { data: who } = await user.auth.getUser(auth.replace(/^Bearer\s+/i, ""));
  if (!who?.user) return json({ error: "Sign in first." }, 401);
  let b: Record<string, unknown> = {};
  try { b = await req.json(); } catch (_e) { return json({ error: "Bad request" }, 400); }
  try {
    if (b.action === "connect" || b.action === "status") {
      const { data: c, error } = await user.rpc("stripe_can_connect", { p_school: b.school_id });
      if (error) return json({ error: error.message }, 403);
      let id = c.account as string | null;
      if (b.action === "status") {
        if (!id) return json({ connected: false });
        const a = await stripe("accounts/" + id); await saveAccount(String(b.school_id), a, null);
        return json({ connected: true, charges_enabled: !!a.charges_enabled, details_submitted: !!a.details_submitted });
      }
      const back = safeReturn(b.return_url); if (!back) return json({ error: "Bad return address" }, 400);
      if (!id) {
        // the school's own Stripe account: Stripe collects its fees from the school, Stripe handles onboarding and losses
        const a = await stripe("accounts", { controller: { stripe_dashboard: { type: "full" }, fees: { payer: "account" }, losses: { payments: "stripe" }, requirement_collection: "stripe" },
          business_profile: { name: c.school }, metadata: { school_id: b.school_id } });
        id = a.id; await saveAccount(String(b.school_id), a, who.user.id);
      }
      const link = await stripe("account_links", { account: id, refresh_url: back, return_url: back, type: "account_onboarding" });
      return json({ url: link.url });
    }
    if (b.action === "checkout") {
      const { data: p, error } = await user.rpc("pay_start", { p_student: b.student_id, p_amount: b.amount });
      if (error) return json({ error: error.message }, 403);
      const back = safeReturn(b.return_url); if (!back) return json({ error: "Bad return address" }, 400);
      const cents = Math.round(Number(b.amount) * 100);
      const meta = { school_id: p.school_id, student_id: b.student_id, by: who.user.id };
      const sess: Record<string, unknown> = {
        mode: "payment", client_reference_id: String(b.student_id), success_url: back + (back.includes("?") ? "&" : "?") + "paid=1", cancel_url: back,
        payment_method_types: p.ach ? ["card", "us_bank_account"] : ["card"],
        line_items: [{ quantity: 1, price_data: { currency: "usd", unit_amount: cents, product_data: { name: `Payment to ${p.school}`, description: `Account of ${p.student}` } } }],
        metadata: meta, payment_intent_data: { metadata: meta, description: `${p.school}: ${p.student}` } };
      let s, surcharge = false;
      if (p.fee === "student") {
        try { s = await stripe("checkout/sessions", { ...sess, automatic_surcharge: { enabled: true } }, p.account, PREVIEW); surcharge = true; }
        catch (_e) { s = null; } // surcharging isn't turned on for this Stripe account: take the payment with no card fee
      }
      if (!s) s = await stripe("checkout/sessions", sess, p.account);
      return json({ url: s.url, surcharge, surcharge_unavailable: p.fee === "student" && !surcharge });
    }
    if (b.action === "refund") {
      // an approved refund (adjustments row): back to the card through the school's own Stripe account
      const { data: r, error } = await user.rpc("adjust_refund_start", { p_adj: b.adjustment_id });
      if (error) return json({ error: error.message }, 403);
      try {
        const rf = await stripe("refunds", { payment_intent: r.payment_intent, amount: r.cents, metadata: { adjustment_id: String(b.adjustment_id) } }, r.account);
        await admin.rpc("adjust_refund_done", { p_adj: b.adjustment_id, p_refund: rf.id, p_ok: true, p_note: "" });
        return json({ ok: true, refund: rf.id });
      } catch (e) {
        await admin.rpc("adjust_refund_done", { p_adj: b.adjustment_id, p_refund: "", p_ok: false, p_note: (e as Error).message });
        return json({ error: (e as Error).message }, 502);
      }
    }
    if (b.action === "deposit_refund") {
      const { data: r, error } = await user.rpc("deposit_refund_start", { p_prospect: b.prospect_id });
      if (error) return json({ error: error.message }, 403);
      try {
        const rf = await stripe("refunds", { payment_intent: r.payment_intent, amount: r.cents, metadata: { prospect_id: String(b.prospect_id) } }, r.account);
        await admin.rpc("deposit_refund_done", { p_prospect: b.prospect_id, p_ref: rf.id });
        return json({ ok: true, refund: rf.id });
      } catch (e) { return json({ error: (e as Error).message }, 502); }
    }
    return json({ error: "Unknown action" }, 400);
  } catch (e) { return json({ error: (e as Error).message }, 502); }
});
