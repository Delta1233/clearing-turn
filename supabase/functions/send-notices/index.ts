// Clearing Turn: send in-app notices by text (Twilio) and/or email (Resend).
// Off until a school picks a service in School > Setup > Text and email notices AND the keys below are set as
// Supabase secrets. In-app notices work without this. Deploy: supabase functions deploy send-notices
// Run it every 5 minutes: Supabase > Database > Cron (pg_cron) calling this function's URL. Each run also queues
// the day-before flight reminders (queue_flight_reminders), so reminders reach the bell even with texts and email off.
// Secrets: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY (set by Supabase), TWILIO_SID, TWILIO_TOKEN, RESEND_KEY.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const fmt = (iso?: string) => iso ? new Date(iso).toLocaleString("en-US", { weekday: "short", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: Deno.env.get("SCHOOL_TZ") || "America/Denver" }) : "";

Deno.serve(async () => {
  // queue the day-before reminders first (a database function; safe to run every few minutes, each flight is reminded once)
  try { await db.rpc("queue_flight_reminders"); } catch (_e) { /* older database: no reminders yet */ }
  const { data: rows } = await db.from("notifications").select("*").is("sent_at", null).gte("created_at", new Date(Date.now() - 864e5).toISOString()).limit(200);
  let sent = 0;
  for (const n of rows || []) {
    const { data: sc } = await db.from("schools").select("settings").eq("id", n.school_id).maybeSingle();
    const m = (sc?.settings?.messaging) || {}; if (!m.provider) { await db.from("notifications").update({ sent_at: new Date().toISOString() }).eq("id", n.id); continue; }
    const { data: u } = await db.auth.admin.getUserById(n.user_id); const email = u?.user?.email;
    const { data: p } = await db.from("people").select("phone").or(`user_id.eq.${n.user_id}`).maybeSingle();
    const text = `${n.title}${n.ref?.starts ? " · " + fmt(n.ref.starts) : ""}${n.body ? " · " + n.body : ""}`;
    try {
      if ((m.provider === "twilio" || m.provider === "both") && p?.phone && m.from) {
        const sid = Deno.env.get("TWILIO_SID")!, tok = Deno.env.get("TWILIO_TOKEN")!;
        await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`, { method: "POST", headers: { Authorization: "Basic " + btoa(sid + ":" + tok), "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ To: p.phone, From: m.from, Body: text.slice(0, 300) }) });
      }
      if ((m.provider === "resend" || m.provider === "both") && email && m.email) {
        await fetch("https://api.resend.com/emails", { method: "POST", headers: { Authorization: "Bearer " + Deno.env.get("RESEND_KEY"), "Content-Type": "application/json" }, body: JSON.stringify({ from: m.email, to: email, subject: n.title, text }) });
      }
      await db.from("notifications").update({ sent_at: new Date().toISOString() }).eq("id", n.id); sent++;
    } catch (_e) { /* leave unsent; the next run tries again */ }
  }
  return new Response(JSON.stringify({ sent }), { headers: { "Content-Type": "application/json" } });
});
