// Clearing Turn: calendar sync. Calendar apps (Google, Apple, Outlook) subscribe to
//   https://<project>.supabase.co/functions/v1/calendar?t=<token>
// The token comes from the app (School > You > Calendar sync). Deploy without JWT checks so calendar apps can read it:
//   supabase functions deploy calendar --no-verify-jwt
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const z = (d: string) => new Date(d).toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
const clean = (s: string) => String(s || "").replace(/[\r\n]+/g, " ").replace(/([,;\\])/g, "\\$1").slice(0, 200);
const KIND: Record<string, string> = { lesson: "Lesson", solo: "Solo", discovery: "Discovery flight", checkride: "Checkride", rental: "Rental", ground: "Ground lesson", maintenance: "Maintenance", other: "Booking" };
Deno.serve(async (req) => {
  const t = new URL(req.url).searchParams.get("t") || "";
  if (!/^[0-9a-f]{36}$/.test(t)) return new Response("Not found", { status: 404 });
  const { data: f } = await db.from("calendar_feeds").select("*").eq("token", t).maybeSingle();
  if (!f) return new Response("Not found", { status: 404 });
  const { data: sc } = await db.from("schools").select("name, settings").eq("id", f.school_id).maybeSingle();
  if (sc?.settings?.calendar?.on === false) return new Response("Calendar sync is off", { status: 403 });
  const from = new Date(Date.now() - 30 * 864e5).toISOString(), to = new Date(Date.now() + 180 * 864e5).toISOString();
  let q = db.from("bookings").select("*").eq("school_id", f.school_id).in("status", ["booked", "done"]).gte("starts", from).lt("starts", to);
  if (f.scope !== "school") {
    const [{ data: sa }, { data: ra }] = await Promise.all([db.from("student_accounts").select("student_id").eq("user_id", f.user_id).eq("school_id", f.school_id), db.from("renter_accounts").select("person_id").eq("user_id", f.user_id).eq("school_id", f.school_id)]);
    const ors = [`instructor_id.eq.${f.user_id}`, ...(sa || []).map((x: any) => `student_id.eq.${x.student_id}`), ...(ra || []).map((x: any) => `person_id.eq.${x.person_id}`)];
    q = q.or(ors.join(","));
  }
  const { data: bks } = await q;
  const [{ data: stu }, { data: ac }, { data: mem }] = await Promise.all([db.from("students").select("id, name").eq("school_id", f.school_id), db.from("aircraft").select("id, data").eq("school_id", f.school_id), db.from("members").select("user_id, display_name").eq("school_id", f.school_id)]);
  const nm = (id: string) => (stu || []).find((s: any) => s.id === id)?.name || "", tail = (id: string) => (ac || []).find((a: any) => a.id === id)?.data?.tail || "", ins = (id: string) => (mem || []).find((m: any) => m.user_id === id)?.display_name || "";
  const ev = (bks || []).map((b: any) => ["BEGIN:VEVENT", `UID:${b.id}@clearingturn`, `DTSTAMP:${z(new Date().toISOString())}`, `DTSTART:${z(b.starts)}`, `DTEND:${z(b.ends)}`,
    `SUMMARY:${clean([KIND[b.kind] || "Booking", b.who || nm(b.student_id), tail(b.aircraft_id)].filter(Boolean).join(" · "))}`,
    `DESCRIPTION:${clean([b.lesson_title, ins(b.instructor_id) ? "Instructor: " + ins(b.instructor_id) : "", b.notes].filter(Boolean).join(" · "))}`, b.status === "done" ? "STATUS:CONFIRMED" : "STATUS:CONFIRMED", "END:VEVENT"].join("\r\n"));
  const body = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Clearing Turn//EN", `X-WR-CALNAME:${clean(sc?.name || "Flight school")}`, "REFRESH-INTERVAL;VALUE=DURATION:PT1H", ...ev, "END:VCALENDAR"].join("\r\n");
  return new Response(body, { headers: { "Content-Type": "text/calendar; charset=utf-8", "Cache-Control": "max-age=900" } });
});
