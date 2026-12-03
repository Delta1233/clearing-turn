# Clearing Turn: setup guide

About 30 minutes, once. No coding. You need the two free accounts you already made: **Supabase** (the database and sign-ins) and **Netlify** (puts the app online at a link).

Version 1.0. This folder has:

- `site/` is the app. This is the folder you upload to Netlify.
- `supabase/schema.sql` builds the database and its privacy rules.
- `SETUP.md` is this guide.

---

## Part 1: Build the database (Supabase, ~5 min)

1. Open your project at **supabase.com/dashboard**. If it says it's still setting up, wait for it to finish.
2. In the left sidebar, click **SQL Editor**, then **+ New query**.
3. Open `supabase/schema.sql` in any text editor (Notepad, TextEdit), select all, copy, and paste it into the query box.
4. Click **Run**. You should see *Success. No rows returned.*
   (Running it a second time is harmless.)

## Parts 2 and 3: Keys (already done)

Your Supabase address and publishable key are already in `site/config.js`, so there's nothing to paste:

- Project URL: `https://oqxgslcqhgvyklxvmwch.supabase.co`
- Key: the **publishable** key (`sb_publishable_…`). It's meant to be public; your data is protected by the database rules from Part 1. **Never** put the key labeled *secret* or *service_role* in the app.

If you ever move to a new Supabase project, open `site/config.js` in a text editor and replace those two values (keep the quote marks).

## Part 4: Put it online (Netlify, ~5 min)

1. Sign in at **app.netlify.com**.
2. Go to **Sites → Add new site → Deploy manually**.
   Use this route, not the anonymous "Drop" page: sites dropped without an account are deleted after an hour.
3. Drag the whole **`site`** folder onto the upload box. It's live in under a minute at an address like `https://lucky-otter-123.netlify.app`.
4. Optional: give it a nicer address under **Site configuration → Change site name**, for example `skyhawk-checkride` becomes `https://skyhawk-checkride.netlify.app`.

**To update the app later** (for example, when I send you a new version): open the site in Netlify, go to the **Deploys** tab, and drag the new `site` folder onto it. Everyone's data stays put.

## Part 5: Tell Supabase where the app lives (~2 min)

These settings make password-reset emails link back to your app.

1. In Supabase go to **Authentication → URL Configuration**.
2. Set **Site URL** to your Netlify address, for example `https://skyhawk-checkride.netlify.app`, and **Save**.
3. Recommended: go to **Authentication → Sign In / Providers → Email** and turn **off** *Confirm email*, then **Save**.
   Supabase's free plan only sends a few emails per hour. With confirmation off, instructors can sign up and start right away. Only people with your school's join code can get into your school, so nothing is exposed.

## Part 6: Set up your school (~5 min)

1. Open your Netlify link. Tap **Create account**, then **Start a new school** (for example, *Skyhawk Flying Club*). You become the school's admin, the chief instructor.
2. Go to the **School** tab:
   - Enter your **home airport** (for example `FRG`) and a radius, then **Save**. Every instructor's **Get WX** uses this.
   - Tap **Build or edit syllabi → New from default (PPL ASEL Clearing Turn)**. That's the school's syllabus; edit it any time.
   - Tap **Copy invite link** and send it to your instructors (or give them the **join code**).
   - Optional: under **Question bank**, add questions for your local airport and practice area and tie them to the "solo airport" area.
3. Go to the **Aircraft** tab and check the airplanes match yours (tail numbers, empty weight and moment, avionics).
4. Each instructor opens the link and creates an account; the invite link fills in the join code. That's all they ever do.

## Optional: send email from clearing-turn.com (free)

Supabase's built-in email is for testing only. It sends very few messages an hour, and only to your own team. Sign-up confirmations and password resets for other people need your own email service. A free tier is enough for a flight school.

1. Make a free account with an email service that offers SMTP, such as Brevo or Resend. Add your domain (clearing-turn.com) and follow its steps to verify it. That means adding the DNS records it shows you in Wix → Domains → Manage DNS records.
2. In Supabase, open **Authentication → Emails → SMTP Settings** and turn on **Enable custom SMTP**.
3. Fill in the **host, port, username and password** from the email service. Set the sender to something like `noreply@clearing-turn.com` and the sender name to `Clearing Turn`. Save.
4. Under **Authentication → Rate Limits**, keep the email limit at or below what the free plan allows.

If the free allowance runs out, the app shows a plain message ("the app's free email allowance is used up for now") instead of failing silently. Nothing is ever charged. Student invite links in 2.0 don't need email at all, because you share the link yourself.

## Optional: text and email notices (paid service)

In-app notices (the bell) always work. To also send reminders, changes and cancellations by text or email:
1. Make accounts with Twilio (texts) and/or Resend (email). Both charge per message; small schools pay a few dollars a month.
2. In Supabase, go to Edge Functions and deploy `supabase/functions/send-notices` (or ask whoever set up your database).
3. Under Edge Functions > Secrets, add `TWILIO_SID`, `TWILIO_TOKEN` and/or `RESEND_KEY`, and `SCHOOL_TZ` (for example `America/Denver`).
4. Under Database > Cron, run the function every 5 minutes.
5. In the app: School > Setup > Text and email notices, pick the service and the number/email to send from.

## Updating to a new version

When a release says the database changed, open Supabase → **SQL Editor → New query**, paste the new `supabase/schema.sql`, and click **Run**. It's safe to run again; it only adds what's missing.

## Install it like an app

- **iPhone or iPad:** open the link in **Safari** → **Share** button → **Add to Home Screen**.
- **Android:** open in **Chrome** → **⋮** menu → **Install app** (or *Add to Home screen*).
- **Computer:** Chrome or Edge shows an **install** icon at the right of the address bar.

It then opens full screen with its own icon. The question banks work without signal. Grades taken offline are kept on the phone and upload automatically when it reconnects.

---

## How privacy works

- Each school's records are invisible to every other school. This is enforced by the database itself.
- A student is private to the instructor who added them.
- To share a student: open the student's **Dashboard → Share student**, then tick **Everyone at the school** or particular instructors. The person who added the student, or an admin, can change it anytime.
- Admins (chief instructors) can see every student in their school. On the **School** tab they can promote other admins or remove instructors.
- You, as the owner of the Supabase project, can see all data in the Supabase dashboard. If another school wants complete independence, they can follow this same guide with their own free accounts.

## Good to know

- **Free-plan pause:** Supabase pauses a free project after about a week with nobody using it, for example over a holiday. If the app says it can't reach the records, open your Supabase dashboard and click **Restore project**. Nothing is lost. A paid plan ($25/month) never pauses.
- **Weather:** Get WX asks Netlify to fetch live METARs from aviationweather.gov (the `_redirects` file in `site/` does this). If it ever can't connect, the app offers a link plus a paste box as a backup.
- **Forgot password:** the sign-in screen has a reset link. It uses Supabase's email, so set the Site URL in Part 5 first.

## If something doesn't work

| What you see | Fix |
|---|---|
| "Almost ready… config.js" | The keys aren't in `site/config.js`, or the old folder was uploaded. Redo Part 3, then re-upload. |
| "Invalid API key" or nothing loads after sign-in | The key was copied incompletely, or the *service_role* key was used. Copy the anon/publishable key again. |
| "relation … does not exist" or "function create_school does not exist" | Part 1 didn't run. Run `schema.sql` again. |
| Sign-up says "check your email" and no email comes | Turn off *Confirm email* (Part 5, step 3), then sign up again. |
| Get WX says it couldn't reach aviationweather.gov | Make sure the `_redirects` file was inside the `site` folder you uploaded. The paste backup works meanwhile. |
