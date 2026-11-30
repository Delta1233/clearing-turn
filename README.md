# Clearing Turn

Flight school software for CFIs: PPL ASEL syllabus, training plans, checkride prep and aircraft data.

- `site/` is the app. Netlify publishes this folder as-is (see `netlify.toml`); there is no build step.
- `supabase/schema.sql` is the database setup. It's safe to run again in the Supabase SQL editor after an update.
- `SETUP.md` covers first-time setup.

`site/config.js` holds the Supabase URL and the publishable key, which are meant to be public. Never put the secret or service_role key in this repository.
