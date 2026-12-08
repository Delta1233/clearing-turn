# Saved for later

- **Push notifications when the app is closed** (asked 2026-12-06): the pre-flight risk check reminder, and other notices, should reach the phone even when Clearing Turn isn't open. Needs a web push service (VAPID keys, a push subscription per device, and a server job that sends at 30 minutes before each flight).

## After testing (decided Dec 7, 2026)
- Stripe: card and bank payments, deposits (discovery $50 and sign-up $100 are already set in the test school but charge nothing until Stripe is connected), card fee pass-through, refunds through Stripe. Needs the school's Stripe account (test keys first).
- Email and text: Resend for email, Twilio for text. People's channel choices (My profile → My notices) are already saved; delivery records and the send function come with the providers.
