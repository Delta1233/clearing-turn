// Clearing Turn settings for this school's Supabase project (see SETUP.md).
// Both values are meant to be public: the database rules protect the data, not these keys.
window.CKR_CONFIG = {
  supabaseUrl: "https://oqxgslcqhgvyklxvmwch.supabase.co",
  holding: true,  // the app is closed: everyone sees "We'll be back soon" and nobody can sign in; remove this line to open it again
  lite: true,  // instructors and students only for now; remove this line to switch the office and billing back on
  inviteOnly: true,  // only people with an invite link can create an account; the owner signs up from the ?start=1 link
  demoLogin: "a4f916c4fbfc06d398845a5ad3e2a7a0cd9b18cb90a7c90f25e6bab9cd29f85f",  // the private demo (?demo=1): SHA-256 of "username:password"; remove to turn the demo off
  supabaseAnonKey: "sb_publishable_kZzU0R_S128eFj7MkU_ayA_95EP3PVo"
};
