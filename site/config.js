// Clearing Turn settings for this school's Supabase project (see SETUP.md).
// Both values are meant to be public: the database rules protect the data, not these keys.
window.CKR_CONFIG = {
  supabaseUrl: "https://oqxgslcqhgvyklxvmwch.supabase.co",
  lite: true,  // instructors and students only for now; remove this line to switch the office and billing back on
  holding: true,  // temporary: everyone but the private demo sees "Big things are coming" and nobody can sign in or sign up; remove this line to open the app
  demoLogin: "db7955a2ff464dcbbf8ec500134af889cd9f49a506fe6df5fd696891ca72fb19",  // the private demo (?demo=1): SHA-256 of "username:password"; remove to turn the demo off
  supabaseAnonKey: "sb_publishable_kZzU0R_S128eFj7MkU_ayA_95EP3PVo"
};
