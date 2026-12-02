// VICI CRYPT - Supabase Configuration

const SUPABASE_URL = "https://ahdbsyqwdahanbcoaixv.supabase.co";

const SUPABASE_PUBLISHABLE_KEY =
    "sb_publishable_iUIrW6lsmuNLG1VuZRZPyQ_LdyTQRBt";

const supabaseClient = window.supabase.createClient(
    SUPABASE_URL,
    SUPABASE_PUBLISHABLE_KEY
);