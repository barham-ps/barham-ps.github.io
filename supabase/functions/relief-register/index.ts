import { createHandler } from "./handler.mjs";
Deno.serve(createHandler({
 secret:Deno.env.get("RELIEF_TURNSTILE_SECRET") || "",
 serviceKey:Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "",
 baseURL:Deno.env.get("SUPABASE_URL") || ""
}));
