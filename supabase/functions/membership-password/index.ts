import {createPasswordGateway} from './core.mjs';
Deno.serve(createPasswordGateway({publicKey:Deno.env.get('SUPABASE_ANON_KEY')||''}));
