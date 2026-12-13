# Humanitarian outreach Gmail configuration (administrator only)

**Intended sender from 2026-12-13: inc.barham@gmail.com.** Add this account to Google OAuth test users if applicable and authorize it from the MFA-protected administrator page. For automated membership mail, complete the offline grant and ensure the server's refresh-token source belongs to this verified account. Do not activate or claim delivery until the production functions and a synthetic delivery test pass.

The Edge Function is separate from all member mail, accepts only the authenticated AAL2 administrator, checks the active institution registry on every request and only accepts the sender account configured in the code. No credentials in repository or browser storage. OAuth handles are session-only; reauthorize after expiration or leaving the page. No mail is sent automatically.

1. In Google Cloud Console, enable Gmail API and configure the OAuth consent screen (External; test users: the authorized sender only when in testing mode).
2. Create an OAuth **Web application** credential with these exact redirect URIs:
   - https://barham-ps.github.io/families/admin/identity.html
   - https://barham-ps.pages.dev/families/admin/identity.html
3. Allow only `openid`, `email` and `https://www.googleapis.com/auth/gmail.send`. No read or modify mailbox permission is required.
4. In Supabase project Edge Functions > Secrets, enter RELIEF_GMAIL_CLIENT_ID and RELIEF_GMAIL_CLIENT_SECRET from the Google credential, and RELIEF_GMAIL_TOKEN_KEY as an independently generated cryptographically random secret with at least 32 bytes of entropy. Never paste the latter two into GitHub, the browser console or messages.
5. In the administrator page, verify readiness, connect the sender account, choose active verified institutions, and confirm that the content and files contain no family personal information. Selected recipients receive independent messages. Up to 100 per UI batch, four per server request, five safe-format general attachments totaling at most 4 MiB. Gmail quotas still apply. No automated retries or background emailing. Acknowledgment by Gmail is not a guarantee of final delivery.

Before real sending, arrange an authorized test contact and verify successful delivery and rejections. Do not send a test to real institutions without permission.
