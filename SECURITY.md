# Security

This library decides who gets into other people's apps, so reports matter. Report privately through the repository's **Security** tab → **Report a vulnerability**. We aim to reply within 3 working days.

In scope: any way to complete a sign-in without the checks in SPEC.md §4 (state, issuer, nonce, signature, audience, expiry), to make `resolveAccount` link the wrong account, to read the sealed pending cookie, or to leak codes, verifiers, secrets or tokens through errors.

Using it safely:
- Serve your app over HTTPS. The pending cookie is `Secure` by default.
- Keep `cookieSecret` and client secrets out of the repo. Rotate the cookie secret if leaked (pending sign-ins then fail once, nothing else).
- Serialize refreshes per user across processes (README, "Refresh across several servers").
- Start "add Claude to my account" from a CSRF-protected POST form.
