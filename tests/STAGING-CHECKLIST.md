# Staging acceptance checklist (not yet executed)

Run on every relevant form builder version and supported PHP/WordPress version. Use staging with outbound customer emails, payment processing, webhooks and recurring jobs safely disabled or sandboxed. Use a separate Turnstile widget for the staging canonical hostname.

- [ ] Activate in Discovery Mode; verify existing forms are unchanged and no Turnstile script for anonymous pages.
- [ ] Complete real credential test; wrong key, hostname and mismatched action fail safely; no secret in page source/logs.
- [ ] Open public pages as admin, including popup/dynamic forms; inventory appears and CSV escapes formula injection; anonymous reporting denied.
- [ ] Test one adapter at a time. Verify native success/email/entry behavior, invalid fields, multiple forms, repeated submission, AJAX, multi-step, popup and file upload.
- [ ] For every protected handler, replay direct POST/AJAX with no token, invalid token, consumed token and different action; confirm no side effects.
- [ ] Test every existing Turnstile/reCAPTCHA/hCaptcha form, including v3 and third-party integrations. Confirm no duplicate or unintended blocking; configure exclusions before enabling.
- [ ] Verify login (including unknown action parameter, wrong password, correct credentials, password reset), comments and registrations; SSO/unrelated programmatic workflows unaffected. Ensure emergency constant works.
- [ ] Verify custom mappings only target dedicated handlers and existing nonce/access checks still operate; test logged-in and anonymous routes and no-token requests.
- [ ] Simulate provider timeout, 503, blocked script, missing credentials, expired widget and invalid secret. Fail closed default; optional availability mode only where explicitly approved; preserve form data where native UI supports it.
- [ ] Test on cache cold/warm, page-cache purge, JS delay/defer, strict CSP, and mobile; compare page timings and network requests.
- [ ] Verify payment sandbox checkout, webhooks, subscriptions, external frames and unrelated API calls remain unchanged.
- [ ] Check updates with a valid pinned repository, signing key and ZipArchive. Test native single and bulk update, no downgrade, invalid signature, altered ZIP, malicious archive, wrong version, offline GitHub, insufficient permissions and network multisite permissions. Verify settings persist; hosting backup rollback works.
- [ ] Deactivate and purge caches; ensure forms return to original behavior. Test uninstall with retention and deletion options.
- [ ] Record actual site, WP/PHP/form builder versions and all results before approving release. Do not deploy failed or untested adapters to production.
