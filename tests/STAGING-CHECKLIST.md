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

## v1.0.2 custom form discovery and enforcement
- In staging Smart mode, visit a custom inquiry page signed in as administrator. Confirm the inventory lists an explicit same-origin admin-post/admin-ajax handler as a candidate if eligible.
- Review the actual server callback and all callers: dedicated human-facing POST only, no shared transaction, automation, existing CAPTCHA or alternate request handler. Verify the form serializes `_swufp_token`. Only then approve the handler on staging, purge page/CDN caches and test.
- In a signed-out browser, verify that the marker and widget render (set Always visible during testing); submit with a valid token and check the intended side effect happens once.
- Verify a direct POST without the token, an invalid token, replay, wrong scope and wrong hostname are rejected before the callback; test both authenticated and unauthenticated routes. Verify other handlers are unaffected.
- Verify dynamic forms, existing CAPTCHA, payment/donation and booking routes remain unaffected. If an approved handler gains another CAPTCHA or new incompatible caller, remove its SiteWorks approval before deploying the change.
- Remove the approval and purge cache; confirm original behavior. Pause and emergency override must also restore original behavior.
- For custom scripts or raw REST/PHP endpoints not recognized, leave unchanged until a dedicated integration is reviewed.

## v1.0.3 compatibility gates
- Test one protected form at a time on staging. Record baseline behavior before enabling protection.
- Check normal success, field-level errors, failed challenge and recovery, CAPTCHA expiry, repeated submissions, multi-step controls, uploads if applicable, redirects, email and CRM delivery, database entries, and browser back/refresh.
- Verify existing CAPTCHA forms and intentionally excluded endpoints retain their exact prior behavior. Test both guest and authenticated submissions.
- Verify unrelated cart, booking, payment, webhook, and automation workflows are unaffected.
- For each custom handler, inspect its server callback and every caller. Confirm the submitted token is serialized, no existing CAPTCHA is present, and the endpoint is not shared with automated/non-browser callers. Approval applies to the entire handler.
- After observing a conflicting form as admin, check the handler safety hold and purge the site/CDN cache; the endpoint must no longer enforce SiteWorks protection. Clear inventory must not resume a hold. Remove and reapprove only after review.
- Check AJAX setup, nonce expiration, connection errors, saved credential persistence, browser navigation, and responsive layout with actual WordPress admin styling and plugins.
- Check signed release installation on staging with Sodium and ZipArchive, then verify settings and signing key survive the upgrade.
- Pause protection and purge all caches immediately if a regression is found. Do not roll out portfolio-wide until tests pass.
