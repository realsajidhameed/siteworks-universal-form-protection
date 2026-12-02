# SiteWorks Universal Form Protection 1.0.0

**Staging candidate, not production-certified.** The plugin is intentionally inert at installation. Source includes build, test and GitHub release tooling. Install only on staging until each adapter is verified with the actual site configuration.

## Install and operate
See the plugin's `readme.txt`. Settings → Form Protection. Save keys in Discovery, complete the connection test, select one adapter at a time, acknowledge testing and save Smart mode. Purge page caches after changes. To pause, use the button or `define('SITEWORKS_UFP_DISABLE_PROTECTION', true);` in wp-config.php. If wp-admin is inaccessible, rename/deactivate the plugin or use `wp plugin deactivate siteworks-universal-form-protection`. Neither deactivation nor pause removes another CAPTCHA provider. Cached widget markup may remain until cache purge.

## Coverage and limitations
| Adapter | Implemented approach | Validation status |
|---|---|---|
| Elementor Pro | widget rendering and forms validation hooks; schema fingerprint | Candidate; real builder test required |
| CF7 | form elements and spam validation hooks; native CF7 Turnstile/reCAPTCHA detection | Candidate; real builder test required |
| WPForms | submit markup and process error hooks; CAPTCHA settings and payment field exclusion | Candidate; real builder test required |
| Core WP | login, registration, password request, comments hooks | Candidate; core login only, not custom SSO, REST or WooCommerce |
| Dedicated custom AJAX/admin-post | exact handler hooks, simple form selectors | Developer review required; must verify handler runs after hook |
| JetFormBuilder, JetEngine, Gravity, Fluent, Forminator, Ninja | recognized in inventory where possible | Discovery only |
| WooCommerce checkout, bookings, donations, REST, raw PHP, external iframes | not intercepted | Discovery only; dedicated adapter needed |

Third-party CAPTCHA detection is not universally reliable: browser signs are observations, not proof; do not turn on an adapter if a form already has third-party CAPTCHA. Known security plugin slugs trigger a conservative site-wide hold until explicit acknowledgement. Per-form exclusions for CF7/WPForms use native IDs. Elementor's current scope is a deterministic field schema fingerprint; identical schemas share an exclusion. It is not a stable unique widget identity. No guarantee for arbitrary forms, dynamic cached Elementor popups, or plugin versions. Admin-only observation is limited to visited pages and opened popups. No background crawling, centralized monitoring, WP-CLI custom command, explicit rollback UI, or full compatibility matrix is included.

## Custom handlers
Configure one mapping per line in Settings, e.g. `ajax|siteworks_contact|form#contact` or `post|siteworks_quote|form.quote`. Only use dedicated, user-facing POST handlers after code review. The PHP gate runs at the earliest priority for that specific action, not globally. Both authenticated and unauthenticated actions are gated. Ensure handler does not execute during init or before the action, does not use GET, and serializes `_swufp_token` from the actual form. The selector is purely presentation; the handler gate is authoritative. Do not map shared handlers, payments, webhooks, background jobs or machine clients. Arbitrary custom REST/PHP handlers require a separate adapter; the classes `Frontend::marker($scope)` and `Verify::check($scope)` can be called by custom PHP integration code with matched server-owned scope and explicit settings checks. `Verify::check` returns `true` or `WP_Error`; reject before side effects. Use normal authentication/authorization/nonces in addition to CAPTCHA. Do not accept client-selected scopes or treat the presence of a token as authorization.

## Release and maintenance
Repository: https://github.com/realsajidhameed/siteworks-universal-form-protection (configured, not created). Read GITHUB-SETUP.md. `python3 tools/build.py` generates the installable ZIP and manifest. `php tests/smoke.php` runs isolated mocked security decisions; `node --check siteworks-universal-form-protection/assets/frontend.js` checks syntax. `tests/STAGING-CHECKLIST.md` is mandatory before production release. Actual minimum host versions and third-party plugin versions have not been verified. The release workflow only runs syntax and isolated tests, not live compatibility tests; use a protected release environment with required reviewers as the manual staging gate.

## References
- Cloudflare Siteverify: https://developers.cloudflare.com/turnstile/get-started/server-side-validation/
- WordPress update hook: https://developer.wordpress.org/reference/hooks/update_plugins_hostname/
- WordPress package hook: https://developer.wordpress.org/reference/hooks/upgrader_pre_download/
- Elementor forms hooks: https://developers.elementor.com/docs/hooks/forms.html
- WPForms render hook: https://wpforms.com/developers/wpforms_display_submit_before/
- WPForms processing hook: https://wpforms.com/developers/wpforms_process/
- Contact Form 7 native Turnstile: https://contactform7.com/turnstile-integration/
