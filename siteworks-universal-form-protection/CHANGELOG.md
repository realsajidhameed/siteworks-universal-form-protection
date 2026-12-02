# Changelog

## 1.0.6 — visible widgets and safer custom form activation
- Always display custom-handler widgets; preserve appearance preferences for other adapters.
- Stage newly approved handlers in non-enforcing preview mode; require a real server-verified challenge and explicit activation. Existing rules retain their enforcement until manually paused.
- Add per-handler preview controls, render status, widget retry improvements, and best-effort local cache purge on settings changes. External CDN caches still require manual purge.
- Preserve original form submissions, existing CAPTCHA exclusions, safety holds, and signed update configuration.

## 1.0.5 — FreePack inquiry compatibility
- Recognize token-delimited getinfo, get_info and get-info action names in browser and server eligibility checks.
- Align browser reserved-action prefix exclusions with the server.
- Preserve existing approval, sensitive-workflow exclusions, settings and updater. No automatic enrollment.

## 1.0.4 — smarter discovery and handler compatibility
- Recognize DDSi native CAPTCHA availability and configuration without changing theme settings.
- Classify same-page POST, REST, external, JavaScript and file-upload forms; expand builder and per-form CAPTCHA recognition.
- Add specific explanations and submission metadata to the existing AJAX inventory and CSV; hide admin toolbar search.
- Fix iframe observation failure and isolate malformed form scans.
- Add opt-in DeveloperForm rendering/validation API for dedicated custom submission handlers. No blanket enforcement or settings reset.

## 1.0.3 — simpler administration and safety holds
- Three screens: Protection, Forms, Updates; AJAX settings, inventory actions, navigation and update checks.
- Separate credentials from enforcement and show specific activation errors.
- Pause automatically approved custom handlers when administrator discovery finds conflicting observations; no automatic re-enrollment.
- Refresh failed challenge initialization and deduplicate widget resets; leave native submissions untouched. The retry control no longer introduces an additional button into the customer form.
- Preserve the signed updater and existing configuration. Live compatibility remains a staging requirement.

## 1.0.2 — custom form discovery
- Discover eligible explicit WordPress POST endpoints and actions without selectors.
- Approve or remove dedicated handlers from Form inventory; automatic matching across pages.
- Add trusted PHP handler declarations and retain existing manual mappings.
- Do not auto-enroll unknown routes or transaction endpoints.

## 1.0.1 — administration redesign
- Separate overview, protection settings, inventory and update screens.
- Scoped custom responsive styling, accessible navigation, clear safety and setup guidance.
- Preserve existing settings, credentials and server-side protection behavior; restrict admin challenge assets to the settings screen.
- Correctly return to the relevant screen after admin actions.

## 1.0.0 — staging candidate
- Default non-enforcing discovery mode and opt-in integrations.
- Cloudflare connection test and server-side token, hostname and action validation.
- Native integration candidates and explicit dedicated custom action mappings.
- Administrator-only form observations, CSV export, pause and emergency recovery.
- Signed GitHub release metadata and ZIP validation using WordPress native updater.
- No blanket enforcement; checkout, booking, unrecognized forms and external providers remain outside automatic coverage.
