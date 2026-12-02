=== SiteWorks Universal Form Protection ===
Contributors: siteworks
Requires at least: 6.5
Requires PHP: 8.2
Stable tag: 1.0.6
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Staging candidate: discover website forms and optionally protect supported handlers with Cloudflare Turnstile.

== Installation ==
1. Install the ZIP in Plugins > Add New > Upload Plugin. Activate on staging first.
2. Go to Settings > Form Protection. The default is Discovery; no submissions are blocked.
3. Save production-style Turnstile keys configured for the staging hostname. Do not use production credentials on untrusted staging sites.
4. Complete the connection test using a real challenge. SiteWorks verifies success, hostname and action on the server.
5. While signed in as an administrator, visit pages and open popups to populate the inventory. Export CSV if desired. The inventory is limited to 500 observed items and is not a full site crawler.
6. Select one integration, acknowledge the staging tests, and click Enable protection. Purge all page caches after a setting change. Test successful and missing-token submissions; confirm emails/entries and other workflows. Repeat per adapter.
7. If anything fails, use Pause protection and clear caches. Emergency: define('SITEWORKS_UFP_DISABLE_PROTECTION', true); in wp-config.php before WordPress loads.

== Scope ==
Implementation candidates: Elementor Pro forms, Contact Form 7, WPForms (non-payment fields), WordPress core login, registration, password request and standard comments; explicit admin-ajax.php and admin-post.php custom action mappings. These integrations are not certified against live versions in this build. No adapter is selected by default.
Other form builders, WooCommerce account/checkout, booking/donation plugins, direct PHP endpoints, REST routes, external iframe forms and arbitrary JavaScript submissions require specific integration or testing; they are discovery-only unless explicitly connected using a dedicated custom handler. There is no blanket POST interception. Existing CAPTCHA detection is based on known server configuration and observable frontend markup; invisible third-party protection cannot always be detected. Potential conflicts require human review. No form submission is made by the discovery feature.

== Automatic custom form discovery ==
Visit public pages as an administrator and open Form inventory. Eligible explicit same-origin POST forms targeting WordPress admin-post.php or admin-ajax.php with a hidden action are recorded. For dedicated human-facing handlers, preview the detected candidate after staging review, verify the actual widget as administrator, then enable enforcement; no selector entry is needed. Conflicting administrator observations place previously approved automatic handlers on a safety hold; remove and review them before re-approval. After preview verification and explicit activation, enforcement covers the entire named handler, including direct requests and authenticated requests. It is not safe for shared endpoints, existing CAPTCHA, transaction workflows, non-browser clients or custom JavaScript that does not serialize the token. Clear caches and test all callers. Remove an approved handler from the inventory or pause protection if needed. New forms using an approved compatible handler are recognized automatically. Unknown forms stay unmodified. The discovery feature does not auto-enroll endpoints based on untrusted markup or public requests.
Developers can declare reviewed dedicated handlers through the swufp_dedicated_form_handlers filter, registered unconditionally before init finishes. Each item is an array with kind (post or ajax) and action; the same declarations must be available on frontend and submission requests. Enable the Custom forms adapter in Smart mode. This is an explicit trusted code opt-in, not arbitrary handler auto-enrollment.

== Detailed discovery and custom developer integration ==
Version 1.0.4 classifies same-page POST, REST, custom same-site, JavaScript and external destinations, and records observed CAPTCHA indicators and file uploads. DDSi native Turnstile support is reported without changing its settings. New builder labels are discovery only unless a protection adapter is available. Administrator observations are not proof of backend validation. No arbitrary same-page POST or REST interception is added.
For trusted PHP theme/plugin code, use SiteWorks\FormProtection\DeveloperForm::render('unique_form_id') inside the actual form and DeveloperForm::validate('unique_form_id') inside the original submission handler before side effects. Enable the developer integration explicitly after testing; return WP_Error through native error handling. Preserve existing CAPTCHA; do not use browser/request values as native-state checks. See V1.0.4-UPDATE.md in the repository patch for details.

== Security and privacy ==
Turnstile checks are performed over HTTPS, with exact hostname/action checks. Fail closed by default. Optional availability bypass for supported lead form integrations is intentionally weaker and applies to transport/5xx/provider internal errors only; missing tokens, rejected tokens and context mismatches remain rejected. No IP is explicitly sent to Siteverify. Cloudflare still processes its own challenge data. Settings may contain a secret in the WordPress database; use SITEWORKS_UFP_SITE_KEY and SITEWORKS_UFP_SECRET_KEY constants instead if desired. Inventory stores sanitized path and metadata for signed-in administrator observations only; do not use on private/sensitive URL structures. Diagnostic option stores last error only, not customer fields or tokens. Purge cache after changes. Use a canonical hostname (admin and front-end must match for connection test).

== GitHub updates ==
Update trust is intentionally disabled until the owner pins their public signing key (repository: realsajidhameed/siteworks-universal-form-protection). Sodium and ZipArchive PHP extensions are required for updates. See GITHUB-SETUP.md in the source distribution. Standard WordPress update UI is used; do not enable automatic installation until staging verification. No GitHub token is required on sites.

== Changelog ==
= 1.0.6 =
* Show custom widgets visibly; add verified non-enforcing previews, render diagnostics, retry fixes and best-effort local page-cache invalidation. Existing enforcing rules stay unchanged until an administrator explicitly pauses them.
= 1.0.5 =
* Recognize getinfo, get_info and get-info inquiry actions in dedicated custom POST forms, including FreePack. Keep explicit administrator approval and sensitive-workflow exclusions. Align browser and server reserved-prefix checks.
= 1.0.4 =
* Detailed form discovery and DDSi native CAPTCHA recognition, developer integration API and improved inventory.
= 1.0.2 =
Automatic discovery and matching of dedicated custom POST handlers, inventory approval and removal, and trusted PHP handler declarations. Existing manual mappings retained. Unknown endpoints remain discovery-only.
= 1.0.1 =
Redesigned administration: Overview, Protection settings, Form inventory and Updates. Scoped responsive styles, clearer setup and status labels, and tab-specific action redirects. No new form adapters.
= 1.0.0 =
Initial staging candidate. Not yet tested in a live WordPress/form-builder/browser environment.
