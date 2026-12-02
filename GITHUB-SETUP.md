# GitHub release setup — one-time configuration

The supplied ZIP is installable but does **not** trust any release signing key yet. The repository is configured as `realsajidhameed/siteworks-universal-form-protection`. Create this public repository under your GitHub account before publishing. No repository has been created or contacted. No private signing key is bundled.

1. Create a public repository named `siteworks-universal-form-protection` under `realsajidhameed` (https://github.com/new). Leave it empty (no initial README, license or .gitignore). Protect the main branch and release tags; require MFA and restricted release permissions. Extract the **source ZIP**, not the installable plugin ZIP, into a local repository.
2. Generate an Ed25519 key pair on a trusted machine with PHP Sodium: `php tools/keygen.php /secure/path/swufp-signing-key.txt`. Save the output **public key**. Back up the owner-only secret securely outside the repository; never send it to client sites, paste it into chat or commit it.
3. Edit `siteworks-universal-form-protection/includes/config.php`: leave `RELEASE_REPOSITORY` set to `realsajidhameed/siteworks-universal-form-protection` and replace the empty `RELEASE_PUBLIC_KEY` with the generated public key. The `Update URI` header is already configured. Keep the plugin folder and main filename identical. This pinned public key becomes the trust root on all installations.
4. Configure GitHub Settings → Environments → `production-release`. Restrict deployment tags, require a trusted reviewer, and add environment secret `SWUFP_RELEASE_SIGNING_KEY` containing the secret file's base64 contents. This workflow signs inside GitHub's protected environment; for higher assurance use offline signing (`php tools/sign.php` with the secret provided securely) and manually publish the four artifacts instead. Review all workflow/build changes before approval. Pin dependencies and review runner/toolchain updates. Never approve release jobs from untrusted branches.
5. Run `php tests/smoke.php` and the staging checklist; build the pinned initial ZIP with `python3 tools/build.py`. Install that pinned initial ZIP on client staging sites. For copies of the unpinned provided ZIP, set the two constants in wp-config.php if necessary: `define('SITEWORKS_UFP_GITHUB_REPOSITORY', 'realsajidhameed/siteworks-universal-form-protection');` and `define('SITEWORKS_UFP_RELEASE_PUBLIC_KEY', 'YOUR_BASE64_PUBLIC_KEY');`. Constants must be set before WordPress loads. Then verify updates on staging.
6. Push source, commit and tag the initial release:

```bash
git init
git add .
git commit -m "Initial SiteWorks Form Protection"
git branch -M main
git remote add origin https://github.com/realsajidhameed/siteworks-universal-form-protection.git
git push -u origin main
git tag -a v1.0.0 -m "Initial release"
git push origin v1.0.0
```

7. After staged compatibility approval, the protected GitHub Actions release job publishes the named ZIP, JSON manifest, detached signature and SHA256SUMS.txt. Release tags must match the main header, runtime constant and readme stable tag. Never use GitHub's auto-generated source ZIP as the plugin installer. If the tag exists already, do not overwrite it; bump the version instead.
8. For v1.0.1, edit header Version and `SWUFP_VERSION`, `readme.txt` stable tag and changelog; test, commit, push, then tag `v1.0.1` and push that tag. The release job checks tag/version and repository identity before signing. WordPress detects signed compatible releases using normal admin/cron update checks (cached roughly 12 hours). Settings → Form Protection → Check for Updates refreshes immediately; Update Now appears only if a newer eligible package is detected. Standard Plugins and Dashboard → Updates also work. No automatic installation is enabled by the plugin; WordPress/hosting fleet settings can independently enable it, so check them.

## Recovery / signing key rotation
Use staging and hosting backups. Do not overwrite a published release or distribute unsigned packages. The plugin refuses older releases through its updater; manual rollback requires a trusted older ZIP, backup, and schema compatibility review. WordPress handles native upgrade recovery according to hosting/core version; no custom rollback guarantee. If the private key is compromised, stop releases, disable fleet updates, revoke affected credentials, and manually install a reviewed new pinned version from a trusted channel. A new key cannot be silently trusted by old installations. The initial public key must be obtained via a trusted channel; a checksum alone is not authenticity.
