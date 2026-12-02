<?php
/**
 * Plugin Name: SiteWorks Universal Form Protection
 * Plugin URI: https://siteworkswebsites.com/
 * Description: Discover forms and protect supported submissions with Cloudflare Turnstile.
 * Version: 1.0.4
 * Author: SiteWorks
 * Author URI: https://siteworkswebsites.com/
 * Requires at least: 6.5
 * Requires PHP: 8.2
 * License: GPL-2.0-or-later
 * Text Domain: siteworks-universal-form-protection
 * Update URI: https://github.com/realsajidhameed/siteworks-universal-form-protection
 */
namespace SiteWorks\FormProtection;
defined('ABSPATH') || exit;
define('SWUFP_FILE', __FILE__);
define('SWUFP_VERSION', '1.0.4');
if (PHP_VERSION_ID < 80200) { return; }
require_once __DIR__ . '/includes/config.php';
require_once __DIR__ . '/includes/core.php';
require_once __DIR__ . '/includes/discovery.php';
require_once __DIR__ . '/includes/integrations.php';
require_once __DIR__ . '/includes/custom.php';
require_once __DIR__ . '/includes/admin.php';
require_once __DIR__ . '/includes/updates.php';
register_activation_hook(__FILE__, static function () { add_option('swufp_settings', Settings::defaults(), '', false); });
register_deactivation_hook(__FILE__, static function () { delete_site_transient('swufp_release'); });
add_action('plugins_loaded', static function () {
    (new Integrations())->register();
    // Resolve trusted PHP declarations after plugins and the theme have loaded.
    add_action('init', [CustomForms::class, 'register'], PHP_INT_MAX);
    (new Admin())->register();
    (new Updates())->register();
    add_action('wp_enqueue_scripts', [Frontend::class, 'discovery']);
    add_action('login_enqueue_scripts', [Frontend::class, 'discovery']);
});
