<?php
defined('WP_UNINSTALL_PLUGIN') || exit;
// Network-wide deletion is deliberately not automated; per-site data remains unless explicitly selected.
if (!empty(get_option('swufp_settings',[])['delete_data'])) { foreach (['swufp_settings','swufp_inventory','swufp_health','swufp_tested','swufp_custom_holds'] as $key) delete_option($key); }
delete_site_transient('swufp_release');
