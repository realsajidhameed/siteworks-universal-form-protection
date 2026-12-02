<?php
namespace SiteWorks\FormProtection;
defined('ABSPATH') || exit;
final class Settings {
    private static ?array $cached = null;
    public static function defaults(): array {
        return ['mode'=>'discovery','site_key'=>'','secret_key'=>'','hostname'=>'','appearance'=>'interaction-only','theme'=>'auto','adapters'=>[], 'exclusions'=>[], 'custom'=>[], 'auto_custom'=>[], 'conflict_ack'=>false,'fail_open'=>false,'delete_data'=>false];
    }
    public static function get(): array {
        return self::$cached ??= array_replace(self::defaults(), (array)get_option('swufp_settings', []));
    }
    public static function key(string $type): string {
        $constant = $type === 'secret_key' ? 'SITEWORKS_UFP_SECRET_KEY' : 'SITEWORKS_UFP_SITE_KEY';
        return trim((string)(defined($constant) ? constant($constant) : self::get()[$type]));
    }
    public static function hostname(): string { return strtolower((string)(self::get()['hostname'] ?: wp_parse_url(home_url('/'), PHP_URL_HOST))); }
    public static function fingerprint(string $site,string $secret,string $host): string { return hash_hmac('sha256', $site."\0".$secret."\0".$host, wp_salt('auth')); }
    public static function active(): bool {
        $s=self::get();
        return !(defined('SITEWORKS_UFP_DISABLE_PROTECTION') && SITEWORKS_UFP_DISABLE_PROTECTION) && $s['mode']==='smart' && self::key('site_key')!=='' && self::key('secret_key')!=='' && self::hostname()!=='' && hash_equals((string)get_option('swufp_tested',''),self::fingerprint(self::key('site_key'),self::key('secret_key'),self::hostname()));
    }
    public static function conflict(): bool {
        $plugins = array_merge((array)get_option('active_plugins',[]), array_keys((array)get_site_option('active_sitewide_plugins',[])));
        foreach ($plugins as $p) if (preg_match('~(?:captcha|turnstile|wordfence|solid-security|ithemes-security|wp-cerber|cleantalk)~i', (string)$p)) return true;
        return false;
    }
    public static function enabled(string $adapter, string $id=''): bool {
        $s=self::get();
        return self::active() && in_array($adapter, (array)$s['adapters'], true) && (!self::conflict() || $s['conflict_ack']) && !in_array($adapter.':'.$id,(array)$s['exclusions'],true);
    }
    public static function existing(array $fields, array $settings=[]): bool {
        foreach ($fields as $field) {
            if (!is_array($field)) continue;
            $type=(string)($field['field_type'] ?? $field['type'] ?? $field['element'] ?? '');
            if (preg_match('/captcha|turnstile/i',$type)) return true;
        }
        foreach ($settings as $k=>$v) if (preg_match('/captcha|turnstile/i',(string)$k) && in_array($v,[true,1,'1','yes','on','enabled'],true)) return true;
        return false;
    }
}
final class Verify {
    public const FIELD='_swufp_token';
    public static function action(string $scope): string { return 'swufp_'.substr(hash('sha256',$scope),0,24); }
    public static function token(): string { $v=$_POST[self::FIELD]??''; return is_string($v) ? wp_unslash($v) : ''; }
    public static function check(string $scope, ?string $token=null, bool $availability=false): \WP_Error|true {
        $token ??= self::token();
        if ($token==='' || strlen($token)>2048 || preg_match('/[\x00-\x20\x7f]/',$token)) return self::error('missing_or_invalid');
        if (!Settings::key('secret_key') || !Settings::hostname()) return self::error('not_configured');
        $response=wp_remote_post('https://challenges.cloudflare.com/turnstile/v0/siteverify', [
            'timeout'=>5,'redirection'=>0,'sslverify'=>true,'limit_response_size'=>16384,
            'body'=>['secret'=>Settings::key('secret_key'),'response'=>$token],
        ]);
        if (is_wp_error($response)) return self::outage($availability);
        $status=wp_remote_retrieve_response_code($response);
        if ($status>=500 && $status<=599) return self::outage($availability);
        if ($status!==200) return self::error('provider_http');
        $body=json_decode(wp_remote_retrieve_body($response),true);
        if (!is_array($body)) return self::error('provider_response');
        if (($body['success']??false)!==true) {
            $codes=(array)($body['error-codes']??[]);
            if ($codes===['internal-error']) return self::outage($availability);
            return self::error('rejected');
        }
        if (!is_string($body['hostname']??null) || strtolower($body['hostname'])!==Settings::hostname() || ($body['action']??null)!==self::action($scope)) return self::error('context_mismatch');
        return true;
    }
    private static function outage(bool $availability): \WP_Error|true {
        if ($availability && Settings::get()['fail_open']) { self::diagnostic('outage_bypassed'); return true; }
        return self::error('provider_unavailable');
    }
    private static function error(string $code): \WP_Error { self::diagnostic($code); return new \WP_Error('swufp_'.$code, __('Security verification could not be completed. Please try again or reload the page.','siteworks-universal-form-protection')); }
    private static function diagnostic(string $code): void {
        // Throttle writes even during an attack. No submitted data or credentials.
        $old=get_option('swufp_health',[]);
        if (($old['code']??'')!==$code || (int)($old['time']??0)<time()-300) {
            // Bound writes across alternating errors as well.
            if ((int)($old['time']??0)>=time()-60) return;
            update_option('swufp_health',['code'=>$code,'time'=>time()],false);
        }
    }
}
final class Frontend {
    private static bool $loaded=false;
    public static function enqueue(): void {
        if (self::$loaded) return;
        self::$loaded=true;
        wp_enqueue_script('swufp-frontend',plugins_url('assets/frontend.js',SWUFP_FILE),[],SWUFP_VERSION,['in_footer'=>true,'strategy'=>'defer']);
        wp_enqueue_style('swufp-frontend',plugins_url('assets/frontend.css',SWUFP_FILE),[],SWUFP_VERSION);
        $data=['siteKey'=>Settings::key('site_key'),'appearance'=>Settings::get()['appearance'],'theme'=>Settings::get()['theme'],'custom'=>[],'discover'=>false];
        if (!is_admin()) {
            $data['endpoints']=['ajax'=>admin_url('admin-ajax.php'),'post'=>admin_url('admin-post.php')];
            $data['native']=Discovery::nativeForPage();
            foreach (CustomForms::rules() as $r) $data['custom'][]=['selector'=>$r['selector'],'action'=>Verify::action(CustomForms::scope($r['kind'],$r['action'])),'kind'=>$r['kind'],'handler'=>$r['action'],'preview'=>!empty($r['preview'])];
        }
        if (!is_admin() && current_user_can('manage_options')) { $data['discover']=true; $data['endpoint']=admin_url('admin-ajax.php'); $data['nonce']=wp_create_nonce('swufp_inventory'); $data['previewNonce']=wp_create_nonce('swufp_preview_test'); }
        wp_add_inline_script('swufp-frontend','window.SWUFP_CONFIG = '.wp_json_encode($data,JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT).';','before');
    }
    public static function discovery(): void {
        if (current_user_can('manage_options') || (bool)CustomForms::rules()) self::enqueue();
    }
    public static function marker(string $scope): string {
        self::enqueue();
        return '<div class="swufp-challenge" data-swufp-action="'.esc_attr(Verify::action($scope)).'"><div class="swufp-widget"></div><input type="hidden" name="'.Verify::FIELD.'" value=""><p class="swufp-status" role="status" aria-live="polite"></p><a href="#" role="button" class="swufp-retry">'.esc_html__('Refresh security verification','siteworks-universal-form-protection').'</a><noscript>'.esc_html__('JavaScript is required for security verification.','siteworks-universal-form-protection').'</noscript></div>';
    }
}

/** Best-effort local page-cache invalidation after deliberate protection changes. */
final class PageCache {
    private static bool $done=false;
    public static function purge(): void {
        if (self::$done) return;
        self::$done=true;
        foreach (['rocket_clean_domain','wp_cache_clear_cache'] as $callback) {
            if (function_exists($callback)) { try { $callback(); } catch (\Throwable $e) { /* Admin still receives manual cache guidance. */ } }
        }
        if (function_exists('do_action')) {
            try { do_action('litespeed_purge_all'); } catch (\Throwable $e) {}
            try { do_action('swufp_protection_cache_changed'); } catch (\Throwable $e) {}
        }
    }
}
