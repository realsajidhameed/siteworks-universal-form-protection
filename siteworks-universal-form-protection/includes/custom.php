<?php
namespace SiteWorks\FormProtection;
defined('ABSPATH') || exit;
/** Dedicated public form handlers only. Discovery is never authorization. */
final class CustomForms {
    private static ?array $resolved=null;
    public static function safeAction(string $kind,string $action): bool {
        if (!in_array($kind,['ajax','post'],true) || !preg_match('/^[a-zA-Z0-9_-]{1,80}$/D',$action)) return false;
        // Conservative candidate filter, not a proof that a handler is safe.
        if (preg_match('/^(?:wp_|woocommerce|wc_|heartbeat|rest_|elementor|wpforms|wpcf7|jet_|fluentform|swufp)/i',$action)) return false;
        if (preg_match('/payment|checkout|donat|webhook|callback|renew|subscription|cart|order|login|register|password|auth|token|booking|reserv|delete|upload|import|export|sync|cron|api|admin|update|save|refund|stripe|paypal/i',$action)) return false;
        return (bool)preg_match('/contact|inquir|enquir|quote|lead|message|feedback|newsletter|assistance|application|request|(?:^|[_-])get[_-]?info(?:$|[_-])/i',$action);
    }
    public static function key(string $kind,string $action): string { return $kind.':'.$action; }
    public static function scope(string $kind,string $action): string { return 'custom:'.$kind.':'.$action; }
    public static function rules(): array {
        if (self::$resolved!==null) return self::$resolved;
        $s=Settings::get(); $rules=[]; $holds=(array)get_option('swufp_custom_holds',[]);
        if (!Settings::enabled('custom')) return [];
        // Explicit legacy mappings remain authoritative; do not silently change existing policies.
        foreach ((array)$s['custom'] as $r) if (is_array($r) && isset($r['kind'],$r['action'],$r['selector'])) $rules[self::key($r['kind'],$r['action'])]=$r;
        // Trusted PHP integrations may explicitly declare dedicated form handlers.
        // The declaration is server-owned, never read from a public request.
        $declared=apply_filters('swufp_dedicated_form_handlers',[]);
        // Trusted declarations and legacy mappings remain enforcing. Only administrator-approved rules can be preview-only.
        foreach (array_merge(is_array($declared)?array_map(static function($r){ if (is_array($r)) unset($r['preview']); return $r; },$declared):[],(array)$s['auto_custom']) as $r) {
            if (!is_array($r)||!is_string($r['kind']??null)||!is_string($r['action']??null)||!self::safeAction($r['kind'],$r['action'])) continue;
            $key=self::key($r['kind'],$r['action']);
            if (!isset($rules[$key]) && !isset($holds[$key])) $rules[$key]=['kind'=>$r['kind'],'action'=>$r['action'],'selector'=>'','preview'=>!empty($r['preview'])];
        }
        foreach ($holds as $key=>$hold) unset($rules[$key]);
        return self::$resolved=array_values($rules);
    }
    public static function previewFingerprint(string $kind,string $action): string {
        return hash_hmac('sha256',self::scope($kind,$action).'|'.Settings::fingerprint(Settings::key('site_key'),Settings::key('secret_key'),Settings::hostname()),wp_salt('auth'));
    }
    public static function previewVerified(array $r): bool {
        return !empty($r['preview']) && is_string($r['preview_proof']??null) && hash_equals(self::previewFingerprint($r['kind'],$r['action']),$r['preview_proof']) && (int)($r['preview_time']??0)>=time()-3600 && (int)($r['preview_time']??0)<=time();
    }
    public static function register(): void {
        foreach (self::rules() as $r) {
            if (!empty($r['preview'])) continue; // No submission enforcement until explicitly activated.
            $hooks=$r['kind']==='ajax'?['wp_ajax_','wp_ajax_nopriv_']:['admin_post_','admin_post_nopriv_'];
            foreach ($hooks as $prefix) add_action($prefix.$r['action'],static function() use ($r){
                if (($_SERVER['REQUEST_METHOD']??'')!=='POST') wp_die('POST required.','',['response'=>405]);
                $result=Verify::check(self::scope($r['kind'],$r['action']));
                if (is_wp_error($result)) {
                    if ($r['kind']==='ajax') wp_send_json_error(['message'=>$result->get_error_message()],403);
                    wp_die(esc_html($result->get_error_message()),'',['response'=>403,'back_link'=>true]);
                }
            },PHP_INT_MIN);
        }
    }
}
