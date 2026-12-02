<?php
namespace SiteWorks\FormProtection;
defined('ABSPATH') || exit;

/** Read-only classification. Browser observations never authorize enforcement. */
final class Discovery {
    public const TYPES=['Elementor','Contact Form 7','WPForms','Gravity Forms','Fluent Forms','Forminator','Ninja Forms','JetFormBuilder','JetEngine','WooCommerce','WordPress','Formidable Forms','Divi','Bricks','MailPoet','Mailchimp','WS Form','HappyForms','Custom','Iframe'];
    public const STATUSES=['SiteWorks marker','Existing CAPTCHA indicator','Unclassified','Excluded','External frame','Possible conflict','Custom handler candidate','Native CAPTCHA available','Native CAPTCHA configured','Widget loading','Widget ready','Widget failed','Widget not inserted'];
    public const METHODS=['POST','GET','OTHER','UNKNOWN'];
    public const TRANSPORTS=['admin-post','admin-ajax','same-page','same-site','rest','external','javascript','frame','unknown'];
    public const CAPTCHA=['Turnstile','reCAPTCHA','hCaptcha','Other CAPTCHA','Multiple','None','Unknown'];
    public const REASONS=[
        'approved'=>'A SiteWorks widget marker is present. Test a real submission to confirm enforcement.',
        'widget_loading'=>'Widget inserted; waiting for Cloudflare. This is not proof of enforcement.',
        'widget_ready'=>'Cloudflare returned a browser token. Test the original form to confirm server-side enforcement.',
        'widget_failed'=>'Widget could not generate a token. Check browser blockers, CSP, hostname, credentials and page cache. Pause enforcement if submissions are affected.',
        'widget_missing'=>'The approved form matches the handler but the widget was not inserted. Check cache and browser console; pause enforcement while testing.',
        'preview_ready'=>'Preview widget returned a token. Use its Verify widget button while signed in; enforcement is still off.',
        'preview_loading'=>'Preview widget inserted; enforcement is off.',
        'preview_failed'=>'Preview widget failed; original submissions remain unchanged.',
        'existing'=>'Existing CAPTCHA indicator. Leave the original integration unchanged; server enforcement is not proven by markup.',
        'conflict'=>'Possible overlap or missing widget on an approved handler. Review all callers before re-enabling.',
        'candidate'=>'Dedicated WordPress endpoint detected. Review and test every caller before approving.',
        'native_available'=>'The theme includes its own Turnstile integration, but it is not active. Configure native protection rather than adding a second widget.',
        'native_configured'=>'The theme reports native Turnstile enabled. No widget was observed in this scan; verify rendering and native server validation.',
        'same_page'=>'Same-page POST. The theme may process it via template_redirect or another PHP hook. Requires a handler-specific integration.',
        'same_site'=>'Custom same-site destination. Requires an integration with the actual server handler.',
        'rest'=>'REST API destination. Requires a route-specific integration; no blanket REST interception.',
        'javascript'=>'No explicit POST destination or action. Inspect the JavaScript submission handler; no request interception.',
        'missing_action'=>'WordPress endpoint found, but no unique explicit hidden action was detected. Review the submission code.',
        'unsafe_action'=>'The action is not eligible for automatic approval (unknown or sensitive workflow).',
        'nonstandard'=>'Nonstandard action URL, submit override or target. Review the actual submission behavior.',
        'sensitive'=>'Potential payment, account, booking or upload workflow. Leave unchanged until dedicated compatibility testing.',
        'builder'=>'Form builder identified. Enable a supported integration if available, otherwise use native CAPTCHA or a dedicated adapter.',
        'get'=>'GET/search/filter form. No protection added.',
        'external'=>'External destination. SiteWorks cannot enforce validation on another service.',
        'frame'=>'Embedded external form. Configure protection with its provider.',
        'unknown'=>'Insufficient submission information. No protection added.',
    ];
    /** Only the known DDSi implementation, not any theme with similarly named markup. */
    public static function ddsi(): ?array {
        if (!function_exists('get_template') || get_template()!=='ddsi-custom' || !function_exists('ddsi_turnstile_active') || !function_exists('ddsi_turnstile_widget') || !function_exists('ddsi_turnstile_verify') || !function_exists('ddsi_form_security_errors')) return null;
        try { return ['name'=>'DDSi theme','active'=>(bool)\ddsi_turnstile_active()]; } catch (\Throwable $e) { return null; }
    }
    public static function nativeForPage(): array {
        $native=self::ddsi();
        if (!$native || !function_exists('is_page') || !is_page(['contact','careers'])) return [];
        return [['provider'=>'DDSi theme','selector'=>'form.intake-form__form','active'=>$native['active']]];
    }
    public static function noise(string $path,string $id): bool {
        return in_array(strtolower($id),['adminbarsearch','adminbar-search','wp-admin-bar-search'],true)||preg_match('~/(?:adminbarsearch|adminbar-search|wp-admin-bar-search)/?$~i',$path)===1;
    }
    public static function metadata(array $item): array {
        $method=$item['method']??'';$transport=$item['transport']??'';$captcha=$item['captcha']??'';$reason=$item['reason']??'';
        return [
            'method'=>is_string($method)&&in_array($method,self::METHODS,true)?$method:'UNKNOWN',
            'transport'=>is_string($transport)&&in_array($transport,self::TRANSPORTS,true)?$transport:'unknown',
            'captcha'=>is_string($captcha)&&in_array($captcha,self::CAPTCHA,true)?$captcha:'Unknown',
            'reason'=>is_string($reason)&&isset(self::REASONS[$reason])?$reason:'unknown',
            'files'=>($item['files']??false)===true,
        ];
    }
    public static function visible(array $inventory): array {
        return array_filter($inventory,static fn($r)=>is_array($r)&&isset($r['path'],$r['id'],$r['type'],$r['status'],$r['seen'])&&!self::noise((string)$r['path'],(string)$r['id']));
    }
    public static function explanation(array $record): string {
        $meta=self::metadata($record);
        // Older observations predate reason codes. Never claim they are reclassified.
        if (!isset($record['reason'])) return 'Previous observation. Revisit the page to collect detailed diagnostics.';
        return self::REASONS[$meta['reason']];
    }
}

/** Explicit handler-side integration for theme/plugin authors. No global POST/REST interception. */
final class DeveloperForm {
    private static function valid(string $id): bool { return preg_match('/^[a-zA-Z0-9_-]{1,64}$/D',$id)===1; }
    public static function enabled(string $id): bool { return self::valid($id)&&Settings::enabled('developer',$id); }
    /** Call within the HTML form, only when the native CAPTCHA is not already active. */
    public static function render(string $id,bool $nativeCaptchaActive=false): string {
        return !$nativeCaptchaActive&&self::enabled($id)?Frontend::marker('developer:'.$id):'';
    }
    /** Call in the exact submission handler before side effects. Return the error via the original form flow. */
    public static function validate(string $id,bool $nativeCaptchaActive=false,?string $token=null): \WP_Error|true {
        if (!self::valid($id)) return new \WP_Error('swufp_invalid_form_id','Invalid SiteWorks form integration identifier.');
        return !$nativeCaptchaActive&&self::enabled($id)?Verify::check('developer:'.$id,$token):true;
    }
}
