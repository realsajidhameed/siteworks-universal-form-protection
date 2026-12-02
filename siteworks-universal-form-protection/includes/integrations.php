<?php
namespace SiteWorks\FormProtection;
defined('ABSPATH') || exit;
final class Integrations {
    public static function adapters(): array { return ['elementor'=>'Elementor Pro','cf7'=>'Contact Form 7','wpforms'=>'WPForms','login'=>'WordPress core login','register'=>'WordPress core registration','lostpassword'=>'WordPress core password request','comments'=>'WordPress comments','custom'=>'Configured custom handlers']; }
    public function register(): void {
        if (!Settings::active()) return;
        if (Settings::enabled('elementor') && defined('ELEMENTOR_PRO_VERSION')) {
            add_filter('elementor/widget/render_content',[$this,'elementorRender'],20,2);
            add_action('elementor_pro/forms/validation',[$this,'elementorValidate'],10,2);
        }
        if (Settings::enabled('cf7') && defined('WPCF7_VERSION')) {
            add_filter('wpcf7_form_elements',[$this,'cf7Render'],20);
            add_filter('wpcf7_spam',[$this,'cf7Validate'],20,2);
        }
        if (Settings::enabled('wpforms') && defined('WPFORMS_VERSION')) {
            add_action('wpforms_display_submit_before',[$this,'wpformsRender'],10,1);
            add_action('wpforms_process',[$this,'wpformsValidate'],5,3);
        }
        if (Settings::enabled('login')) {
            add_action('login_form',static function(){ echo Frontend::marker('core:login'); });
            add_filter('authenticate',[$this,'loginValidate'],99,3);
        }
        if (Settings::enabled('register') && !is_multisite()) {
            add_action('register_form',static function(){ echo Frontend::marker('core:register'); });
            add_filter('registration_errors',[$this,'registerValidate'],10,1);
        }
        if (Settings::enabled('lostpassword')) {
            add_action('lostpassword_form',static function(){ echo Frontend::marker('core:lostpassword'); });
            add_action('lostpassword_post',[$this,'lostValidate'],10,1);
        }
        if (Settings::enabled('comments')) {
            foreach (['comment_form_after_fields','comment_form_logged_in_after'] as $hook) add_action($hook,static function(){ echo Frontend::marker('core:comments'); });
            add_filter('preprocess_comment',[$this,'commentValidate'],1);
        }
        if (Settings::enabled('custom')) foreach (Settings::get()['custom'] as $r) {
            $hooks=$r['kind']==='ajax'?['wp_ajax_','wp_ajax_nopriv_']:['admin_post_','admin_post_nopriv_'];
            foreach ($hooks as $prefix) add_action($prefix.$r['action'],static function() use ($r){
                if (($_SERVER['REQUEST_METHOD']??'')!=='POST') { wp_die('POST required.','',['response'=>405]); }
                $result=Verify::check('custom:'.$r['kind'].':'.$r['action']);
                if (is_wp_error($result)) {
                    if ($r['kind']==='ajax') wp_send_json_error(['message'=>$result->get_error_message()],403);
                    wp_die(esc_html($result->get_error_message()),'',['response'=>403,'back_link'=>true]);
                }
            },PHP_INT_MIN);
        }
    }
    private static function coreLogin(string $action): bool {
        if (($_SERVER['REQUEST_METHOD']??'')!=='POST') return false;
        // Use core's resolved action, not attacker-controlled query parameters.
        return did_action('login_form_'.$action)>0 || ($action==='lostpassword' && did_action('login_form_retrievepassword')>0);
    }
    public function loginValidate($user,$username,$password) {
        if (!self::coreLogin('login') || is_wp_error($user) || !($user instanceof \WP_User)) return $user;
        $result=Verify::check('core:login'); return is_wp_error($result)?$result:$user;
    }
    public function registerValidate($errors) {
        if (self::coreLogin('register') && !$errors->has_errors()) { $r=Verify::check('core:register'); if (is_wp_error($r)) $errors->add($r->get_error_code(),$r->get_error_message()); }
        return $errors;
    }
    public function lostValidate($errors): void {
        if (self::coreLogin('lostpassword') && !$errors->has_errors()) { $r=Verify::check('core:lostpassword'); if (is_wp_error($r)) $errors->add($r->get_error_code(),$r->get_error_message()); }
    }
    public function commentValidate($data) {
        if (($GLOBALS['pagenow']??'')!=='wp-comments-post.php' && basename((string)($_SERVER['SCRIPT_NAME']??''))!=='wp-comments-post.php') return $data;
        $r=Verify::check('core:comments'); if (is_wp_error($r)) wp_die(esc_html($r->get_error_message()),'',['response'=>403,'back_link'=>true]); return $data;
    }
    private static function cf7Existing($form): bool {
        foreach (['WPCF7_RECAPTCHA','WPCF7_Turnstile'] as $class) if (class_exists($class) && is_callable([$class,'get_instance'])) { $s=$class::get_instance(); if (is_object($s) && is_callable([$s,'is_active']) && $s->is_active()) return true; }
        return !$form || !is_callable([$form,'prop']) || (bool)preg_match('/\[(?:recaptcha|turnstile|hcaptcha|captcha)[\s\]]/i',(string)$form->prop('form'));
    }
    private static function cf7Scope($form): ?string {
        if (!$form || !is_callable([$form,'id']) || self::cf7Existing($form) || !Settings::enabled('cf7',(string)$form->id())) return null;
        return 'cf7:'.$form->id();
    }
    public function cf7Render($html) {
        $form=\WPCF7_ContactForm::get_current(); $scope=self::cf7Scope($form);
        return $scope ? $html.Frontend::marker($scope) : $html;
    }
    public function cf7Validate($spam,$submission) {
        if ($spam) return $spam;
        $form=is_object($submission)&&is_callable([$submission,'get_contact_form'])?$submission->get_contact_form():\WPCF7_ContactForm::get_current();
        $scope=self::cf7Scope($form); if (!$scope) return $spam;
        $r=Verify::check($scope,null,true);
        if (is_wp_error($r) && is_callable([$submission,'add_spam_log'])) $submission->add_spam_log(['agent'=>'siteworks-ufp','reason'=>'Security verification failed.']);
        return is_wp_error($r);
    }
    private static function wpformsScope($data): ?string {
        if (!is_array($data)||empty($data['id'])||!Settings::enabled('wpforms',(string)$data['id'])||Settings::existing((array)($data['fields']??[]),(array)($data['settings']??[]))) return null;
        // Do not auto-enable on payment forms.
        foreach ((array)($data['fields']??[]) as $field) if (preg_match('/payment|stripe|paypal|square|credit.card/i',(string)($field['type']??''))) return null;
        return 'wpforms:'.$data['id'];
    }
    public function wpformsRender($data): void { if ($scope=self::wpformsScope($data)) echo Frontend::marker($scope); }
    public function wpformsValidate($fields,$entry,$data): void {
        if (!($scope=self::wpformsScope($data))) return;
        $r=Verify::check($scope,null,true);
        if (is_wp_error($r)) wpforms()->obj('process')->errors[$data['id']]['header']=$r->get_error_message();
    }
    private static function elementorScope(array $fields): ?string {
        if (!$fields || Settings::existing($fields)) return null;
        // Server and rendering both use a deterministic field-schema fingerprint.
        $ids=[]; foreach ($fields as $f) { if (!is_array($f)) continue; $ids[]=(string)($f['custom_id']??'').':'.(string)($f['field_type']??''); }
        if (!$ids) return null;
        $id=substr(hash('sha256',implode('|',$ids)),0,24);
        return Settings::enabled('elementor',$id)?'elementor:'.$id:null;
    }
    public function elementorRender($html,$widget) {
        if ($widget->get_name()!=='form') return $html;
        $scope=self::elementorScope((array)$widget->get_settings_for_display('form_fields'));
        if (!$scope || !str_contains($html,'</form>')) return $html;
        return preg_replace_callback('~</form>~i',static fn($m)=>Frontend::marker($scope).$m[0],$html,1) ?? $html;
    }
    public function elementorValidate($record,$handler): void {
        $scope=self::elementorScope((array)$record->get_form_settings('form_fields')); if (!$scope) return;
        $r=Verify::check($scope,null,true);
        if (is_wp_error($r)) {
            $fields=(array)$record->get('fields'); $first=reset($fields);
            $handler->add_error(is_array($first)?(string)($first['id']??key($fields)??'swufp'):'swufp',$r->get_error_message());
            if (is_callable([$handler,'add_error_message'])) $handler->add_error_message($r->get_error_message());
        }
    }
}
