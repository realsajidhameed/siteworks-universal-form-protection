<?php
namespace SiteWorks\FormProtection;
defined('ABSPATH') || exit;
final class Admin {
    public function register(): void {
        add_action('admin_menu',function(){ add_options_page('SiteWorks Form Protection','Form Protection','manage_options','swufp',[$this,'page']); });
        add_action('admin_post_swufp_save',[$this,'save']);
        add_action('admin_post_swufp_test',[$this,'test']);
        add_action('admin_post_swufp_pause',[$this,'pause']);
        add_action('wp_ajax_swufp_inventory',[$this,'inventory']);
        add_action('admin_post_swufp_clear_inventory',[$this,'clear']);
        add_action('admin_post_swufp_export',[$this,'export']);
        add_action('admin_post_swufp_approve_custom',[$this,'approveCustom']);
        add_action('admin_post_swufp_remove_custom',[$this,'removeCustom']);
        add_action('admin_enqueue_scripts',function($hook){ if ($hook==='settings_page_swufp') { wp_enqueue_style('swufp-admin',plugins_url('assets/admin.css',SWUFP_FILE),[],SWUFP_VERSION); if (self::text($_GET['tab']??'')==='setup' && Settings::key('site_key') && Settings::key('secret_key')) Frontend::enqueue(); } });
    }
    private function guard(string $action): void { if (!current_user_can('manage_options')) wp_die('Forbidden.','',['response'=>403]); check_admin_referer($action); }
    private function redirect(string $message): void { wp_safe_redirect(add_query_arg(['page'=>'swufp','tab'=>match($message){'cleared','custom_approved','custom_removed','custom_invalid'=>'forms','paused'=>'overview',default=>'setup'},'swufp_notice'=>$message],admin_url('options-general.php'))); exit; }
    private static function text($v): string { return is_string($v)?sanitize_text_field(wp_unslash($v)):''; }
    private static function lines($v): array { return is_string($v)?array_filter(array_map('trim',preg_split('/\R/',wp_unslash($v))?:[])):[]; }
    public function save(): void {
        $this->guard('swufp_save'); $s=Settings::get();
        $s['site_key']=self::text($_POST['site_key']??'');
        $secret=self::text($_POST['secret_key']??''); if ($secret!=='') $s['secret_key']=$secret;
        if (!empty($_POST['clear_secret'])) $s['secret_key']='';
        $host=strtolower(self::text($_POST['hostname']??''));
        if ($host!=='' && !preg_match('/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/D',$host)) $this->redirect('invalid');
        $s['hostname']=$host;
        $s['mode']=($_POST['mode']??'')==='smart'?'smart':'discovery';
        $s['theme']=in_array($_POST['theme']??'',['auto','light','dark'],true)?$_POST['theme']:'auto';
        $s['appearance']=in_array($_POST['appearance']??'',['interaction-only','always'],true)?$_POST['appearance']:'interaction-only';
        $s['adapters']=array_values(array_intersect(array_keys(Integrations::adapters()),array_filter((array)($_POST['adapters']??[]),'is_string')));
        foreach (['conflict_ack','fail_open','delete_data'] as $k) $s[$k]=!empty($_POST[$k]);
        $s['exclusions']=[]; foreach (array_slice(self::lines($_POST['exclusions']??''),0,200) as $line) if (preg_match('/^(cf7|wpforms|elementor):[a-zA-Z0-9_-]{1,64}$/D',$line)) $s['exclusions'][]=$line;
        $s['custom']=[]; $seen=[];
        foreach (array_slice(self::lines($_POST['custom']??''),0,30) as $line) {
            $parts=array_map('trim',explode('|',$line,3));
            if (count($parts)!==3 || !in_array($parts[0],['ajax','post'],true) || !preg_match('/^[a-zA-Z0-9_-]{1,80}$/D',$parts[1]) || !preg_match('/^(?:form)?[.#][a-zA-Z_][a-zA-Z0-9_-]{0,79}$/D',$parts[2]) || isset($seen[$parts[0].':'.$parts[1]])) $this->redirect('invalid');
            // Never configure known internal endpoints through this interface.
            if (preg_match('/^(?:wp_|woocommerce|wc_|heartbeat|rest_|elementor|wpforms|wpcf7|jet_|fluentform|swufp)/i',$parts[1])) $this->redirect('invalid');
            $seen[$parts[0].':'.$parts[1]]=true; $s['custom'][]=['kind'=>$parts[0],'action'=>$parts[1],'selector'=>$parts[2]];
        }
        $site=defined('SITEWORKS_UFP_SITE_KEY')?SITEWORKS_UFP_SITE_KEY:$s['site_key'];
        $sec=defined('SITEWORKS_UFP_SECRET_KEY')?SITEWORKS_UFP_SECRET_KEY:$s['secret_key'];
        if ($s['mode']==='smart' && (!$site || !$sec || empty($_POST['tested_ack']) || !hash_equals((string)get_option('swufp_tested',''),Settings::fingerprint(trim((string)$site),trim((string)$sec),strtolower((string)($s['hostname'] ?: wp_parse_url(home_url('/'),PHP_URL_HOST))))))) $this->redirect('needs_test');
        update_option('swufp_settings',$s,false); $this->redirect('saved');
    }
    public function test(): void {
        $this->guard('swufp_test');
        $r=Verify::check('setup:test');
        if (is_wp_error($r)) $this->redirect('test_failed');
        update_option('swufp_tested',Settings::fingerprint(Settings::key('site_key'),Settings::key('secret_key'),Settings::hostname()),false);
        $this->redirect('test_passed');
    }
    public function pause(): void { $this->guard('swufp_pause'); $s=Settings::get(); $s['mode']='discovery'; update_option('swufp_settings',$s,false); $this->redirect('paused'); }
    public function clear(): void { $this->guard('swufp_clear_inventory'); delete_option('swufp_inventory'); $this->redirect('cleared'); }
    public function inventory(): void {
        if (!current_user_can('manage_options')) wp_send_json_error(null,403);
        check_ajax_referer('swufp_inventory','nonce');
        $raw=$_POST['items']??''; if (!is_string($raw)||strlen($raw)>16000) wp_send_json_error(null,400);
        $items=json_decode(wp_unslash($raw),true); if (!is_array($items)) wp_send_json_error(null,400);
        $inventory=(array)get_option('swufp_inventory',[]); $changed=false;
        foreach (array_slice($items,0,40) as $item) {
            if (!is_array($item)) continue;
            $path=substr(self::text($item['path']??''),0,200); $path=explode('?',explode('#',$path)[0])[0];
            // Do not retain high-entropy URL segments or emails.
            if (!str_starts_with($path,'/')||str_contains($path,'@')||preg_match('~[a-zA-Z0-9_-]{40,}~',$path)) continue;
            $type=self::text($item['type']??''); $status=self::text($item['status']??'');
            if (!in_array($type,['Elementor','Contact Form 7','WPForms','Gravity Forms','Fluent Forms','Forminator','Ninja Forms','JetFormBuilder','WooCommerce','WordPress','Custom','Iframe'],true)||!in_array($status,['SiteWorks marker','Existing CAPTCHA indicator','Unclassified','Excluded','External frame','Possible conflict','Custom handler candidate'],true)) continue;
            $id=substr(self::text($item['id']??''),0,80); if (!preg_match('/^[a-zA-Z0-9_:#.-]{1,80}$/D',$id)) $id='unknown';
            $kind=self::text($item['kind']??''); $handler=self::text($item['handler']??'');
            if ($type!=='Custom'||!CustomForms::safeAction($kind,$handler)) { $kind=''; $handler=''; }
            if ($status==='Custom handler candidate' && !$handler) $status='Unclassified';
            $key=hash('sha256',$path.'|'.$type.'|'.$id); $record=['path'=>$path,'type'=>$type,'id'=>$id,'status'=>$status,'seen'=>time(),'kind'=>$kind,'handler'=>$handler];
            if (isset($inventory[$key])&&$inventory[$key]['status']===$status&&($inventory[$key]['handler']??'')===$handler&&$inventory[$key]['seen']>time()-86400) continue;
            $inventory[$key]=$record; $changed=true;
        }
        if ($changed) { uasort($inventory,static fn($a,$b)=>$b['seen']<=>$a['seen']); update_option('swufp_inventory',array_slice($inventory,0,500,true),false); }
        wp_send_json_success();
    }
    public function approveCustom(): void {
        $this->guard('swufp_approve_custom');
        if (!Settings::active() || (Settings::conflict()&&!Settings::get()['conflict_ack']) || empty($_POST['reviewed'])) $this->redirect('custom_invalid');
        $inventory=(array)get_option('swufp_inventory',[]); $record=$inventory[self::text($_POST['record']??'')]??null;
        if (!is_array($record)||$record['status']!=='Custom handler candidate'||!CustomForms::safeAction($record['kind']??'',$record['handler']??'')) $this->redirect('custom_invalid');
        if (($record['seen']??0)<time()-86400*7) $this->redirect('custom_invalid');
        foreach ($inventory as $r) if (($r['kind']??'')===$record['kind']&&($r['handler']??'')===$record['handler']&&in_array($r['status'],['Existing CAPTCHA indicator','Possible conflict','Excluded','Unclassified'],true)) $this->redirect('custom_invalid');
        $s=Settings::get(); $key=CustomForms::key($record['kind'],$record['handler']);
        foreach ((array)$s['custom'] as $r) if (CustomForms::key($r['kind'],$r['action'])===$key) $this->redirect('custom_invalid');
        if (!isset($s['auto_custom'][$key])&&count($s['auto_custom'])>=30) $this->redirect('custom_invalid');
        $s['auto_custom'][$key]=['kind'=>$record['kind'],'action'=>$record['handler']];
        if (!in_array('custom',$s['adapters'],true)) $s['adapters'][]='custom';
        update_option('swufp_settings',$s,false); $this->redirect('custom_approved');
    }
    public function removeCustom(): void {
        $this->guard('swufp_remove_custom'); $s=Settings::get();
        unset($s['auto_custom'][self::text($_POST['handler']??'')]);
        update_option('swufp_settings',$s,false); $this->redirect('custom_removed');
    }
    private static function customPanel(array $s,array $inv): void { ?>
        <section class="swufp-card"><h3>Custom forms — automatic discovery</h3><p>SiteWorks identifies dedicated WordPress POST handlers on pages you visit while signed in. No CSS selector or action name entry is required. Approve only after confirming the handler is dedicated to unprotected human-facing forms and all callers serialize the Turnstile token. Approval protects the entire handler, not just this page. Test on staging first.</p>
        <?php if ($s['auto_custom']) { ?><h4>Approved handlers</h4><?php foreach ($s['auto_custom'] as $key=>$rule) { ?><form class="swufp-inline" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="swufp_remove_custom"><input type="hidden" name="handler" value="<?php echo esc_attr($key); ?>"><?php wp_nonce_field('swufp_remove_custom'); ?><code><?php echo esc_html($key); ?></code> <button class="swufp-btn swufp-btn-secondary" type="submit">Remove protection</button></form><?php } } ?>
        <h4>Detected candidates</h4><?php $shown=[]; foreach ($inv as $id=>$r) { if ($r['status']!=='Custom handler candidate'||!CustomForms::safeAction($r['kind']??'',$r['handler']??'')) continue; $key=CustomForms::key($r['kind'],$r['handler']); if (isset($shown[$key])||isset($s['auto_custom'][$key])) continue; $shown[$key]=true; ?>
        <div class="swufp-diagnostic"><strong><?php echo esc_html($r['path']); ?></strong><p><code><?php echo esc_html($key); ?></code></p><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="swufp_approve_custom"><input type="hidden" name="record" value="<?php echo esc_attr($id); ?>"><?php wp_nonce_field('swufp_approve_custom'); ?><label class="swufp-check"><input type="checkbox" name="reviewed" value="1" required><span>I reviewed this dedicated handler and tested its callers on staging; no existing CAPTCHA, payments or automated clients use it.</span></label><button class="swufp-btn swufp-btn-primary" type="submit" <?php disabled(!Settings::active()); ?>>Enable this handler</button></form></div>
        <?php } if (!$shown) { ?><p class="swufp-muted">No new eligible candidates. Visit the page while signed in. Forms using unknown endpoints, external services or nonstandard JavaScript remain unclassified.</p><?php } ?></section><?php
    }
    public function export(): void {
        $this->guard('swufp_export'); nocache_headers(); header('Content-Type: text/csv; charset=utf-8'); header('Content-Disposition: attachment; filename="siteworks-form-inventory.csv"');
        $out=fopen('php://output','w'); fputcsv($out,['Path','Type','Identifier','Observation','Last seen'],',','"','');
        foreach ((array)get_option('swufp_inventory',[]) as $r) { $row=[$r['path'],$r['type'],$r['id'],$r['status'],wp_date('c',$r['seen'])]; $row=array_map(static fn($v)=>preg_match('/^[=+@\-\t\r]/',(string)$v)?"'".$v:$v,$row); fputcsv($out,$row,',','"',''); }
        fclose($out); exit;
    }
    private static function url(string $tab): string {
        return add_query_arg(['page'=>'swufp','tab'=>$tab],admin_url('options-general.php'));
    }
    private static function button(string $action,string $label,string $style='secondary'): void { ?>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="swufp-inline"><input type="hidden" name="action" value="<?php echo esc_attr($action); ?>"><?php wp_nonce_field($action); ?><button class="swufp-btn swufp-btn-<?php echo esc_attr($style); ?>" type="submit"><?php echo esc_html($label); ?></button></form>
    <?php }
    public function page(): void {
        if (!current_user_can('manage_options')) return;
        $s=Settings::get(); $inv=(array)get_option('swufp_inventory',[]); $health=(array)get_option('swufp_health',[]);
        $tabs=['overview'=>'Overview','setup'=>'Protection settings','forms'=>'Form inventory','updates'=>'Updates'];
        $tab=self::text($_GET['tab']??'overview'); if (!isset($tabs[$tab])) $tab='overview';
        $notice=self::text($_GET['swufp_notice']??'');
        $notices=['saved'=>'Settings saved. Clear page caches before testing.','paused'=>'SiteWorks protection is paused. Clear page caches.','invalid'=>'Invalid hostname or custom mapping. No changes were saved.','needs_test'=>'Save credentials in Discovery mode, complete the connection test, then confirm staging testing before enabling protection.','test_passed'=>'Cloudflare verified the challenge, hostname and action. You can now enable selected integrations.','test_failed'=>'Connection test failed. Check your keys, expected hostname and Cloudflare widget settings.','cleared'=>'Form inventory cleared.','checked'=>'Update check completed.','custom_approved'=>'Handler approved. Clear caches and test both valid and missing-token submissions.','custom_removed'=>'Handler protection removed. Clear page caches.','custom_invalid'=>'Could not approve this handler. Check Smart mode, compatibility, recent discovery and staging review. Existing CAPTCHA or other conflicting observations prevent approval.'];
        $hasKeys=Settings::key('site_key')!==''&&Settings::key('secret_key')!=='';
        $tested=$hasKeys&&hash_equals((string)get_option('swufp_tested',''),Settings::fingerprint(Settings::key('site_key'),Settings::key('secret_key'),Settings::hostname()));
        $conflict=Settings::conflict()&&!$s['conflict_ack'];
        $active=Settings::active()&&!$conflict&&!empty($s['adapters']);
        $emergency=defined('SITEWORKS_UFP_DISABLE_PROTECTION')&&SITEWORKS_UFP_DISABLE_PROTECTION;
        $state=$emergency?'Emergency pause':($s['mode']==='discovery'?'Discovery mode':($active?'Smart mode enabled':'Protection not active'));
        $counts=array_count_values(array_column($inv,'status'));
        ?><div class="wrap swufp-admin">
        <header class="swufp-header"><div class="swufp-brand"><span class="swufp-brand-icon" aria-hidden="true"><svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4.5 6v5.5c0 4.2 2.9 7.6 7.5 9.5 4.6-1.9 7.5-5.3 7.5-9.5V6L12 3Z"/><path d="m8.5 12 2.3 2.3 4.7-4.7"/></svg></span><div><span class="swufp-eyebrow">SITEWORKS / SECURITY</span><h1>Form Protection</h1><p>Cloudflare Turnstile for WordPress</p></div></div><div class="swufp-header-meta"><span class="swufp-pill <?php echo $active?'is-good':'is-neutral'; ?>"><?php echo esc_html($state); ?></span><span class="swufp-version">v<?php echo esc_html(SWUFP_VERSION); ?></span></div></header>
        <nav class="swufp-tabs" aria-label="Form Protection sections"><?php foreach ($tabs as $key=>$label) { ?><a href="<?php echo esc_url(self::url($key)); ?>" <?php if ($key===$tab) echo 'aria-current="page" class="is-current"'; ?>><?php echo esc_html($label); ?></a><?php } ?></nav>
        <?php if (isset($notices[$notice])) { $bad=in_array($notice,['invalid','needs_test','test_failed','custom_invalid'],true); ?><div class="swufp-alert <?php echo $bad?'is-warning':'is-info'; ?>" role="status"><?php echo esc_html($notices[$notice]); ?></div><?php } ?>
        <?php if ($conflict) { ?><div class="swufp-alert is-warning"><strong>Potential CAPTCHA conflict.</strong> Another CAPTCHA or security plugin may be active. SiteWorks adapters remain disabled until you confirm compatibility in Protection settings.</div><?php } ?>
        <?php if ($emergency) { ?><div class="swufp-alert is-warning"><strong>Emergency override active.</strong> The SITEWORKS_UFP_DISABLE_PROTECTION constant is preventing enforcement.</div><?php } ?>
        <?php if ($tab==='overview') { ?>
        <div class="swufp-section-heading"><div><h2>Overview</h2><p>See your protection status and the next setup steps.</p></div><?php self::button('swufp_pause','Pause protection','danger'); ?></div>
        <div class="swufp-metrics"><article><span>Protection status</span><strong><?php echo esc_html($active?'Smart mode':'Not enforcing'); ?></strong><small><?php echo esc_html($state); ?></small></article><article><span>Cloudflare connection</span><strong><?php echo esc_html($tested?'Verified':($hasKeys?'Not tested':'Not configured')); ?></strong><small>Credential and hostname test</small></article><article><span>Observed forms</span><strong><?php echo count($inv); ?></strong><small>Administrator visits only</small></article><article><span>Selected integrations</span><strong><?php echo count($s['adapters']); ?></strong><small>Selection is not proof of enforcement</small></article></div>
        <div class="swufp-grid"><section class="swufp-card"><h3>Getting started</h3><p>Complete these steps before turning on spam protection.</p><ol class="swufp-steps"><li><div><strong>Save Turnstile credentials</strong><p>Enter the site key and secret key in Discovery mode.</p></div><span class="swufp-pill <?php echo $hasKeys?'is-good':'is-neutral'; ?>"><?php echo $hasKeys?'Configured':'Required'; ?></span></li><li><div><strong>Verify Cloudflare connection</strong><p>Run a real challenge for this hostname.</p></div><span class="swufp-pill <?php echo $tested?'is-good':'is-neutral'; ?>"><?php echo $tested?'Verified':'Required'; ?></span></li><li><div><strong>Test and enable integrations</strong><p>Test on staging, select supported adapters and enable Smart protection.</p></div><span class="swufp-pill <?php echo $active?'is-good':'is-neutral'; ?>"><?php echo $active?'Enabled':'Review'; ?></span></li></ol><a class="swufp-btn swufp-btn-primary" href="<?php echo esc_url(self::url('setup')); ?>">Open protection settings</a></section>
        <section class="swufp-card"><h3>Form coverage</h3><p>These are observations, not verified submission results.</p><dl class="swufp-facts"><div><dt>SiteWorks marker detected</dt><dd><?php echo (int)($counts['SiteWorks marker']??0); ?></dd></div><div><dt>Existing CAPTCHA indicator</dt><dd><?php echo (int)($counts['Existing CAPTCHA indicator']??0); ?></dd></div><div><dt>Unclassified forms</dt><dd><?php echo (int)($counts['Unclassified']??0); ?></dd></div><div><dt>Custom candidates</dt><dd><?php echo (int)($counts['Custom handler candidate']??0); ?></dd></div><div><dt>Possible conflicts</dt><dd><?php echo (int)($counts['Possible conflict']??0); ?></dd></div></dl><a class="swufp-btn swufp-btn-secondary" href="<?php echo esc_url(self::url('forms')); ?>">View form inventory</a></section>
        <section class="swufp-card"><h3>Diagnostics</h3><p>Latest recorded verification issue</p><div class="swufp-diagnostic"><strong><?php echo esc_html(str_replace('_',' ',(string)($health['code']??'None recorded'))); ?></strong><?php if (isset($health['time'])) { ?><small><?php echo esc_html(wp_date('Y-m-d H:i',$health['time'])); ?></small><?php } ?></div><p class="swufp-muted">No customer field values or CAPTCHA tokens are logged. A previous issue may not reflect the current connection.</p></section>
        <section class="swufp-card"><h3>Safe by design</h3><p>Discovery does not block submissions. Unknown forms, checkout and external frames are not automatically protected.</p><p class="swufp-muted">If a form stops working, pause protection and clear caches. If you cannot sign in, use the emergency override in wp-config.php.</p><code class="swufp-code">define('SITEWORKS_UFP_DISABLE_PROTECTION', true);</code></section></div>
        <?php } elseif ($tab==='setup') { ?>
        <div class="swufp-section-heading"><div><h2>Protection settings</h2><p>Configure Cloudflare, verify the connection and choose which forms to protect.</p></div><?php self::button('swufp_pause','Pause protection','danger'); ?></div>
        <div class="swufp-setup"><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="swufp-settings-form"><input type="hidden" name="action" value="swufp_save"><?php wp_nonce_field('swufp_save'); ?>
        <section class="swufp-card"><div class="swufp-card-title"><span class="swufp-step-number">1</span><div><h3>Cloudflare credentials</h3><p>Use a Turnstile widget configured for this website.</p></div></div>
        <div class="swufp-field"><label for="swufp-site">Site key</label><input id="swufp-site" name="site_key" value="<?php echo esc_attr($s['site_key']); ?>" autocomplete="off"><small><?php echo defined('SITEWORKS_UFP_SITE_KEY')?'A wp-config.php constant overrides this value.':'Public key from your Cloudflare Turnstile widget.'; ?></small></div>
        <div class="swufp-field"><label for="swufp-secret">Secret key</label><input type="password" id="swufp-secret" name="secret_key" value="" autocomplete="new-password" placeholder="<?php echo Settings::key('secret_key')?'Configured — leave blank to retain':'Enter secret key'; ?>"><small>Stored server-side. Database storage is not encrypted. SITEWORKS_UFP_SECRET_KEY in wp-config.php overrides this value.</small><label class="swufp-check"><input type="checkbox" name="clear_secret"> Clear stored secret</label></div>
        <div class="swufp-field"><label for="swufp-host">Expected hostname</label><input id="swufp-host" name="hostname" value="<?php echo esc_attr($s['hostname']); ?>" placeholder="<?php echo esc_attr(Settings::hostname()); ?>"><small>Exact host only, without https://. Leave blank to use the site hostname. Use canonical redirects if both www and non-www are accessible.</small></div>
        <div class="swufp-field-grid"><div class="swufp-field"><label for="swufp-theme">Widget theme</label><select id="swufp-theme" name="theme"><?php foreach (['auto'=>'Automatic','light'=>'Light','dark'=>'Dark'] as $v=>$label) echo '<option value="'.esc_attr($v).'" '.selected($s['theme'],$v,false).'>'.esc_html($label).'</option>'; ?></select></div><div class="swufp-field"><label for="swufp-appearance">Widget appearance</label><select id="swufp-appearance" name="appearance"><?php foreach (['interaction-only'=>'Only when needed','always'=>'Always visible'] as $v=>$label) echo '<option value="'.esc_attr($v).'" '.selected($s['appearance'],$v,false).'>'.esc_html($label).'</option>'; ?></select></div></div><div class="swufp-credential-actions"><p>First-time setup: leave Discovery mode selected and save before running the connection test.</p><button class="swufp-btn swufp-btn-secondary" type="submit">Save settings</button></div></section>
        <section class="swufp-card"><div class="swufp-card-title"><span class="swufp-step-number">3</span><div><h3>Protection mode</h3><p><a href="#swufp-connection-test">Verify the saved credentials first (step 2).</a></p></div></div><fieldset class="swufp-choice-group"><legend class="screen-reader-text">Protection mode</legend><label class="swufp-choice"><input type="radio" name="mode" value="discovery" <?php checked($s['mode'],'discovery'); ?>><span><strong>Discovery / paused</strong><small>Observe forms without blocking submissions. Recommended during setup.</small></span></label><label class="swufp-choice"><input type="radio" name="mode" value="smart" <?php checked($s['mode'],'smart'); ?>><span><strong>Smart protection</strong><small>Enforce Turnstile for selected, supported integrations after testing.</small></span></label></fieldset></section>
        <section class="swufp-card"><h3>Form integrations</h3><p>Select only the adapters that you have tested on staging. Unknown forms stay unchanged.</p><div class="swufp-adapters"><?php foreach (Integrations::adapters() as $k=>$v) { ?><label class="swufp-check swufp-adapter"><input type="checkbox" name="adapters[]" value="<?php echo esc_attr($k); ?>" <?php checked(in_array($k,$s['adapters'],true)); ?>><span><?php echo esc_html($v); ?></span></label><?php } ?></div><div class="swufp-alert is-warning">Login and account recovery protection can lock out users. Test those adapters before enabling them.</div></section>
        <section class="swufp-card"><h3>Safety preferences</h3><p>Keep these safeguards in mind before enabling enforcement.</p><div class="swufp-checklist"><label class="swufp-check"><input type="checkbox" name="tested_ack"><span><strong>Confirm staging tests</strong><small>I have tested these credentials and selected integrations on staging, and understand protection can reject submissions. Required when saving Smart mode.</small></span></label><label class="swufp-check"><input type="checkbox" name="conflict_ack" <?php checked($s['conflict_ack']); ?>><span><strong>Acknowledge CAPTCHA compatibility</strong><small>I have checked other CAPTCHA/security plugins and excluded conflicts.</small></span></label><label class="swufp-check"><input type="checkbox" name="fail_open" <?php checked($s['fail_open']); ?>><span><strong>Allow eligible contact submissions during provider outages</strong><small>Less secure; applies to confirmed provider errors only. Invalid and missing tokens remain rejected.</small></span></label><label class="swufp-check"><input type="checkbox" name="delete_data" <?php checked($s['delete_data']); ?>><span><strong>Delete plugin data on uninstall</strong><small>Remove SiteWorks-owned data when the plugin is deleted.</small></span></label></div></section>
        <details class="swufp-card swufp-details" <?php if ($s['exclusions']||$s['custom']) echo 'open'; ?>><summary>Advanced: exclusions and custom handlers</summary><p>For developers. Map only dedicated human-facing submission handlers.</p><div class="swufp-field"><label for="swufp-exclusions">Form exclusions</label><textarea id="swufp-exclusions" name="exclusions" rows="4" spellcheck="false" placeholder="cf7:123"><?php echo esc_textarea(implode("\n",$s['exclusions'])); ?></textarea><small>One server-side identifier per line, e.g. cf7:123 or wpforms:456. Elementor uses a field-schema hash; identical schemas share the same scope.</small></div><div class="swufp-field"><label for="swufp-custom">Custom submission handlers</label><textarea id="swufp-custom" name="custom" rows="5" spellcheck="false" placeholder="ajax|my_contact_action|form#contact"><?php echo esc_textarea(implode("\n",array_map(static fn($r)=>implode('|',[$r['kind'],$r['action'],$r['selector']]),$s['custom']))); ?></textarea><small>One mapping per line: ajax|my_contact_action|form#contact or post|my_contact_action|form.contact. Applies to every request to the named handler, including logged-in requests. Never map shared, payment or automation actions. Custom JavaScript must serialize the token.</small></div></details>
        <div class="swufp-save"><span>Clear page caches after changing protection settings.</span><button type="submit" class="swufp-btn swufp-btn-primary">Save settings</button></div></form>
        <aside class="swufp-setup-side"><section class="swufp-card" id="swufp-connection-test"><div class="swufp-card-title"><span class="swufp-step-number">2</span><div><h3>Connection test</h3><p>Test the saved keys before enabling protection.</p></div></div><span class="swufp-pill <?php echo $tested?'is-good':'is-neutral'; ?>"><?php echo $tested?'Verified':($hasKeys?'Not tested':'Awaiting credentials'); ?></span><?php if ($hasKeys) { ?><form class="swufp-test-form" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="swufp_test"><?php wp_nonce_field('swufp_test'); echo Frontend::marker('setup:test'); ?><button type="submit" class="swufp-btn swufp-btn-primary">Verify Cloudflare connection</button></form><p class="swufp-muted">Complete a real challenge. The configured hostname must match the WordPress admin hostname.</p><?php } else { ?><p>Enter both keys and save in Discovery mode. Then return here to run the test.</p><?php } ?><a href="https://dash.cloudflare.com/" target="_blank" rel="noopener noreferrer">Open Cloudflare dashboard</a></section><section class="swufp-card"><h3>Need to recover access?</h3><p>Pause protection and clear caches. If the admin login is unavailable, add this to wp-config.php before WordPress loads:</p><code class="swufp-code">define('SITEWORKS_UFP_DISABLE_PROTECTION', true);</code></section></aside></div>
        <?php } elseif ($tab==='forms') { ?>
        <div class="swufp-section-heading"><div><h2>Form inventory</h2><p>Review forms observed during signed-in administrator visits.</p></div><div class="swufp-actions"><?php self::button('swufp_export','Export CSV'); self::button('swufp_clear_inventory','Clear inventory','danger'); ?></div></div>
        <section class="swufp-card"><h3>How discovery works</h3><p>Visit public pages while signed in as an administrator, and open any popups or dynamic forms. SiteWorks does not submit forms or perform a full site crawl. The inventory retains up to 500 observations.</p><div class="swufp-alert is-info">A SiteWorks marker indicates that a widget was rendered, not that a live submission test has passed. Existing CAPTCHA indicators do not prove third-party server-side enforcement.</div><a class="swufp-btn swufp-btn-secondary" href="<?php echo esc_url(home_url('/')); ?>" target="_blank" rel="noopener noreferrer">Visit website</a></section>
        <?php self::customPanel($s,$inv); ?>
        <section class="swufp-card swufp-inventory"><div class="swufp-section-heading"><div><h3>Observed forms</h3><p><?php echo count($inv); ?> observation(s)</p></div></div><?php if (!$inv) { ?><div class="swufp-empty"><span class="swufp-empty-icon" aria-hidden="true"><svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.5 15.5 5 5"/></svg></span><h3>No forms observed yet</h3><p>Visit your website while signed in to discover forms.</p></div><?php } else { ?><div class="swufp-table-wrap" tabindex="0" role="region" aria-label="Observed forms table"><table class="swufp-table"><thead><tr><th scope="col">Page</th><th scope="col">Form type</th><th scope="col">Identifier</th><th scope="col">Observation</th><th scope="col">Last seen</th></tr></thead><tbody><?php foreach ($inv as $r) { ?><tr><?php foreach (['path','type','id'] as $k) echo '<td>'.esc_html($r[$k]).'</td>'; ?><td><span class="swufp-pill <?php echo in_array($r['status'],['Possible conflict','Unclassified','Custom handler candidate'],true)?'is-caution':'is-neutral'; ?>"><?php echo esc_html($r['status']); ?></span></td><td><?php echo esc_html(wp_date('Y-m-d H:i',$r['seen'])); ?></td></tr><?php } ?></tbody></table></div><?php } ?></section>
        <?php } else { ?>
        <div class="swufp-section-heading"><div><h2>Plugin updates</h2><p>Check for signed, compatible releases from the SiteWorks GitHub repository.</p></div></div><section class="swufp-card swufp-update-card"><h3>Stable release channel</h3><?php Updates::panel(); ?></section><section class="swufp-card"><h3>Update safety</h3><p>Releases must pass signing and package integrity checks. WordPress performs the installation through its native plugin updater. Test new releases on staging before updating production websites.</p><a href="<?php echo esc_url('https://github.com/'.Updates::repo().'/releases'); ?>" target="_blank" rel="noopener noreferrer">View GitHub releases</a></section>
        <?php } ?><footer class="swufp-footer">SiteWorks · Universal Form Protection <span>v<?php echo esc_html(SWUFP_VERSION); ?></span></footer></div><?php
    }
}
