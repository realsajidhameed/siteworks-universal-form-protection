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
        add_action('admin_enqueue_scripts',function($hook){ if ($hook==='settings_page_swufp') { wp_enqueue_style('swufp-admin',plugins_url('assets/admin.css',SWUFP_FILE),[],SWUFP_VERSION); if (Settings::key('site_key') && Settings::key('secret_key')) Frontend::enqueue(); } });
    }
    private function guard(string $action): void { if (!current_user_can('manage_options')) wp_die('Forbidden.','',['response'=>403]); check_admin_referer($action); }
    private function redirect(string $message): void { wp_safe_redirect(add_query_arg(['page'=>'swufp','swufp_notice'=>$message],admin_url('options-general.php'))); exit; }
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
            if (!in_array($type,['Elementor','Contact Form 7','WPForms','Gravity Forms','Fluent Forms','Forminator','Ninja Forms','JetFormBuilder','WooCommerce','WordPress','Custom','Iframe'],true)||!in_array($status,['SiteWorks marker','Existing CAPTCHA indicator','Unclassified','Excluded','External frame','Possible conflict'],true)) continue;
            $id=substr(self::text($item['id']??''),0,80); if (!preg_match('/^[a-zA-Z0-9_:#.-]{1,80}$/D',$id)) $id='unknown';
            $key=hash('sha256',$path.'|'.$type.'|'.$id); $record=['path'=>$path,'type'=>$type,'id'=>$id,'status'=>$status,'seen'=>time()];
            if (isset($inventory[$key])&&$inventory[$key]['status']===$status&&$inventory[$key]['seen']>time()-86400) continue;
            $inventory[$key]=$record; $changed=true;
        }
        if ($changed) { uasort($inventory,static fn($a,$b)=>$b['seen']<=>$a['seen']); update_option('swufp_inventory',array_slice($inventory,0,500,true),false); }
        wp_send_json_success();
    }
    public function export(): void {
        $this->guard('swufp_export'); nocache_headers(); header('Content-Type: text/csv; charset=utf-8'); header('Content-Disposition: attachment; filename="siteworks-form-inventory.csv"');
        $out=fopen('php://output','w'); fputcsv($out,['Path','Type','Identifier','Observation','Last seen'],',','"','');
        foreach ((array)get_option('swufp_inventory',[]) as $r) { $row=[$r['path'],$r['type'],$r['id'],$r['status'],wp_date('c',$r['seen'])]; $row=array_map(static fn($v)=>preg_match('/^[=+@\-\t\r]/',(string)$v)?"'".$v:$v,$row); fputcsv($out,$row,',','"',''); }
        fclose($out); exit;
    }
    private static function button(string $action,string $label): void { ?><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="swufp-inline"><input type="hidden" name="action" value="<?php echo esc_attr($action); ?>"><?php wp_nonce_field($action); ?><button class="button"><?php echo esc_html($label); ?></button></form><?php }
    public function page(): void {
        if (!current_user_can('manage_options')) return;
        $s=Settings::get(); $inv=(array)get_option('swufp_inventory',[]); $health=(array)get_option('swufp_health',[]);
        $notice=self::text($_GET['swufp_notice']??''); $notices=['saved'=>'Settings saved. Purge page caches before testing.','paused'=>'Protection paused. Purge page caches.','invalid'=>'Invalid hostname or custom mapping. No changes saved.','needs_test'=>'Save credentials in Discovery Mode, complete the connection test, and acknowledge staging testing before enabling.','test_passed'=>'Cloudflare verified the challenge, hostname and action. You can now enable selected integrations.','test_failed'=>'Connection test failed. Check keys, expected hostname, and Cloudflare widget settings.','cleared'=>'Inventory cleared.','checked'=>'Update check completed.'];
        ?><div class="wrap swufp-admin"><h1>SiteWorks Universal Form Protection <small>v<?php echo esc_html(SWUFP_VERSION); ?></small></h1>
        <?php if (isset($notices[$notice])) echo '<div class="notice notice-info"><p>'.esc_html($notices[$notice]).'</p></div>'; ?>
        <p><strong>Mode:</strong> <?php echo esc_html(Settings::active()?'Protection enabled':'Discovery / paused'); ?> · <strong>Observed forms:</strong> <?php echo count($inv); ?> · <strong>Last verification issue:</strong> <?php echo esc_html(($health['code']??'None recorded').(isset($health['time'])?' — '.wp_date('Y-m-d H:i',$health['time']):'')); ?></p>
        <?php if (Settings::conflict()) echo '<div class="notice notice-warning"><p>Another CAPTCHA/security plugin may be active. SiteWorks adapters stay disabled unless you explicitly acknowledge compatibility.</p></div>'; ?>
        <p>Discovery observes forms as a signed-in administrator visits public pages. It does not submit forms, inspect customer field values, or prove third-party server-side enforcement. Unknown forms, checkout and external frames are not automatically protected.</p>
        <?php self::button('swufp_pause','Pause protection'); ?>
        <h2>Configuration</h2><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="swufp_save"><?php wp_nonce_field('swufp_save'); ?>
        <table class="form-table"><tr><th>Mode</th><td><select name="mode"><option value="discovery" <?php selected($s['mode'],'discovery'); ?>>Discovery / paused</option><option value="smart" <?php selected($s['mode'],'smart'); ?>>Smart protection (selected adapters)</option></select></td></tr>
        <tr><th><label for="swufp-site">Site key</label></th><td><input class="regular-text" id="swufp-site" name="site_key" value="<?php echo esc_attr($s['site_key']); ?>" autocomplete="off"><p class="description">Constant SITEWORKS_UFP_SITE_KEY overrides this setting.</p></td></tr>
        <tr><th><label for="swufp-secret">Secret key</label></th><td><input class="regular-text" type="password" id="swufp-secret" name="secret_key" value="" autocomplete="new-password" placeholder="<?php echo Settings::key('secret_key')?'Configured — leave blank to retain':'Not configured'; ?>"><br><label><input type="checkbox" name="clear_secret"> Clear stored secret</label><p class="description">Use SITEWORKS_UFP_SECRET_KEY in wp-config.php for stronger separation. Database storage is not encrypted.</p></td></tr>
        <tr><th>Expected hostname</th><td><input class="regular-text" name="hostname" value="<?php echo esc_attr($s['hostname']); ?>" placeholder="<?php echo esc_attr(Settings::hostname()); ?>"><p class="description">Exact host only, without scheme. Configure canonical redirects if www and non-www are both accessible.</p></td></tr>
        <tr><th>Widget</th><td><select name="theme"><?php foreach (['auto','light','dark'] as $v) echo '<option '.selected($s['theme'],$v,false).'>'.esc_html($v).'</option>'; ?></select> <select name="appearance"><?php foreach (['interaction-only','always'] as $v) echo '<option '.selected($s['appearance'],$v,false).'>'.esc_html($v).'</option>'; ?></select></td></tr>
        <tr><th>Integrations</th><td><?php foreach (Integrations::adapters() as $k=>$v) { ?><label><input type="checkbox" name="adapters[]" value="<?php echo esc_attr($k); ?>" <?php checked(in_array($k,$s['adapters'],true)); ?>><?php echo esc_html($v); ?></label><br><?php } ?><p class="description">Enable one integration at a time after staging tests. Core login protection can lock out users; emergency constant SITEWORKS_UFP_DISABLE_PROTECTION disables enforcement.</p></td></tr>
        <tr><th>Exclusions</th><td><textarea name="exclusions" rows="4" cols="50"><?php echo esc_textarea(implode("\n",$s['exclusions'])); ?></textarea><p class="description">One server-side identifier per line, e.g. cf7:123 or wpforms:456. Elementor uses a field-schema hash; identical schemas share the same scope.</p></td></tr>
        <tr><th>Custom handlers</th><td><textarea name="custom" rows="5" cols="70"><?php echo esc_textarea(implode("\n",array_map(static fn($r)=>implode('|',[$r['kind'],$r['action'],$r['selector']]),$s['custom']))); ?></textarea><p class="description">One mapping per line: ajax|my_contact_action|form#contact or post|my_contact_action|form.contact. Applies to every request to the named handler, including logged-in requests. Only dedicated human-facing POST handlers; never map shared, payment or automation actions. Custom JavaScript must serialize the token.</p></td></tr>
        <tr><th>Safety</th><td><label><input type="checkbox" name="conflict_ack" <?php checked($s['conflict_ack']); ?>> I have checked other CAPTCHA/security plugins and excluded conflicts.</label><br><label><input type="checkbox" name="fail_open" <?php checked($s['fail_open']); ?>> Allow supported contact forms during confirmed provider transport errors (less secure).</label><br><label><input type="checkbox" name="tested_ack"> I have tested these credentials and selected integrations on staging, and understand protection can reject submissions.</label><br><label><input type="checkbox" name="delete_data" <?php checked($s['delete_data']); ?>> Delete SiteWorks data on uninstall.</label></td></tr></table><?php submit_button('Save settings'); ?></form>
        <h2>Connection test</h2><?php if (Settings::key('site_key') && Settings::key('secret_key')) { ?><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="swufp_test"><?php wp_nonce_field('swufp_test'); echo Frontend::marker('setup:test'); ?><button class="button">Verify Cloudflare connection</button></form><p>Complete a real challenge before enabling protection. The configured hostname must match the WordPress admin hostname for this test.</p><?php } else { ?><p>Save both keys in Discovery Mode first.</p><?php } ?>
        <h2>Observed form inventory</h2><?php self::button('swufp_export','Export CSV'); self::button('swufp_clear_inventory','Clear inventory'); ?><p>Visit pages while signed in as an administrator, including opening popups. A marker means only that a SiteWorks widget was rendered, not that a live submission test has passed.</p><table class="widefat striped"><thead><tr><th>Page</th><th>Type</th><th>Identifier</th><th>Observation</th><th>Last seen</th></tr></thead><tbody><?php foreach ($inv as $r) { ?><tr><?php foreach (['path','type','id','status'] as $k) echo '<td>'.esc_html($r[$k]).'</td>'; ?><td><?php echo esc_html(wp_date('Y-m-d H:i',$r['seen'])); ?></td></tr><?php } ?></tbody></table>
        <h2>GitHub updates</h2><?php Updates::panel(); ?></div><?php
    }
}
