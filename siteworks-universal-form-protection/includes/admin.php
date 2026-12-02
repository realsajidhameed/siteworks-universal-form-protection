<?php
namespace SiteWorks\FormProtection;
defined('ABSPATH') || exit;
final class Admin {
    public function register(): void {
        add_action('admin_menu',function(){ add_options_page('SiteWorks Form Protection','Form Protection','manage_options','swufp',[$this,'page']); });
        $actions=['save'=>'save','credentials'=>'credentials','protection'=>'protection','test'=>'test','pause'=>'pause','clear_inventory'=>'clear','approve_custom'=>'approveCustom','remove_custom'=>'removeCustom','preview_custom'=>'previewCustom','activate_custom'=>'activateCustom'];
        foreach ($actions as $action=>$method) {
            add_action('admin_post_swufp_'.$action,[$this,$method]);
            add_action('wp_ajax_swufp_'.$action,[$this,$method]);
        }
        add_action('wp_ajax_swufp_inventory',[$this,'inventory']);
        add_action('wp_ajax_swufp_preview_test',[$this,'previewTest']);
        add_action('wp_ajax_swufp_admin_view',[$this,'view']);
        add_action('admin_post_swufp_export',[$this,'export']);
        add_action('admin_enqueue_scripts',function($hook){ if ($hook==='settings_page_swufp') {
            wp_enqueue_style('swufp-admin',plugins_url('assets/admin.css',SWUFP_FILE),[],SWUFP_VERSION);
            wp_enqueue_script('swufp-admin',plugins_url('assets/admin.js',SWUFP_FILE),[],SWUFP_VERSION,true);
            wp_add_inline_script('swufp-admin','window.SWUFP_ADMIN = '.wp_json_encode(['endpoint'=>admin_url('admin-ajax.php'),'nonce'=>wp_create_nonce('swufp_admin_view')],JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT).';','before');
        } });
    }
    private function guard(string $action): void { if (($_SERVER['REQUEST_METHOD']??'')!=='POST') wp_die('POST required.','',['response'=>405]); if (!current_user_can('manage_options')) wp_die('Forbidden.','',['response'=>403]); check_admin_referer($action); }
    private function redirect(string $message): void {
        if (in_array($message,['saved','credentials_saved','enabled','paused','custom_approved','custom_removed','custom_preview','custom_enabled'],true)) PageCache::purge();
        $tab=match($message){'cleared','custom_approved','custom_removed','custom_invalid','custom_preview','custom_enabled','custom_not_tested'=>'forms',default=>'overview'};
        $url=add_query_arg(['page'=>'swufp','tab'=>$tab,'swufp_notice'=>$message],admin_url('options-general.php'));
        if (wp_doing_ajax()) wp_send_json_success(['url'=>$url,'tab'=>$tab,'notice'=>$message,'error'=>self::errors()[$message]??'']);
        wp_safe_redirect($url); exit;
    }
    private static function errors(): array { return ['invalid'=>'Invalid settings. No changes saved.','needs_test'=>'Verify credentials and confirm staging tests.','needs_keys'=>'Verify Cloudflare first.','needs_adapters'=>'Select at least one integration.','needs_review'=>'Confirm staging tests for newly enabled integrations.','needs_conflict'=>'Review the existing security plugin and confirm compatibility.','emergency'=>'Remove the emergency override before enabling protection.','test_failed'=>'Verification failed. Check keys and hostname, then retry.','custom_invalid'=>'Handler not approved. Check recent discovery, conflicts and staging review.','custom_not_tested'=>'Verify the actual preview widget on the form page before enabling enforcement.']; }
    public function view(): void {
        if (!current_user_can('manage_options')) wp_send_json_error(null,403);
        check_ajax_referer('swufp_admin_view','nonce');
        ob_start(); $this->page(); $html=ob_get_clean(); wp_send_json_success(['html'=>$html]);
    }
    private static function tested(array $s): bool {
        $site=defined('SITEWORKS_UFP_SITE_KEY')?SITEWORKS_UFP_SITE_KEY:$s['site_key'];
        $secret=defined('SITEWORKS_UFP_SECRET_KEY')?SITEWORKS_UFP_SECRET_KEY:$s['secret_key'];
        $host=strtolower((string)($s['hostname']?:wp_parse_url(home_url('/'),PHP_URL_HOST)));
        return (bool)$site && (bool)$secret && hash_equals((string)get_option('swufp_tested',''),Settings::fingerprint(trim((string)$site),trim((string)$secret),$host));
    }
    public function credentials(): void {
        $this->guard('swufp_credentials'); $s=Settings::get();
        if (!defined('SITEWORKS_UFP_SITE_KEY')) $s['site_key']=self::text($_POST['site_key']??'');
        if (!defined('SITEWORKS_UFP_SECRET_KEY')) { $secret=self::text($_POST['secret_key']??''); if ($secret!=='') $s['secret_key']=$secret; if (!empty($_POST['clear_secret'])) $s['secret_key']=''; }
        $host=strtolower(self::text($_POST['hostname']??''));
        if ($host!=='' && !preg_match('/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/D',$host)) $this->redirect('invalid');
        $s['hostname']=$host;
        $s['theme']=in_array($_POST['theme']??'',['auto','light','dark'],true)?$_POST['theme']:'auto';
        $s['appearance']=in_array($_POST['appearance']??'',['interaction-only','always'],true)?$_POST['appearance']:'interaction-only';
        if (!self::tested($s)) $s['mode']='discovery';
        update_option('swufp_settings',$s,false); $this->redirect(self::tested($s)?'saved':'credentials_saved');
    }
    public function protection(): void {
        $this->guard('swufp_protection'); $old=Settings::get(); $s=$old;
        $s['adapters']=array_values(array_intersect(array_keys(Integrations::adapters()),array_filter((array)($_POST['adapters']??[]),'is_string')));
        $s['mode']='smart';
        if (defined('SITEWORKS_UFP_DISABLE_PROTECTION') && SITEWORKS_UFP_DISABLE_PROTECTION) $this->redirect('emergency');
        if (!self::tested($s)) $this->redirect('needs_keys');
        if (!$s['adapters']) $this->redirect('needs_adapters');
        $s['conflict_ack']=!empty($_POST['conflict_ack']);
        if (Settings::conflict()&&!$s['conflict_ack']) $this->redirect('needs_conflict');
        if (($old['mode']!=='smart'||array_diff($s['adapters'],$old['adapters'])||($s['conflict_ack']&&!$old['conflict_ack'])) && empty($_POST['tested_ack'])) $this->redirect('needs_review');
        foreach (['fail_open','delete_data'] as $k) $s[$k]=!empty($_POST[$k]);
        $s['exclusions']=[]; foreach (array_slice(self::lines($_POST['exclusions']??''),0,200) as $line) if (preg_match('/^(cf7|wpforms|elementor|developer):[a-zA-Z0-9_-]{1,64}$/D',$line)) $s['exclusions'][]=$line;
        // Existing mappings are preserved unless edited. New mappings must be dedicated, human-facing routes.
        $oldLines=array_map(static fn($r)=>implode('|',[$r['kind'],$r['action'],$r['selector']]),$old['custom']);
        $newLines=array_values(self::lines($_POST['custom']??implode("\n",$oldLines)));
        if ($newLines!==$oldLines) {
            if (empty($_POST['tested_ack'])||count($newLines)>30) $this->redirect('needs_review');
            $s['custom']=[]; $seen=[];
            foreach ($newLines as $line) {
                $parts=array_map('trim',explode('|',$line,3));
                if (count($parts)!==3||!CustomForms::safeAction($parts[0],$parts[1])||!preg_match('/^(?:form)?[.#][a-zA-Z_][a-zA-Z0-9_-]{0,79}$/D',$parts[2])) $this->redirect('invalid');
                $key=CustomForms::key($parts[0],$parts[1]); if (isset($seen[$key])||isset($s['auto_custom'][$key])) $this->redirect('invalid');
                $seen[$key]=true; $s['custom'][]=['kind'=>$parts[0],'action'=>$parts[1],'selector'=>$parts[2]];
            }
        }
        update_option('swufp_settings',$s,false); $this->redirect('enabled');
    }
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
        $s['exclusions']=[]; foreach (array_slice(self::lines($_POST['exclusions']??''),0,200) as $line) if (preg_match('/^(cf7|wpforms|elementor|developer):[a-zA-Z0-9_-]{1,64}$/D',$line)) $s['exclusions'][]=$line;
        $s['custom']=[]; $seen=[];
        foreach (array_slice(self::lines($_POST['custom']??''),0,30) as $line) {
            $parts=array_map('trim',explode('|',$line,3));
            if (count($parts)!==3 || !in_array($parts[0],['ajax','post'],true) || !preg_match('/^[a-zA-Z0-9_-]{1,80}$/D',$parts[1]) || !preg_match('/^(?:form)?[.#][a-zA-Z_][a-zA-Z0-9_-]{0,79}$/D',$parts[2]) || isset($seen[$parts[0].':'.$parts[1]])) $this->redirect('invalid');
            // Never configure known internal endpoints through this interface.
            if (!CustomForms::safeAction($parts[0],$parts[1])) $this->redirect('invalid');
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
        $original=(array)get_option('swufp_inventory',[]); $inventory=Discovery::visible($original); $changed=$inventory!==$original;
        foreach (array_slice($items,0,40) as $item) {
            if (!is_array($item)) continue;
            $path=substr(self::text($item['path']??''),0,200); $path=explode('?',explode('#',$path)[0])[0];
            // Do not retain high-entropy URL segments or emails.
            if (!str_starts_with($path,'/')||str_contains($path,'@')||preg_match('~[a-zA-Z0-9_-]{40,}~',$path)) continue;
            $type=self::text($item['type']??''); $status=self::text($item['status']??'');
            if (!in_array($type,Discovery::TYPES,true)||!in_array($status,Discovery::STATUSES,true)) continue;
            $id=substr(self::text($item['id']??''),0,80); if (!preg_match('/^[a-zA-Z0-9_:#.-]{1,80}$/D',$id)) $id='unknown';
            if (Discovery::noise($path,$id)) continue;
            $kind=self::text($item['kind']??''); $handler=self::text($item['handler']??'');
            if ($type!=='Custom'||!CustomForms::safeAction($kind,$handler)) { $kind=''; $handler=''; }
            if ($status==='Custom handler candidate' && !$handler) $status='Unclassified';
            $key=hash('sha256',$path.'|'.$type.'|'.$id); $record=['path'=>$path,'type'=>$type,'id'=>$id,'status'=>$status,'seen'=>time(),'kind'=>$kind,'handler'=>$handler]+Discovery::metadata($item);
            if (isset($inventory[$key])&&$inventory[$key]['status']===$status&&($inventory[$key]['handler']??'')===$handler&&Discovery::metadata($inventory[$key])===Discovery::metadata($record)&&isset($inventory[$key]['reason'])&&$inventory[$key]['seen']>time()-86400) continue;
            $inventory[$key]=$record; $changed=true;
        }
        {
            $holds=(array)get_option('swufp_custom_holds',[]);
            foreach ($inventory as $r) {
                if (!empty($r['handler']) && in_array($r['status'],['Existing CAPTCHA indicator','Possible conflict','Excluded','Unclassified','Native CAPTCHA available','Native CAPTCHA configured'],true)) {
                    $key=CustomForms::key($r['kind'],$r['handler']);
                    if (isset(Settings::get()['auto_custom'][$key]) && !isset($holds[$key])) $holds[$key]=['reason'=>$r['status'],'time'=>time()];
                }
            }
            if ($holds!==(array)get_option('swufp_custom_holds',[])) { update_option('swufp_custom_holds',$holds,false); PageCache::purge(); }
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
        foreach ($inventory as $r) if (($r['kind']??'')===$record['kind']&&($r['handler']??'')===$record['handler']&&in_array($r['status'],['Existing CAPTCHA indicator','Possible conflict','Excluded','Unclassified','Native CAPTCHA available','Native CAPTCHA configured'],true)) $this->redirect('custom_invalid');
        $s=Settings::get(); $key=CustomForms::key($record['kind'],$record['handler']);
        foreach ((array)$s['custom'] as $r) if (CustomForms::key($r['kind'],$r['action'])===$key) $this->redirect('custom_invalid');
        if (!isset($s['auto_custom'][$key])&&count($s['auto_custom'])>=30) $this->redirect('custom_invalid');
        $s['auto_custom'][$key]=['kind'=>$record['kind'],'action'=>$record['handler'],'preview'=>true];
        if (!in_array('custom',$s['adapters'],true)) $s['adapters'][]='custom';
        update_option('swufp_settings',$s,false); $holds=(array)get_option('swufp_custom_holds',[]); unset($holds[$key]); update_option('swufp_custom_holds',$holds,false); $this->redirect('custom_approved');
    }
    private static function autoRule(array $s,string $key): ?array {
        $r=$s['auto_custom'][$key]??null;
        if (!is_array($r)||!is_string($r['kind']??null)||!is_string($r['action']??null)||!CustomForms::safeAction($r['kind'],$r['action'])||CustomForms::key($r['kind'],$r['action'])!==$key) return null;
        foreach ((array)get_option('swufp_custom_holds',[]) as $held=>$v) if ($held===$key) return null;
        // Never disable or change a trusted PHP declaration or explicit legacy mapping.
        $declared=apply_filters('swufp_dedicated_form_handlers',[]);
        foreach (array_merge((array)$s['custom'],is_array($declared)?$declared:[]) as $other) if (is_array($other)&&($other['kind']??null)===$r['kind']&&($other['action']??null)===$r['action']) return null;
        return $r;
    }
    public function previewCustom(): void {
        $this->guard('swufp_preview_custom'); $s=Settings::get(); $key=self::text($_POST['handler']??''); $r=self::autoRule($s,$key);
        if (!$r||!Settings::enabled('custom')) $this->redirect('custom_invalid');
        $s['auto_custom'][$key]=['kind'=>$r['kind'],'action'=>$r['action'],'preview'=>true];
        update_option('swufp_settings',$s,false); $this->redirect('custom_preview');
    }
    public function previewTest(): void {
        if (($_SERVER['REQUEST_METHOD']??'')!=='POST'||!current_user_can('manage_options')) wp_send_json_error(['message'=>'Not authorized.'],403);
        check_ajax_referer('swufp_preview_test','nonce');
        $s=Settings::get(); $key=self::text($_POST['handler']??''); $r=self::autoRule($s,$key);
        if (!$r||empty($r['preview'])||!Settings::enabled('custom')) wp_send_json_error(['message'=>'Preview is not active. Refresh the page.'],409);
        $result=Verify::check(CustomForms::scope($r['kind'],$r['action']));
        if (is_wp_error($result)) wp_send_json_error(['message'=>$result->get_error_message()],400);
        $s['auto_custom'][$key]['preview_proof']=CustomForms::previewFingerprint($r['kind'],$r['action']);
        $s['auto_custom'][$key]['preview_time']=time();
        update_option('swufp_settings',$s,false);
        wp_send_json_success(['message'=>'Widget verified on this page. Return to Forms to enable enforcement.']);
    }
    public function activateCustom(): void {
        $this->guard('swufp_activate_custom'); $s=Settings::get(); $key=self::text($_POST['handler']??''); $r=self::autoRule($s,$key);
        if (!$r||!Settings::enabled('custom')||empty($_POST['reviewed'])) $this->redirect('custom_invalid');
        if (!CustomForms::previewVerified($r)) $this->redirect('custom_not_tested');
        $s['auto_custom'][$key]=['kind'=>$r['kind'],'action'=>$r['action']];
        update_option('swufp_settings',$s,false); $this->redirect('custom_enabled');
    }
    public function removeCustom(): void {
        $this->guard('swufp_remove_custom'); $s=Settings::get();
        unset($s['auto_custom'][self::text($_POST['handler']??'')]); $holds=(array)get_option('swufp_custom_holds',[]); unset($holds[self::text($_POST['handler']??'')]); update_option('swufp_custom_holds',$holds,false);
        update_option('swufp_settings',$s,false); $this->redirect('custom_removed');
    }
    private static function customPanel(array $s,array $inv): void { $holds=(array)get_option('swufp_custom_holds',[]); ?>
        <section class="swufp-card"><h3>Custom forms</h3><p>Dedicated submission handlers are discovered automatically. Approve only after testing every caller; shared endpoints and custom JavaScript may need a developer integration.</p>
        <?php foreach ($s['auto_custom'] as $key=>$rule) { $held=isset($holds[$key]); $preview=!empty($rule['preview']); $enabled=Settings::enabled('custom'); $verified=$preview&&CustomForms::previewVerified($rule); ?><div class="swufp-candidate"><div class="swufp-line"><div><strong><?php echo esc_html($key); ?></strong><small><?php echo esc_html($held?'Safety hold: '.$holds[$key]['reason'].'. Remove, clear stale observations and review again.':(!$enabled?'Inactive — enable Custom forms protection first.':($preview?($verified?'Preview verified — enforcement is OFF.':'Widget preview — enforcement is OFF.'):'Enforcement active — test the original form.'))); ?></small></div><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="swufp_remove_custom"><input type="hidden" name="handler" value="<?php echo esc_attr($key); ?>"><?php wp_nonce_field('swufp_remove_custom'); ?><button class="swufp-btn swufp-btn-secondary" type="submit">Remove</button></form></div>
        <?php if (!$held&&$enabled&&self::autoRule($s,$key)) { if ($preview) { ?><p>Clear page/CDN caches. Visit the form while signed in, then click Verify widget below the challenge. Check the form in a private browser before enabling.</p><?php if ($verified) { ?><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="swufp_activate_custom"><input type="hidden" name="handler" value="<?php echo esc_attr($key); ?>"><?php wp_nonce_field('swufp_activate_custom'); ?><label class="swufp-check"><input type="checkbox" name="reviewed" value="1" required><span>All callers and logged-out rendering tested; caches cleared. Ready to enforce.</span></label><button type="submit" class="swufp-btn swufp-btn-primary">Enable enforcement</button></form><?php } } else { ?><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="swufp_preview_custom"><input type="hidden" name="handler" value="<?php echo esc_attr($key); ?>"><?php wp_nonce_field('swufp_preview_custom'); ?><button class="swufp-btn swufp-btn-secondary" type="submit">Test widget safely (pause this handler)</button></form><?php } } ?></div><?php } ?>
        <?php $shown=[]; foreach ($inv as $id=>$r) { if ($r['status']!=='Custom handler candidate'||!CustomForms::safeAction($r['kind']??'',$r['handler']??'')) continue; $key=CustomForms::key($r['kind'],$r['handler']); if (isset($shown[$key])||isset($s['auto_custom'][$key])) continue; $shown[$key]=true; ?>
        <form class="swufp-candidate" method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="swufp_approve_custom"><input type="hidden" name="record" value="<?php echo esc_attr($id); ?>"><?php wp_nonce_field('swufp_approve_custom'); ?><div class="swufp-line"><div><strong><?php echo esc_html($r['path']); ?></strong><small><?php echo esc_html($key); ?></small></div><button class="swufp-btn swufp-btn-primary" type="submit" <?php disabled(!Settings::active()); ?>>Preview widget</button></div><label class="swufp-check"><input type="checkbox" name="reviewed" value="1" required><span>Tested all callers on staging; no existing CAPTCHA, payment or automated clients use this handler.</span></label></form>
        <?php } if (!$shown && !$s['auto_custom']) { ?><p class="swufp-muted">No eligible handlers observed yet.</p><?php } if ($s['custom']) { ?><details><summary>Existing developer mappings</summary><p>Preserved from earlier versions. Use Pause protection or disable the Custom forms integration to stop these rules.</p><?php foreach ($s['custom'] as $r) echo '<p><code>'.esc_html(implode('|',[$r['kind'],$r['action'],$r['selector']])).'</code></p>'; ?></details><?php } ?></section><?php
    }
    public function export(): void {
        $this->guard('swufp_export'); nocache_headers(); header('Content-Type: text/csv; charset=utf-8'); header('Content-Disposition: attachment; filename="siteworks-form-inventory.csv"');
        $out=fopen('php://output','w'); fputcsv($out,['Path','Type','Identifier','Observation','Last seen','Method','Transport','CAPTCHA','Explanation','File upload'],',','"','');
        foreach (Discovery::visible((array)get_option('swufp_inventory',[])) as $r) { $meta=Discovery::metadata($r); $row=[$r['path'],$r['type'],$r['id'],$r['status'],wp_date('c',$r['seen']),$meta['method'],$meta['transport'],$meta['captcha'],Discovery::explanation($r),$meta['files']?'Yes':'No']; $row=array_map(static fn($v)=>preg_match('/^[=+@\-\t\r]/',(string)$v)?"'".$v:$v,$row); fputcsv($out,$row,',','"',''); }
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
        $s=Settings::get(); $inv=Discovery::visible((array)get_option('swufp_inventory',[])); $health=(array)get_option('swufp_health',[]);
        $tabs=['overview'=>'Protection','forms'=>'Forms','updates'=>'Updates'];
        $tab=self::text($_GET['tab']??'overview'); if (!isset($tabs[$tab])) $tab='overview';
        $notice=self::text($_GET['swufp_notice']??'');
        $notices=['saved'=>'Settings saved.','credentials_saved'=>'Credentials saved. Verify the connection before enabling protection.','enabled'=>'Protection settings saved. Clear page caches and test submissions.','paused'=>'Protection paused. Clear page caches.','invalid'=>'Invalid settings. No changes saved.','needs_test'=>'Verify credentials and confirm staging tests.','needs_keys'=>'Verify Cloudflare first.','needs_adapters'=>'Select at least one integration.','needs_review'=>'Confirm staging tests for newly enabled integrations.','needs_conflict'=>'Review the existing security plugin and confirm compatibility.','emergency'=>'Remove the emergency override before enabling protection.','test_passed'=>'Cloudflare verified successfully.','test_failed'=>'Verification failed. Check the keys and hostname, then retry.','cleared'=>'Form inventory cleared.','checked'=>'Update check completed.','custom_approved'=>'Widget preview enabled. Enforcement is OFF. Clear caches, visit the form and verify the widget.', 'custom_preview'=>'Enforcement paused for this handler. Clear caches and verify the preview widget.', 'custom_enabled'=>'Enforcement enabled. Clear page/CDN caches again and test valid and invalid submissions.', 'custom_not_tested'=>'Verify the preview widget before enabling enforcement.','custom_removed'=>'Handler protection removed. Clear caches.','custom_invalid'=>'Handler not approved. Check recent discovery, conflicts and staging review.'];
        $bad=in_array($notice,['invalid','needs_test','needs_keys','needs_adapters','needs_review','needs_conflict','emergency','test_failed','custom_invalid','custom_not_tested'],true);
        $tested=self::tested($s); $hasKeys=Settings::key('site_key')!==''&&Settings::key('secret_key')!==''; $conflict=Settings::conflict();
        $emergency=defined('SITEWORKS_UFP_DISABLE_PROTECTION')&&SITEWORKS_UFP_DISABLE_PROTECTION;
        $active=Settings::active()&&(!$conflict||$s['conflict_ack'])&&!empty($s['adapters']);
        ?><div class="wrap swufp-admin" id="swufp-app"><header class="swufp-header"><div class="swufp-brand"><span class="swufp-brand-icon" aria-hidden="true"><svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4.5 6v5.5c0 4.2 2.9 7.6 7.5 9.5 4.6-1.9 7.5-5.3 7.5-9.5V6L12 3Z"/><path d="m8.5 12 2.3 2.3 4.7-4.7"/></svg></span><div><h1>Form Protection</h1><p>SiteWorks · Cloudflare Turnstile</p></div></div><div class="swufp-header-meta"><span class="swufp-pill <?php echo $active?'is-good':'is-neutral'; ?>"><?php echo $active?'Enabled':($emergency?'Emergency pause':'Discovery only'); ?></span><span class="swufp-version">v<?php echo esc_html(SWUFP_VERSION); ?></span></div></header>
        <nav class="swufp-tabs" aria-label="Form Protection"><?php foreach ($tabs as $key=>$label) { ?><a data-swufp-tab="<?php echo esc_attr($key); ?>" href="<?php echo esc_url(self::url($key)); ?>" <?php if ($key===$tab) echo 'aria-current="page" class="is-current"'; ?>><?php echo esc_html($label); ?></a><?php } ?></nav>
        <div id="swufp-feedback" role="status" aria-live="polite"><?php if (isset($notices[$notice])) echo '<div class="swufp-alert '.($bad?'is-warning':'is-info').'">'.esc_html($notices[$notice]).'</div>'; ?></div>
        <?php if ($emergency) { ?><div class="swufp-alert is-warning">Emergency override is active in wp-config.php.</div><?php } ?>
        <?php if ($tab==='overview') { ?>
        <section class="swufp-card swufp-summary"><div><h2><?php echo $active?'Protection is enabled':'Protection is paused'; ?></h2><p><?php echo $active?'Selected integrations can enforce Turnstile. See Forms for observed coverage.':'Discovery records forms without blocking submissions.'; ?></p></div><?php if ($s['mode']==='smart') self::button('swufp_pause','Pause protection','danger'); ?></section>
        <div class="swufp-metrics"><article><span>Cloudflare</span><strong><?php echo $tested?'Verified':($hasKeys?'Not verified':'Not configured'); ?></strong></article><article><span>Forms observed</span><strong><?php echo count($inv); ?></strong></article><article><span>Selected integrations</span><strong><?php echo count($s['adapters']); ?></strong></article></div>
        <section class="swufp-card"><div class="swufp-line"><div><h3>1. Connect Cloudflare</h3><p>Save your keys, then verify the connection.</p></div><?php if ($tested) echo '<span class="swufp-pill is-good">Verified</span>'; ?></div>
        <details <?php if (!$tested) echo 'open'; ?>><summary><?php echo $tested?'Edit credentials':'Enter credentials'; ?></summary><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="swufp-config"><input type="hidden" name="action" value="swufp_credentials"><?php wp_nonce_field('swufp_credentials'); ?><div class="swufp-field-grid"><div class="swufp-field"><label for="swufp-site-key">Site key</label><input id="swufp-site-key" name="site_key" value="<?php echo esc_attr(Settings::key('site_key')); ?>" <?php if (defined('SITEWORKS_UFP_SITE_KEY')) echo 'readonly'; ?> autocomplete="off" spellcheck="false"></div><div class="swufp-field"><label for="swufp-secret">Secret key</label><input type="password" id="swufp-secret" name="secret_key" placeholder="<?php echo Settings::key('secret_key')?'Saved — leave blank to keep':'Enter secret key'; ?>" <?php if (defined('SITEWORKS_UFP_SECRET_KEY')) echo 'readonly'; ?> autocomplete="new-password"></div></div>
        <details class="swufp-subdetails"><summary>Advanced connection settings</summary><div class="swufp-field"><label for="swufp-host">Expected hostname</label><input id="swufp-host" name="hostname" value="<?php echo esc_attr($s['hostname']); ?>" placeholder="<?php echo esc_attr(Settings::hostname()); ?>"></div><div class="swufp-field-grid"><div class="swufp-field"><label for="swufp-theme">Widget theme</label><select id="swufp-theme" name="theme"><?php foreach (['auto'=>'Automatic','light'=>'Light','dark'=>'Dark'] as $v=>$label) echo '<option value="'.esc_attr($v).'" '.selected($s['theme'],$v,false).'>'.esc_html($label).'</option>'; ?></select></div><div class="swufp-field"><label for="swufp-appearance">Widget appearance</label><select id="swufp-appearance" name="appearance"><?php foreach (['interaction-only'=>'Only when needed','always'=>'Always visible'] as $v=>$label) echo '<option value="'.esc_attr($v).'" '.selected($s['appearance'],$v,false).'>'.esc_html($label).'</option>'; ?></select></div></div><?php if (!defined('SITEWORKS_UFP_SECRET_KEY')) { ?><label class="swufp-check"><input type="checkbox" name="clear_secret"><span>Remove saved secret</span></label><?php } ?></details><button class="swufp-btn swufp-btn-primary" type="submit">Save credentials</button> <a href="https://dash.cloudflare.com/" target="_blank" rel="noopener noreferrer">Get keys</a></form></details>
        <?php if ($hasKeys) { ?><details class="swufp-subdetails" <?php if (!$tested) echo 'open'; ?>><summary><?php echo $tested?'Verify again':'Verify connection'; ?></summary><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="swufp-test-form"><input type="hidden" name="action" value="swufp_test"><?php wp_nonce_field('swufp_test'); ?><div class="swufp-admin-challenge" data-site-key="<?php echo esc_attr(Settings::key('site_key')); ?>" data-action="<?php echo esc_attr(Verify::action('setup:test')); ?>"><div class="swufp-test-widget"></div><input type="hidden" name="_swufp_token"><p class="swufp-test-message" role="status"></p></div><button class="swufp-btn swufp-btn-primary" type="submit" disabled>Verify connection</button><noscript>JavaScript is required to verify Cloudflare.</noscript></form></details><?php } ?></section>
        <section class="swufp-card"><div class="swufp-line"><div><h3>2. Choose forms to protect</h3><p>Enable only integrations tested on staging.</p></div></div><form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>"><input type="hidden" name="action" value="swufp_protection"><?php wp_nonce_field('swufp_protection'); ?><div class="swufp-adapters"><?php foreach (Integrations::adapters() as $k=>$v) { ?><label class="swufp-check swufp-adapter"><input type="checkbox" name="adapters[]" value="<?php echo esc_attr($k); ?>" <?php checked(in_array($k,$s['adapters'],true)); ?>><span><?php echo esc_html($k==='custom'?'Custom forms (approved handlers)':$v); ?></span></label><?php } ?></div><p class="swufp-muted">Unknown forms, checkout and bookings are not automatically enforced.</p><label class="swufp-check"><input type="checkbox" name="tested_ack" value="1"><span>I've tested new integrations on staging. <?php if ($active) echo 'Only required when enabling new integrations.'; ?></span></label><?php if ($conflict||$s['conflict_ack']) { ?><label class="swufp-check"><input type="checkbox" name="conflict_ack" value="1" <?php checked($s['conflict_ack']); ?>><span>I've checked compatibility with existing CAPTCHA/security plugins.</span></label><?php } ?><details class="swufp-subdetails"><summary>Advanced protection settings</summary><label class="swufp-check"><input type="checkbox" name="fail_open" <?php checked($s['fail_open']); ?>><span>Allow eligible submissions during confirmed provider outages (less secure)</span></label><label class="swufp-check"><input type="checkbox" name="delete_data" <?php checked($s['delete_data']); ?>><span>Delete plugin data on uninstall</span></label><div class="swufp-field"><label for="swufp-exclusions">Form exclusions</label><textarea id="swufp-exclusions" name="exclusions" rows="3"><?php echo esc_textarea(implode("\n",$s['exclusions'])); ?></textarea><small>Server-side identifiers, one per line: cf7:123, wpforms:456, elementor:hash, developer:contact.</small></div><div class="swufp-field"><label for="swufp-custom">Developer handler mappings</label><textarea id="swufp-custom" name="custom" rows="3" spellcheck="false"><?php echo esc_textarea(implode("\n",array_map(static fn($r)=>implode('|',[$r['kind'],$r['action'],$r['selector']]),$s['custom']))); ?></textarea><small>Optional; only for tested dedicated endpoints. Format: ajax|contact_action|form#contact. Prefer automatic discovery.</small></div></details><div class="swufp-bottom"><button class="swufp-btn swufp-btn-primary" type="submit" <?php disabled(!$tested||$emergency); ?>><?php echo $active?'Save protection settings':'Enable protection'; ?></button><small>Clear page caches after changes.</small></div></form></section>
        <details class="swufp-card"><summary>Diagnostics &amp; emergency recovery</summary><p>Latest verification event: <?php echo esc_html($health['code']??'None recorded'); ?></p><p>To disable SiteWorks without accessing WordPress, add to wp-config.php:</p><code class="swufp-code">define('SITEWORKS_UFP_DISABLE_PROTECTION', true);</code></details>
        <?php } elseif ($tab==='forms') { ?><div class="swufp-section-heading"><div><h2>Forms</h2><p>Visit your public pages while signed in to discover forms.</p></div><div class="swufp-actions"><a class="swufp-btn swufp-btn-secondary" href="<?php echo esc_url(home_url('/')); ?>" target="_blank" rel="noopener noreferrer">Visit website</a><a class="swufp-btn swufp-btn-secondary" data-swufp-tab="forms" href="<?php echo esc_url(self::url('forms')); ?>">Refresh forms</a><?php self::button('swufp_export','Export CSV'); self::button('swufp_clear_inventory','Clear'); ?></div></div><?php if ($native=Discovery::ddsi()) { ?><section class="swufp-card swufp-native"><h3>DDSi native form protection</h3><p><strong><?php echo $native['active']?'Native Turnstile configured':'Native Turnstile available but disabled'; ?></strong></p><p>The DDSi theme handles contact and employment applications, including file uploads and its own CAPTCHA validation. SiteWorks does not change those settings or add a second widget. Review the theme's Forms settings and test native hostname/action validation before using shared credentials.</p></section><?php } self::customPanel($s,$inv); ?><section class="swufp-card"><h3>Observed forms (<?php echo count($inv); ?>)</h3><p>Widget observations are not proof of successful server-side validation.</p><?php if (!$inv) { ?><p>No forms observed yet.</p><?php } else { ?><div class="swufp-table-wrap"><table class="swufp-table"><thead><tr><th>Page</th><th>Type</th><th>Status &amp; next step</th><th>Submission</th><th>Last seen</th></tr></thead><tbody><?php foreach ($inv as $r) { ?><tr><td><?php echo esc_html($r['path']); ?><small><?php echo esc_html($r['id']); ?></small></td><td><?php echo esc_html($r['type']); ?></td><td><strong><?php echo esc_html($r['status']); ?></strong><small><?php echo esc_html(Discovery::explanation($r)); ?></small></td><td><?php $meta=Discovery::metadata($r); echo esc_html($meta['method'].' · '.$meta['transport']); ?><small><?php echo esc_html('CAPTCHA: '.$meta['captcha'].($meta['files']?' · File upload':'')); ?></small></td><td><?php echo esc_html(wp_date('Y-m-d H:i',$r['seen'])); ?></td></tr><?php } ?></tbody></table></div><?php } ?></section>
        <?php } else { ?><section class="swufp-card swufp-update-card"><h3>Plugin updates</h3><?php Updates::panel(); ?><p><a href="<?php echo esc_url('https://github.com/'.Updates::repo().'/releases'); ?>" target="_blank" rel="noopener noreferrer">View GitHub releases</a></p></section><?php } ?><footer class="swufp-footer">SiteWorks <span>v<?php echo esc_html(SWUFP_VERSION); ?></span></footer></div><?php
    }
}
