<?php
namespace SiteWorks\FormProtection;
defined('ABSPATH') || exit;
final class Updates {
    const ZIP='siteworks-universal-form-protection.zip';
    const ROOT='siteworks-universal-form-protection/';
    public static function repo(): string { return defined('SITEWORKS_UFP_GITHUB_REPOSITORY')?(string)SITEWORKS_UFP_GITHUB_REPOSITORY:RELEASE_REPOSITORY; }
    public static function publicKey(): string { return defined('SITEWORKS_UFP_RELEASE_PUBLIC_KEY')?(string)SITEWORKS_UFP_RELEASE_PUBLIC_KEY:RELEASE_PUBLIC_KEY; }
    public static function ready(): bool { return preg_match('~^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$~D',self::repo())===1 && function_exists('sodium_crypto_sign_verify_detached') && strlen((string)base64_decode(self::publicKey(),true))===32 && class_exists('ZipArchive'); }
    public function register(): void {
        add_filter('update_plugins_github.com',[$this,'offer'],10,4);
        add_filter('upgrader_pre_download',[$this,'download'],PHP_INT_MAX,4);
        add_action('admin_post_swufp_check_updates',[$this,'manual']);
        add_action('wp_ajax_swufp_check_updates',[$this,'manual']);
    }
    private static function failure(string $msg): \WP_Error { return new \WP_Error('swufp_update',$msg); }
    private static function asset(string $tag,string $name): string { return 'https://github.com/'.self::repo().'/releases/download/'.$tag.'/'.$name; }
    private static function allowed(string $url): bool {
        $p=wp_parse_url($url); if (!is_array($p)||($p['scheme']??'')!=='https'||isset($p['user'])||isset($p['pass'])||isset($p['port'])) return false;
        return in_array(strtolower($p['host']??''),['github.com','api.github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'],true);
    }
    private static function get(string $url,int $limit,?string $file=null): array|\WP_Error {
        // Follow only absolute HTTPS redirects to known GitHub release infrastructure.
        for ($i=0;$i<4;$i++) {
            if (!self::allowed($url)) return self::failure('Unsafe update URL.');
            $args=['timeout'=>$file?30:8,'redirection'=>0,'sslverify'=>true,'limit_response_size'=>$limit,'headers'=>['Accept'=>'application/octet-stream','User-Agent'=>'SiteWorks-Form-Protection/'.SWUFP_VERSION]];
            if (str_starts_with($url,'https://api.github.com/')) $args['headers']['Accept']='application/vnd.github+json';
            if ($file) { $args['stream']=true; $args['filename']=$file; }
            $r=wp_safe_remote_get($url,$args); if (is_wp_error($r)) return self::failure('GitHub request failed.');
            $code=wp_remote_retrieve_response_code($r);
            if (in_array($code,[301,302,303,307,308],true)) { $url=wp_remote_retrieve_header($r,'location'); if (!is_string($url)) return self::failure('Invalid redirect.'); continue; }
            return $code===200?$r:self::failure('GitHub returned HTTP '.(int)$code.'.');
        }
        return self::failure('Too many update redirects.');
    }
    public static function validateManifest(string $raw,string $signature,string $tag): array|\WP_Error {
        $key=base64_decode(self::publicKey(),true); $sig=base64_decode(trim($signature),true);
        if (!is_string($key)||strlen($key)!==32||!is_string($sig)||strlen($sig)!==64||!function_exists('sodium_crypto_sign_verify_detached')||!sodium_crypto_sign_verify_detached($sig,$raw,$key)) return self::failure('Release signature is invalid.');
        $m=json_decode($raw,true); if (!is_array($m)||($m['repository']??null)!==self::repo()||($m['slug']??null)!==rtrim(self::ROOT,'/')||($m['tag']??null)!==$tag||($m['version']??null)!==substr($tag,1)||($m['filename']??null)!==self::ZIP||!preg_match('/^v\d+\.\d+\.\d+$/D',$tag)||!is_string($m['sha256']??null)||!preg_match('/^[a-f0-9]{64}$/D',$m['sha256'])) return self::failure('Release manifest identity is invalid.');
        foreach (['requires_php','requires_wp'] as $k) if (!is_string($m[$k]??null)||!preg_match('/^\d+\.\d+(?:\.\d+)?$/D',$m[$k])) return self::failure('Invalid compatibility metadata.');
        if (version_compare(PHP_VERSION,$m['requires_php'],'<')||version_compare(get_bloginfo('version'),$m['requires_wp'],'<')) return self::failure('Release is incompatible with this site.');
        return $m;
    }
    private static function manifest(string $tag): array|\WP_Error {
        if (!preg_match('/^v\d+\.\d+\.\d+$/D',$tag)) return self::failure('Not a stable release tag.');
        $m=self::get(self::asset($tag,'release-manifest.json'),32768); if (is_wp_error($m)) return $m;
        $s=self::get(self::asset($tag,'release-manifest.sig'),1024); if (is_wp_error($s)) return $s;
        return self::validateManifest(wp_remote_retrieve_body($m),wp_remote_retrieve_body($s),$tag);
    }
    public static function latest(): array|\WP_Error {
        if (!self::ready()) return self::failure('Updates require the pinned repository, signing public key, PHP Sodium and ZipArchive.');
        $cache=get_site_transient('swufp_release'); if (is_array($cache)) return isset($cache['error'])?self::failure($cache['error']):$cache;
        $r=self::get('https://api.github.com/repos/'.self::repo().'/releases/latest',262144);
        if (!is_wp_error($r)) {
            $release=json_decode(wp_remote_retrieve_body($r),true);
            if (is_array($release)&&($release['draft']??true)===false&&($release['prerelease']??true)===false&&is_string($release['tag_name']??null)) $r=self::manifest($release['tag_name']);
            else $r=self::failure('No published stable release.');
        }
        if (is_wp_error($r)) { set_site_transient('swufp_release',['error'=>$r->get_error_message()],1800); return $r; }
        set_site_transient('swufp_release',$r,43200+wp_rand(0,1800)); return $r;
    }
    public function offer($update,$pluginData,$file,$locales) {
        if ($file!==plugin_basename(SWUFP_FILE)) return $update;
        // WordPress invokes update checks in admin/cron/CLI, not this plugin on frontend requests.
        if (!is_admin()&&!wp_doing_cron()&&!(defined('WP_CLI')&&WP_CLI)) return $update;
        $m=self::latest(); if (is_wp_error($m)||version_compare($m['version'],SWUFP_VERSION,'<=')) return false;
        return ['id'=>$pluginData['UpdateURI'],'slug'=>rtrim(self::ROOT,'/'),'version'=>$m['version'],'url'=>'https://github.com/'.self::repo().'/releases/tag/'.$m['tag'],'package'=>self::asset($m['tag'],self::ZIP),'requires_php'=>$m['requires_php'],'requires'=>$m['requires_wp']];
    }
    public function download($reply,$package,$upgrader,$extra) {
        $prefix='https://github.com/'.self::repo().'/releases/download/';
        $own=($extra['plugin']??'')===plugin_basename(SWUFP_FILE) || (is_string($package)&&str_starts_with($package,$prefix)&&str_ends_with($package,'/'.self::ZIP));
        if (!$own) return $reply;
        if (!self::ready()||!is_string($package)||!preg_match('~^'.preg_quote($prefix,'~').'(v\d+\.\d+\.\d+)/'.preg_quote(self::ZIP,'~').'$~D',$package,$matches)||version_compare(substr($matches[1],1),SWUFP_VERSION,'<=')) return self::failure('Untrusted or non-upgrade SiteWorks package.');
        $m=self::manifest($matches[1]); if (is_wp_error($m)) return $m;
        $temp=wp_tempnam(self::ZIP); if (!$temp) return self::failure('Unable to create a temporary update file.');
        $r=self::get($package,20*1024*1024,$temp);
        if (is_wp_error($r)||!is_file($temp)||!hash_equals($m['sha256'],(string)hash_file('sha256',$temp))||!self::safeZip($temp,$m['version'])) { @unlink($temp); return self::failure('Package signature, hash or archive validation failed.'); }
        return $temp;
    }
    public static function safeZip(string $file,string $version): bool {
        $z=new \ZipArchive(); if ($z->open($file)!==true) return false;
        try {
            if ($z->numFiles<1||$z->numFiles>1000) return false; $total=0;$names=[];
            for ($i=0;$i<$z->numFiles;$i++) {
                $s=$z->statIndex($i); if (!$s) return false; $name=$s['name']; $total+=(int)$s['size'];
                if ($total>40*1024*1024||!str_starts_with($name,self::ROOT)||str_contains($name,'\\')||str_contains($name,':')||preg_match('~(?:^|/)\.\.?(/|$)~',$name)||isset($names[$name])) return false;
                $names[$name]=true; $ops=0;$attr=0; if ($z->getExternalAttributesIndex($i,$ops,$attr)&&(($attr>>16)&0170000)===0120000) return false;
            }
            $main=$z->getFromName(self::ROOT.'siteworks-universal-form-protection.php',8192);
            return is_string($main)&&preg_match('/^\s*\*\s*Plugin Name:\s*SiteWorks Universal Form Protection\s*$/m',$main)&&preg_match('/^\s*\*\s*Version:\s*'.preg_quote($version,'/').'\s*$/m',$main);
        } finally { $z->close(); }
    }
    public function manual(): void {
        if (($_SERVER['REQUEST_METHOD']??'')!=='POST') wp_die('POST required.','',['response'=>405]);
        if (!current_user_can('update_plugins')||!current_user_can('manage_options')) wp_die('Forbidden.','',['response'=>403]); check_admin_referer('swufp_check_updates');
        delete_site_transient('swufp_release'); delete_site_transient('update_plugins'); wp_update_plugins();
        if (wp_doing_ajax()) wp_send_json_success(['tab'=>'updates','notice'=>'checked']);
        wp_safe_redirect(add_query_arg(['page'=>'swufp','tab'=>'updates','swufp_notice'=>'checked'],admin_url('options-general.php'))); exit;
    }
    public static function panel(): void {
        $ready=self::ready();
        echo '<dl class="swufp-facts swufp-update-facts"><div><dt>Installed version</dt><dd>v'.esc_html(SWUFP_VERSION).'</dd></div><div><dt>GitHub repository</dt><dd>'.esc_html(self::repo()).'</dd></div><div><dt>Update verification</dt><dd><span class="swufp-pill '.($ready?'is-good':'is-caution').'">'.($ready?'Configured':'Not configured').'</span></dd></div></dl>';
        if (!$ready) { echo '<dl class="swufp-facts">'; foreach (['Signing public key'=>strlen((string)base64_decode(self::publicKey(),true))===32,'PHP Sodium'=>function_exists('sodium_crypto_sign_verify_detached'),'PHP ZipArchive'=>class_exists('ZipArchive'),'Repository identity'=>preg_match('~^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$~D',self::repo())===1] as $label=>$ok) echo '<div><dt>'.esc_html($label).'</dt><dd>'.($ok?'Ready':'Missing or invalid').'</dd></div>'; echo '</dl>'; echo '<div class="swufp-alert is-warning"><strong>Update verification is not ready.</strong> A pinned signing public key, PHP Sodium and ZipArchive are required. See the release setup guide. Unverified updates are not accepted.</div>'; return; }
        if (!current_user_can('update_plugins')) { echo '<p>Updates are managed by an administrator with plugin-update permission.</p>'; return; }
        $m=get_site_transient('swufp_release');
        if (is_array($m)&&isset($m['error'])) echo '<div class="swufp-alert is-warning">'.esc_html($m['error']).'</div>';
        elseif (is_array($m)&&isset($m['version'])) echo '<p>Latest verified compatible release: <strong>v'.esc_html($m['version']).'</strong></p>';
        else echo '<p>No recent cached release check. Use Check for Updates to refresh.</p>';
        echo '<div class="swufp-actions"><form method="post" action="'.esc_url(admin_url('admin-post.php')).'" class="swufp-inline"><input type="hidden" name="action" value="swufp_check_updates">'; wp_nonce_field('swufp_check_updates'); echo '<button type="submit" class="swufp-btn swufp-btn-secondary">Check for Updates</button></form>';
        $updates=get_site_transient('update_plugins'); $file=plugin_basename(SWUFP_FILE);
        if (is_object($updates)&&isset($updates->response[$file])) { $url=wp_nonce_url(self_admin_url('update.php?action=upgrade-plugin&plugin='.rawurlencode($file)),'upgrade-plugin_'.$file); echo '<a class="swufp-btn swufp-btn-primary" href="'.esc_url($url).'">Update Now</a>'; }
        echo '</div>';
    }
}
