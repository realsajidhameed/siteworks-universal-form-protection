<?php
// CLI-only mocked renderer for browser QA; never shipped in the plugin ZIP.
if (PHP_SAPI!=='cli') exit;
define('ABSPATH',__DIR__);define('SWUFP_VERSION','1.0.6');define('SWUFP_FILE',__FILE__);
function current_user_can($cap){return true;} function wp_unslash($v){return $v;} function sanitize_text_field($v){return trim(strip_tags($v));} function wp_parse_url($v,$part=-1){return parse_url($v,$part);} function home_url($p='/'){return 'http://127.0.0.1:8765/';} function wp_salt($v){return 'test';}
function get_option($k,$d=false){return $GLOBALS['options'][$k]??$d;} function get_site_option($k,$d=false){return $d;} function get_site_transient($k){return false;}
function apply_filters($name,$value){return $value;}
function admin_url($p){return 'http://127.0.0.1:8765/wp-admin/'.$p;} function add_query_arg($a,$url){return $url.'?'.http_build_query($a);} function wp_date($f,$ts){return date($f,$ts);}
function esc_html($v){return htmlspecialchars((string)$v,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');} function esc_attr($v){return esc_html($v);} function esc_url($v){return esc_html($v);} function esc_textarea($v){return esc_html($v);}
function wp_nonce_field($a){echo '<input type="hidden" name="_wpnonce" value="'.esc_attr($a).'">';}
function checked($a,$b=true,$echo=true){$s=$a==$b?'checked="checked"':'';if($echo)echo $s;return $s;} function selected($a,$b=true,$echo=true){$s=$a==$b?'selected="selected"':'';if($echo)echo $s;return $s;} function disabled($a,$b=true,$echo=true){$s=$a==$b?'disabled="disabled"':'';if($echo)echo $s;return $s;}
require __DIR__.'/../siteworks-universal-form-protection/includes/config.php';require __DIR__.'/../siteworks-universal-form-protection/includes/core.php';require __DIR__.'/../siteworks-universal-form-protection/includes/discovery.php';require __DIR__.'/../siteworks-universal-form-protection/includes/integrations.php';require __DIR__.'/../siteworks-universal-form-protection/includes/custom.php';require __DIR__.'/../siteworks-universal-form-protection/includes/admin.php';require __DIR__.'/../siteworks-universal-form-protection/includes/updates.php';
use SiteWorks\FormProtection\{Settings,Admin};
$phase=$argv[2]??'empty';$_GET=['tab'=>$argv[1]??'overview','swufp_notice'=>$argv[3]??''];$s=Settings::defaults();
if ($phase!=='empty') {$s['site_key']='public-test-key';$s['secret_key']='NEVER_RENDER_THIS_SECRET';}
if ($phase==='active') {$s['mode']='smart';$s['adapters']=['custom'];}
$GLOBALS['options']=['swufp_settings'=>$s,'swufp_inventory'=>['mock-record'=>['path'=>'/contact/','type'=>'Custom','id'=>'contact','status'=>'Custom handler candidate','kind'=>'post','handler'=>'site_contact','seen'=>time()]]];
if (in_array($phase,['verified','active'],true)) $GLOBALS['options']['swufp_tested']=Settings::fingerprint('public-test-key','NEVER_RENDER_THIS_SECRET','127.0.0.1');
(new Admin())->page();
