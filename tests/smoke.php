<?php
// Isolated tests of security decisions. Does not bootstrap WordPress or form builders.
define('ABSPATH', __DIR__); define('SWUFP_VERSION','1.0.0');
class WP_Error { function __construct(private string $code,private string $message){} function get_error_code(){return $this->code;} function get_error_message(){return $this->message;} }
function is_wp_error($v){return $v instanceof WP_Error;}
function __($v,$domain=''){return $v;} function wp_unslash($v){return $v;} function wp_parse_url($v,$part=-1){return parse_url($v,$part);} function home_url($p){return 'https://example.com/';} function wp_salt($v){return 'test-only-salt';} function get_bloginfo($v){return '6.9';}
function get_option($k,$d=false){return $GLOBALS['options'][$k]??$d;} function update_option($k,$v,$a=false){$GLOBALS['options'][$k]=$v;} function get_site_option($k,$d=false){return $d;}
function wp_remote_post($url,$args){$GLOBALS['calls']++; if ($url!=='https://challenges.cloudflare.com/turnstile/v0/siteverify'||$args['redirection']!==0||!$args['sslverify']) throw new Exception('Unsafe endpoint');return $GLOBALS['response'];}
function wp_remote_retrieve_response_code($v){return $v['code'];} function wp_remote_retrieve_body($v){return $v['body'];}
require __DIR__.'/../siteworks-universal-form-protection/includes/config.php'; require __DIR__.'/../siteworks-universal-form-protection/includes/core.php'; require __DIR__.'/../siteworks-universal-form-protection/includes/updates.php';
use SiteWorks\FormProtection\{Settings,Verify,Updates};
$keypair=sodium_crypto_sign_keypair(); define('SITEWORKS_UFP_RELEASE_PUBLIC_KEY',base64_encode(sodium_crypto_sign_publickey($keypair))); define('SITEWORKS_UFP_GITHUB_REPOSITORY','example/swufp');
$GLOBALS['options']=['swufp_settings'=>['site_key'=>'public','secret_key'=>'private','mode'=>'smart','adapters'=>['cf7'],'fail_open'=>true]]; $GLOBALS['calls']=0;
$count=0; function check($name,$ok){global $count; if(!$ok){fwrite(STDERR,"FAIL $name\n");exit(1);} $count++;echo "PASS $name\n";}
check('No enforcement before credentials tested',!Settings::active()); $GLOBALS['options']['swufp_tested']=Settings::fingerprint('public','private','example.com'); check('Enforcement after credential verification',Settings::active());
check('Existing CAPTCHA field recognized',Settings::existing([['field_type'=>'recaptcha_v3']])); check('Existing WPForms option recognized',Settings::existing([],['recaptcha'=>'1'])); check('Normal form not classified as CAPTCHA',!Settings::existing([['type'=>'email']]));
check('Missing token rejected without network call',is_wp_error(Verify::check('cf7:1',''))&&$GLOBALS['calls']===0); check('Oversized token rejected without network call',is_wp_error(Verify::check('cf7:1',str_repeat('x',2049)))&&$GLOBALS['calls']===0);
function mock($body,$code=200){$GLOBALS['response']=['code'=>$code,'body'=>json_encode($body)];}
$valid=['success'=>true,'hostname'=>'example.com','action'=>Verify::action('cf7:1')]; mock($valid); check('Valid token and context accepted',Verify::check('cf7:1','token')===true);
mock(array_replace($valid,['hostname'=>'bad.example'])); check('Wrong hostname rejected',is_wp_error(Verify::check('cf7:1','token')));
mock(array_replace($valid,['action'=>'wrong'])); check('Wrong action rejected',is_wp_error(Verify::check('cf7:1','token')));
mock(['success'=>false,'error-codes'=>['timeout-or-duplicate']]); check('Replay/expiry rejected even with availability policy',is_wp_error(Verify::check('cf7:1','token',true)));
mock(['success'=>false,'error-codes'=>['invalid-input-secret']]); check('Invalid secret not outage',is_wp_error(Verify::check('cf7:1','token',true)));
mock([],503); check('Sensitive endpoint fails closed during outage',is_wp_error(Verify::check('core:login','token'))); check('Explicit contact availability policy works',Verify::check('cf7:1','token',true)===true); check('Missing token never accepted in outage',is_wp_error(Verify::check('cf7:1','',true)));
$manifest=['repository'=>'example/swufp','slug'=>'siteworks-universal-form-protection','tag'=>'v1.0.1','version'=>'1.0.1','filename'=>Updates::ZIP,'sha256'=>str_repeat('a',64),'requires_php'=>'8.2','requires_wp'=>'6.5'];
function signed($m){global $keypair;$raw=json_encode($m);return [$raw,base64_encode(sodium_crypto_sign_detached($raw,sodium_crypto_sign_secretkey($keypair)))];}
[$raw,$sig]=signed($manifest); check('Signed manifest accepted',is_array(Updates::validateManifest($raw,$sig,'v1.0.1'))); check('Tampered manifest rejected',is_wp_error(Updates::validateManifest($raw.' ',$sig,'v1.0.1'))); check('Wrong tag rejected',is_wp_error(Updates::validateManifest($raw,$sig,'v1.0.2')));
[$raw,$sig]=signed(array_replace($manifest,['repository'=>'attacker/swufp'])); check('Wrong repository rejected',is_wp_error(Updates::validateManifest($raw,$sig,'v1.0.1')));
[$raw,$sig]=signed(array_replace($manifest,['requires_php'=>'99.0'])); check('Incompatible PHP rejected',is_wp_error(Updates::validateManifest($raw,$sig,'v1.0.1')));
if(class_exists('ZipArchive')) { $file=tempnam(sys_get_temp_dir(),'swufp'); $z=new ZipArchive();$z->open($file,ZipArchive::OVERWRITE);$z->addFromString(Updates::ROOT.'siteworks-universal-form-protection.php',"<?php\n/**\n * Plugin Name: SiteWorks Universal Form Protection\n * Version: 1.0.1\n */\n");$z->close();check('Valid archive accepted',Updates::safeZip($file,'1.0.1'));$z->open($file);$z->addFromString(Updates::ROOT.'../evil.php','bad');$z->close();check('Traversal archive rejected',!Updates::safeZip($file,'1.0.1'));unlink($file); } else echo "SKIP ZipArchive runtime tests: PHP extension not installed\n";
echo "$count assertions passed\n";
