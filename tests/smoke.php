<?php
// Isolated tests of security decisions. Does not bootstrap WordPress or form builders.
define('ABSPATH', __DIR__); define('SWUFP_VERSION','1.0.0');
class WP_Error { function __construct(private string $code,private string $message){} function get_error_code(){return $this->code;} function get_error_message(){return $this->message;} }
function is_wp_error($v){return $v instanceof WP_Error;}
function __($v,$domain=''){return $v;} function wp_unslash($v){return $v;} function wp_parse_url($v,$part=-1){return parse_url($v,$part);} function home_url($p){return 'https://example.com/';} function wp_salt($v){return 'test-only-salt';} function get_bloginfo($v){return '6.9';}
function get_option($k,$d=false){return $GLOBALS['options'][$k]??$d;} function update_option($k,$v,$a=false){$GLOBALS['options'][$k]=$v;} function get_site_option($k,$d=false){return $d;}
function wp_remote_post($url,$args){$GLOBALS['calls']++; if ($url!=='https://challenges.cloudflare.com/turnstile/v0/siteverify'||$args['redirection']!==0||!$args['sslverify']) throw new Exception('Unsafe endpoint');return $GLOBALS['response'];}
function wp_remote_retrieve_response_code($v){return $v['code'];} function wp_remote_retrieve_body($v){return $v['body'];}
require __DIR__.'/../siteworks-universal-form-protection/includes/config.php'; require __DIR__.'/../siteworks-universal-form-protection/includes/core.php';require __DIR__.'/../siteworks-universal-form-protection/includes/discovery.php'; require __DIR__.'/../siteworks-universal-form-protection/includes/updates.php'; require __DIR__.'/../siteworks-universal-form-protection/includes/custom.php';
use SiteWorks\FormProtection\{Settings,Verify,Updates,CustomForms,Discovery,DeveloperForm};
$keypair=sodium_crypto_sign_keypair(); define('SITEWORKS_UFP_RELEASE_PUBLIC_KEY',base64_encode(sodium_crypto_sign_publickey($keypair))); define('SITEWORKS_UFP_GITHUB_REPOSITORY','example/swufp');
$GLOBALS['options']=['swufp_settings'=>['site_key'=>'public','secret_key'=>'private','mode'=>'smart','adapters'=>['cf7','custom'],'auto_custom'=>['post:ia_submit_inquiry'=>['kind'=>'post','action'=>'ia_submit_inquiry']], 'fail_open'=>true]]; $GLOBALS['calls']=0;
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
// Dedicated custom handler tests: no public request can register a rule.
function apply_filters($name,$value){return $name==='swufp_dedicated_form_handlers'?[['kind'=>'ajax','action'=>'site_quote_request'],['kind'=>'post','action'=>'payment_checkout']]:$value;}
function add_action($hook,$callback,$priority=10){$GLOBALS['hooks'][$hook]=[$callback,$priority];}
function esc_html($s){return $s;}
function wp_die($message,$title='',$args=[]){throw new RuntimeException((string)($args['response']??500));}
function wp_send_json_error($data,$status){throw new RuntimeException((string)$status);}
check('Dedicated inquiry action recognized',CustomForms::safeAction('post','ia_submit_inquiry'));
foreach (['freepack_getinfo','site_get_info','site-get-info'] as $action) check('Get-info inquiry candidate '.$action,CustomForms::safeAction('post',$action));
foreach (['payment_getinfo','wp_getinfo','freepack_getinfo_save','freepack_getinformation','forgetinfo'] as $action) check('Excluded action '.$action,!CustomForms::safeAction('post',$action));
check('Transaction action excluded',!CustomForms::safeAction('post','ia_donation_request'));
check('Internal plugin action excluded',!CustomForms::safeAction('ajax','wpforms_contact'));
check('Unknown route excluded',!CustomForms::safeAction('rest','contact'));
check('Unsafe action syntax excluded',!CustomForms::safeAction('post','contact/submit'));
$_POST=['action'=>'unapproved_contact'];
CustomForms::register();
check('Approved POST handler registered for both auth states',isset($GLOBALS['hooks']['admin_post_ia_submit_inquiry'],$GLOBALS['hooks']['admin_post_nopriv_ia_submit_inquiry']));
check('Trusted code declaration registered',isset($GLOBALS['hooks']['wp_ajax_nopriv_site_quote_request']));
check('Unapproved request cannot register handler',!isset($GLOBALS['hooks']['admin_post_nopriv_unapproved_contact']));
check('Transaction declaration not enrolled',!isset($GLOBALS['hooks']['admin_post_nopriv_payment_checkout']));
check('Gate has earliest hook priority',$GLOBALS['hooks']['admin_post_nopriv_ia_submit_inquiry'][1]===PHP_INT_MIN);
$gate=$GLOBALS['hooks']['admin_post_nopriv_ia_submit_inquiry'][0];
$_SERVER['REQUEST_METHOD']='POST'; $_POST=[]; $blocked=false;
try{$gate();}catch(RuntimeException $e){$blocked=$e->getMessage()==='403';}
check('Direct approved-handler POST without token blocked',$blocked);
$_SERVER['REQUEST_METHOD']='GET';$blocked=false;
try{$gate();}catch(RuntimeException $e){$blocked=$e->getMessage()==='405';}
check('Non-POST approved-handler request blocked',$blocked);
$_SERVER['REQUEST_METHOD']='POST'; $_POST=[Verify::FIELD=>'test-token'];
mock(['success'=>true,'hostname'=>'example.com','action'=>Verify::action(CustomForms::scope('post','ia_submit_inquiry'))]);
$allowed=true;try{$gate();}catch(RuntimeException $e){$allowed=false;}
check('Approved handler accepts matching valid token',$allowed);
mock(['success'=>true,'hostname'=>'example.com','action'=>Verify::action('custom:post:another_contact')]);$blocked=false;
try{$gate();}catch(RuntimeException $e){$blocked=$e->getMessage()==='403';}
check('Cross-handler token rejected',$blocked);
$GLOBALS['options']['swufp_custom_holds']=['post:ia_submit_inquiry'=>['reason'=>'Possible conflict','time'=>time()]];
$reflection=new ReflectionProperty(CustomForms::class,'resolved'); $reflection->setValue(null,null);
$held=CustomForms::rules(); check('Safety hold excludes approved handler',!in_array('ia_submit_inquiry',array_column($held,'action'),true));
check('Safety hold preserves independent trusted handler',in_array('site_quote_request',array_column($held,'action'),true));
$GLOBALS['hooks']=[]; CustomForms::register(); check('Safety-held handler has no validation hook',!isset($GLOBALS['hooks']['admin_post_nopriv_ia_submit_inquiry']));
$GLOBALS['options']['swufp_settings']['auto_custom']['post:freepack_getinfo']=['kind'=>'post','action'=>'freepack_getinfo'];(new ReflectionProperty(Settings::class,'cached'))->setValue(null,null);$reflection->setValue(null,null);CustomForms::register();
check('Approved FreePack handler registered for both auth states',isset($GLOBALS['hooks']['admin_post_freepack_getinfo'],$GLOBALS['hooks']['admin_post_nopriv_freepack_getinfo']));
$freepackGate=$GLOBALS['hooks']['admin_post_nopriv_freepack_getinfo'][0];$_SERVER['REQUEST_METHOD']='POST';$_POST=[];$blocked=false;try{$freepackGate();}catch(RuntimeException $e){$blocked=$e->getMessage()==='403';}check('FreePack direct POST without token rejected',$blocked);
$_POST=[Verify::FIELD=>'test-token'];mock(['success'=>true,'hostname'=>'example.com','action'=>Verify::action(CustomForms::scope('post','freepack_getinfo'))]);$allowed=true;try{$freepackGate();}catch(RuntimeException $e){$allowed=false;}check('FreePack matching token allowed',$allowed);

// Discovery is read-only and does not grant handler authorization.
function get_template(){return $GLOBALS['theme']??'other';}
function is_page($pages){return in_array($GLOBALS['page']??'',(array)$pages,true);}
function ddsi_turnstile_active(){return $GLOBALS['native_active']??false;}
function ddsi_turnstile_widget(){} function ddsi_turnstile_verify(){} function ddsi_form_security_errors(){}
$GLOBALS['theme']='ddsi-custom';$GLOBALS['page']='contact';
check('DDSi native support detected while disabled',Discovery::ddsi()===['name'=>'DDSi theme','active'=>false]);
check('Native provider is scoped to contact and careers',count(Discovery::nativeForPage())===1);$GLOBALS['page']='checkout';
check('Native provider does not apply to checkout',Discovery::nativeForPage()===[]);
$GLOBALS['page']='careers';$GLOBALS['native_active']=true;
check('Native active state reported without keys',Discovery::nativeForPage()[0]['active']===true&&count(Discovery::nativeForPage()[0])===3);
$GLOBALS['theme']='other';check('Theme with unrelated slug not classified as DDSi',Discovery::ddsi()===null);
check('Admin toolbar observation filtered',Discovery::noise('/contact/','adminbarsearch')&&!Discovery::noise('/contact/','contact'));
check('Invalid metadata normalized',Discovery::metadata(['method'=>['x'],'transport'=>'bad','captcha'=>'secret','reason'=>'bad','files'=>'yes'])===['method'=>'UNKNOWN','transport'=>'unknown','captcha'=>'Unknown','reason'=>'unknown','files'=>false]);
check('Old records are not represented as newly verified',str_contains(Discovery::explanation(['status'=>'Unclassified']),'Previous observation'));
check('Developer API leaves forms alone unless explicitly selected',DeveloperForm::validate('theme_contact')===true);
$GLOBALS['options']['swufp_settings']['adapters'][]='developer';(new ReflectionProperty(Settings::class,'cached'))->setValue(null,null);
check('Explicit developer opt-in requires token',is_wp_error(DeveloperForm::validate('theme_contact',false,'')));
mock(['success'=>true,'hostname'=>'example.com','action'=>Verify::action('developer:theme_contact')]);
check('Developer handler accepts matching token',DeveloperForm::validate('theme_contact',false,'token')===true);
mock(['success'=>true,'hostname'=>'example.com','action'=>Verify::action('developer:other')]);
check('Developer handler rejects token from another form',is_wp_error(DeveloperForm::validate('theme_contact',false,'token')));
check('Trusted handler preserves existing native CAPTCHA',DeveloperForm::validate('theme_contact',true,'')===true&&DeveloperForm::render('theme_contact',true)==='');
check('Developer form identifier validated',is_wp_error(DeveloperForm::validate('bad/id',false,'')));
$GLOBALS['options']['swufp_settings']['exclusions']=['developer:theme_contact'];(new ReflectionProperty(Settings::class,'cached'))->setValue(null,null);
check('Developer form exclusion preserves original submission',DeveloperForm::validate('theme_contact',false,'')===true);
$GLOBALS['options']['swufp_settings']['mode']='discovery';(new ReflectionProperty(Settings::class,'cached'))->setValue(null,null);
check('Discovery mode developer API has no enforcement',DeveloperForm::validate('other',false,'')===true&&DeveloperForm::render('other')==='');
// Preview rules render but never install a submission gate. Existing rules remain enforcing.
$GLOBALS['options']['swufp_settings']['mode']='smart';$GLOBALS['options']['swufp_settings']['adapters']=['custom'];
$GLOBALS['options']['swufp_custom_holds']=[];
$GLOBALS['options']['swufp_settings']['auto_custom']=['post:freepack_getinfo'=>['kind'=>'post','action'=>'freepack_getinfo','preview'=>true],'post:site_contact'=>['kind'=>'post','action'=>'site_contact']];
(new ReflectionProperty(Settings::class,'cached'))->setValue(null,null);$reflection->setValue(null,null);$GLOBALS['hooks']=[];CustomForms::register();
$previewRules=array_column(CustomForms::rules(),null,'action');check('Preview remains available to frontend renderer',!empty($previewRules['freepack_getinfo']['preview']));
check('Preview does not register a blocking submission hook',!isset($GLOBALS['hooks']['admin_post_nopriv_freepack_getinfo'])&&!isset($GLOBALS['hooks']['admin_post_freepack_getinfo']));
check('Existing enforcing rule unaffected by preview',isset($GLOBALS['hooks']['admin_post_nopriv_site_contact']));
check('Trusted declaration stays enforcing',isset($GLOBALS['hooks']['wp_ajax_nopriv_site_quote_request']));
echo "$count assertions passed\n";
