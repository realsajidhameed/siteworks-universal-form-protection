<?php
// Isolated WordPress API stubs; no live WordPress integration is simulated.
define('ABSPATH',__DIR__); define('SWUFP_VERSION','1.0.6');
class JsonResult extends RuntimeException { public function __construct(public array $data){parent::__construct('json');} }
function wp_send_json_success($data=[]){throw new JsonResult($data);}
function wp_send_json_error($data=[],$status=400){throw new RuntimeException('ajax-'.$status);}
class WP_Error { function __construct(private string $code,private string $message){} function get_error_message(){return $this->message;} }
function is_wp_error($v){return $v instanceof WP_Error;} function __($v,$domain=''){return $v;}
function wp_remote_post($url,$args){return ['code'=>200,'body'=>json_encode($GLOBALS['mock_verify']??[])];}
function wp_remote_retrieve_response_code($v){return $v['code'];} function wp_remote_retrieve_body($v){return $v['body'];}
function current_user_can($cap){return $GLOBALS['allowed']??true;}
function wp_die($msg,$title='',$args=[]){throw new RuntimeException('denied');}
function check_admin_referer($a){if (($_POST['_wpnonce']??'')!==$a) throw new RuntimeException('nonce');}
function check_ajax_referer($a,$field){if (($_POST[$field]??'')!==$a) throw new RuntimeException('nonce');}
function wp_doing_ajax(){return true;}
function wp_unslash($v){return $v;} function sanitize_text_field($v){return trim(strip_tags($v));} function wp_parse_url($url,$part=-1){return parse_url($url,$part);} function home_url($p='/'){return 'https://example.com/';} function wp_salt($v){return 'test';}
function get_option($k,$default=false){return $GLOBALS['options'][$k]??$default;} function get_site_option($k,$default=false){return $default;} function update_option($k,$v,$autoload=false){$GLOBALS['options'][$k]=$v;} function delete_option($k){unset($GLOBALS['options'][$k]);}
function apply_filters($name,$value){return $value;}
function admin_url($p){return 'https://example.com/wp-admin/'.$p;} function add_query_arg($a,$url){return $url.'?'.http_build_query($a);}
require __DIR__.'/../siteworks-universal-form-protection/includes/core.php';require __DIR__.'/../siteworks-universal-form-protection/includes/discovery.php';require __DIR__.'/../siteworks-universal-form-protection/includes/integrations.php';require __DIR__.'/../siteworks-universal-form-protection/includes/custom.php';require __DIR__.'/../siteworks-universal-form-protection/includes/admin.php';
use SiteWorks\FormProtection\{Settings,Admin};
$_SERVER['REQUEST_METHOD']='POST';$admin=new Admin();$count=0;function check($name,$ok){global $count;if(!$ok){fwrite(STDERR,"FAIL $name\n");exit(1);}$count++;echo "PASS $name\n";}
function fresh(){(new ReflectionProperty(Settings::class,'cached'))->setValue(null,null);}
function request($method,$nonce,$post){global $admin;fresh();$_POST=['_wpnonce'=>$nonce]+$post;try{$admin->$method();}catch(JsonResult $r){return $r->data;}throw new Exception('Missing response');}
$GLOBALS['options']=['swufp_settings'=>array_replace(Settings::defaults(),['site_key'=>'site','secret_key'=>'secret','mode'=>'smart','adapters'=>['cf7'],'custom'=>[]]),'swufp_tested'=>Settings::fingerprint('site','secret','example.com')];
$r=request('credentials','swufp_credentials',['site_key'=>'site','secret_key'=>'','appearance'=>'always','theme'=>'auto']);check('Appearance-only save keeps existing verified protection',$r['notice']==='saved'&&get_option('swufp_settings')['mode']==='smart'&&get_option('swufp_settings')['secret_key']==='secret');
$r=request('credentials','swufp_credentials',['site_key'=>'site2','secret_key'=>'','theme'=>'auto']);check('Changed credentials pause enforcement without erasing integrations',$r['notice']==='credentials_saved'&&get_option('swufp_settings')['mode']==='discovery'&&get_option('swufp_settings')['adapters']===['cf7']);
$r=request('protection','swufp_protection',['adapters'=>['cf7'],'tested_ack'=>'1']);check('Unverified keys cannot enable protection',$r['notice']==='needs_keys'&&!empty($r['error']));
$GLOBALS['options']['swufp_tested']=Settings::fingerprint('site2','secret','example.com');
$r=request('protection','swufp_protection',['adapters'=>[],'tested_ack'=>'1']);check('No selected integrations rejected',$r['notice']==='needs_adapters');
$r=request('protection','swufp_protection',['adapters'=>['cf7']]);check('Initial enable needs review',$r['notice']==='needs_review');
$r=request('protection','swufp_protection',['adapters'=>['cf7'],'tested_ack'=>'1']);check('Reviewed verified configuration enables protection',$r['notice']==='enabled'&&get_option('swufp_settings')['mode']==='smart');
$r=request('protection','swufp_protection',['adapters'=>['cf7']]);check('Ordinary settings save does not repeat review',$r['notice']==='enabled');
$r=request('protection','swufp_protection',['adapters'=>['cf7','login']]);check('New sensitive integration needs review',$r['notice']==='needs_review'&&get_option('swufp_settings')['adapters']===['cf7']);
$r=request('protection','swufp_protection',['adapters'=>['cf7'],'tested_ack'=>'1','custom'=>'post|payment_checkout|form#pay']);check('Unsafe new developer mapping rejected',$r['notice']==='invalid');
$denied=false;try{request('pause','wrong',[]);}catch(RuntimeException $e){$denied=$e->getMessage()==='nonce';}check('Invalid nonce prevents change',$denied&&get_option('swufp_settings')['mode']==='smart');
$GLOBALS['allowed']=false;$denied=false;try{request('pause','swufp_pause',[]);}catch(RuntimeException $e){$denied=$e->getMessage()==='denied';}check('Unauthorized settings action denied',$denied);$GLOBALS['allowed']=true;
$GLOBALS['options']['swufp_settings']['auto_custom']=['post:site_contact'=>['kind'=>'post','action'=>'site_contact']];fresh();$_POST=['nonce'=>'swufp_inventory','items'=>json_encode([['path'=>'/contact/','type'=>'Custom','id'=>'form','status'=>'Possible conflict','kind'=>'post','handler'=>'site_contact']])];try{$admin->inventory();}catch(JsonResult $r){}check('Conflicting observation creates persistent safety hold',isset(get_option('swufp_custom_holds',[])['post:site_contact']));
request('clear','swufp_clear_inventory',[]);check('Clearing observations does not silently clear hold',isset(get_option('swufp_custom_holds',[])['post:site_contact']));
$r=request('pause','swufp_pause',[]);check('Pause leaves keys and adapters intact',$r['notice']==='paused'&&get_option('swufp_settings')['mode']==='discovery'&&get_option('swufp_settings')['site_key']==='site2');
fresh();$_POST=['nonce'=>'swufp_inventory','items'=>json_encode([
['path'=>'/contact/','type'=>'Custom','id'=>'adminbarsearch','status'=>'Excluded'],
['path'=>'/contact/','type'=>'Custom','id'=>'intake','status'=>'Native CAPTCHA available','method'=>'POST','transport'=>'same-page','captcha'=>'None','reason'=>'native_available','files'=>false],
['path'=>'/careers/','type'=>'Custom','id'=>'job','status'=>'Unclassified','method'=>'POST','transport'=>'same-page','captcha'=>'None','reason'=>'same_page','files'=>true],
['path'=>'/quote/','type'=>'Bricks','id'=>'quote','status'=>'Unclassified','method'=>'POST','transport'=>'javascript','captcha'=>'None','reason'=>'builder'],
])];try{$admin->inventory();}catch(JsonResult $r){}
$rows=array_values(get_option('swufp_inventory',[]));check('Toolbar search never retained',!in_array('adminbarsearch',array_column($rows,'id'),true));
$byId=array_column($rows,null,'id');check('Native and same-page diagnostics retained',$byId['intake']['reason']==='native_available'&&$byId['job']['files']===true&&$byId['job']['transport']==='same-page');
check('Additional form builder retained',$byId['quote']['type']==='Bricks');
check('Read-only discovery cannot enable protection',get_option('swufp_settings')['mode']==='discovery');
$GLOBALS['options']['swufp_settings']['mode']='smart';fresh();
$_POST=['nonce'=>'swufp_inventory','items'=>json_encode([['path'=>'/','type'=>'Custom','id'=>'freepack','status'=>'Custom handler candidate','kind'=>'post','handler'=>'freepack_getinfo','method'=>'POST','transport'=>'admin-post','captcha'=>'None','reason'=>'candidate']])];try{$admin->inventory();}catch(JsonResult $r){}
$id=hash('sha256','/|Custom|freepack');
check('FreePack candidate retained without auto-enrollment',get_option('swufp_inventory')[$id]['handler']==='freepack_getinfo'&&!isset(get_option('swufp_settings')['auto_custom']['post:freepack_getinfo']));
$r=request('approveCustom','swufp_approve_custom',['record'=>$id]);check('FreePack requires explicit review',$r['notice']==='custom_invalid');
$r=request('approveCustom','swufp_approve_custom',['record'=>$id,'reviewed'=>'1']);check('Reviewed FreePack handler can be approved',$r['notice']==='custom_approved'&&get_option('swufp_settings')['auto_custom']['post:freepack_getinfo']['action']==='freepack_getinfo');
$key='post:freepack_getinfo';
check('New approval starts in non-enforcing preview',get_option('swufp_settings')['auto_custom'][$key]['preview']===true);
$r=request('activateCustom','swufp_activate_custom',['handler'=>$key,'reviewed'=>'1']);check('Cannot activate without server-verified preview',$r['notice']==='custom_not_tested');
function preview($key,$token,$nonce='swufp_preview_test'){global $admin;fresh();$_POST=['nonce'=>$nonce,'handler'=>$key,'_swufp_token'=>$token];try{$admin->previewTest();}catch(JsonResult $r){return $r->data;}catch(RuntimeException $e){return $e->getMessage();}}
$verify=\SiteWorks\FormProtection\Verify::class; $custom=\SiteWorks\FormProtection\CustomForms::class;
$GLOBALS['mock_verify']=['success'=>true,'hostname'=>'wrong.example','action'=>$verify::action($custom::scope('post','freepack_getinfo'))];
check('Invalid preview hostname rejected',preview($key,'mock-token')==='ajax-400'&&!isset(get_option('swufp_settings')['auto_custom'][$key]['preview_proof']));
$GLOBALS['mock_verify']['hostname']='example.com';
check('Invalid preview nonce rejected',preview($key,'mock-token','wrong')==='nonce');
$GLOBALS['allowed']=false;check('Non-admin preview request rejected',preview($key,'mock-token')==='ajax-403');$GLOBALS['allowed']=true;
check('Missing preview token rejected',preview($key,'')==='ajax-400');
check('Successful preview records server-verified proof',is_array(preview($key,'mock-token'))&&$custom::previewVerified(get_option('swufp_settings')['auto_custom'][$key]));
$r=request('activateCustom','swufp_activate_custom',['handler'=>$key]);check('Activation still needs explicit review',$r['notice']==='custom_invalid');
$GLOBALS['options']['swufp_settings']['auto_custom'][$key]['preview_time']=time()-3601;
$r=request('activateCustom','swufp_activate_custom',['handler'=>$key,'reviewed'=>'1']);check('Expired preview cannot activate',$r['notice']==='custom_not_tested');
preview($key,'fresh-token');
$r=request('activateCustom','swufp_activate_custom',['handler'=>$key,'reviewed'=>'1']);check('Verified and reviewed preview activates enforcement',$r['notice']==='custom_enabled'&&empty(get_option('swufp_settings')['auto_custom'][$key]['preview']));
$r=request('previewCustom','swufp_preview_custom',['handler'=>$key]);check('Existing handler can be deliberately paused for preview',$r['notice']==='custom_preview'&&get_option('swufp_settings')['auto_custom'][$key]['preview']&&!isset(get_option('swufp_settings')['auto_custom'][$key]['preview_proof']));
$GLOBALS['options']['swufp_custom_holds'][$key]=['reason'=>'Possible conflict','time'=>time()];
check('Held handler cannot be verified',preview($key,'mock-token')==='ajax-409');
echo "$count admin assertions passed\n";
