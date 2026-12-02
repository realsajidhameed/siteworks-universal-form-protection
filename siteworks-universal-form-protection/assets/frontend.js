(() => {
  'use strict';
  const c=window.SWUFP_CONFIG;if(!c)return;
  const states=new WeakMap(), seen=new WeakMap();let pending=[],timer,loading,observationCount=0;
  const captchaSelectors={Turnstile:'.cf-turnstile:not(.swufp-widget),[name="cf-turnstile-response"],[name="_wpcf7_turnstile_response"],iframe[src*="challenges.cloudflare.com/turnstile"]',reCAPTCHA:'.g-recaptcha,.grecaptcha,[name="g-recaptcha-response"],[name="_wpcf7_recaptcha_response"],iframe[src*="google.com/recaptcha"],iframe[src*="recaptcha.net/recaptcha"]',hCaptcha:'.h-captcha,[name="h-captcha-response"],iframe[src*="hcaptcha.com/"]','Other CAPTCHA':'.wpforms-captcha,.frm_captcha,.ginput_recaptcha,[data-captcha-provider]'};
  const formId=f=>Element.prototype.getAttribute.call(f,'id')||'';
  const formMethod=f=>(Element.prototype.getAttribute.call(f,'method')||'get').trim().toLowerCase();
  const formTarget=f=>Element.prototype.getAttribute.call(f,'target')||'';
  const formElements=f=>Array.from(Object.getOwnPropertyDescriptor(HTMLFormElement.prototype,'elements').get.call(f));
  const sensitive='input[type=password],input[autocomplete^=cc-],input[type=file],[name*="payment" i],[name*="donat" i],[name*="card_number" i]';
  function noise(f){return !!f.closest('#wpadminbar,#adminbarsearch,#wp-admin-bar-search')||['adminbarsearch','adminbar-search','wp-admin-bar-search'].includes(formId(f).toLowerCase());}
  function existingCaptcha(f){const found=Object.entries(captchaSelectors).filter(([key,selector])=>[...f.querySelectorAll(selector)].some(e=>!e.closest('.swufp-challenge'))).map(([key])=>key);return found.length>1?'Multiple':found[0]||'None';}
  function nativeProvider(f){if(!c.native||type(f)!=='Custom'||formMethod(f)!=='post')return null;return c.native.find(p=>{try{return f.matches(p.selector)&&destination(f).transport==='same-page';}catch{return false;}})||null;}
  function destination(f){const raw=f.getAttribute('action');const method=f.getAttribute('method');let url;try{url=new URL(raw||location.href,document.baseURI);}catch{return {transport:'unknown',method:'UNKNOWN'};}const m=method?(formMethod(f).toUpperCase()==='POST'?'POST':formMethod(f).toUpperCase()==='GET'?'GET':'OTHER'):'UNKNOWN';let transport='unknown';if(url.origin!==location.origin)transport='external';else if(Object.values(c.endpoints||{}).some(e=>{try{return new URL(e).pathname===url.pathname&&new URL(e).origin===url.origin;}catch{return false;}}))transport=Object.keys(c.endpoints).find(k=>new URL(c.endpoints[k]).pathname===url.pathname)==='ajax'?'admin-ajax':'admin-post';else if(/(?:^|\/)wp-json(?:\/|$)/.test(url.pathname)||url.searchParams.has('rest_route'))transport='rest';else if(url.pathname.replace(/\/$/,'')===location.pathname.replace(/\/$/,''))transport=raw||m==='POST'?'same-page':'javascript';else transport='same-site';return {transport,method:m};}
  let ownedScript=null;
  function load(){
    if(window.turnstile?.render)return Promise.resolve(window.turnstile);
    if(loading)return loading;
    loading=new Promise((resolve,reject)=>{
      let script=[...document.scripts].find(s=>s.src.startsWith('https://challenges.cloudflare.com/turnstile/v0/api.js'));
      if(!script){script=document.createElement('script');script.src='https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';script.async=true;ownedScript=script;}
      let attempts=0,poll;const done=error=>{clearInterval(poll);script.removeEventListener('error',failed);if(error){if(script===ownedScript){script.remove();ownedScript=null;}reject(error);}else resolve(window.turnstile);};
      const failed=()=>done(new Error('Turnstile unavailable'));script.addEventListener('error',failed,{once:true});
      poll=setInterval(()=>{if(window.turnstile?.render)done();else if(++attempts>=100)failed();},150);
      if(!script.isConnected)document.head.append(script);
    }).catch(error=>{loading=null;throw error;});return loading;
  }
  function status(m,text){const p=m.querySelector('.swufp-status');if(p)p.textContent=text;}
  function stage(m,state,text){m.dataset.swufpState=state;status(m,text);const button=m.querySelector('.swufp-preview-test');if(button){button.setAttribute('aria-disabled',String(state!=='ready'));}const f=m.closest('form');if(f)try{record(f);}catch{/* Diagnostics must never stop verification. */}}
  function init(m){
    if(states.has(m)||!m.closest('form')||!c.siteKey)return;
    const input=m.querySelector('input[name="_swufp_token"]'),target=m.querySelector('.swufp-widget');if(!input||!target)return;
    const st={id:null,input,failed:false};states.set(m,st);stage(m,'loading','Loading security verification…');
    const current=()=>m.isConnected&&states.get(m)===st;
    const bad=(text)=>{if(!current())return;input.value='';stage(m,'failed',text);};
    load().then(api=>{if(!current())return;st.id=api.render(target,{sitekey:c.siteKey,action:m.dataset.swufpAction,theme:c.theme,appearance:m.dataset.swufpCustom?'always':c.appearance,size:'flexible','response-field':false,'refresh-expired':'auto',callback:t=>{if(!current())return;input.value=t;stage(m,'ready','');},'expired-callback':()=>{if(!current())return;input.value='';stage(m,'loading','Security verification expired. Please wait for a new challenge.');},'error-callback':()=>{bad('Security verification unavailable. Please retry or reload.');return true;},'timeout-callback':()=>bad('Security verification timed out. Please retry.')});if(st.id==null||st.id==='')throw Error('Widget could not be rendered');}).catch(()=>{if(!current())return;st.failed=true;bad('Security verification unavailable. Please retry or contact the website.');});
  }
  // Only explicit, same-origin WordPress POST forms; never infer from a generic fetch.
  function endpoint(f,strict=true){
    if(!c.endpoints||type(f)!=='Custom'||!f.getAttribute('action'))return null;
    if(strict&&(formMethod(f)!=='post'||f.querySelector('[formaction],[formmethod],[formenctype],[formtarget]')||formTarget(f)&&formTarget(f)!=='_self'))return null;
    let url;try{url=new URL(f.getAttribute('action'),document.baseURI);}catch{return null;}
    if(url.origin!==location.origin||url.search)return null; // Fragments are never sent to the server.
    const kind=Object.keys(c.endpoints).find(k=>{try{const e=new URL(c.endpoints[k]);return e.origin===url.origin&&e.pathname===url.pathname;}catch{return false;}});
    const fields=formElements(f).filter(x=>x.name==='action'&&!x.disabled);
    if(!kind||fields.length!==1||fields[0].type!=='hidden'||!f.contains(fields[0])||!/^[a-zA-Z0-9_-]{1,80}$/.test(fields[0].value))return null;
    return {kind,handler:fields[0].value};
  }
  function candidate(f){
    const e=endpoint(f);if(!e||noise(f)||nativeProvider(f)||existingCaptcha(f)!=='None'||f.querySelector(sensitive))return null;
    if(!f.querySelector('input[type=email],input[name*="email" i]'))return null;
    if(/^(?:wp_|woocommerce|wc_|heartbeat|rest_|elementor|wpforms|wpcf7|jet_|fluentform|swufp)/i.test(e.handler))return null;
    if(!/contact|inquir|enquir|quote|lead|message|feedback|newsletter|assistance|application|request|(?:^|[_-])get[_-]?info(?:$|[_-])/i.test(e.handler)||/payment|checkout|donat|webhook|callback|renew|subscription|cart|order|login|register|password|auth|token|booking|reserv|delete|upload|import|export|sync|cron|api|admin|update|save|refund|stripe|paypal/i.test(e.handler))return null;
    return e;
  }
  function custom(f){
    if(!c.custom?.length||noise(f)||f.querySelector('.swufp-challenge')||existingCaptcha(f)!=='None'||nativeProvider(f))return;
    const e=endpoint(f);
    // Never attach SiteWorks tokens to explicit external destinations, including legacy selector mappings.
    if(destination(f).transport==='external')return;
    for(const r of c.custom){if(r.selector){try{if(!f.matches(r.selector))continue;}catch{continue;}}else if(!e||e.kind!==r.kind||e.handler!==r.handler||!candidate(f))continue;
      const m=document.createElement('div');m.className='swufp-challenge';m.dataset.swufpAction=r.action;m.dataset.swufpCustom=r.kind+':'+r.handler;if(r.preview)m.dataset.swufpPreview='1';
      const w=document.createElement('div');w.className='swufp-widget';const input=document.createElement('input');input.type='hidden';input.name='_swufp_token';input.disabled=!!r.preview;const p=document.createElement('p');p.className='swufp-status';p.setAttribute('role','status');const retry=document.createElement('a');retry.href='#';retry.setAttribute('role','button');retry.className='swufp-retry';retry.textContent='Refresh security verification';m.append(w,input,p,retry);if(r.preview&&c.previewNonce){const test=document.createElement('a');test.href='#';test.setAttribute('role','button');test.setAttribute('aria-disabled','true');test.className='swufp-preview-test';test.textContent='Verify widget (administrator only)';m.append(test);}
      // Keep marker inside the form and avoid disturbing nested layout containers.
      const selector='button[type=submit],input[type=submit],input[type=image],button:not([type])';const submit=[...f.children].find(n=>n.matches(selector)||n.querySelector(selector));if(submit)f.insertBefore(m,submit);else f.append(m);init(m);break;}
  }
  function type(f){const cl=f.className?.toString().toLowerCase()||'';if(f.closest('.wpcf7'))return 'Contact Form 7';if(cl.includes('elementor-form'))return 'Elementor';if(cl.includes('wpforms'))return 'WPForms';if(f.closest('.gform_wrapper')||/^gform_\d+$/.test(formId(f)))return 'Gravity Forms';if(cl.includes('fluentform'))return 'Fluent Forms';if(cl.includes('forminator'))return 'Forminator';if(f.closest('.nf-form-cont')||cl.includes('nf-form'))return 'Ninja Forms';if(cl.includes('jet-form-builder'))return 'JetFormBuilder';if(cl.includes('jet-engine')||cl.includes('jet-form'))return 'JetEngine';if(f.closest('.woocommerce')||cl.includes('woocommerce'))return 'WooCommerce';if(['loginform','registerform','lostpasswordform','commentform'].includes(formId(f)))return 'WordPress';if(f.closest('.frm_forms')||cl.includes('frm-show-form'))return 'Formidable Forms';if(f.closest('.et_pb_contact_form')||cl.includes('et_pb_contact_form'))return 'Divi';if(cl.includes('bricks-form')||f.closest('.brxe-form'))return 'Bricks';if(cl.includes('mailpoet_form')||f.closest('.mailpoet_form'))return 'MailPoet';if(f.closest('.mc4wp-form')||cl.includes('mc4wp-form'))return 'Mailchimp';if(cl.includes('wsf-form'))return 'WS Form';if(f.closest('.happyforms-form')||cl.includes('happyforms'))return 'HappyForms';return 'Custom';}
  function record(f){
    if(!c.discover||f.closest('.swufp-challenge')||noise(f))return;
    const frame=f.tagName==='IFRAME';
    // CAPTCHA iframes are part of their parent form, not separate embedded forms.
    if(frame){const src=f.getAttribute('src')||'';if(/challenges\.cloudflare\.com|google\.com\/recaptcha|recaptcha\.net\/recaptcha|hcaptcha\.com/i.test(src)||f.closest('form'))return;if(!/form|book|appointment|reserv|survey|typeform|jotform|fareharbor|calendly/i.test(src+' '+(f.title||'')))return;}
    const t=frame?'Iframe':type(f), m=!frame&&f.querySelector('.swufp-challenge'), provider=frame?'Unknown':existingCaptcha(f), existing=provider!=='None'&&provider!=='Unknown';
    const d=frame?{method:'UNKNOWN',transport:'frame'}:destination(f);
    const detected=!frame&&endpoint(f,false), eligible=!frame&&candidate(f), native=!frame&&nativeProvider(f);
    const hasFiles=!frame&&!!f.querySelector('input[type=file]');
    const search=!frame&&f.matches('[role="search"],.search-form,.cart,.woocommerce-cart-form');
    const excluded=!frame&&(search||d.method==='GET');
    const index=[...document.querySelectorAll(frame?'iframe':'form')].indexOf(f);
    const id=detected?`custom-${index}-${(formId(f)||'form').replace(/[^a-zA-Z0-9_:#.-]/g,'').slice(0,60)}`:((m?.dataset?.swufpAction||formId(f)||(!frame&&f.querySelector('[name="_wpcf7"]')?.value)||`${t.replaceAll(' ','-')}-${index}`).replace(/[^a-zA-Z0-9_:#.-]/g,'').slice(0,80)||'unknown');
    const approved=detected&&c.custom?.some(r=>r.kind===detected.kind&&r.handler===detected.handler);
    let status='Unclassified',reason='unknown';
    if(frame){status='External frame';reason='frame';}
    else if((m||approved)&&existing||approved&&!m&&!eligible){status='Possible conflict';reason='conflict';}
    else if(approved&&!m){status='Widget not inserted';reason='widget_missing';}
    else if(m){const state=m.dataset.swufpState||'loading';status=state==='ready'?'Widget ready':state==='failed'?'Widget failed':'Widget loading';reason=(m.dataset.swufpPreview?'preview_':'widget_')+(state==='ready'?'ready':state==='failed'?'failed':'loading');}
    else if(existing){status='Existing CAPTCHA indicator';reason='existing';}
    else if(native){status=native.active?'Native CAPTCHA configured':'Native CAPTCHA available';reason=native.active?'native_configured':'native_available';}
    else if(excluded){status='Excluded';reason='get';}
    else if(eligible){status='Custom handler candidate';reason='candidate';}
    else if(d.transport==='external'){status='Excluded';reason='external';}
    else if(t!=='Custom'){reason='builder';}
    else if(d.transport==='same-page'&&d.method==='POST'){reason='same_page';}
    else if(d.transport==='rest'){reason='rest';}
    else if(f.querySelector(sensitive)){reason='sensitive';}
    else if(d.transport==='admin-ajax'||d.transport==='admin-post'){reason=detected?(endpoint(f)?'unsafe_action':'nonstandard'):'missing_action';}
    else if(d.transport==='javascript'||d.method==='UNKNOWN'){reason='javascript';}
    else if(d.transport==='same-site'){reason='same_site';}
    const key=[location.pathname,t,id,status,reason,provider,d.method,d.transport,hasFiles].join('|');if(seen.get(f)===key||observationCount>=250)return;seen.set(f,key);observationCount++;
    pending.push({path:location.pathname,type:t,id,status,kind:detected?.kind||'',handler:detected?.handler||'',method:d.method,transport:d.transport,captcha:provider,reason,files:hasFiles});clearTimeout(timer);timer=setTimeout(flush,900);
  }
  function flush(){if(!pending.length||!c.endpoint)return;const batch=pending.splice(0,25);const data=new URLSearchParams({action:'swufp_inventory',nonce:c.nonce,items:JSON.stringify(batch)});fetch(c.endpoint,{method:'POST',credentials:'same-origin',body:data,keepalive:true}).catch(()=>{});if(pending.length)timer=setTimeout(flush,500);}
  function inspect(root){if(!(root instanceof Element||root instanceof Document))return;const forms=new Set();if(root instanceof Element){const f=root.closest('form');if(f)forms.add(f);if(root.matches('iframe'))record(root);}root.querySelectorAll('form').forEach(f=>forms.add(f));forms.forEach(f=>{try{custom(f);f.querySelectorAll('.swufp-challenge').forEach(init);record(f);}catch{/* A malformed/custom form must not stop discovery of other forms. */}});if(c.discover)root.querySelectorAll('iframe').forEach(record);}
  const resetQueued=new WeakSet();function reset(form){if(!form||resetQueued.has(form))return;resetQueued.add(form);setTimeout(()=>{resetQueued.delete(form);form.querySelectorAll('.swufp-challenge').forEach(m=>{const s=states.get(m);if(s&&s.id!==null&&!s.failed){s.input.value='';stage(m,'loading','Refreshing security verification…');try{window.turnstile.reset(s.id);}catch{status(m,'Please reload to verify again.');}}else if(!s||s.failed){if(s?.id!=null)try{window.turnstile.remove(s.id);}catch{}states.delete(m);m.querySelector('.swufp-widget')?.replaceChildren();init(m);}});},0);}
  function start(){inspect(document);let roots=new Set(),scheduled=false;new MutationObserver(records=>{for(const r of records){if(r.type==='attributes'){const f=r.target.closest?.('form');if(f&&!r.target.closest('.swufp-challenge'))roots.add(f);continue;}for(const node of r.addedNodes)if(node instanceof Element&&!node.closest('.swufp-challenge'))roots.add(node);for(const node of r.removedNodes)if(node instanceof Element){const markers=node.matches('.swufp-challenge')?[node]:node.querySelectorAll('.swufp-challenge');for(const m of markers){if(m.isConnected)continue;const s=states.get(m);if(s?.id!=null)try{window.turnstile.remove(s.id);}catch{}states.delete(m);}}}if(!scheduled&&roots.size){scheduled=true;requestAnimationFrame(()=>{const batch=roots;roots=new Set();scheduled=false;for(const r of batch)if(r.isConnected)inspect(r);});}}).observe(document.body,{childList:true,subtree:true,attributes:!!c.discover,attributeFilter:['action','method','formaction','formmethod','data-sitekey','src','name','class']});
    // Server validation is authoritative; leave native submission lifecycle intact.
    // Refresh after AJAX lifecycle events.
    ['wpcf7submit','wpformsAjaxSubmitSuccess','wpformsAjaxSubmitError','submit_success','reset'].forEach(event=>document.addEventListener(event,e=>{const target=e.target instanceof Element?e.target:null;const f=target?.closest('form')||target?.querySelector('form');if(f)setTimeout(()=>reset(f),0);}));
    // jQuery event bridge only if already present; no jQuery dependency.
    if(window.jQuery)window.jQuery(document).on('submit_success wpformsAjaxSubmitSuccess wpformsAjaxSubmitError',function(e){const f=e.target?.closest?.('form');if(f)reset(f);});
    // Provide a manual retry when a native builder does not emit a completion event.
    document.addEventListener('click',async e=>{const b=e.target.closest?.('.swufp-retry,.swufp-preview-test');if(!b)return;e.preventDefault();const m=b.closest('.swufp-challenge');if(b.matches('.swufp-retry')){reset(b.closest('form'));return;}const st=states.get(m);if(!c.previewNonce||!st?.input.value||b.getAttribute('aria-disabled')==='true'||b.dataset.busy)return;b.dataset.busy='1';b.setAttribute('aria-disabled','true');const token=st.input.value;st.input.value='';status(m,'Verifying widget…');let message='';try{const response=await fetch(c.endpoint,{method:'POST',credentials:'same-origin',cache:'no-store',body:new URLSearchParams({action:'swufp_preview_test',nonce:c.previewNonce,handler:m.dataset.swufpCustom,_swufp_token:token})});const data=await response.json();message=data?.data?.message||'Verification could not be confirmed.';}catch{message='Unable to verify. Try again.';}finally{delete b.dataset.busy;const result=m.querySelector('.swufp-preview-result')||document.createElement('p');result.className='swufp-preview-result';result.setAttribute('role','status');result.textContent=message;if(!result.isConnected)m.append(result);reset(b.closest('form'));}});
    document.addEventListener('keydown',e=>{const b=e.target.closest?.('.swufp-retry,.swufp-preview-test');if(b&&e.key===' '){e.preventDefault();b.click();}});
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start,{once:true});else start();
})();
