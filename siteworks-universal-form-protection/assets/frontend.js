(() => {
  'use strict';
  const c=window.SWUFP_CONFIG;if(!c)return;
  const states=new WeakMap(), seen=new Set();let pending=[],timer,loading;
  const captcha=' .cf-turnstile:not(.swufp-widget),.g-recaptcha,.h-captcha,[name="g-recaptcha-response"],[name="h-captcha-response"],[name="cf-turnstile-response"],[name="_wpcf7_recaptcha_response"],[name="_wpcf7_turnstile_response"]'.trim();
  function load(){
    if(window.turnstile?.render)return Promise.resolve(window.turnstile);
    if(loading)return loading;
    loading=new Promise((resolve,reject)=>{
      let script=[...document.scripts].find(s=>s.src.startsWith('https://challenges.cloudflare.com/turnstile/v0/api.js'));
      if(!script){script=document.createElement('script');script.src='https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';script.async=true;document.head.append(script);}
      let attempts=0;const poll=setInterval(()=>{if(window.turnstile?.render){clearInterval(poll);resolve(window.turnstile);}else if(++attempts>=100){clearInterval(poll);reject(new Error('Turnstile unavailable'));}},150);
    });return loading;
  }
  function status(m,text){const p=m.querySelector('.swufp-status');if(p)p.textContent=text;}
  function init(m){
    if(states.has(m)||!m.closest('form')||!c.siteKey)return;
    const input=m.querySelector('input[name="_swufp_token"]'),target=m.querySelector('.swufp-widget');if(!input||!target)return;
    const st={id:null,input};states.set(m,st);
    load().then(api=>{if(!m.isConnected)return;st.id=api.render(target,{sitekey:c.siteKey,action:m.dataset.swufpAction,theme:c.theme,appearance:c.appearance,size:'flexible','response-field':false,'refresh-expired':'auto',callback:t=>{input.value=t;status(m,'');},'expired-callback':()=>{input.value='';status(m,'Security verification expired. Please wait for a new challenge.');},'error-callback':()=>{input.value='';status(m,'Security verification unavailable. Please retry or reload.');},'timeout-callback':()=>{input.value='';status(m,'Security verification timed out. Please retry.');}});}).catch(()=>status(m,'Security verification unavailable. Please reload or contact the website.'));
  }
  function custom(f){
    if(!c.custom?.length||f.querySelector('.swufp-challenge'))return;
    for(const r of c.custom){if(!f.matches(r.selector))continue;
      const m=document.createElement('div');m.className='swufp-challenge';m.dataset.swufpAction=r.action;
      const w=document.createElement('div');w.className='swufp-widget';const input=document.createElement('input');input.type='hidden';input.name='_swufp_token';const p=document.createElement('p');p.className='swufp-status';p.setAttribute('role','status');const retry=document.createElement('button');retry.type='button';retry.className='swufp-retry';retry.textContent='Refresh security verification';m.append(w,input,p,retry);f.append(m);init(m);break;}
  }
  function type(f){const cl=f.className?.toString()||'';if(f.closest('.wpcf7'))return 'Contact Form 7';if(cl.includes('elementor-form'))return 'Elementor';if(cl.includes('wpforms'))return 'WPForms';if(f.closest('.gform_wrapper'))return 'Gravity Forms';if(cl.includes('fluentform'))return 'Fluent Forms';if(cl.includes('forminator'))return 'Forminator';if(f.closest('.nf-form-cont'))return 'Ninja Forms';if(cl.includes('jet-form-builder'))return 'JetFormBuilder';if(f.closest('.woocommerce')||cl.includes('woocommerce'))return 'WooCommerce';if(['loginform','registerform','lostpasswordform','commentform'].includes(f.id))return 'WordPress';return 'Custom';}
  function record(f){if(!c.discover||f.closest('.swufp-challenge'))return;const frame=f.tagName==='IFRAME';const t=frame?'Iframe':type(f);const m=!frame&&f.querySelector('.swufp-challenge');const existing=!frame&&f.querySelector(captcha);const excluded=!frame&&((f.method||'get').toLowerCase()==='get'||f.matches('[role="search"],.search-form,.cart,.woocommerce-cart-form'));
    const id=(m?.dataset.swufpAction||f.id||(!frame&&f.querySelector('[name="_wpcf7"]')?.value)||`${t.replaceAll(' ','-')}-${[...document.querySelectorAll(frame?'iframe':'form')].indexOf(f)}`).replace(/[^a-zA-Z0-9_:#.-]/g,'').slice(0,80)||'unknown';
    const status=frame?'External frame':m&&existing?'Possible conflict':m?'SiteWorks marker':existing?'Existing CAPTCHA indicator':excluded?'Excluded':'Unclassified';const key=location.pathname+'|'+t+'|'+id+'|'+status;if(seen.has(key)||seen.size>250)return;seen.add(key);pending.push({path:location.pathname,type:t,id,status});clearTimeout(timer);timer=setTimeout(flush,900);
  }
  function flush(){if(!pending.length||!c.endpoint)return;const batch=pending.splice(0,40);const data=new URLSearchParams({action:'swufp_inventory',nonce:c.nonce,items:JSON.stringify(batch)});fetch(c.endpoint,{method:'POST',credentials:'same-origin',body:data,keepalive:true}).catch(()=>{});if(pending.length)timer=setTimeout(flush,500);}
  function inspect(root){if(!(root instanceof Element||root instanceof Document))return;const forms=new Set();if(root instanceof Element){const f=root.closest('form');if(f)forms.add(f);if(root.matches('iframe'))record(root);}root.querySelectorAll('form').forEach(f=>forms.add(f));forms.forEach(f=>{custom(f);f.querySelectorAll('.swufp-challenge').forEach(init);record(f);});if(c.discover)root.querySelectorAll('iframe').forEach(record);}
  function reset(form){form?.querySelectorAll('.swufp-challenge').forEach(m=>{const s=states.get(m);if(s&&s.id!==null){s.input.value='';try{window.turnstile.reset(s.id);}catch{status(m,'Please reload to verify again.');}}});}
  function start(){inspect(document);let roots=new Set(),scheduled=false;new MutationObserver(records=>{for(const r of records){for(const node of r.addedNodes)if(node instanceof Element&&!node.closest('.swufp-challenge'))roots.add(node);for(const node of r.removedNodes)if(node instanceof Element){const markers=node.matches('.swufp-challenge')?[node]:node.querySelectorAll('.swufp-challenge');for(const m of markers){if(m.isConnected)continue;const s=states.get(m);if(s?.id!=null)try{window.turnstile.remove(s.id);}catch{}states.delete(m);}}}if(!scheduled&&roots.size){scheduled=true;requestAnimationFrame(()=>{const batch=roots;roots=new Set();scheduled=false;for(const r of batch)if(r.isConnected)inspect(r);});}}).observe(document.body,{childList:true,subtree:true});
    // Server validation is authoritative; leave native submission lifecycle intact.
    // Refresh after AJAX lifecycle events.
    ['wpcf7submit','wpformsAjaxSubmitSuccess','wpformsAjaxSubmitError','submit_success','reset'].forEach(event=>document.addEventListener(event,e=>{const target=e.target instanceof Element?e.target:null;const f=target?.closest('form')||target?.querySelector('form');if(f)setTimeout(()=>reset(f),0);}));
    // jQuery event bridge only if already present; no jQuery dependency.
    if(window.jQuery)window.jQuery(document).on('submit_success wpformsAjaxSubmitSuccess wpformsAjaxSubmitError',function(e){const f=e.target?.closest?.('form');if(f)reset(f);});
    // Provide a manual retry when a native builder does not emit a completion event.
    document.addEventListener('click',e=>{const b=e.target.closest?.('.swufp-retry');if(b){e.preventDefault();reset(b.closest('form'));}});
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start,{once:true});else start();
})();
