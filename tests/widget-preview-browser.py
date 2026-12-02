"""Mocked Chromium test for custom widget preview, visibility, diagnostics and recovery."""
from pathlib import Path
import os
from playwright.sync_api import sync_playwright, expect
root=Path(__file__).resolve().parent.parent
js=(root/'siteworks-universal-form-protection/assets/frontend.js').read_text().replace("'use strict';","'use strict'; const location=new URL('https://fixture.test/');",1)
css=(root/'siteworks-universal-form-protection/assets/frontend.css').read_text()
html='''<!doctype html><html><head><base href="https://fixture.test/"><style>'''+css+'''</style></head><body>
<form class="getinfo-form" method="post" action="https://fixture.test/wp-admin/admin-post.php" novalidate>
<input type="hidden" name="action" value="freepack_getinfo"><input name="contact_email" type="email" required><textarea name="message"></textarea><div class="submit-row"><button type="submit">Get Info</button></div></form>
<form id="enforcing" method="post" action="/wp-admin/admin-post.php"><input name="action" type="hidden" value="site_contact"><input name="email" type="email"><button type="submit">Send</button></form>
<form id="broken" method="post" action="/wp-admin/admin-post.php"><input name="action" type="hidden" value="other_contact"><input name="email" type="email"><button type="submit">Send</button></form>
<script>
window.SWUFP_CONFIG={siteKey:'mock-site',theme:'auto',appearance:'interaction-only',discover:true,endpoint:'/wp-admin/admin-ajax.php',nonce:'inventory-nonce',previewNonce:'preview-nonce',endpoints:{post:'https://fixture.test/wp-admin/admin-post.php',ajax:'https://fixture.test/wp-admin/admin-ajax.php'},native:[],custom:[{kind:'post',handler:'freepack_getinfo',selector:'',action:'freepack-scope',preview:true},{kind:'post',handler:'site_contact',selector:'',action:'contact-scope',preview:false},{kind:'post',handler:'other_contact',selector:'',action:'broken-scope',preview:false}]};
window.events=[];window.observations=[];window.requests=[];window.rendered=[];window.fail=true;
window.turnstile={render(el,o){window.rendered.push({action:o.action,appearance:o.appearance});if(o.action==='broken-scope'&&window.fail)throw new Error('mock render failure');el.textContent='Mock challenge';const id=window.events.length;window.events.push(o);o.callback('mock-token');return id;},reset(id){window.events[id].callback('fresh-token')},remove(){}};
window.fetch=async(url,opts)=>{const b=Object.fromEntries(opts.body);if(b.action==='swufp_inventory')window.observations.push(...JSON.parse(b.items));else window.requests.push(b);return {ok:true,json:async()=>({success:true,data:{message:'Widget verified on this page.'}})}};
</script><script>'''+js+'''</script></body></html>'''
with sync_playwright() as p:
    browser=p.chromium.launch(headless=True,executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'))
    page=browser.new_page();errors=[];page.on('pageerror',lambda err:errors.append(str(err)))
    page.set_content(html)
    preview=page.locator('.getinfo-form');m=preview.locator('.swufp-challenge');expect(m).to_be_visible();expect(m).to_have_attribute('data-swufp-state','ready')
    assert page.evaluate("rendered.find(x=>x.action==='freepack-scope').appearance")=='always'
    assert page.evaluate("document.querySelector('.getinfo-form .swufp-challenge').nextElementSibling.className")=='submit-row'
    assert page.evaluate("!new FormData(document.querySelector('.getinfo-form')).has('_swufp_token')")
    assert page.evaluate("new FormData(document.querySelector('#enforcing')).get('_swufp_token')")=='mock-token'
    expect(preview.get_by_role('button',name='Verify widget (administrator only)')).to_have_attribute('aria-disabled','false');preview.get_by_role('button',name='Verify widget (administrator only)').click();expect(preview.get_by_text('Widget verified on this page.')).to_be_visible()
    assert page.evaluate('requests')==[{'action':'swufp_preview_test','nonce':'preview-nonce','handler':'post:freepack_getinfo','_swufp_token':'mock-token'}]
    broken=page.locator('#broken .swufp-challenge');expect(broken).to_have_attribute('data-swufp-state','failed');page.evaluate('window.fail=false');broken.get_by_role('button',name='Refresh security verification').click();expect(broken).to_have_attribute('data-swufp-state','ready')
    page.wait_for_function("observations.some(x=>x.handler==='freepack_getinfo'&&x.reason==='preview_ready')&&observations.some(x=>x.handler==='other_contact'&&x.reason==='widget_failed')")
    assert not errors,errors
    # Administrator-only preview action is not injected for a logged-out visitor.
    public=browser.new_page();public.set_content(html.replace("discover:true","discover:false").replace("previewNonce:'preview-nonce',",""));expect(public.locator('.getinfo-form .swufp-challenge')).to_have_attribute('data-swufp-state','ready');assert public.locator('.swufp-preview-test').count()==0
    browser.close();print('PASS widget preview browser: visible custom widget, wrapped submit placement, preview token excluded, active token included, admin verification, failure recovery, inventory diagnostics, public rendering')
