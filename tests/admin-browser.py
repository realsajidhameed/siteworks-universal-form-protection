"""Browser mock of WordPress responses; exercises actual PHP-generated markup and admin.js."""
from pathlib import Path
from urllib.parse import urlparse, parse_qs
import subprocess, json, os
from playwright.sync_api import sync_playwright, expect
here=Path(__file__).resolve().parent
assets=here.parent/'siteworks-universal-form-protection/assets'
phase='empty'; requests=[]
def render(tab='overview',notice=''):
    html=subprocess.check_output(['php',str(here/'admin-view-fixture.php'),tab,phase,notice],text=True)
    assert 'NEVER_RENDER_THIS_SECRET' not in html
    return html
initial='<!doctype html><html><head><style>body{font-family:Arial,sans-serif;margin:24px}'+(assets/'admin.css').read_text()+'</style></head><body>'+render()+'''<script>window.SWUFP_ADMIN={endpoint:'http://127.0.0.1:8765/wp-admin/admin-ajax.php',nonce:'view-nonce'};window.turnstile={render(el,o){el.textContent='Mock Turnstile challenge';setTimeout(()=>o.callback('mock-token'),10);return 1},remove(){},reset(){}}</script><script>'''+(assets/'admin.js').read_text()+'</script></body></html>'
with sync_playwright() as p:
    browser=p.chromium.launch(headless=True,executable_path=os.environ.get('CHROMIUM_PATH','/usr/bin/chromium'))
    page=browser.new_page(viewport={'width':1280,'height':950});errors=[];page.on('pageerror',lambda e: errors.append(str(e)))
    def ajax(url,entries):
        global phase
        if entries is None:
            q=parse_qs(urlparse(url).query);assert q['nonce']==['view-nonce'];return {'success':True,'data':{'html':render(q['tab'][0],q.get('swufp_notice',[''])[0])}}
        data=dict(entries);action=data['action'];requests.append(action);assert data['_wpnonce']==action
        if action=='swufp_credentials':phase='keys';notice='credentials_saved'
        elif action=='swufp_test':assert data['_swufp_token']=='mock-token';phase='verified';notice='test_passed'
        elif action=='swufp_protection':
            if data.get('tested_ack')!='1':return {'success':True,'data':{'error':'Confirm staging tests for newly enabled integrations.'}}
            phase='active';notice='enabled'
        elif action=='swufp_pause':phase='verified';notice='paused'
        else:raise AssertionError(action)
        return {'success':True,'data':{'tab':'overview','notice':notice,'error':''}}
    page.expose_function('mockAjax',ajax)
    initial=initial.replace('<script>window.SWUFP_ADMIN=', '<script>history.pushState=()=>{};history.replaceState=()=>{};window.fetch=async(url,opts)=>({ok:true,json:()=>window.mockAjax(String(url),opts?.body?[...opts.body.entries()]:null)});window.SWUFP_ADMIN=')
    page.set_content(initial);page.locator('#swufp-site-key').fill('public-test-key');page.locator('#swufp-secret').fill('secret');page.get_by_role('button',name='Save credentials').click();expect(page.get_by_text('Credentials saved. Verify the connection before enabling protection.')).to_be_visible()
    expect(page.get_by_role('button',name='Verify connection',exact=True)).to_be_enabled();page.get_by_role('button',name='Verify connection',exact=True).click();expect(page.get_by_text('Cloudflare verified successfully.')).to_be_visible()
    page.locator('input[name="adapters[]"][value="custom"]').check();page.get_by_role('button',name='Enable protection',exact=True).click();expect(page.get_by_text('Confirm staging tests for newly enabled integrations.',exact=True)).to_be_visible();expect(page.locator('input[name="adapters[]"][value="custom"]')).to_be_checked()
    page.locator('input[name="tested_ack"]').check();page.get_by_role('button',name='Enable protection',exact=True).click();expect(page.get_by_text('Protection is enabled',exact=True)).to_be_visible()
    page.get_by_role('link',name='Forms',exact=True).click();expect(page.get_by_text('Observed forms (1)')).to_be_visible();assert page.locator('input[name="reviewed"]').count()==1
    page.get_by_role('link',name='Updates',exact=True).click();expect(page.get_by_text('Plugin updates',exact=True)).to_be_visible();expect(page.get_by_text('Signing public key',exact=True)).to_be_visible()
    page.get_by_role('link',name='Protection',exact=True).click();expect(page.get_by_text('Protection is enabled',exact=True)).to_be_visible()
    if os.environ.get('SWUFP_SCREENSHOT'):page.screenshot(path=os.environ['SWUFP_SCREENSHOT'],full_page=True)
    page.set_viewport_size({'width':390,'height':844});assert page.evaluate('document.documentElement.scrollWidth <= innerWidth');page.get_by_role('button',name='Pause protection',exact=True).click();expect(page.get_by_text('Protection is paused',exact=True)).to_be_visible()
    assert requests==['swufp_credentials','swufp_test','swufp_protection','swufp_protection','swufp_pause'],requests
    assert not errors,errors
    print('PASS mocked admin browser: credentials, connection, activation error preservation, enable, AJAX tabs, trust diagnostics, mobile layout, pause; no JavaScript errors')
    browser.close()
