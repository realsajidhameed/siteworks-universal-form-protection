"""Optional mocked browser fixture; requires Python Playwright and Chromium."""
from pathlib import Path
import os
from playwright.sync_api import sync_playwright
here = Path(__file__).resolve().parent
html = (here / 'custom-forms-fixture.html').read_text().replace('location.origin', "'https://fixture.test'").replace('<head>', '<head><base href="https://fixture.test/">')
js = (here.parent / 'siteworks-universal-form-protection/assets/frontend.js').read_text().replace("'use strict';", "'use strict'; const location=new URL('https://fixture.test/');", 1)
html = html.replace('<script src="frontend.js" defer></script>', '<script>'+js+'</script>')
with sync_playwright() as p:
    executable = os.environ.get('CHROMIUM_PATH')
    browser = p.chromium.launch(headless=True, **({'executable_path': executable} if executable else {}))
    page = browser.new_page()
    page.set_content(html)
    page.wait_for_function('document.body.hasAttribute("data-test-result")', timeout=6000)
    result = page.locator('body').get_attribute('data-test-result')
    browser.close()
    print(result)
    assert result == 'PASS 27 assertions'
