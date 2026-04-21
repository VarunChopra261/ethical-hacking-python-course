"""
============================================================
MODULE 06 — LESSON 03: Selenium & Playwright — Browser-Based
============================================================

SELENIUM:
- Automates real web browsers (Chrome, Firefox, Edge)
- Executes JavaScript — essential for testing SPAs
- Used for: dynamic page testing, auth flows, clickjacking tests

PLAYWRIGHT:
- Modern browser automation by Microsoft
- Faster and more reliable than Selenium
- Built-in async support, auto-wait, network interception

WHY BROWSER AUTOMATION FOR SECURITY?
- Many modern apps are JavaScript-heavy (React, Angular, Vue)
- Some vulnerabilities only appear after JS execution
- Testing login flows, CSRF, session management
- Screenshot-based evidence collection
- Testing client-side security controls

Install: pip install selenium playwright
         playwright install (download browsers)

⚠️ Only test applications you have authorization to test!
============================================================
"""

import time
from datetime import datetime

# ============================================================
# 1. SELENIUM FUNDAMENTALS
# ============================================================

def selenium_security_testing():
    """
    Using Selenium for security testing.
    
    KEY CONCEPTS:
    - WebDriver: Controls the browser
    - Headless mode: No visible browser (faster, for automation)
    - Wait strategies: Don't race the page load
    - Evidence capture: Screenshots for reports
    """
    print("=== Selenium Security Testing ===\n")
    print("""
    # --- SETUP ---
    from selenium import webdriver
    from selenium.webdriver.common.by import By
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium.webdriver.support import expected_conditions as EC
    
    # Create headless Chrome browser
    options = Options()
    options.add_argument('--headless')           # No visible browser
    options.add_argument('--no-sandbox')          # Required for some environments
    options.add_argument('--disable-dev-shm-usage')
    
    # Security-relevant options:
    options.add_argument('--ignore-certificate-errors')  # Test despite bad SSL
    options.add_argument('--disable-web-security')       # Bypass CORS (testing)
    
    driver = webdriver.Chrome(options=options)
    driver.set_page_load_timeout(30)
    
    try:
        # --- BASIC NAVIGATION ---
        driver.get("http://target.com/login")
        
        # Get page info
        print(f"Title: {driver.title}")
        print(f"URL: {driver.current_url}")
        print(f"Page source length: {len(driver.page_source)}")
        
        # --- FORM INTERACTION (Login Testing) ---
        
        # Find form elements
        username_field = driver.find_element(By.NAME, "username")
        password_field = driver.find_element(By.NAME, "password")
        submit_button = driver.find_element(By.CSS_SELECTOR, "button[type='submit']")
        
        # Test login
        username_field.send_keys("admin")
        password_field.send_keys("password123")
        submit_button.click()
        
        # Wait for page to load after login
        WebDriverWait(driver, 10).until(
            EC.url_changes("http://target.com/login")
        )
        
        # Check if login succeeded
        if "/dashboard" in driver.current_url:
            print("⚠️ Login successful with weak credentials!")
        
        # --- SCREENSHOT FOR EVIDENCE ---
        driver.save_screenshot("evidence_login_success.png")
        
        # --- COOKIE ANALYSIS ---
        cookies = driver.get_cookies()
        for cookie in cookies:
            print(f"Cookie: {cookie['name']}")
            print(f"  Value: {cookie['value'][:30]}...")
            print(f"  HttpOnly: {cookie.get('httpOnly', 'NOT SET')}")
            print(f"  Secure: {cookie.get('secure', 'NOT SET')}")
            print(f"  SameSite: {cookie.get('sameSite', 'NOT SET')}")
        
        # --- JAVASCRIPT EXECUTION ---
        # Execute JS in the page context (powerful for testing!)
        
        # Check for client-side storage
        local_storage = driver.execute_script(
            "return JSON.stringify(localStorage);"
        )
        session_storage = driver.execute_script(
            "return JSON.stringify(sessionStorage);"
        )
        print(f"LocalStorage: {local_storage}")
        print(f"SessionStorage: {session_storage}")
        
        # Check for sensitive data in JS variables
        api_key = driver.execute_script(
            "return typeof API_KEY !== 'undefined' ? API_KEY : 'not found';"
        )
        print(f"API_KEY in JS: {api_key}")
        
    finally:
        driver.quit()  # ALWAYS clean up!
    """)


# ============================================================
# 2. AUTHENTICATION FLOW TESTING
# ============================================================

def auth_flow_testing():
    """
    Testing authentication flows with browser automation.
    
    WHAT TO TEST:
    1. Default credentials
    2. Brute force protection (rate limiting)
    3. Account lockout
    4. Password reset flow
    5. Session management after login
    6. Logout completeness
    7. Remember me functionality
    """
    print("\n=== Authentication Flow Testing ===\n")
    print("""
    # --- Default Credential Testing ---
    DEFAULT_CREDS = [
        ("admin", "admin"),
        ("admin", "password"),
        ("admin", "123456"),
        ("root", "root"),
        ("test", "test"),
        ("user", "user"),
        ("admin", "admin123"),
    ]
    
    def test_default_credentials(driver, login_url):
        '''Test common default credentials.'''
        for username, password in DEFAULT_CREDS:
            driver.get(login_url)
            
            user_field = driver.find_element(By.NAME, "username")
            pass_field = driver.find_element(By.NAME, "password")
            
            user_field.clear()
            user_field.send_keys(username)
            pass_field.clear()
            pass_field.send_keys(password)
            
            driver.find_element(By.CSS_SELECTOR, 
                                "button[type='submit']").click()
            
            time.sleep(2)
            
            # Check if login succeeded
            if "login" not in driver.current_url.lower():
                print(f"⚠️ VALID CREDENTIALS: {username}:{password}")
                driver.save_screenshot(f"evidence_creds_{username}.png")
                return True
            
            # Check for error messages
            try:
                error = driver.find_element(By.CLASS_NAME, "error")
                print(f"  {username}:{password} — Failed ({error.text})")
            except:
                print(f"  {username}:{password} — Failed")
        
        return False
    
    # --- Session Testing ---
    def test_session_management(driver):
        '''Test session security after authentication.'''
        
        # 1. Check session cookie attributes
        cookies = driver.get_cookies()
        session_cookie = next(
            (c for c in cookies if 'session' in c['name'].lower()), 
            None
        )
        
        if session_cookie:
            issues = []
            if not session_cookie.get('httpOnly'):
                issues.append("Missing HttpOnly flag (XSS can steal session)")
            if not session_cookie.get('secure'):
                issues.append("Missing Secure flag (sent over HTTP)")
            if not session_cookie.get('sameSite'):
                issues.append("Missing SameSite (CSRF risk)")
            
            for issue in issues:
                print(f"  ⚠️ {issue}")
        
        # 2. Test session fixation
        old_session = driver.execute_script(
            "return document.cookie;"
        )
        # After login, session ID should CHANGE
        # If same session ID before and after login = SESSION FIXATION VULN
        
        # 3. Test logout
        driver.get("http://target.com/logout")
        
        # Try accessing protected page after logout
        driver.get("http://target.com/dashboard")
        if "login" not in driver.current_url.lower():
            print("  🚨 Session not invalidated after logout!")
    """)


# ============================================================
# 3. PLAYWRIGHT — Modern Alternative
# ============================================================

def playwright_security_testing():
    """
    Playwright advantages for security testing:
    1. Auto-wait (no flaky timing issues)
    2. Network interception (modify requests/responses)
    3. Multiple browser contexts (parallel testing)
    4. Built-in screenshot and video recording
    5. Faster than Selenium
    """
    print("\n=== Playwright Security Testing ===\n")
    print("""
    from playwright.sync_api import sync_playwright
    
    with sync_playwright() as p:
        # Launch browser
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            ignore_https_errors=True,  # Test despite SSL issues
            record_video_dir="evidence/videos/",  # Record everything!
        )
        page = context.new_page()
        
        # --- NETWORK INTERCEPTION ---
        # Intercept and analyze all network requests
        requests_log = []
        
        def log_request(request):
            requests_log.append({
                'url': request.url,
                'method': request.method,
                'headers': dict(request.headers),
            })
        
        def log_response(response):
            # Check for sensitive info in responses
            if response.status == 200:
                content_type = response.headers.get('content-type', '')
                if 'json' in content_type:
                    try:
                        body = response.json()
                        # Check for password/token leakage
                        body_str = str(body).lower()
                        if any(s in body_str for s in ['password', 'secret', 'token']):
                            print(f"  🚨 Sensitive data in response: {response.url}")
                    except:
                        pass
        
        page.on("request", log_request)
        page.on("response", log_response)
        
        # Navigate
        page.goto("http://target.com")
        
        # --- XSS TESTING ---
        # Type XSS payload into search
        search_input = page.locator("input[name='search']")
        search_input.fill("<script>alert('XSS')</script>")
        search_input.press("Enter")
        
        # Check if script tag appears in page
        page_content = page.content()
        if "<script>alert('XSS')</script>" in page_content:
            print("🚨 Reflected XSS vulnerability detected!")
            page.screenshot(path="evidence_xss.png")
        
        # --- CLICKJACKING TEST ---
        # Try to frame the page
        frame_test = '''
        <html>
        <body>
            <h1>Clickjacking Test</h1>
            <iframe src="http://target.com" width="800" height="600">
            </iframe>
        </body>
        </html>
        '''
        
        # Check X-Frame-Options header
        response = page.goto("http://target.com")
        x_frame = response.headers.get('x-frame-options')
        if not x_frame:
            print("⚠️ No X-Frame-Options — potential clickjacking!")
        
        # --- EVIDENCE COLLECTION ---
        page.screenshot(path="evidence_full_page.png", full_page=True)
        
        print(f"\\nTotal requests captured: {len(requests_log)}")
        
        context.close()
        browser.close()
    
    # --- ASYNC PLAYWRIGHT ---
    import asyncio
    from playwright.async_api import async_playwright
    
    async def async_scan(urls):
        '''Scan multiple URLs concurrently.'''
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            
            tasks = []
            for url in urls:
                tasks.append(scan_url(browser, url))
            
            results = await asyncio.gather(*tasks)
            await browser.close()
            return results
    
    async def scan_url(browser, url):
        '''Scan a single URL in its own context.'''
        context = await browser.new_context()
        page = await context.new_page()
        
        try:
            response = await page.goto(url, timeout=10000)
            title = await page.title()
            
            return {
                'url': url,
                'status': response.status,
                'title': title,
                'headers': dict(response.headers),
            }
        except Exception as e:
            return {'url': url, 'error': str(e)}
        finally:
            await context.close()
    """)


# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 60)
    print("MODULE 06 — LESSON 03: Selenium & Playwright")
    print("=" * 60)
    print("\n⚠️ This lesson shows code patterns (not executed)")
    print("   Install selenium/playwright and a browser driver to run\n")
    
    selenium_security_testing()
    auth_flow_testing()
    playwright_security_testing()
    
    print("\n" + "=" * 60)
    print("Lesson 03 Complete!")
    print("Key takeaways:")
    print("  - Browser automation tests JS-heavy applications")
    print("  - Always analyze cookies for security flags")
    print("  - Screenshot everything for evidence")
    print("  - Playwright's network interception is powerful")
    print("  - Test auth flows: login, session, logout")
    print("=" * 60)


if __name__ == "__main__":
    main()
