"""
============================================================
MODULE 06 — LESSON 02: BeautifulSoup & lxml — Web Parsing
============================================================

BEAUTIFULSOUP:
- HTML/XML parsing library for extracting data
- Used for: analyzing web pages, finding forms, discovering endpoints
- Strengths: Forgiving of broken HTML, easy API
- Limitations: Slower than lxml, no JavaScript execution

LXML:
- High-performance XML/HTML parser (C-based)
- Used for: XPath queries, fast parsing, XML processing
- Strengths: Very fast, full XPath support
- Limitations: Stricter parsing, C dependency

SECURITY USES:
- Extracting forms for testing (input fields, hidden fields, CSRF tokens)
- Finding links/endpoints for crawling
- Identifying technologies used
- Extracting JavaScript for analysis
- Finding comments with sensitive info

Install: pip install beautifulsoup4 lxml
============================================================
"""

try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BS4_AVAILABLE = False

try:
    from lxml import html as lxml_html
    from lxml import etree
    LXML_AVAILABLE = True
except ImportError:
    LXML_AVAILABLE = False

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

from urllib.parse import urljoin, urlparse


# ============================================================
# 1. PARSING HTML FOR SECURITY ANALYSIS
# ============================================================

# Sample HTML mimicking a real web application
SAMPLE_HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>ACME Corp — Employee Portal</title>
    <meta name="generator" content="WordPress 5.9.3">
    <!-- TODO: Remove debug mode before production -->
    <!-- API Key: sk-test-12345 (remove this!) -->
</head>
<body>
    <nav>
        <a href="/">Home</a>
        <a href="/dashboard">Dashboard</a>
        <a href="/admin">Admin Panel</a>
        <a href="/api/v1/users">API Users</a>
        <a href="https://external.com/track">Analytics</a>
    </nav>
    
    <form action="/login" method="POST" id="loginForm">
        <input type="hidden" name="csrf_token" value="abc123def456">
        <input type="text" name="username" placeholder="Username">
        <input type="password" name="password" placeholder="Password">
        <input type="hidden" name="redirect" value="/dashboard">
        <button type="submit">Login</button>
    </form>
    
    <form action="/search" method="GET">
        <input type="text" name="q" placeholder="Search...">
        <input type="hidden" name="category" value="all">
    </form>
    
    <form action="/upload" method="POST" enctype="multipart/form-data">
        <input type="file" name="document" accept=".pdf,.doc,.xlsx">
        <input type="submit" value="Upload">
    </form>
    
    <script src="/static/js/jquery-3.6.0.min.js"></script>
    <script src="/static/js/app.js"></script>
    <script>
        var API_ENDPOINT = "https://api.acme.com/v2/";
        var DEBUG_MODE = true;
        // TODO: fix authentication bypass in getUserData()
    </script>
    
    <footer>
        <p>Powered by Apache/2.4.41 | PHP 7.4.3</p>
        <p>&copy; 2024 ACME Corp</p>
    </footer>
</body>
</html>
"""


def extract_forms(html_content: str, base_url: str = "http://target.com"):
    """
    Extract all forms from an HTML page for security testing.
    
    WHAT WE LOOK FOR:
    1. Form action URLs (where data is sent)
    2. Form methods (GET vs POST)
    3. Input fields (what can we submit?)
    4. Hidden fields (CSRF tokens, internal parameters)
    5. File upload fields (upload vulnerability potential)
    """
    if not BS4_AVAILABLE:
        print("BeautifulSoup not installed. pip install beautifulsoup4")
        return []
    
    print("=== Form Extraction ===\n")
    
    soup = BeautifulSoup(html_content, 'html.parser')
    forms = soup.find_all('form')
    
    extracted = []
    
    for i, form in enumerate(forms, 1):
        form_data = {
            'action': urljoin(base_url, form.get('action', '')),
            'method': form.get('method', 'GET').upper(),
            'enctype': form.get('enctype', 'application/x-www-form-urlencoded'),
            'id': form.get('id', 'N/A'),
            'inputs': []
        }
        
        # Extract all input fields
        for input_tag in form.find_all(['input', 'textarea', 'select']):
            input_data = {
                'name': input_tag.get('name', ''),
                'type': input_tag.get('type', 'text'),
                'value': input_tag.get('value', ''),
            }
            form_data['inputs'].append(input_data)
        
        extracted.append(form_data)
        
        # Display findings
        print(f"  Form #{i}: {form_data['id']}")
        print(f"    Action: {form_data['action']}")
        print(f"    Method: {form_data['method']}")
        print(f"    Enctype: {form_data['enctype']}")
        print(f"    Fields:")
        for inp in form_data['inputs']:
            marker = "🔒" if inp['type'] == 'hidden' else "  "
            value_display = f" = '{inp['value']}'" if inp['value'] else ""
            print(f"      {marker} {inp['name']:<20} (type: {inp['type']}{value_display})")
        
        # Security checks
        has_csrf = any(
            'csrf' in inp['name'].lower() or 'token' in inp['name'].lower()
            for inp in form_data['inputs']
        )
        has_file = any(inp['type'] == 'file' for inp in form_data['inputs'])
        
        print(f"    Security:")
        print(f"      CSRF Token: {'✅ Present' if has_csrf else '❌ Missing!'}")
        if has_file:
            print(f"      File Upload: ⚠️ Detected — test for upload vulnerabilities")
        print()
    
    return extracted


def extract_links(html_content: str, base_url: str = "http://target.com"):
    """
    Extract and categorize all links for crawling and recon.
    """
    if not BS4_AVAILABLE:
        return
    
    print("=== Link Extraction ===\n")
    
    soup = BeautifulSoup(html_content, 'html.parser')
    
    internal_links = set()
    external_links = set()
    
    base_domain = urlparse(base_url).netloc
    
    for tag in soup.find_all('a', href=True):
        href = tag.get('href')
        full_url = urljoin(base_url, href)
        parsed = urlparse(full_url)
        
        if parsed.netloc == base_domain or not parsed.netloc:
            internal_links.add(full_url)
        else:
            external_links.add(full_url)
    
    print(f"  Internal Links ({len(internal_links)}):")
    for link in sorted(internal_links):
        print(f"    {link}")
    
    print(f"\n  External Links ({len(external_links)}):")
    for link in sorted(external_links):
        print(f"    {link}")


def find_sensitive_information(html_content: str):
    """
    Search HTML for information leakage.
    
    COMMON FINDINGS:
    1. HTML comments with secrets/TODOs
    2. Meta tags revealing technology
    3. Inline scripts with API keys
    4. Version numbers
    5. Developer notes
    6. Hidden debug information
    """
    if not BS4_AVAILABLE:
        return
    
    print("=== Sensitive Information Discovery ===\n")
    
    soup = BeautifulSoup(html_content, 'html.parser')
    
    # 1. HTML Comments
    import re
    from bs4 import Comment
    comments = soup.find_all(string=lambda text: isinstance(text, Comment))
    
    if comments:
        print("  📝 HTML Comments Found:")
        for comment in comments:
            text = comment.strip()
            # Check for potential secrets
            sensitive_patterns = ['api', 'key', 'secret', 'password', 'token', 
                                 'todo', 'fixme', 'hack', 'debug', 'remove']
            is_sensitive = any(p in text.lower() for p in sensitive_patterns)
            marker = "🚨" if is_sensitive else "  "
            print(f"    {marker} <!-- {text[:80]} -->")
    
    # 2. Meta tags (technology disclosure)
    print(f"\n  🔍 Technology Detection:")
    meta_tags = soup.find_all('meta')
    for meta in meta_tags:
        name = meta.get('name', '')
        content = meta.get('content', '')
        if name.lower() in ['generator', 'framework', 'platform']:
            print(f"    ⚠️ {name}: {content}")
    
    # 3. Inline scripts (secrets, API endpoints)
    print(f"\n  📜 Inline Script Analysis:")
    scripts = soup.find_all('script')
    for script in scripts:
        if script.string:
            text = script.string
            # Look for interesting patterns
            patterns = {
                'API Endpoint': r'(?:api|endpoint|url)\s*[=:]\s*["\']([^"\']+)',
                'Debug Mode': r'(?:debug|dev)(?:_mode)?\s*[=:]\s*(true|1)',
                'API Key': r'(?:api[_-]?key|token|secret)\s*[=:]\s*["\']([^"\']+)',
            }
            for name, pattern in patterns.items():
                matches = re.findall(pattern, text, re.IGNORECASE)
                for match in matches:
                    print(f"    🚨 {name}: {match}")
    
    # 4. External script sources
    print(f"\n  📦 External Scripts:")
    for script in scripts:
        src = script.get('src')
        if src:
            print(f"    {src}")


# ============================================================
# 2. LXML — High-Performance XPath Queries
# ============================================================

def lxml_xpath_examples():
    """
    Using XPath for precise HTML element selection.
    
    XPath is more powerful than CSS selectors for security testing:
    - Select by text content
    - Navigate parent/sibling relationships
    - Complex conditional queries
    """
    if not LXML_AVAILABLE:
        print("\n=== lxml XPath (not installed) ===")
        print("Install: pip install lxml")
        return
    
    print("\n=== lxml XPath Queries ===\n")
    
    tree = lxml_html.fromstring(SAMPLE_HTML)
    
    # Find all forms
    forms = tree.xpath('//form')
    print(f"  Forms found: {len(forms)}")
    
    # Find hidden input fields (potential CSRF tokens)
    hidden_inputs = tree.xpath('//input[@type="hidden"]')
    print(f"\n  Hidden inputs:")
    for inp in hidden_inputs:
        print(f"    name='{inp.get('name')}' value='{inp.get('value')}'")
    
    # Find links to admin/api endpoints
    interesting_links = tree.xpath('//a[contains(@href, "admin") or contains(@href, "api")]')
    print(f"\n  Interesting links:")
    for link in interesting_links:
        print(f"    {link.get('href')} (text: {link.text_content().strip()})")
    
    # Find scripts with src attributes
    scripts = tree.xpath('//script[@src]/@src')
    print(f"\n  Script sources: {scripts}")
    
    # Find title
    title = tree.xpath('//title/text()')
    print(f"\n  Page title: {title[0] if title else 'N/A'}")


# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 60)
    print("MODULE 06 — LESSON 02: BeautifulSoup & lxml")
    print("=" * 60)
    
    extract_forms(SAMPLE_HTML)
    extract_links(SAMPLE_HTML)
    find_sensitive_information(SAMPLE_HTML)
    lxml_xpath_examples()
    
    print("\n" + "=" * 60)
    print("Lesson 02 Complete!")
    print("Key takeaways:")
    print("  - Extract forms to identify testable inputs")
    print("  - Check for missing CSRF tokens")
    print("  - HTML comments often leak sensitive info")
    print("  - Meta tags reveal technology stack")
    print("  - lxml + XPath enables precise element selection")
    print("=" * 60)


if __name__ == "__main__":
    main()
