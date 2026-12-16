"""Writes _headers for Cloudflare Pages: CSP pinned to the page's single inline <script> and <style> by SHA-256,
own fonts and data only, no framing. Run after every edit of any page: python3 build_headers.py (build_deploy.py runs it on the compacted copy)
Until launch the site asks search engines not to index it (X-Robots-Tag: noindex). On launch day run
  python3 build_headers.py --launch   to drop that header."""
import base64, hashlib, re, sys
from pathlib import Path

DIR = Path(sys.argv[sys.argv.index("--dir") + 1]) if "--dir" in sys.argv else Path(__file__).parent
html = "".join(f.read_text("utf-8") for f in sorted(DIR.rglob("*.html")))
h = lambda tag: " ".join(f"'sha256-{base64.b64encode(hashlib.sha256(m.encode()).digest()).decode()}'"
                         for m in re.findall(rf"<{tag}>(.*?)</{tag}>", html, re.S))
assert not re.search(r'\son[a-z]+="|style="', html), "inline handlers or style attributes break the CSP"
csp = (f"default-src 'none'; script-src {h('script')}; style-src {h('style')}; font-src 'self'; connect-src 'self'; "
       "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
(DIR / "_headers").write_text(
    "/*\n  Content-Security-Policy: " + csp + "\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: no-referrer\n"
    "  X-Frame-Options: DENY\n  Permissions-Policy: camera=(), microphone=(), geolocation=()\n"
    "  Cross-Origin-Opener-Policy: same-origin\n"
    "  Cache-Control: public, max-age=0, must-revalidate, no-transform\n"
    "  Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
    + ("" if "--launch" in sys.argv else "  X-Robots-Tag: noindex, nofollow\n"))
print("ok")
