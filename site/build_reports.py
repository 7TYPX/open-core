"""Builds the report pages site/reports/r-001.html and r-002.html from the English report files (Markdown).

No dependencies, no JavaScript on the page, one inline <style> (pinned by build_headers.py), no style attributes.
Downloads (report .md, artifacts, detached signatures) are listed under /reports/files/; they are copied there
at release time, after the working keys have signed the publication versions:
  python3 build_reports.py            # pages only
  python3 build_reports.py --files    # also copy the report, artifacts and *.sig.json into reports/files/
Then run python3 build_headers.py."""
import html, re, shutil, sys
from pathlib import Path

SITE = Path(__file__).parent
ROOT = SITE.parent
REPORTS = [
    {"id": "R-001", "slug": "r-001", "src": "REPORT-001-electrum-key-protection.v1.3.en.md", "artifacts": "dist/R-001-artifacts.v1.3.tar.gz",
     "title": "Electrum: key protection at rest, seed entropy and quantum exposure",
     "lede": "How Electrum protects keys on disk, how much entropy its seeds carry, and what a quantum computer "
             "would and would not change. No vulnerabilities found; the weak password hashing is known to the "
             "maintainers (issue #3147).",
     "date": "2026-12-29"},
    {"id": "R-002", "slug": "r-002", "src": "REPORT-002-electrum-script-interpreter.v1.5.en.md", "artifacts": "dist/R-002-artifacts.v1.5.tar.gz",
     "title": "Electrum: differential testing of the new script interpreter",
     "lede": "29,998,969 executions on four corpora of mutated transactions: Electrum's verdict matched Bitcoin "
             "Core 26.0 every time, with 0 unexpected errors.",
     "date": "2026-12-29"},
]

ROW_SEP = re.compile(r"^\s*\|[\s:|-]+\|\s*$")


def slugify(t: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", re.sub(r"<[^>]+>", "", t).lower()).strip("-")[:60]


def inline(t: str) -> str:
    codes: list[str] = []
    t = re.sub(r"`([^`]+)`", lambda m: codes.append(m.group(1)) or f"\x00{len(codes) - 1}\x00", t)
    t = html.escape(t, quote=False)
    t = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r'<a href="\2">\1</a>', t)
    t = re.sub(r"(?<![\"'>=])(https?://[^\s<)|]+?)([.,;:]?)(?=[\s<)|]|$)", r'<a href="\1">\1</a>\2', t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<![*\w])\*([^*\s][^*]*?)\*(?![*\w])", r"<em>\1</em>", t)
    t = re.sub(r"\x00(\d+)\x00", lambda m: "<code>" + html.escape(codes[int(m.group(1))], quote=False) + "</code>", t)
    return t


def cells(s: str) -> list[str]:
    s = s.strip()
    s = s[1:] if s.startswith("|") else s
    s = s[:-1] if s.endswith("|") else s
    out, cur, tick = [], "", False      # split on | outside `code`
    for ch in s:
        if ch == "`":
            tick = not tick
        if ch == "|" and not tick:
            out.append(cur.strip()); cur = ""
        else:
            cur += ch
    return out + [cur.strip()]


def convert(md: str) -> tuple[str, str, str, list[tuple[str, str]], list[tuple[str, str]]]:
    """→ (h1, subtitle, body html, meta rows, toc)."""
    lines = md.split("\n")
    h1 = sub = ""
    meta: list[tuple[str, str]] = []
    toc: list[tuple[str, str]] = []
    o: list[str] = []
    para: list[str] = []
    i = 0

    def flush():
        if para:
            o.append("<p>" + inline(" ".join(para)) + "</p>"); para.clear()

    while i < len(lines):
        l = lines[i]
        if l.startswith("```"):
            flush(); j = i + 1; buf = []
            while j < len(lines) and not lines[j].startswith("```"):
                buf.append(lines[j]); j += 1
            o.append('<pre tabindex="0"><code>' + html.escape("\n".join(buf), quote=False) + "</code></pre>")
            i = j + 1; continue
        m = re.match(r"^(#{1,6})\s+(.*)", l)
        if m:
            flush(); n, t = len(m.group(1)), m.group(2)
            if n == 1 and not h1:
                h1 = t
            elif n == 2 and not sub and not toc and not o:
                sub = t
            else:
                hid = slugify(t)
                if n == 2:
                    toc.append((hid, inline(t)))
                o.append(f'<h{n} id="{hid}">{inline(t)}</h{n}>')
            i += 1; continue
        if l.lstrip().startswith("|") and i + 1 < len(lines) and ROW_SEP.match(lines[i + 1]):
            flush()
            head = cells(l)
            i += 2
            rows = []
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                rows.append(cells(lines[i])); i += 1
            if not any(head) and not meta and not o:          # the document's header block
                meta = [(re.sub(r"\*", "", r[0]), inline(r[1])) for r in rows if len(r) >= 2]
                continue
            t = ['<div class="tw" tabindex="0"><table>']
            if any(head):
                t.append("<thead><tr>" + "".join(f"<th>{inline(c)}</th>" for c in head) + "</tr></thead>")
            t.append("<tbody>" + "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>"
                                         for r in rows) + "</tbody></table></div>")
            o.append("".join(t)); continue
        m = re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)", l)
        if m:
            flush(); tag = "ol" if m.group(2)[0].isdigit() else "ul"
            items: list[str] = []
            while i < len(lines):
                m = re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)", lines[i])
                if not m:
                    if lines[i].startswith("  ") and lines[i].strip() and items:
                        items[-1] = items[-1][:-5] + " " + inline(lines[i].strip()) + "</li>"; i += 1; continue
                    break
                cls = ' class="sub"' if len(m.group(1)) >= 2 else ""
                items.append(f"<li{cls}>{inline(m.group(3))}</li>"); i += 1
            o.append(f"<{tag}>" + "".join(items) + f"</{tag}>"); continue
        if l.startswith(">"):
            flush(); o.append("<blockquote><p>" + inline(l.lstrip("> ")) + "</p></blockquote>"); i += 1; continue
        if re.match(r"^\s*(---|\*\*\*)\s*$", l):
            flush(); i += 1; continue
        if not l.strip():
            flush(); i += 1; continue
        para.append(l.strip()); i += 1
    flush()
    return h1, sub, "\n".join(o), meta, toc


CSS = """
/* 7TYPX Research, document pages (reports, legal), design system v2: same tokens as the home page */
@font-face{font-family:"Archivo";src:url(/fonts/Archivo.woff2) format("woff2");font-weight:100 900;font-stretch:62% 125%;font-display:swap}
@font-face{font-family:"Space Mono";src:url(/fonts/SpaceMono-Regular.woff2) format("woff2");font-weight:400;font-display:swap}
@font-face{font-family:"Space Mono";src:url(/fonts/SpaceMono-Bold.woff2) format("woff2");font-weight:700;font-display:swap}
:root{color-scheme:dark;--bg:#050507;--surface:#0F0F14;--surface2:#17171F;--text:#F4F4EF;--muted:#ABABB9;--dim:#6C6C7E;--line:rgba(244,244,239,.09);--line2:rgba(244,244,239,.2);
  --plate:#ECECE3;--ink:#09090C;--ink2:#46464F;--iline:rgba(9,9,12,.14);--sig:#5B8CFF;--green:#4FD8C4;--red:#FF5A5F;
  --display:"Archivo","Helvetica Neue",Arial,sans-serif;--mono:"Space Mono",ui-monospace,Consolas,monospace;
  --max:1240px;--g:clamp(18px,4.2vw,64px);--R:22px;--ease:cubic-bezier(.16,1,.3,1)}
*{box-sizing:border-box;min-width:0}
html{background:var(--bg);scroll-padding-top:100px}
body{margin:0;color:var(--text);font:17px/1.7 var(--display);-webkit-font-smoothing:antialiased;overflow-x:clip}
body::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:-1;background:radial-gradient(60vw 50vh at 85% -10%,rgba(91,140,255,.09),transparent 70%)}
a{color:inherit;text-decoration-color:var(--dim);text-underline-offset:.2em;overflow-wrap:anywhere}a:hover{text-decoration-color:var(--sig)}
::selection{background:var(--sig);color:var(--ink)}
:focus-visible{outline:2px solid var(--sig);outline-offset:3px;border-radius:4px}
.wrap{padding-left:max(var(--g),env(safe-area-inset-left,0px),calc((100% - var(--max)) / 2));padding-right:max(var(--g),env(safe-area-inset-right,0px),calc((100% - var(--max)) / 2))}
.topbar{position:sticky;top:0;z-index:30;padding-top:max(12px,env(safe-area-inset-top,0px));padding-bottom:12px}
.top{display:flex;align-items:center;gap:8px 20px;padding:8px 8px 8px 20px;background:rgba(10,10,14,.72);-webkit-backdrop-filter:blur(18px) saturate(150%);backdrop-filter:blur(18px) saturate(150%);border:1px solid var(--line2);border-radius:999px}
.mark{display:inline-flex;align-items:center;gap:10px;text-decoration:none;flex:none}.mark img{display:block;width:88px;height:16px}
.mark span{font:400 11px/1 var(--mono);letter-spacing:.22em;color:var(--muted)}
.top nav{margin-left:auto}.top nav ul{display:flex;gap:2px;list-style:none;margin:0;padding:0}
.top nav a{font:400 11.5px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase;text-decoration:none;color:var(--muted);padding:11px 14px;display:inline-block;border-radius:999px;transition:color .25s,background .25s}
.top nav a:hover{color:var(--text);background:var(--surface2)}
.top nav a[aria-current]{color:var(--ink);background:var(--plate)}
.cta{display:inline-flex;align-items:center;gap:10px;flex:none;font:700 12px/1 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--ink);background:var(--sig);text-decoration:none;padding:13px 18px;border-radius:999px;transition:box-shadow .3s}
.cta:hover{box-shadow:0 0 0 6px rgba(91,140,255,.18)}.cta i{width:7px;height:7px;border-radius:50%;background:var(--ink)}
main{padding-block:clamp(40px,7vw,104px) 0}
.sidx{display:flex;align-items:center;gap:14px;margin:0;font:400 12px/1 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--muted)}
.sidx b{display:inline-grid;place-items:center;min-width:42px;height:26px;padding:0 10px;border-radius:999px;background:var(--plate);color:var(--ink);font-weight:700;letter-spacing:.06em}
.sidx::after{content:"";flex:1;height:1px;background:var(--line2)}
.cap{font:400 12px/1.6 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--muted);margin:0}
h1{font:850 clamp(2.4rem,6vw,5.6rem)/.92 var(--display);font-stretch:70%;letter-spacing:-.012em;margin:26px 0 22px;max-width:20ch;text-wrap:balance}
.legal h1,.nf h1{text-transform:uppercase;font-size:clamp(3rem,9vw,8.5rem);line-height:.84;font-stretch:68%}
h1 span,h1 .soft{color:var(--dim)}
.lede{font-size:clamp(18px,1.6vw,22px);line-height:1.5;margin:0 0 12px;color:var(--text);max-width:60ch}
.dates{font:400 12.5px/1.6 var(--mono);letter-spacing:.06em;color:var(--muted);margin:14px 0 0}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:22px 0 0;padding:0;list-style:none}
.chips li{display:inline-flex;align-items:center;gap:8px;font:400 11px/1 var(--mono);letter-spacing:.1em;text-transform:uppercase;border:1px solid var(--line2);border-radius:999px;padding:9px 13px;margin:0;color:var(--text)}
.chips li::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--dim)}
.chips .ok{background:var(--plate);color:var(--ink);border-color:var(--plate)}.chips .ok::before{background:#0E8F7E}
.facts{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:16px;margin:clamp(36px,4vw,56px) 0 0;align-items:start}
.box{background:var(--surface);border:1px solid var(--line);border-radius:var(--R);padding:clamp(20px,2.2vw,30px)}
.box h2{border:0;margin:0 0 14px;padding:0;font:400 11.5px/1.5 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--muted)}
.box.plate{background:var(--plate);color:var(--ink);border-color:var(--plate)}
.box.plate h2,.box.plate dt{color:var(--ink2)}.box.plate dd,.box.plate dd *{color:var(--ink)}
.box.plate a{text-decoration-color:var(--ink2)}.box.plate code{color:var(--ink)}
dl.meta{display:grid;grid-template-columns:minmax(110px,170px) 1fr;gap:0 20px;margin:0}
dl.meta dt,dl.meta dd{padding:9px 0;border-top:1px solid var(--iline)}
dl.meta dt{font:400 11px/1.9 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}
dl.meta dd{margin:0;font-size:14.5px;line-height:1.55}
.dl ul{margin:0;padding:0;list-style:none}.dl li{font-size:14px;color:var(--muted);padding:10px 0;border-top:1px solid var(--line);margin:0}
.dl li a{font:400 13px/1.5 var(--mono);color:var(--text);text-decoration:none;display:block}.dl li a:hover{color:var(--sig)}
.note{font-size:13.5px;color:var(--muted);margin:14px 0 0;line-height:1.55}
.doc{display:grid;grid-template-columns:minmax(0,1fr);gap:clamp(24px,4vw,72px);margin-top:clamp(40px,5vw,72px)}
@media (min-width:1000px){.doc{grid-template-columns:280px minmax(0,1fr)}.toc{position:sticky;top:96px;max-height:calc(100vh - 120px);overflow:auto}}
.toc ol{margin:0;padding:0;list-style:none;counter-reset:t}
.toc li{counter-increment:t;margin:0;border-top:1px solid var(--line)}
.toc li a{display:block;padding:9px 0;font-size:14px;line-height:1.4;color:var(--muted);text-decoration:none;transition:color .2s}
.toc li a:hover{color:var(--text)}
.body{max-width:760px}
.body>h2:first-child{margin-top:0;padding-top:0;border-top:0}
h2{font:800 clamp(26px,2.4vw,34px)/1.1 var(--display);font-stretch:80%;margin:64px 0 16px;padding-top:30px;border-top:1px solid var(--line);scroll-margin-top:100px}
h3{font:750 19px/1.35 var(--display);font-stretch:92%;margin:30px 0 8px;scroll-margin-top:100px}
p,li{color:var(--muted)}strong{color:var(--text);font-weight:600}em{color:var(--text)}
ul,ol{padding-left:1.2em}li{margin:6px 0}li.sub{margin-left:1.4em}
code{font:400 .86em var(--mono);color:var(--text);overflow-wrap:anywhere}
pre{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:16px 18px;overflow-x:auto;font:400 13px/1.6 var(--mono)}
pre code{font-size:inherit;overflow-wrap:normal}
.tw{overflow-x:auto;margin:18px 0;border:1px solid var(--line);border-radius:14px}
table{border-collapse:collapse;width:100%;font-size:14px;line-height:1.55}
th,td{text-align:left;vertical-align:top;padding:11px 13px;border-bottom:1px solid var(--line);color:var(--muted)}
th{font:700 10.5px/1.5 var(--mono);letter-spacing:.12em;text-transform:uppercase;background:var(--plate);color:var(--ink)}
tr:last-child td{border-bottom:0}tbody tr:hover td{background:var(--surface)}
td:first-child{color:var(--text)}
blockquote{margin:18px 0;padding:6px 20px;border-left:3px solid var(--sig);background:var(--surface);border-radius:0 12px 12px 0}
.sum{background:var(--plate);color:var(--ink);border-radius:var(--R);padding:clamp(20px,2.4vw,32px);margin:36px 0 8px}
.sum ul{margin:0;padding:0;list-style:none}.sum li{margin:0;padding:12px 0 12px 26px;border-top:1px solid var(--iline);color:var(--ink2);position:relative}
.sum li:first-child{border-top:0;padding-top:0}.sum li::before{content:"";position:absolute;left:2px;top:1.05em;width:8px;height:8px;border-radius:50%;background:var(--sig)}
.sum li:first-child::before{top:.6em}.sum strong{color:var(--ink)}
.legal-main{max-width:none}.legal-main>h2,.legal-main>h3,.legal-main>p,.legal-main>ul,.legal-main>ol,.legal-main>.sum{max-width:820px}
.nf{min-height:70vh;display:flex;flex-direction:column;justify-content:center}
footer{margin-top:clamp(88px,10vw,160px);padding-top:40px;padding-bottom:max(40px,env(safe-area-inset-bottom,0px));border-top:1px solid var(--line);font:400 11.5px/1.7 var(--mono);letter-spacing:.06em;color:var(--muted);overflow:hidden}
.frow{display:flex;justify-content:space-between;gap:16px 24px;flex-wrap:wrap}
.flinks{display:flex;gap:18px;flex-wrap:wrap}.flinks a{text-decoration:none}.flinks a:hover{color:var(--sig)}
.fbig{display:block;margin:28px 0 0;font:900 clamp(96px,27vw,420px)/.74 var(--display);font-stretch:62%;letter-spacing:-.03em;color:transparent;-webkit-text-stroke:1.5px var(--line2);user-select:none;white-space:nowrap}
@media (max-width:980px){.top nav{display:none}.top .cta{margin-left:auto}}
@media (max-width:860px){.facts{grid-template-columns:minmax(0,1fr)}}
@media (max-width:640px){body{font-size:16px}.top{padding-left:16px}.mark span{display:none}.cta{padding:12px 14px}dl.meta{grid-template-columns:1fr}dl.meta dd{border-top:0;padding-top:0}table{font-size:13px}}
@media (prefers-reduced-motion:no-preference){html{scroll-behavior:smooth}.dhead,.nf>*{animation:up 1s var(--ease) both}.facts{animation:up 1s .15s var(--ease) both}}
@keyframes up{from{opacity:0;transform:translateY(16px)}to{opacity:1;transform:none}}
@media print{:root{--bg:#fff;--surface:#fff;--surface2:#eee;--text:#000;--muted:#222;--line:#bbb;--line2:#999;--plate:#f2f2f2}.topbar,.fbig,.toc{display:none}.doc{display:block}.tw{overflow:visible}body::before{content:none}}
"""


def page(r: dict, h1: str, sub: str, body: str, meta, toc, files: list[tuple[str, str]]) -> str:
    title = f"{r['id']}: {r['title']}"
    meta_html = "".join(f"<dt>{html.escape(k)}</dt><dd>{v}</dd>" for k, v in meta)
    toc_html = "".join(f'<li><a href="#{a}">{t}</a></li>' for a, t in toc)
    files_html = "".join(f'<li><a href="/reports/files/{html.escape(n)}">{html.escape(n)}</a> {html.escape(d)}</li>'
                         for n, d in files)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon-32.png" sizes="32x32" type="image/png">
<link rel="icon" href="/favicon-16.png" sizes="16x16" type="image/png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<title>{html.escape(title)} · 7TYPX Research</title>
<meta name="description" content="{html.escape(r['lede'])}">
<style>{CSS}</style>
</head>
<body>
<div class="topbar wrap"><div class="top"><a class="mark" href="/" aria-label="7TYPX Research home"><img src="/wordmark.svg" alt="7TYPX" width="88" height="16"><span>RESEARCH</span></a><nav aria-label="Main"><ul><li><a href="/#research">Research</a></li><li><a href="/#coverage">Coverage</a></li><li><a href="/#method">Method</a></li><li><a href="/#keys">Keys</a></li><li><a href="/#contact">Contact</a></li></ul></nav><a class="cta" href="/#check"><i></i>Check an address</a></div></div>
<main class="wrap">
<div class="dhead">
<p class="sidx"><b>{r['id']}</b>Report · <time datetime="{r['date']}">{r['date']}</time></p>
<h1>{inline(sub or r['title'])}</h1>
<p class="lede">{html.escape(r['lede'])}</p>
<ul class="chips"><li class="ok">Signed · Ed25519 + ML-DSA-65</li><li>Reproducible · scripts and raw data</li><li>Sent to the maintainers before publication</li></ul>
</div>
<div class="facts">
<section class="box plate" aria-labelledby="h-about"><h2 id="h-about">About this report</h2><dl class="meta">{meta_html}</dl></section>
<section class="box dl" aria-labelledby="h-files"><h2 id="h-files">Files and signatures</h2><ul>{files_html}</ul>
<p class="note">Check the signatures before you rely on the numbers: each <code>.sig.json</code> carries a working key certificate that must lead back to the root key fingerprint on <a href="/#keys">our keys page</a>.</p></section>
</div>
<div class="doc">
<nav class="box toc" aria-labelledby="h-toc"><h2 id="h-toc">Contents</h2><ol>{toc_html}</ol></nav>
<article class="body">
{body}
</article>
</div>
</main>
<footer class="wrap"><div class="frow"><span>© 2026 7TYPX Research · An independent research laboratory. Not a regulated auditor, certification body or financial adviser.</span><span class="flinks"><a href="/">Home</a><a href="/privacy">Privacy</a><a href="/terms">Terms</a><a href="mailto:security@7typx.com">security@7typx.com</a></span></div><span class="fbig" aria-hidden="true">7TYPX</span></footer>
</body>
</html>
"""


def main() -> None:
    out = SITE / "reports"
    out.mkdir(exist_ok=True)
    for r in REPORTS:
        md = (ROOT / r["src"]).read_text("utf-8")
        h1, sub, body, meta, toc = convert(md)
        art = Path(r["artifacts"]).name
        files = [(r["src"], "report"), (r["src"] + ".sig.json", "signature"),
                 (art, "experiment scripts, raw results, SHA256SUMS"), (art + ".sig.json", "signature")]
        html_out = page(r, h1, sub, body, meta, toc, files)
        assert not re.search(r'\son[a-z]+="|style="', html_out), "inline handlers or style attributes break the CSP"
        assert "—" not in html_out, "em dash on the page"
        (out / f"{r['slug']}.html").write_text(html_out, "utf-8")
        if "--files" in sys.argv:
            fd = out / "files"; fd.mkdir(exist_ok=True)
            for name, _ in files:
                src = ROOT / name if (ROOT / name).exists() else ROOT / "dist" / name
                if not src.exists():
                    sys.exit(f"missing for release: {name} (sign the publication versions first)")
                shutil.copy2(src, fd / name)
        print(f"{r['slug']}.html: {len(toc)} sections, {len(html_out):,} bytes")


if __name__ == "__main__":
    main()
