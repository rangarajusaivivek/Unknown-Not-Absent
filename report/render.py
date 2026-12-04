"""Render the report Markdown to PDF in the original's style (Noto Sans, A4)."""
import sys, markdown, subprocess, pathlib
src, out = sys.argv[1], sys.argv[2]
F = __import__("os").environ.get("NOTO_DIR", "/home/claude/fontpkg/package/files")
md = pathlib.Path(src).read_text()
body = markdown.markdown(md, extensions=["tables", "fenced_code", "sane_lists", "attr_list", "md_in_html"])
css = f"""
@font-face{{font-family:'Noto Sans';font-weight:400;src:url('file://{F}/noto-sans-latin-400-normal.woff2')}}
@font-face{{font-family:'Noto Sans';font-weight:600;src:url('file://{F}/noto-sans-latin-600-normal.woff2')}}
@font-face{{font-family:'Noto Sans';font-weight:700;src:url('file://{F}/noto-sans-latin-700-normal.woff2')}}
@font-face{{font-family:'Noto Sans';font-style:italic;font-weight:400;src:url('file://{F}/noto-sans-latin-400-italic.woff2')}}
@page{{size:A4;margin:20mm 20mm 20mm 20mm}}
body{{font-family:'Noto Sans',sans-serif;color:#1f2328;font-size:10pt;line-height:1.6;margin:0}}
h1{{font-size:20pt;font-weight:600;line-height:1.25;margin:0 0 14pt;padding-bottom:6pt;border-bottom:1px solid #c9d7e8}}
h2{{font-size:15pt;font-weight:600;margin:22pt 0 10pt;padding-bottom:4pt;border-bottom:1px solid #c9d7e8;break-after:avoid}}
h3{{font-size:12.5pt;font-weight:600;margin:16pt 0 8pt;break-after:avoid}}
p,li{{orphans:3;widows:3}} p{{margin:0 0 9pt}}
code{{font-family:'Liberation Mono',monospace;font-size:8.5pt;background:#f2f4f7;padding:1px 3px;border-radius:3px}}
pre{{background:#f6f8fa;border:1px solid #e1e4e8;border-radius:4px;padding:8pt 10pt;white-space:pre-wrap;break-inside:avoid}}
pre code{{font-size:7.2pt;background:none;padding:0}}
table{{border-collapse:collapse;width:100%;margin:6pt 0 12pt;font-size:9pt}}
th,td{{border:1px solid #d0d7de;padding:4pt 6pt;vertical-align:top;text-align:left}}
th{{background:#f6f8fa}} tr{{break-inside:avoid}}
blockquote{{margin:0 0 10pt;padding:6pt 12pt;border-left:4px solid #24487a;background:#f6f8fa}}
blockquote p:last-child{{margin:0}}
img{{max-width:100%;display:block;margin:4pt auto 6pt}}
.banner{{border:1.5px solid #c62828;border-left:6px solid #c62828;background:#fdecea;padding:8pt 12pt;margin:0 0 12pt}}
.landscape{{page:wide;break-before:page}} @page wide{{size:A4 landscape;margin:14mm 16mm}} .landscape h2{{break-before:page}} .landscape h2:first-child{{break-before:auto}} .landscape img{{max-height:138mm;width:auto;max-width:100%}} .ex{{break-before:page;break-inside:avoid}} .landscape hr{{display:none}}
hr{{border:0;border-top:1px solid #d0d7de;margin:16pt 0}}
"""
html = f"<!doctype html><html><head><meta charset='utf-8'><title>INC-2026-1110-001</title><style>{css}</style></head><body>{body}</body></html>"
h = pathlib.Path(out).with_suffix(".html"); h.write_text(html)
subprocess.run(["google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu", "--no-pdf-header-footer",
                "--allow-file-access-from-files", f"--print-to-pdf={out}", f"file://{h.resolve()}"],
               stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL, check=True)
print(out)
