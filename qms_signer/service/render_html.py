"""Markdown to HTML for the signing page only (design plan, Step 3).  It
produces no controlled copies.

What a signer sees must be what they sign:
- raw HTML in the markdown is shown as text, never interpreted, since it
  could hide or restyle content;
- invisible characters are shown where they are, as marked code points
  (for example U+200B), in the rendered view and in the source;
- images come from the service's mirror, by blob ID; an image the document
  does not embed from the repository is not loaded;
- front matter, which is part of the signed bytes, is shown as text.

Links are shown as links, but what they lead to is not part of the signed
content; the page says so.
"""

import posixpath
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

from markdown_it import MarkdownIt
from markupsafe import Markup, escape

from ..core import textcheck

# Invisible characters are swapped for these before parsing, so they survive
# as visible markers wherever they occur.
_OPEN, _CLOSE = "", ""
_SENTINEL = re.compile(f"{_OPEN}([0-9A-F]{{4,6}}){_CLOSE}")
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_FRONT_MATTER = re.compile(r"\A---\r?\n(.*?\r?\n)(?:---|\.\.\.)\r?\n", re.S)


@dataclass
class Rendered:
    html: Markup
    source: Markup
    front_matter: Markup | None
    findings: list = field(default_factory=list)

    @property
    def bidi(self):
        return [f for f in self.findings if f.bidi]


def _protect(text):
    out = []
    for i, ch in enumerate(text):
        if textcheck.flagged(ch, text[i + 1:i + 2]):
            out.append(f"{_OPEN}{ord(ch):04X}{_CLOSE}")
        else:
            out.append(ch)
    return "".join(out)


def _mark(match):
    code = int(match[1], 16)
    name = unicodedata.name(chr(code), "unnamed character")
    return (f'<mark class="hidden-char" title="{escape(name)}">'
            f"U+{match[1]}</mark>")


def _html_text(text):
    """Escaped text with the invisible characters shown as markers."""
    return _SENTINEL.sub(_mark, str(escape(text)))


def _plain(text):
    """Text for attributes: markers as plain [U+XXXX]."""
    return _SENTINEL.sub(lambda m: f"[U+{m[1]}]", text)


def _resolve(doc_path, src):
    ref = unquote(src).split("#", 1)[0].split("?", 1)[0]
    if not ref or _SCHEME.match(ref) or ref.startswith(("/", "//")):
        return None
    target = posixpath.normpath(posixpath.join(posixpath.dirname(doc_path),
                                               ref))
    return None if target.startswith("..") else target


def _renderer(doc_path, asset_url):
    md = MarkdownIt("commonmark", {"html": False}).enable(["table",
                                                           "strikethrough"])

    def text(self, tokens, idx, options, env):
        return _html_text(tokens[idx].content)

    def code_inline(self, tokens, idx, options, env):
        return f"<code>{_html_text(tokens[idx].content)}</code>"

    def code_block(self, tokens, idx, options, env):
        return f"<pre><code>{_html_text(tokens[idx].content)}</code></pre>\n"

    def image(self, tokens, idx, options, env):
        token = tokens[idx]
        alt = _plain(self.renderInlineAsText(token.children, options, env))
        src = token.attrGet("src") or ""
        path = _resolve(doc_path, _plain(src))
        url = asset_url(path) if path else None
        if url is None:
            what = path or _plain(unquote(src))
            return (f'<span class="missing-image">[image not shown: '
                    f"{escape(what)}]</span>")
        return (f'<img src="{escape(url)}" alt="{escape(alt)}" '
                f'title="{escape(path)}">')

    def link_open(self, tokens, idx, options, env):
        token = tokens[idx]
        token.attrSet("rel", "noopener noreferrer nofollow")
        token.attrSet("class", "outside-link")
        for key, value in list(token.attrs.items()):
            token.attrSet(key, _plain(str(value)))
        return self.renderToken(tokens, idx, options, env)

    for name, fn in (("text", text), ("code_inline", code_inline),
                     ("code_block", code_block), ("fence", code_block),
                     ("image", image), ("link_open", link_open)):
        md.add_render_rule(name, fn)
    return md


def source_html(text):
    """The raw text with line numbers, invisible characters marked."""
    rows = []
    for n, line in enumerate(_protect(text).split("\n"), 1):
        rows.append(f'<span class="line" id="L{n}"><span class="n">{n}'
                    f"</span>{_html_text(line)}</span>")
    return Markup("\n".join(rows))


def render(doc_path, content, asset_url):
    """Renders a document.  `asset_url(path)` gives the URL of an embedded
    file in the repository, or None if there is none."""
    text = content.decode("utf-8", errors="replace")
    findings = textcheck.scan(text)
    protected = _protect(text)
    front = None
    m = _FRONT_MATTER.match(protected)
    if m:
        front = Markup(_html_text(m[1]))
        protected = protected[m.end():]
    html = _renderer(doc_path, asset_url).render(protected)
    return Rendered(Markup(html), source_html(text), front, findings)
