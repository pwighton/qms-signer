"""The signing page's markdown rendering: what you see is what you sign."""

from qms_signer.service.render_html import render

from tests.support.demo import SOP_002, controlled_text


def _render(text, path="docs/SOP.md", assets=None):
    assets = assets or {}
    return render(path, text.encode(), lambda p: assets.get(p))


def test_raw_html_is_shown_as_text():
    r = _render('<div style="display:none">hidden</div>\n\nA <b>b</b>\n')
    assert "<div" not in r.html and "<b>" not in r.html
    assert "&lt;div style=&#34;display:none&#34;&gt;hidden" in r.html


def test_tables_render():
    r = _render("| a | b |\n|---|---|\n| 1 | 2 |\n")
    assert "<table>" in r.html and "<td>2</td>" in r.html


def test_invisible_characters_are_visible_markers_everywhere():
    r = _render("# T​itle\n\n`co​de`\n\n    blo​ck\n\n"
                "[li​nk](http://x.example \"t​t\")\n")
    assert r.html.count('<mark class="hidden-char"') == 4
    assert 'title="t[U+200B]t"' in r.html
    assert len(r.findings) == 5
    assert r.source.count('<mark class="hidden-char"') == 5


def test_a_marker_cannot_break_out_of_an_attribute():
    r = _render('![a​" onerror="x](media/p.png)',
                assets={"docs/media/p.png": "/img"})
    assert 'alt="a[U+200B]&#34; onerror=&#34;x"' in r.html
    assert 'onerror="x' not in r.html


def test_embedded_images_use_the_given_urls():
    r = _render("![fig](media/p.png) ![up](../top.png) "
                "![ext](https://x/y.png)",
                assets={"docs/media/p.png": "/r/o/r/blob/abc?path=p"})
    assert '<img src="/r/o/r/blob/abc?path=p" alt="fig"' in r.html
    assert "[image not shown: top.png]" in r.html
    assert "[image not shown: https://x/y.png]" in r.html


def test_links_are_marked_and_unsafe_ones_are_not_links():
    r = _render("[ok](https://example.com) [bad](javascript:alert(1))\n")
    assert ('<a href="https://example.com" rel="noopener noreferrer nofollow"'
            ' class="outside-link">ok</a>') in r.html
    assert "[bad](javascript:alert(1))" in r.html  # shown as text only
    assert 'href="javascript' not in r.html


def test_front_matter_is_shown_as_text_not_rendered():
    r = _render("---\ntitle: X\nsubtitle: Y\n---\n# Heading\n")
    assert r.front_matter == "title: X\nsubtitle: Y\n"
    assert "<hr" not in r.html and "<h1>Heading</h1>" in r.html


def test_a_whole_sop_renders(tmp_path):
    text = controlled_text(SOP_002)
    r = _render(text, path=SOP_002)
    assert "<h2>1.0 PURPOSE</h2>" in r.html
    assert "<table>" in r.html  # the Approvals table
    assert r.findings == []
    assert r.source.count('<span class="line"') == text.count("\n") + 1
