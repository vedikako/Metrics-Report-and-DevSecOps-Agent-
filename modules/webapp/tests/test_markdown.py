from webapp.markdown import render


def test_script_tags_are_escaped_everywhere():
    payload = "<script>alert(1)</script>"
    md = "\n".join(
        [
            f"# {payload}",
            f"#### {payload}",
            "",
            f"text {payload} and <img src=x onerror=alert(1)>",
            "",
            f"- {payload}",
            f"1. {payload}",
            "",
            "| a | b |",
            "| --- | --- |",
            f"| {payload} | `{payload}` |",
            "",
            "```html",
            payload,
            "```",
            "",
            f"> {payload}",
        ]
    )
    out = render(md)
    assert "<script" not in out.lower()
    assert "<img" not in out.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in out
    assert out.count("&lt;script&gt;") >= 8


def test_dangerous_links_are_dropped():
    out = render("[a](javascript:alert(1)) [b](data:text/html,x) [c](https://example.org/x) [d](docs/x.md)")
    assert "javascript:" not in out and "data:" not in out
    assert 'href="https://example.org/x"' in out
    assert 'href="docs/x.md"' in out


def test_attribute_breakout_is_escaped():
    out = render('[x](https://a.example/"onmouseover=alert(1))')
    assert "href" not in out  # a quote in the target means no link at all
    assert '"' not in out  # and the stray quote is escaped as text


def test_headings_levels_one_to_six():
    out = render("# One\n## Two\n### Three\n#### Four\n##### Five\n###### Six\n####### seven")
    for n, word in enumerate(["One", "Two", "Three", "Four", "Five", "Six"], start=1):
        assert f"<h{n}>{word}</h{n}>" in out
    assert "<p>####### seven</p>" in out
    assert "<h4>Closed</h4>" in render("#### Closed ####")


def test_pipe_tables():
    md = "| Name | Score | Note |\n|:-----|------:|:----:|\n| A001 | 4.94 | **leak** |\n| A002 | 337 |\n"
    out = render(md)
    assert "<table>" in out and "<thead>" in out
    assert '<th class="al-left">Name</th>' in out
    assert '<th class="al-right">Score</th>' in out
    assert '<th class="al-center">Note</th>' in out
    assert '<td class="al-left">A001</td>' in out
    assert "<strong>leak</strong>" in out
    # short rows are padded to the header width
    assert out.count("<td") == 6


def test_table_without_outer_pipes_and_escaped_pipe():
    out = render("a | b\n--- | ---\nx \\| y | z")
    assert "<th>a</th><th>b</th>" in out
    assert "<td>x | y</td><td>z</td>" in out


def test_numbered_lists():
    out = render("1. first\n2. second\n3) third")
    assert out == "<ol><li>first</li><li>second</li><li>third</li></ol>"
    assert render("4. four\n5. five").startswith('<ol start="4">')


def test_bullets_and_numbers_are_separate_lists():
    out = render("- a\n- b\n\n1. c")
    assert "<ul><li>a</li><li>b</li></ul>" in out and "<ol><li>c</li></ol>" in out


def test_fenced_code_blocks():
    out = render("```python\nx = 1 < 2\n**not bold**\n```\nafter")
    assert '<pre><code class="lang-python">x = 1 &lt; 2\n**not bold**</code></pre>' in out
    assert "<p>after</p>" in out
    tilde = render("~~~\n```\ninside\n~~~")
    assert "<pre><code>```\ninside</code></pre>" in tilde
    unclosed = render("```\nno end <b>")
    assert "&lt;b&gt;" in unclosed and "<b>" not in unclosed


def test_inline_formatting_and_blockquote():
    out = render("> **bold** and `code` and *it*")
    assert "<blockquote><p><strong>bold</strong> and <code>code</code> and <em>it</em></p></blockquote>" in out
