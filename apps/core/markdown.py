"""Safely render the small amount of markdown-like formatting the assistant may return."""

import html
import re

_CODE_BLOCK_RE = re.compile(r"```(?:[a-zA-Z0-9+-]*)\n?(.*?)```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_BOLD_RE = re.compile(r"\*\*([^*\n]+)\*\*")
_ITALIC_RE = re.compile(r"(?<!\*)\*([^*\n]+)\*(?!\*)")


def render_assistant_markdown(text: str) -> str:
    """Escape all HTML, then apply a tiny whitelist of markdown transforms.

    This prevents model output (or attacker-controlled message content echoed by
    the model) from injecting markup into the page.
    """
    if not text:
        return ""

    placeholders: list[str] = []

    def _stash(value: str) -> str:
        placeholders.append(value)
        return f"\x00{len(placeholders) - 1}\x00"

    escaped = html.escape(text)

    def _code_block(match: re.Match) -> str:
        return _stash(f"<pre class='aegis-code'><code>{match.group(1).strip()}</code></pre>")

    escaped = _CODE_BLOCK_RE.sub(_code_block, escaped)
    escaped = _INLINE_CODE_RE.sub(
        lambda m: _stash(f"<code class='aegis-code-inline'>{m.group(1)}</code>"), escaped
    )
    escaped = _BOLD_RE.sub(r"<strong>\1</strong>", escaped)
    escaped = _ITALIC_RE.sub(r"<em>\1</em>", escaped)

    paragraphs = [block.strip() for block in escaped.split("\n\n") if block.strip()]
    rendered = "".join(f"<p>{block.replace(chr(10), '<br>')}</p>" for block in paragraphs)

    for index, value in enumerate(placeholders):
        rendered = rendered.replace(f"\x00{index}\x00", value)

    return rendered
