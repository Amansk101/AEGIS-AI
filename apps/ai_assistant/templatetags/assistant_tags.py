"""Template filters for the AI assistant.

The assistant may return a small amount of markdown-like formatting. Rendering
goes through the shared, HTML-escaping renderer so model output can never inject
markup into the page.
"""

from django import template

from apps.core.markdown import render_assistant_markdown

register = template.Library()


@register.filter(name="assistant_markdown")
def assistant_markdown(value):
    """Render assistant/message content as safe, escaped HTML."""
    return render_assistant_markdown(value)
