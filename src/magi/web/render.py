"""Markdown a worker wrote, as HTML that is safe on a page of the web.

The HTML is sanitised against stored scripts, and it makes the browser ask for nothing. An image fetched from another
host would tell the target who reads the finding and when, and an image source on MAGI itself would be a request the
worker chose."""
from __future__ import annotations

import re

from markupsafe import Markup

MD_TAGS = {"h1", "h2", "h3", "h4", "h5", "h6", "p", "br", "hr", "em", "strong", "del", "a", "ul", "ol", "li",
           "blockquote", "code", "pre", "table", "thead", "tbody", "tr", "th", "td", "img"}
MD_ATTRS = {"a": {"href", "title"}, "img": {"src", "alt", "title"}, "code": {"class"}, "ol": {"start"}}
MD_SCHEMES = {"http", "https", "mailto", "data"}   # relative/anchor URLs need no scheme; data: is for img only
_DATA_IMAGE = re.compile(r"data:image/(png|gif|jpeg|webp);base64,[A-Za-z0-9+/=\s]*\Z", re.IGNORECASE)
_LANGUAGE = re.compile(r"language-[\w+#-]+")        # the class of a fenced block that names its language
_URL_NOISE = re.compile(r"[\t\n\r]")                # browsers drop these anywhere in a URL before parsing it
_URL_EDGE = re.compile(r"^[\x00-\x20]+|[\x00-\x20]+\Z")   # … and C0 controls/spaces at either end


def _url(value: str) -> str:
    return _URL_EDGE.sub("", _URL_NOISE.sub("", value))


def _attr(tag: str, attr: str, value: str) -> str | None:
    """`value` as the page keeps the attribute, None to drop it. An image stays only when its source holds the image
    itself, and a class only when it names a code block's language, never one of the page's own styles."""
    if tag == "img" and attr == "src":
        return value if _DATA_IMAGE.match(_url(value)) else None
    if attr == "class":
        return value if _LANGUAGE.fullmatch(value) else None
    if attr == "href" and _url(value).lower().startswith("data:"):
        return None
    return value


def md(text: str) -> Markup:
    import markdown
    import nh3
    html = markdown.markdown(text or "", extensions=["fenced_code", "tables", "sane_lists"])
    return Markup(nh3.clean(html, tags=MD_TAGS, attributes=MD_ATTRS, url_schemes=MD_SCHEMES, attribute_filter=_attr,
                            link_rel="noopener noreferrer"))
