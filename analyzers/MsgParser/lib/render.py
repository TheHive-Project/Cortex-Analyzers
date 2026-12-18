#!/usr/bin/env python3
# encoding: utf-8

"""Image preview of the HTML body, rendered offline.

Same approach as EmlParser: the HTML is stripped from everything that could
fetch a resource, then rasterised with wkhtmltoimage. The only images shown
are the ones attached to the message and referenced by content id, and the
ones carried in the HTML itself as data: URIs.
"""

import base64
import os
import re
import struct
import subprocess
import tempfile
import zlib

# Formats wkhtmltoimage displays, detected from the content and not from the declared type
IMAGE_SIGNATURES = (
    (b'\x89PNG\r\n\x1a\n', 'image/png'),
    (b'\xff\xd8\xff', 'image/jpeg'),
    (b'GIF87a', 'image/gif'),
    (b'GIF89a', 'image/gif'),
)
MAX_INLINE_IMAGE_SIZE = 5 * 1024 * 1024
MAX_INLINE_IMAGES_SIZE = 20 * 1024 * 1024
# Height of the preview kept in the report, in pixels
MAX_PREVIEW_HEIGHT = 3000
# Above this size the HTML body is not rendered (the text of the message is still reported)
MAX_HTML_SIZE = 2 * 1024 * 1024
# Seconds given to wkhtmltoimage
RENDER_TIMEOUT = 60

REMOVED_TAGS = ["link", "iframe", "frame", "frameset", "object", "embed", "applet",
                "base", "script", "meta", "audio", "video", "source", "track",
                # Not parsed the same way by this sanitizer and by the renderer: content
                # could reach the renderer as markup that was read here as text
                "svg", "math", "template", "noscript", "noembed", "noframes", "xmp", "plaintext"]
URL_ATTRIBUTES = {"src", "href", "background", "poster", "data", "srcset", "action",
                  "formaction", "cite", "longdesc", "lowsrc", "dynsrc", "manifest",
                  "ping", "profile", "codebase", "code", "archive", "usemap", "icon"}


def _neutralize_css_fetches(css):
    # No escape sequence, so that url( and @import cannot be hidden from the checks below
    css = (css or "").replace("\\", "")
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    css = re.sub(r"@import[^;]*(;|$)", "", css, flags=re.I)
    css = re.sub(r"url\s*\([^)]*\)?", "url()", css, flags=re.I)
    css = re.sub(r"(expression|image-set|image)\s*\(", "none(", css, flags=re.I)
    return css


def _image_data_uri(data):
    for signature, mime in IMAGE_SIGNATURES:
        if data.startswith(signature):
            return "data:{};base64,{}".format(mime, base64.b64encode(data).decode("ascii"))
    return None


def sanitize_html(html, inline_images=None):
    """Removes every resource fetch from the HTML and keeps its styling.

    inline_images maps a content id to an object holding the image bytes in
    its data attribute. Returns the HTML and the number of inlined images."""
    from bs4 import BeautifulSoup

    inline_images = inline_images or {}
    from bs4.element import PreformattedString

    soup = BeautifulSoup(html or "", "html.parser")
    # Comments, declarations and processing instructions: a browser may end them
    # earlier than this parser does (<!-- --!>) and read what follows as markup
    for node in soup.find_all(string=lambda text: isinstance(text, PreformattedString)):
        node.extract()
    for tag in soup.find_all(REMOVED_TAGS):
        tag.decompose()
    for tag in soup.find_all("style"):
        tag.string = _neutralize_css_fetches(tag.get_text())

    inlined = 0
    budget = MAX_INLINE_IMAGES_SIZE
    for el in soup.find_all(True):
        cid = None
        embedded = None
        if el.name == "img":
            src = el.attrs.get("src")
            if isinstance(src, str) and src.strip().lower().startswith("cid:"):
                cid = src.strip()[4:].strip("<>").lower()
            elif isinstance(src, str) and re.match(r"\s*data:image/[a-z0-9.+-]+;base64,", src, re.I):
                # Picture carried in the HTML itself: kept when its content really is an image
                try:
                    embedded = base64.b64decode(src.split(",", 1)[1], validate=False)
                except Exception:
                    embedded = None
        for attr in list(el.attrs):
            low = attr.lower()
            if low in URL_ATTRIBUTES or low.rsplit(":", 1)[-1] in ("href", "src") or low.startswith("on"):
                del el.attrs[attr]
            elif low == "style":
                v = el.attrs.get(attr)
                v = " ".join(v) if isinstance(v, list) else str(v)
                el.attrs[attr] = _neutralize_css_fetches(v)
        image = inline_images.get(cid) if cid else None
        data = image.data if image is not None else embedded
        if data and len(data) <= min(MAX_INLINE_IMAGE_SIZE, budget):
            uri = _image_data_uri(data)
            if uri is not None:
                el.attrs["src"] = uri
                budget -= len(data)
                inlined += 1
    return str(soup), inlined


def _compress_png(data):
    """wkhtmltoimage barely compresses its PNG output: the picture data is packed again,
    which divides the size of the report by 20 or more on ordinary messages."""
    chunks = []
    pos = 8
    while pos + 8 <= len(data):
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        chunks.append((kind, data[pos + 8:pos + 8 + length]))
        pos += 12 + length
    width, height = struct.unpack(">II", data[16:24])
    # Never more than an RGBA picture of the announced size
    limit = (width * 4 + 1) * height + 1024
    raw = zlib.decompressobj().decompress(b"".join(body for kind, body in chunks if kind == b"IDAT"), limit)
    pixels = zlib.compress(raw, 9)
    out = [data[:8]]
    written = False
    for kind, body in chunks:
        if kind == b"IDAT":
            if written:
                continue
            body, written = pixels, True
        out.append(struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF))
    return b"".join(out)


def render_html(html, wkhtmltoimage_path, width, inline_images=None):
    """Returns the preview as PNG bytes, the number of inlined images and whether
    the picture was cut at MAX_PREVIEW_HEIGHT."""
    if len(html) > MAX_HTML_SIZE:
        raise ValueError("the HTML body is too large to be rendered ({} characters)".format(len(html)))

    content, inlined = sanitize_html(html, inline_images)
    content = '<meta charset="UTF-8">' + content
    width = min(max(int(width), 320), 2048)

    workdir = tempfile.mkdtemp()
    path = os.path.join(workdir, "preview.png")
    command = [
        wkhtmltoimage_path, "--quiet", "--format", "png", "--encoding", "UTF-8",
        # Fixed width and cropped height: the size of the picture does not depend on the message
        "--width", str(width), "--disable-smart-width", "--crop-h", str(MAX_PREVIEW_HEIGHT),
        "--disable-javascript", "--disable-plugins", "--disable-local-file-access",
        "--load-error-handling", "ignore", "--load-media-error-handling", "ignore",
        # Second barrier behind the sanitisation: anything still trying to
        # reach the network is sent to a closed local port
        "--proxy", "http://127.0.0.1:9",
        "-", path]
    try:
        # No shell, the HTML goes through the standard input. The exit code is not
        # relied upon: it is 1 as soon as one resource was refused
        subprocess.run(command, input=content.encode("utf-8", "replace"), stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=RENDER_TIMEOUT)
        data = b""
        if os.path.isfile(path):
            with open(path, "rb") as f:
                data = f.read()
    except subprocess.TimeoutExpired:
        raise ValueError("wkhtmltoimage did not finish in {} seconds".format(RENDER_TIMEOUT))
    finally:
        if os.path.exists(path):
            os.remove(path)
        os.rmdir(workdir)
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or len(data) < 24:
        raise ValueError("wkhtmltoimage did not produce a PNG picture")
    # Height of the picture, from the PNG header
    height = struct.unpack(">I", data[20:24])[0]
    try:
        data = _compress_png(data)
    except Exception:
        pass    # the picture as wkhtmltoimage wrote it is still valid
    return data, inlined, height >= MAX_PREVIEW_HEIGHT
