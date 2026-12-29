#!/usr/bin/env python
# encoding: utf-8

# --- LICENSE -----------------------------------------------------------------
#
#    Copyright 2013 Matthew Walker
#
#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU General Public License as published by
#    the Free Software Foundation, either version 3 of the License, or
#    (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU General Public License for more details.
#
#    You should have received a copy of the GNU General Public License
#    along with this program.  If not, see <http://www.gnu.org/licenses/>.

import os
import re
import hashlib
import mimetypes
from html.parser import HTMLParser
from email.parser import Parser as EmailParser
import email.utils
import olefile as OleFile


EMBEDDED_STORAGE = '__substg1.0_3701000D'
MAX_EMBEDDED_DEPTH = 5
# Limits of what goes into the report, so that one message cannot make it too heavy to
# store and display. URLs are extracted from the whole text before it is cut.
MAX_TEXT_LENGTH = 300000
MAX_URLS = 2000
MAX_ATTACHMENTS = 500
# Types of the pictures a mail program displays in the body (MS-OXCMAIL 2.2.3.4.1.4.1)
INLINE_TYPES = ('image/jpeg', 'image/jpg', 'image/pjpeg', 'image/gif', 'image/bmp', 'image/png', 'image/x-png')


class Attachment:

    def __init__(self, msg, path, parent=None):
        # path is the list of storages leading to the attachment, so that
        # attachments of embedded messages can be read as well
        if not isinstance(path, list):
            path = [path]
        self.path = path
        self.parent = parent
        self.msg = msg

        # Get long filename
        self.longFilename = msg._getStringStream(path + ['__substg1.0_3707'])

        # Get short filename
        self.shortFilename = msg._getStringStream(path + ['__substg1.0_3704'])

        # Get display name, often the only name set on inline images
        self.displayName = msg._getStringStream(path + ['__substg1.0_3001'])

        # Get attachment data
        self.data = msg._getStream(path + ['__substg1.0_37010102'])

        # Get short mimeTag
        self.mimeTag = msg._getStringStream(path + ['__substg1.0_370E'])

        # Get extension
        self.extension = msg._getStringStream(path + ['__substg1.0_3703'])

        # Get content id, set on images displayed in the HTML body
        self.contentId = msg._getStringStream(path + ['__substg1.0_3712'])

        # Attachments without a data stream are stored as a storage: either
        # an embedded message or an embedded OLE object
        self.type = 'file'
        if self.data is None and msg.exists(path + [EMBEDDED_STORAGE]):
            if msg.exists(path + [EMBEDDED_STORAGE, '__properties_version1.0']):
                self.type = 'msg'
            else:
                self.type = 'ole'

        # Subject and sender of an attached message
        self.innerSubject = self.innerSender = None
        if self.type == 'msg':
            inner = path + [EMBEDDED_STORAGE]
            self.innerSubject = msg._getStringStream(inner + ['__substg1.0_0037'])
            self.innerSender = (msg._getStringStream(inner + ['__substg1.0_5D01'])
                                or msg._getStringStream(inner + ['__substg1.0_0C1F'])
                                or msg._getStringStream(inner + ['__substg1.0_0065']))

    @staticmethod
    def _clean(value):
        # String streams are frequently NUL terminated
        if value is None:
            return None
        value = value.replace('\x00', '').strip()
        return value or None

    @property
    def filename(self):
        # Long filename first, then short filename, then display name
        for candidate in (self.longFilename, self.shortFilename, self.displayName):
            candidate = self._clean(candidate)
            if candidate is not None:
                break
        else:
            candidate = 'attachment_' + self.path[-1].rsplit('#', 1)[-1]

        if '.' not in candidate:
            extension = self._clean(self.extension)
            if extension is None and self.type == 'msg':
                extension = '.msg'
            if extension is None and self._clean(self.mimeTag) is not None:
                extension = mimetypes.guess_extension(self._clean(self.mimeTag))
            if extension:
                candidate += extension if extension.startswith('.') else '.' + extension
        return candidate

    @property
    def mime(self):
        mime = self._clean(self.mimeTag)
        if mime is None and self.type == 'msg':
            mime = 'application/vnd.ms-outlook'
        if mime is None:
            mime = mimetypes.guess_type(self.filename)[0]
        return mime

    @property
    def inline(self):
        # A content id alone is not enough: Gmail sets one on every attachment, and Outlook
        # keeps it. The HTML body of the message holding the picture has to use it.
        contentId = self._clean(self.contentId)
        if contentId is None or (self.mime or '').lower() not in INLINE_TYPES:
            return False
        if mimetypes.guess_type(self.filename)[0] not in (None,) + INLINE_TYPES:
            return False
        return self.msg.displays(self.path[:-1], contentId)

    @property
    def sha256(self):
        if not self.data:
            return None
        return hashlib.sha256(self.data).hexdigest()

    def getReport(self):
        return {"filename": self.filename,
                "mime": self.mime,
                "extension": self._clean(self.extension) or os.path.splitext(self.filename)[1] or None,
                "size": len(self.data) if self.data is not None else None,
                "sha256": self.sha256,
                "inline": self.inline,
                "contentId": self._clean(self.contentId),
                "type": self.type,
                "subject": self._clean(self.innerSubject),
                "sender": self._clean(self.innerSender),
                "parent": self.parent.filename if self.parent is not None else None}


RTF_PREBUF = (b'{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss '
              b'\\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier'
              b'{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx')


def decompressRtf(data):
    """Decompresses a PR_RTF_COMPRESSED stream (LZFu, see MS-OXRTFCP)."""
    if data is None or len(data) < 16:
        return None
    magic = data[8:12]
    if magic == b'MELA':  # stored uncompressed
        return data[16:]
    if magic != b'LZFu':
        return None
    window = bytearray(RTF_PREBUF + b'\x00' * (4096 - len(RTF_PREBUF)))
    writePos = len(RTF_PREBUF)
    out = bytearray()
    pos = 16
    while pos < len(data):
        control = data[pos]
        pos += 1
        for bit in range(8):
            if control & (1 << bit):
                if pos + 2 > len(data):
                    return bytes(out)
                ref = (data[pos] << 8) | data[pos + 1]
                pos += 2
                offset = ref >> 4
                if offset == writePos:  # end marker
                    return bytes(out)
                for i in range((ref & 0xF) + 2):
                    c = window[(offset + i) % 4096]
                    out.append(c)
                    window[writePos] = c
                    writePos = (writePos + 1) % 4096
            else:
                if pos >= len(data):
                    return bytes(out)
                c = data[pos]
                pos += 1
                out.append(c)
                window[writePos] = c
                writePos = (writePos + 1) % 4096
    return bytes(out)


RTF_TOKEN = re.compile(
    rb"\\([a-zA-Z]+)(-?\d+)? ?"      # control word, optional parameter
    rb"|\\'([0-9a-fA-F]{2})"         # hex encoded character
    rb"|\\([^a-zA-Z])"               # control symbol
    rb"|([{}])"                      # group start or end
    rb"|([^\\{}]+)",                 # plain text
    re.S)

# Destinations that never hold body content
RTF_SKIPPED_DESTINATIONS = (b'fonttbl', b'colortbl', b'stylesheet', b'info', b'pict')


def deencapsulateHtml(rtf):
    """Rebuilds the original HTML out of an RTF body that encapsulates it
    (\\fromhtml1, see MS-OXRTFEX). Returns None if the RTF holds no HTML."""
    if not rtf or b'\\fromhtml' not in rtf[:4096]:
        return None

    codec = 'cp1252'
    out = []
    pending = bytearray()   # hex characters waiting to be decoded together
    stack = []
    ignore = False          # inside a destination that is not HTML
    starred = False         # previous token was \*
    htmlrtf = False         # inside a \htmlrtf run, RTF only content
    unicodeSkip = 1         # fallback characters following a \uN
    toSkip = 0

    def flush():
        if pending:
            out.append(pending.decode(codec, 'replace'))
            del pending[:]

    for match in RTF_TOKEN.finditer(rtf):
        word, param, hexchar, symbol, brace, text = match.groups()
        wasStarred, starred = starred, False

        if brace == b'{':
            stack.append(ignore)
        elif brace == b'}':
            if stack:
                ignore = stack.pop()
        elif word is not None:
            toSkip = 0
            if word == b'htmlrtf':
                htmlrtf = param != b'0'
            elif word == b'htmltag':
                pass                      # its content is the HTML markup
            elif wasStarred or word in RTF_SKIPPED_DESTINATIONS:
                ignore = True
            elif word == b'ansicpg' and param:
                try:
                    b''.decode('cp' + param.decode())
                    codec = 'cp' + param.decode()
                except LookupError:
                    pass
            elif word == b'uc' and param:
                unicodeSkip = max(int(param), 0)
            elif ignore or htmlrtf:
                pass
            elif word == b'u' and param:
                flush()
                try:
                    out.append(chr(int(param) % 65536))
                except ValueError:
                    pass
                toSkip = unicodeSkip
            elif word in (b'par', b'line'):
                flush()
                out.append('\r\n')
            elif word == b'tab':
                flush()
                out.append('\t')
        elif hexchar is not None:
            if toSkip:
                toSkip -= 1
            elif not (ignore or htmlrtf):
                pending.append(int(hexchar, 16))
        elif symbol is not None:
            if symbol == b'*':
                starred = True
            elif ignore or htmlrtf:
                pass
            elif symbol in (b'{', b'}', b'\\'):
                flush()
                out.append(symbol.decode())
            elif symbol == b'~':
                flush()
                out.append('\u00a0')
            elif symbol in (b'\r', b'\n'):
                flush()
                out.append('\r\n')
        elif text is not None:
            # Line breaks of the RTF source are not content
            text = text.replace(b'\r', b'').replace(b'\n', b'')
            if toSkip:
                text, toSkip = text[toSkip:], max(toSkip - len(text), 0)
            if text and not (ignore or htmlrtf):
                pending.extend(text)

    flush()
    # \u is used for surrogate pairs too
    html = ''.join(out).encode('utf-16', 'surrogatepass').decode('utf-16', 'replace')
    return html if html.strip() else None


class HtmlText(HTMLParser):
    """Keeps the visible text of an HTML body and the source of its images."""
    SKIP = ('script', 'style', 'title')
    BLOCK = ('p', 'div', 'br', 'tr', 'li', 'table', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6')

    def __init__(self):
        HTMLParser.__init__(self, convert_charrefs=True)
        self.parts = []
        self.images = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
        elif tag in self.BLOCK:
            self.parts.append('\n')
        elif tag in ('td', 'th'):
            self.parts.append(' ')
        elif tag == 'img':
            src = dict(attrs).get('src')
            if src and src.strip():
                self.images.append(src.strip())

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag in self.SKIP:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag in self.SKIP:
            self.skip = max(0, self.skip - 1)
        elif tag in self.BLOCK:
            self.parts.append('\n')

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def parseHtml(html):
    if not html:
        return None
    try:
        parser = HtmlText()
        parser.feed(html)
        parser.close()
    except Exception:
        return None
    return parser


def htmlToText(html):
    parser = parseHtml(html)
    if parser is None:
        return None
    # Drop the invisible characters used as preheader padding
    text = re.sub(u'[\u00ad\u034f\u200b-\u200f\u2060\u3164\ufeff]', '', ''.join(parser.parts))
    lines = [' '.join(line.split()) for line in text.split('\n')]
    text = re.sub(r'\n{3,}', '\n\n', '\n'.join(lines)).strip()
    return text or None


def clean(value):
    # String streams often end with a NUL character
    if isinstance(value, str):
        value = value.replace('\x00', '').strip()
        return value or None
    return value


def windowsUnicode(string):
    if string is None:
        return None
    return str(string, 'utf_16_le', 'replace')


class Message(OleFile.OleFileIO):

    def __init__(self, filename):
        OleFile.OleFileIO.__init__(self, filename)
        self._lowerHtml = {}

    def _getStream(self, filename):
        if self.exists(filename):
            stream = self.openstream(filename)
            return stream.read()
        else:
            return None

    def _getStringStream(self, filename, prefer='unicode'):
        """Gets a string representation of the requested filename.
        Checks for both ASCII and Unicode representations and returns
        a value if possible.  If there are both ASCII and Unicode
        versions, then the parameter /prefer/ specifies which will be
        returned.
        """

        if isinstance(filename, list):
            # Join with slashes to make it easier to append the type
            filename = "/".join(filename)

        asciiVersion = self._getStream(filename + '001E')
        unicodeVersion = windowsUnicode(self._getStream(filename + '001F'))
        if asciiVersion is None:
            return unicodeVersion
        elif unicodeVersion is None:
            return asciiVersion.decode('cp1252', 'replace')
        else:
            if prefer == 'unicode':
                return unicodeVersion
            else:
                return asciiVersion.decode('cp1252', 'replace')

    @property
    def subject(self):
        return self._getStringStream('__substg1.0_0037')

    @property
    def header(self):
        try:
            return self._header
        except Exception:
            headerText = self._getStringStream('__substg1.0_007D')
            if headerText is not None:
                self._header = EmailParser().parsestr(headerText)
            else:
                self._header = None
            return self._header

    @property
    def date(self):
        # Get the message's header and extract the date
        if self.header is None:
            return None
        else:
            return self.header['date']

    @property
    def parsedDate(self):
        return email.utils.parsedate(self.date)

    def _collectAttachments(self, prefix, parent=None, depth=0):
        attachmentDirs = []
        try:
            entries = self._entries
        except AttributeError:
            entries = self._entries = self.listdir(streams=True, storages=True)
        for dir_ in entries:
            if len(dir_) > len(prefix) and dir_[:len(prefix)] == prefix:
                name = dir_[len(prefix)]
                if name.startswith('__attach') and name not in attachmentDirs:
                    attachmentDirs.append(name)

        attachments = []
        for attachmentDir in sorted(attachmentDirs):
            attachment = Attachment(self, prefix + [attachmentDir], parent)
            attachments.append(attachment)
            # Attachments of an attached message
            if attachment.type == 'msg' and depth < MAX_EMBEDDED_DEPTH:
                attachments.extend(self._collectAttachments(
                    attachment.path + [EMBEDDED_STORAGE], attachment, depth + 1))
        return attachments

    @property
    def attachments(self):
        try:
            return self._attachments
        except AttributeError:
            self._attachments = self._collectAttachments([])
            return self._attachments

    @property
    def sender(self):
        try:
            return self._sender
        except Exception:
            # Check header first
            if self.header is not None:
                headerResult = self.header["from"]
                if headerResult is not None:
                    self._sender = headerResult
                    return headerResult

            # Extract from other fields
            text = self._getStringStream('__substg1.0_0C1A')
            email = self._getStringStream('__substg1.0_0C1F')
            result = None
            if text is None:
                result = email
            else:
                result = text
                if email is not None:
                    result = result + " <" + email + ">"

            self._sender = result
            return result

    @property
    def to(self):
        try:
            return self._to
        except Exception:
            # Check header first
            if self.header is not None:
                headerResult = self.header["to"]
                if headerResult is not None:
                    self._to = headerResult
                    return headerResult

            # Extract from other fields
            # TODO: This should really extract data from the recip folders,
            # but how do you know which is to/cc/bcc?
            display = self._getStringStream('__substg1.0_0E04')
            self._to = display
            return display

    @property
    def cc(self):
        try:
            return self._cc
        except Exception:
            # Check header first
            if self.header is not None:
                headerResult = self.header["cc"]
                if headerResult is not None:
                    self._cc = headerResult
                    return headerResult

            # Extract from other fields
            # TODO: This should really extract data from the recip folders,
            # but how do you know which is to/cc/bcc?
            display = self._getStringStream('__substg1.0_0E03')
            self._cc = display
            return display

    @property
    def body(self):
        return self._getStringStream('__substg1.0_1000')

    def _htmlOf(self, prefix):
        # HTML body of the message, or of the attached message stored under prefix
        path = '/'.join(prefix + ['__substg1.0_'])
        # PR_HTML is usually stored as binary, sometimes as a string
        raw = self._getStream(path + '10130102')
        if raw is not None:
            try:
                html = raw.decode('utf-8')
            except UnicodeDecodeError:
                html = raw.decode('cp1252', 'replace')
        else:
            html = self._getStringStream(path + '1013')
        if not html:
            # Outlook often keeps the HTML only inside the compressed RTF body
            html = deencapsulateHtml(decompressRtf(self._getStream(path + '10090102')))
        return html or None

    @property
    def htmlBody(self):
        try:
            return self._htmlBody
        except AttributeError:
            self._htmlBody = self._htmlOf([])
            return self._htmlBody

    def displays(self, prefix, contentId):
        # Whether the HTML body of that message uses the content id: <img>, background, VML...
        key = '/'.join(prefix)
        if key not in self._lowerHtml:
            self._lowerHtml[key] = ((self._htmlOf(prefix) if prefix else self.htmlBody) or '').lower()
        return 'cid:' + contentId.strip('<>').lower() in self._lowerHtml[key]

    @property
    def rtfBody(self):
        rtf = decompressRtf(self._getStream('__substg1.0_10090102'))
        if rtf is None:
            return None
        return rtf.decode('latin-1').replace('{', ' ').replace('}', ' ')

    @property
    def inlineImages(self):
        # Content id -> attachment, for the images displayed in the HTML body
        images = {}
        for attachment in self.attachments:
            contentId = attachment._clean(attachment.contentId)
            if attachment.parent is None and contentId and attachment.data:
                images.setdefault(contentId.strip('<>').lower(), attachment)
        return images

    @property
    def urls(self):
        # URLs found in the plain text, HTML and RTF bodies, in order of appearance
        urls = []
        seen = set()
        for text in [self.body, self.htmlBody, self.rtfBody] + self.embeddedBodies:
            if not text:
                continue
            for url in re.findall(r'https?://[^\s<>"\'\\]+', text.replace('&amp;', '&').replace('\x00', ' '), re.I):
                url = url.rstrip('.,;:!?)]}')
                # XML namespaces of Office generated HTML, not links
                if re.match(r'https?://(schemas\.microsoft\.com|schemas\.openxmlformats\.org|www\.w3\.org)/', url, re.I):
                    continue
                if url not in seen:
                    seen.add(url)
                    urls.append(url)
        return urls

    @property
    def embeddedBodies(self):
        # Plain text and HTML bodies of the attached messages, for the URL extraction
        bodies = []
        for attachment in self.attachments:
            if attachment.type != 'msg':
                continue
            inner = attachment.path + [EMBEDDED_STORAGE]
            bodies.append(self._getStringStream(inner + ['__substg1.0_1000']))
            raw = self._getStream(inner + ['__substg1.0_10130102'])
            if raw is not None:
                bodies.append(raw.decode('utf-8', 'replace'))
            rtf = decompressRtf(self._getStream(inner + ['__substg1.0_10090102']))
            if rtf is not None:
                bodies.append(rtf.decode('latin-1').replace('{', ' ').replace('}', ' '))
        return bodies

    @property
    def bodyImages(self):
        # Images referenced by the HTML body: attached to the message (cid:), carried in the
        # HTML itself (data:) or fetched from a server when the message is opened (remote)
        parser = parseHtml(self.htmlBody)
        if parser is None:
            return []
        attached = self.inlineImages
        images = []
        seen = set()
        for src in parser.images:
            if src in seen:
                continue
            seen.add(src)
            low = src.lower()
            if low.startswith('cid:'):
                attachment = attached.get(low[4:].strip('<>'))
                images.append({"kind": "attached", "source": src,
                               "attachment": attachment.filename if attachment is not None else None})
            elif low.startswith('data:'):
                images.append({"kind": "embedded", "source": src[:60] + ('...' if len(src) > 60 else ''),
                               "attachment": None})
            else:
                images.append({"kind": "remote", "source": src, "attachment": None})
        return images

    def headerValue(self, name):
        # First occurrence of a transport header, unfolded
        if self.header is None or self.header[name] is None:
            return None
        return ' '.join(str(self.header[name]).split())

    @property
    def authentication(self):
        # Every evaluation recorded in the headers, last hop first. A relay of the
        # recipient's own mail flow makes the later ones fail, so none is picked here.
        results = []
        if self.header is None:
            return results
        for name, value in self.header.items():
            if name.lower() not in ('authentication-results', 'authentication-results-original'):
                continue
            raw = ' '.join(str(value).split())
            # Comments may hold other verdicts, e.g. arc=pass (... spf=[1,1,...])
            text = raw
            for _ in range(5):
                text = re.sub(r'\([^()]*\)', ' ', text)
            server = text.split(';')[0].split()
            entry = {"source": "%s (%s)" % (server[0] if server else 'unknown server', name), "raw": raw}
            for check in ('spf', 'dkim', 'dmarc'):
                found = [verdict.lower() for verdict in re.findall(r'\b%s=(\w+)' % check, text, re.I)]
                entry[check] = 'pass' if 'pass' in found else (found[0] if found else None)
            results.append(entry)
        return results

    @property
    def bcc(self):
        return self._getStringStream('__substg1.0_0E02')

    @property
    def displayto(self):
        return self._getStringStream('__substg1.0_0E04')

    def getReport(self):
        result = {"subject": self.subject, "date": self.date,
                  "receivers": self._getStringStream('__substg1.0_0040'),
                  "displayFrom": self._getStringStream('__substg1.0_0042'),
                  "sender": self._getStringStream('__substg1.0_0065'),
                  "topic": self._getStringStream('__substg1.0_0070'),
                  "bcc": self.bcc, "displayTo": self.displayto,
                  "headers": self._getStringStream('__substg1.0_007D'), "body": self.body,
                  "from": self.headerValue('From'), "to": self.headerValue('To') or self.displayto,
                  "cc": self.headerValue('Cc') or self._getStringStream('__substg1.0_0E03'),
                  "replyTo": self.headerValue('Reply-To'), "returnPath": self.headerValue('Return-Path'),
                  "messageId": self.headerValue('Message-ID')}
        result = {key: clean(value) for key, value in result.items()}

        # Messages sent inside Exchange carry a directory name (/O=...) as address; the SMTP
        # address is in PidTagSenderSmtpAddress or PidTagSentRepresentingSmtpAddress
        smtp = clean(self._getStringStream('__substg1.0_5D01')) or clean(self._getStringStream('__substg1.0_5D02'))
        result["senderDirectoryName"] = None
        if smtp and '@' not in (result["sender"] or ''):
            result["senderDirectoryName"], result["sender"] = result["sender"], smtp

        # Most messages only have an HTML body, sometimes kept inside the RTF body only
        result["htmlBody"] = self.htmlBody
        result["bodyFromHtml"] = None if result["body"] else htmlToText(self.htmlBody)
        result["bodyImages"] = self.bodyImages[:MAX_URLS]
        result["authentication"] = self.authentication[:50]
        urls = self.urls
        result["urls"] = urls[:MAX_URLS]
        result["attachments"] = [attachment.getReport() for attachment in self.attachments[:MAX_ATTACHMENTS]]

        # What was cut, said in the report
        shortened = []
        for key in ("headers", "body", "htmlBody", "bodyFromHtml"):
            if result[key] and len(result[key]) > MAX_TEXT_LENGTH:
                shortened.append("%s (%d characters, first %d kept)" % (key, len(result[key]), MAX_TEXT_LENGTH))
                result[key] = result[key][:MAX_TEXT_LENGTH]
        if len(urls) > MAX_URLS:
            shortened.append("urls (%d found, first %d kept)" % (len(urls), MAX_URLS))
        if len(self.attachments) > MAX_ATTACHMENTS:
            shortened.append("attachments (%d found, first %d kept)" % (len(self.attachments), MAX_ATTACHMENTS))
        result["shortened"] = shortened

        return result
