#!/usr/bin/env python3
# encoding: utf-8

import base64
import os
import re
import shutil
import tempfile

from lib.msgParser import Message
from cortexutils.analyzer import Analyzer

# Observables created from the URLs of one message; the report still lists every URL
MAX_URL_OBSERVABLES = 50
# Images displayed in the body offered as observables for one message
MAX_INLINE_IMAGE_OBSERVABLES = 20
# Attached files offered as observables for one message
MAX_ATTACHMENT_OBSERVABLES = 50


class MsgParserAnalyzer(Analyzer):

    def __init__(self):
        Analyzer.__init__(self)

        if self.data_type != 'file':
            self.notSupported()

        self.filename = self.get_param('filename', 'noname.ext')
        self.filepath = self.get_param('file', None, 'File is missing')
        self.message = None
        self.preview = None

        # Same options as EmlParser
        self.visualisation = self.get_param('config.email_visualisation', False)
        self.wkhtmltoimage_path = self.get_param('config.wkhtmltoimage_path', '/usr/bin/wkhtmltoimage')
        self.width_size = self.get_param('config.width_size', 1024)

        # What is offered as file observables
        self.extract_attachments = self.get_param('config.extract_attachments', True)
        self.extract_inline_images = self.get_param('config.extract_inline_images', False)
        self.extract_preview = self.get_param('config.extract_preview', False)

    def summary(self, raw):
        taxonomies = []
        level = "info"
        namespace = "MsgParser"

        taxonomies.append(self.build_taxonomy(level, namespace, "Attachments", len(raw.get("attachments") or [])))
        taxonomies.append(self.build_taxonomy(level, namespace, "Urls", len(raw.get("urls") or [])))

        return {"taxonomies": taxonomies}

    @staticmethod
    def _safe_filename(filename):
        # Attachment names come from the analyzed file, keep them inside the temporary folder
        # and free of the characters a file name cannot carry through Cortex and TheHive
        filename = re.sub(r'[^\w .\-()\[\]@+,=~]', '_', filename).strip('. ')
        return filename[-200:] or 'attachment.bin'

    def _file_artifact(self, workdir, index, filename, data, tags):
        folder = os.path.join(workdir, str(index))
        os.mkdir(folder)
        path = os.path.join(folder, self._safe_filename(filename))
        with open(path, 'wb') as f:
            f.write(data)
        return self.build_artifact("file", path, tags=tags)

    def artifacts(self, raw):
        if not self.auto_extract:
            return []

        # The generic extractor reads attachment names as hosts (contract.pdf, scan.pdf.exe)
        # and returns URLs in no particular order: both are handled here instead
        names = set(a.get("filename") for a in raw.get("attachments") or [])
        extracted = set(a.get("sha256") for a in raw.get("attachments") or []
                        if (self.extract_inline_images if a.get("inline") else self.extract_attachments))
        # Content ids of body pictures look like mail addresses (image001.png@01DC0001.ABCD0001)
        contentIds = set(a.get("contentId") for a in raw.get("attachments") or [])
        artifacts = [a for a in super(MsgParserAnalyzer, self).artifacts(raw)
                     if a.get("dataType") != "url"
                     and not (a.get("dataType") == "mail" and a.get("data") in contentIds)
                     and not (a.get("dataType") in ("domain", "fqdn") and a.get("data") in names)
                     and not (a.get("dataType") == "hash" and a.get("data") in extracted)]
        for url in (raw.get("urls") or [])[:MAX_URL_OBSERVABLES]:
            artifacts.append(self.build_artifact("url", url, tags=["body:url"]))

        if self.message is None or self.job_directory is None:
            return artifacts

        os.makedirs(os.path.join(self.job_directory, "output"), exist_ok=True)
        workdir = tempfile.mkdtemp()
        try:
            seen = set()
            inline = 0
            files = 0
            for index, attachment in enumerate(self.message.attachments):
                if not attachment.data or attachment.sha256 in seen:
                    continue
                if attachment._clean(attachment.contentId) is not None:
                    # Images displayed in the body: offered on request only, never imported
                    # automatically (logos and signature pictures are rarely worth an observable)
                    if not self.extract_inline_images or inline >= MAX_INLINE_IMAGE_OBSERVABLES:
                        continue
                    inline += 1
                    tags = ["body:inline-image"]
                elif self.extract_attachments and files < MAX_ATTACHMENT_OBSERVABLES:
                    files += 1
                    tags = ["body:attachment", "autoImport:true"]
                else:
                    continue
                seen.add(attachment.sha256)
                artifact = self._file_artifact(workdir, index, attachment.filename, attachment.data, tags)
                if artifact is not None:
                    artifacts.append(artifact)

            # The picture of the message as the reader sees it, offered on request only
            if self.extract_preview and self.preview:
                artifact = self._file_artifact(workdir, "preview", "message-preview.png", self.preview,
                                               ["body:rendered-preview"])
                if artifact is not None:
                    artifacts.append(artifact)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

        return artifacts

    def render(self, report):
        # Image preview of the HTML body, a failure must not lose the rest of the report
        if not self.visualisation or not report.get("htmlBody"):
            return
        try:
            from lib.render import render_html
            path = self.wkhtmltoimage_path
            if not os.path.isfile(path):
                path = shutil.which("wkhtmltoimage") or path
            # The whole HTML body, not the copy shortened for the report
            self.preview, report["inlineImagesRendered"], report["previewTruncated"] = render_html(
                self.message.htmlBody, path, self.width_size, self.message.inlineImages)
            report["rendered_html"] = "data:image/png;base64," + base64.b64encode(self.preview).decode("ascii")
        except Exception as e:
            self.preview = None
            report["renderingError"] = "{}: {}".format(type(e).__name__, str(e)[:500])

    def run(self):
        try:
            self.message = Message(self.filepath)
        except IOError:
            # olefile raises NotOleFileError, an IOError, for anything that is not OLE2
            self.error("This file is not a readable Outlook .msg message (not an OLE2 compound file, or "
                       "truncated). If it is an .eml file, run the EmlParser analyzer on it instead.")
        except Exception as e:
            self.unexpectedError(e)
        try:
            report = self.message.getReport()
            report["urlObservableLimit"] = MAX_URL_OBSERVABLES
            report["attachmentObservableLimit"] = MAX_ATTACHMENT_OBSERVABLES
            self.render(report)
            self.report(report)
        except Exception as e:
            self.unexpectedError(e)


if __name__ == '__main__':
    MsgParserAnalyzer().run()
