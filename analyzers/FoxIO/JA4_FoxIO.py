#!/usr/bin/env python3
# Author: @cyber_pescadito
from cortexutils.analyzer import Analyzer
import requests

# The public JA4DB download this analyzer used to rely on
# (https://ja4db.com/api/read/) was retired: it now redirects to
# ja4db.foxio.io, which answers 404 with an HTML page. JA4DB access is
# handled by FoxIO, so the database URL is configurable: point it at an
# endpoint you have access to that returns the JA4DB JSON list.
DEFAULT_URL = 'https://ja4db.com/api/read/'


class JA4_FoxIO(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.data = self.get_param('data', None, 'Data is missing')
        self.data_type = self.get_param('dataType', None, 'dataType is missing')
        self.url = self.get_param('config.url', DEFAULT_URL) or DEFAULT_URL

    def run(self):
        Analyzer.run(self)

        if self.data_type not in ('user-agent', 'ja4-fingerprint'):
            self.notSupported()

        try:
            response = requests.get(self.url, timeout=30)
        except requests.RequestException as e:
            self.error('Failed to download the JA4 database from {}: {}'.format(self.url, e))

        if response.status_code != 200:
            self.error(
                'JA4 database request to {} failed with HTTP {}. '
                'The public JA4DB download has been retired; configure '
                'config.url with a JA4DB endpoint you have access to '
                '(JA4DB access is handled by FoxIO).'.format(
                    self.url, response.status_code))

        try:
            jsoned = response.json()
        except ValueError:
            self.error(
                'JA4 database at {} did not return JSON. The public JA4DB '
                'download has been retired; configure config.url with a '
                'JA4DB endpoint you have access to (JA4DB access is '
                'handled by FoxIO).'.format(self.url))

        if not isinstance(jsoned, list):
            self.error(
                'JA4 database at {} returned unexpected data (expected a '
                'JSON list of fingerprint records).'.format(self.url))

        report_content = []

        if self.data_type == 'user-agent':
            for item in jsoned:
                if not isinstance(item, dict):
                    continue
                user_agent_string = item.get('user_agent_string')
                if user_agent_string and self.data == user_agent_string:
                    report_content.append(item)
        elif self.data_type == 'ja4-fingerprint':
            fingerprint_fields = [
                "ja4_fingerprint",
                "ja4_fingerprint_string",
                "ja4s_fingerprint",
                "ja4h_fingerprint",
                "ja4x_fingerprint",
                "ja4t_fingerprint",
                "ja4ts_fingerprint",
                "ja4tscan_fingerprint"
                ]

            for item in jsoned:
                if not isinstance(item, dict):
                    continue
                if any(self.data == item.get(field) for field in fingerprint_fields):
                    report_content.append(item)

        self.report({"report": report_content})

    def summary(self, report_content):
        taxonomies = []
        level = 'info'
        namespace = "JA4"
        predicate = "Reports count"
        value = str(len(report_content['report']))

        taxonomies.append(self.build_taxonomy(level, namespace, predicate, value))
        return {"taxonomies": taxonomies}


if __name__ == "__main__":
    JA4_FoxIO().run()
