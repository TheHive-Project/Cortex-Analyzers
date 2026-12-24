#!/usr/bin/env python3
"""
Unittests for the Elasticsearch analyzer.
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import elk  # noqa: E402

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'Elasticsearch_Analysis.json')) as f_config:
    FIELDS = next(item['defaultValue'] for item in json.load(f_config)['configurationItems']
                  if item['name'] == 'field')


def hit(name, timestamp):
    return {'_index': 'filebeat-1', '_id': name,
            '_source': {'@timestamp': timestamp, 'host': {'name': name}, 'user': {'name': 'bob'}}}


class FakeElasticsearch:
    """Answers with the hits of its endpoint and records the queries."""
    hits = {}
    relation = {}
    queries = []

    def __init__(self, hosts, **_):
        self.host = hosts[0]

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def search(self, body, **_):
        self.queries.append(body['query']['multi_match'])
        return {'hits': {'total': {'relation': self.relation.get(self.host, 'eq')},
                         'hits': self.hits.get(self.host, [])}}


class TestElasticsearch(unittest.TestCase):

    def analyze(self, hits, data_type='ip', relation=None):
        """Run a job in a job directory, as Cortex does, and return its output."""
        job = {'dataType': data_type, 'data': 'value', 'tlp': 0, 'pap': 0,
               'config': {'endpoints': ['http://a', 'http://b'], 'index': ['filebeat-*'],
                          'field': FIELDS, 'size': 10}}
        FakeElasticsearch.hits = hits
        FakeElasticsearch.relation = relation or {}
        FakeElasticsearch.queries = []
        with tempfile.TemporaryDirectory() as folder:
            os.mkdir(os.path.join(folder, 'input'))
            with open(os.path.join(folder, 'input', 'input.json'), 'w') as f_input:
                json.dump(job, f_input)
            with mock.patch.object(elk, 'Elasticsearch', FakeElasticsearch), \
                    mock.patch.object(sys, 'argv', ['elk.py', folder]):
                elk.ElasticsearchAnalyzer().run()
            with open(os.path.join(folder, 'output', 'output.json')) as f_output:
                return json.load(f_output)

    def test_hits_of_the_first_endpoint_are_kept(self):
        output = self.analyze({'http://a': [hit('pc-a', '2026-12-01T10:00:00Z')]},
                              relation={'http://a': 'gte'})

        taxonomy = output['summary']['taxonomies'][0]
        self.assertEqual((taxonomy['level'], taxonomy['value']), ('suspicious', '1'))
        self.assertEqual([h['hitid'] for h in output['full']['hits']], ['pc-a'])
        self.assertEqual(output['full']['total'], 'gte')

    def test_hits_of_all_endpoints_are_merged(self):
        output = self.analyze({'http://a': [hit('pc-a', '2026-12-01T10:00:00Z')],
                               'http://b': [hit('pc-b', '2026-12-02T10:00:00Z')]})

        self.assertEqual([h['hitid'] for h in output['full']['hits']], ['pc-b', 'pc-a'])
        info = output['full']['info']
        self.assertEqual(info['hitcount'], 2)
        self.assertEqual(sorted(info['uniquedevices']), ['pc-a', 'pc-b'])
        self.assertEqual(info['uniqueusers'], ['bob'])

    def test_no_hits(self):
        output = self.analyze({})

        self.assertEqual(output['summary']['taxonomies'][0]['level'], 'safe')
        self.assertEqual(output['full']['total'], 'eq')

    def test_fields_of_emails_are_searched(self):
        for data_type, field in (('mail-subject', 'email.subject'),
                                 ('hash', 'email.attachments.file.hash.sha256'),
                                 ('filename', 'email.attachments.file.name')):
            with self.subTest(data_type):
                self.analyze({}, data_type)
                self.assertIn(field, FakeElasticsearch.queries[0]['fields'])

    def test_other_data_types_do_not_search_the_fields_of_emails(self):
        for data_type in ('ip', 'domain', 'url', 'username', 'hostname'):
            with self.subTest(data_type):
                self.analyze({}, data_type)
                fields = FakeElasticsearch.queries[0]['fields']
                self.assertEqual([f for f in fields if 'mail' in f], [])


if __name__ == '__main__':
    unittest.main()
