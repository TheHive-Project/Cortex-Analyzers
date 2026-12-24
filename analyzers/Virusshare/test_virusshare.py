#!/usr/bin/env python3
"""
Unittests for the Virusshare analyzer.
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from virusshare import VirusshareAnalyzer  # noqa: E402

LISTED = hashlib.md5(b'listed').hexdigest()
NOT_LISTED = hashlib.md5(b'not listed').hexdigest()


class TestVirusshare(unittest.TestCase):

    def analyze(self, data_type, data=None, content=None):
        """Run a job in a job directory, as Cortex does, and return its output."""
        with tempfile.TemporaryDirectory() as folder:
            lists = os.path.join(folder, 'lists')
            job = os.path.join(folder, 'job')
            os.makedirs(lists)
            os.makedirs(os.path.join(job, 'input'))
            for name, md5 in (('VirusShare_00000.md5', LISTED),
                              ('VirusShare_00001.md5', hashlib.md5(b'other').hexdigest())):
                with open(os.path.join(lists, name), 'w') as f_list:
                    f_list.write('# VirusShare.com\n{}\n'.format(md5))
            job_input = {'dataType': data_type, 'tlp': 0, 'pap': 0, 'config': {'path': lists}}
            if content is None:
                job_input['data'] = data
            else:
                job_input.update(file='sample', filename='sample.exe')
                with open(os.path.join(job, 'input', 'sample'), 'wb') as f_sample:
                    f_sample.write(content)
            with open(os.path.join(job, 'input', 'input.json'), 'w') as f_input:
                json.dump(job_input, f_input)

            with mock.patch.object(sys, 'argv', ['virusshare.py', job]):
                VirusshareAnalyzer().run()

            with open(os.path.join(job, 'output', 'output.json')) as f_output:
                output = json.load(f_output)
        taxonomy = output['summary']['taxonomies'][0]
        return output['full']['isonvs'], taxonomy['level'], taxonomy['value']

    def test_listed_hash(self):
        self.assertEqual(self.analyze('hash', LISTED), (True, 'malicious', 'Found'))

    def test_listed_hash_in_upper_case(self):
        self.assertEqual(self.analyze('hash', LISTED.upper()), (True, 'malicious', 'Found'))

    def test_listed_file(self):
        self.assertEqual(self.analyze('file', content=b'listed'), (True, 'malicious', 'Found'))

    def test_hash_that_is_not_listed(self):
        self.assertEqual(self.analyze('hash', NOT_LISTED), (False, 'safe', 'Not Found'))

    def test_hash_that_is_not_md5(self):
        sha256 = hashlib.sha256(b'listed').hexdigest()
        self.assertEqual(self.analyze('hash', sha256), ('unknown', 'suspicious', 'Not MD5'))


if __name__ == '__main__':
    unittest.main()
