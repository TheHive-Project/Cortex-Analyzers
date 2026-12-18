#!/usr/bin/env python3
"""
Unittests for the isMalicious analyzer's Status taxonomy.
"""
import importlib.util
import io
import json
import os
import sys
import unittest
from unittest import mock

__abspath__ = os.path.dirname(os.path.abspath(__file__))

_spec = importlib.util.spec_from_file_location(
    'ismalicious_analyzer', os.path.join(__abspath__, 'ismalicious_analyzer.py'))
ismalicious_analyzer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ismalicious_analyzer)

JOB_INPUT = json.dumps({
    'data': '192.0.2.1',
    'dataType': 'ip',
    'tlp': 0,
    'pap': 0,
    'config': {
        'api_key': 'dummy_key',
        'check_tlp': False,
        'check_pap': False,
    },
})

# An IP the API scores "high" from its threat listings while no scanner flags it: `malicious` is
# false and the API's decision is evidence.recommendedAction.
HIGH_RISK_UNFLAGGED_IP = {
    'malicious': False,
    'riskScore': {'score': 79, 'level': 'high'},
    'confidence': {'score': 79, 'level': 'high'},
    'classification': {'primary': 'malware'},
    'reputation': {'malicious': 0, 'suspicious': 0, 'harmless': 0},
    'sources': [
        {'name': 'feed-a', 'category': 'malware', 'threatClass': 'threat'},
        {'name': 'feed-b', 'category': 'botnet', 'threatClass': 'threat'},
    ],
    'evidence': {'verdict': 'high', 'recommendedAction': 'escalate'},
}


def new_analyzer():
    """Build the analyzer the way Cortex does, by feeding the job on stdin."""
    sys.stdin = io.StringIO(JOB_INPUT)
    return ismalicious_analyzer.IsMaliciousAnalyzer()


def api_response(body):
    response = mock.Mock()
    response.status_code = 200
    response.json.return_value = body
    response.raise_for_status.return_value = None
    return response


class TestIsMaliciousStatus(unittest.TestCase):

    def setUp(self):
        self.__stdout = sys.stdout
        self.__stdin = sys.stdin

    def tearDown(self):
        sys.stdout = self.__stdout
        sys.stdin = self.__stdin

    def _run(self, body):
        """Run the analyzer against a mocked /check answer and return the job output."""
        analyzer = new_analyzer()
        sys.stdout = io.StringIO()
        with mock.patch.object(ismalicious_analyzer.requests, 'get', return_value=api_response(body)):
            analyzer.run()
        return json.loads(sys.stdout.getvalue())

    def _summary(self, raw):
        """Drive Analyzer.report with a stored report, as when TheHive re-reads an old one."""
        analyzer = new_analyzer()
        sys.stdout = io.StringIO()
        analyzer.report(raw)
        return json.loads(sys.stdout.getvalue())['summary']

    @staticmethod
    def _taxonomy(summary, predicate):
        return [t for t in summary['taxonomies'] if t['predicate'] == predicate]

    def test_high_risk_ip_without_scanner_flag_is_not_clean(self):
        output = self._run(HIGH_RISK_UNFLAGGED_IP)
        self.assertTrue(output['success'])
        report = output['full']
        self.assertEqual(report['recommendedAction'], 'escalate')
        self.assertEqual(report['status'], {'level': 'malicious', 'label': 'High risk'})
        status = self._taxonomy(output['summary'], 'Status')
        self.assertEqual(len(status), 1)
        self.assertEqual((status[0]['level'], status[0]['value']), ('malicious', 'High risk'))
        sources = self._taxonomy(output['summary'], 'Sources')
        self.assertEqual(sources[0]['level'], 'malicious')
        self.assertNotIn('Clean', [t['value'] for t in output['summary']['taxonomies']])

    def test_status_follows_the_recommended_action(self):
        cases = (
            ('block', 'malicious', 'Malicious'),
            ('escalate', 'malicious', 'High risk'),
            ('review', 'suspicious', 'Suspicious'),
            ('monitor', 'info', 'Low risk'),
            ('allow', 'safe', 'Not listed'),
        )
        for action, level, label in cases:
            with self.subTest(action=action):
                output = self._run({'malicious': False, 'evidence': {'recommendedAction': action}})
                status = self._taxonomy(output['summary'], 'Status')[0]
                self.assertEqual((status['level'], status['value']), (level, label))

    def test_answer_without_recommended_action_falls_back(self):
        output = self._run({'malicious': True, 'riskScore': {'score': 91, 'level': 'critical'}})
        self.assertIsNone(output['full']['recommendedAction'])
        status = self._taxonomy(output['summary'], 'Status')[0]
        self.assertEqual((status['level'], status['value']), ('malicious', 'Malicious'))

    def test_stored_report_without_status_is_recomputed(self):
        """Reports stored by earlier versions have neither `status` nor `recommendedAction`."""
        cases = (
            ({'malicious': False, 'riskScore': 79, 'riskLevel': 'high'}, 'malicious', 'High risk'),
            ({'malicious': False, 'riskScore': 65}, 'malicious', 'High risk'),
            ({'malicious': False, 'riskScore': 45, 'riskLevel': 'medium'}, 'suspicious', 'Suspicious'),
            ({'malicious': True, 'riskScore': 30, 'riskLevel': 'low'}, 'malicious', 'Malicious'),
            ({'malicious': False, 'riskScore': 10, 'riskLevel': 'safe'}, 'info', 'Unknown'),
            ({'malicious': False}, 'info', 'Unknown'),
        )
        for raw, level, label in cases:
            with self.subTest(raw=raw):
                status = self._taxonomy(self._summary(raw), 'Status')[0]
                self.assertEqual((status['level'], status['value']), (level, label))


if __name__ == '__main__':
    unittest.main()
