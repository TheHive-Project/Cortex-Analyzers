#!/usr/bin/env python3
"""
Unittests for the QrDecode analyzer's data type detection.
"""
import importlib.util
import io
import json
import os
import sys
import types
import unittest
from unittest import mock

__abspath__ = os.path.dirname(os.path.abspath(__file__))

# pyzbar needs the native zbar library at import time; the decoder itself is mocked below,
# so the image libraries are stood in for while the analyzer module is loaded.
_image_stubs = {
    'pyzbar': types.ModuleType('pyzbar'),
    'pyzbar.pyzbar': types.ModuleType('pyzbar.pyzbar'),
    'PIL': types.ModuleType('PIL'),
    'pdf2image': types.ModuleType('pdf2image'),
}
_image_stubs['pyzbar.pyzbar'].decode = None
_image_stubs['pyzbar.pyzbar'].ZBarSymbol = types.SimpleNamespace(QRCODE='QRCODE')
_image_stubs['PIL'].Image = types.SimpleNamespace(open=None)
_image_stubs['pdf2image'].convert_from_path = None

_spec = importlib.util.spec_from_file_location('qrdecode', os.path.join(__abspath__, 'qrdecode.py'))
qrdecode = importlib.util.module_from_spec(_spec)
with mock.patch.dict(sys.modules, _image_stubs):
    _spec.loader.exec_module(qrdecode)

JOB_INPUT = json.dumps({
    'dataType': 'file',
    'file': 'qr.png',
    'filename': 'qr.png',
    'tlp': 0,
    'pap': 0,
    'config': {'check_tlp': False, 'check_pap': False},
})

# 1 XNO = 10^30 raw. The burn address is a published account nobody holds the key for.
NANO_URI = 'nano:nano_1111111111111111111111111111111111111111111111111111hifc8npp?amount=' + str(10 ** 30)
LEGACY_URI = 'xrb:xrb_1111111111111111111111111111111111111111111111111111hifc8npp'


class TestQrDecodeDataTypes(unittest.TestCase):

    def setUp(self):
        self.__stdin = sys.stdin

    def tearDown(self):
        sys.stdin = self.__stdin

    def _decode(self, *payloads):
        """Run qr_decode on a fake image whose QR codes hold the given strings."""
        sys.stdin = io.StringIO(JOB_INPUT)
        analyzer = qrdecode.QrDecode()
        codes = [types.SimpleNamespace(data=p.encode('utf8')) for p in payloads]
        with mock.patch.object(qrdecode.Image, 'open', return_value=object()), \
                mock.patch.object(qrdecode, 'decode', return_value=codes):
            analyzer.qr_decode('qr.png')
        return [r['results'] for r in analyzer.results_list]

    def test_nano_payment_uri_is_financial(self):
        for uri in (NANO_URI, LEGACY_URI):
            with self.subTest(uri=uri):
                result = self._decode(uri)[0]
                self.assertEqual(result['data_category'], 'Financial_and_Transactional_Data')
                self.assertEqual(result['data_type'], 'other')
                self.assertEqual(result['info'], 'Nano')
                self.assertEqual(result['data'], uri)

    def test_bitcoin_uri_is_unchanged(self):
        result = self._decode('bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT')[0]
        self.assertEqual((result['data_type'], result['info']), ('btc_address', 'Bitcoin'))


if __name__ == '__main__':
    unittest.main()
