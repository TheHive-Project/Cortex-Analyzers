#!/usr/bin/env python3
"""
Unittests for the IPWho analyzer. They run offline: requests.get is mocked.
"""

import importlib.util
import io
import json
import os
import sys
import unittest
from unittest import mock

__abspath__ = os.path.dirname(os.path.abspath(__file__))

_spec = importlib.util.spec_from_file_location("ipwho", os.path.join(__abspath__, "ipwho.py"))
ipwho = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ipwho)

KEY = "sk.test-key-0123456789"

US_ANSWER = {
    "success": True,
    "data": {
        "ip": "76.102.11.203",
        "geoLocation": {
            "continent": "North America",
            "continentCode": "NA",
            "country": "United States",
            "countryCode": "US",
            "capital": "Washington",
            "region": "California",
            "regionCode": "CA",
            "city": "Los Altos",
            "postal_Code": "94022",
            "dial_code": "+1",
            "is_in_eu": False,
            "latitude": 37.3793,
            "longitude": -122.12,
            "accuracy_radius": 10,
        },
        "timezone": {"time_zone": "America/Los_Angeles"},
        "flag": {"flag_Icon": "https://example.test/us.svg"},
        "currency": {"code": "USD"},
        "connection": {
            "asn_number": 7922,
            "asn_org": "Comcast Cable Communications, LLC",
            "isp": "Comcast Cable",
            "org": "Comcast Cable",
            "domain": "comcast.net",
            "connection_type": "Cable/DSL",
        },
        "security": {"isVpn": True, "isTor": True, "isThreat": "high"},
        "userAgent": {"browser": {"name": "Chrome"}},
    },
}


def job(data="76.102.11.203", data_type="ip", key=KEY):
    config = {"check_tlp": False, "check_pap": False}
    if key is not None:
        config["key"] = key
    return json.dumps({"data": data, "dataType": data_type, "tlp": 0, "pap": 0, "config": config})


def answer(**changes):
    """A copy of the US answer, with changes applied to data.<section> dicts, or a whole key replaced."""
    body = json.loads(json.dumps(US_ANSWER))
    for name, value in changes.items():
        if isinstance(value, dict) and isinstance(body["data"].get(name), dict):
            body["data"][name].update(value)
        else:
            body["data"][name] = value
    return body


def http(body=None, status=200, json_error=False):
    response = mock.Mock()
    response.status_code = status
    if json_error:
        response.json.side_effect = ValueError("not json")
    else:
        response.json.return_value = body
    return response


class TestIPWho(unittest.TestCase):
    def setUp(self):
        self._stdin, self._stdout = sys.stdin, sys.stdout

    def tearDown(self):
        sys.stdin, sys.stdout = self._stdin, self._stdout

    def _run(self, response=None, data="76.102.11.203", data_type="ip", key=KEY, side_effect=None):
        """Run a job; return (output, requests.get mock). SystemExit is how cortexutils ends on error."""
        sys.stdin = io.StringIO(job(data, data_type, key))
        sys.stdout = io.StringIO()
        analyzer = ipwho.IPWhoAnalyzer()
        with mock.patch.object(ipwho.requests, "get", return_value=response, side_effect=side_effect) as get:
            try:
                analyzer.run()
            except SystemExit:
                pass
        text = sys.stdout.getvalue()
        sys.stdout = self._stdout
        return json.loads(text), get

    def _ok(self, body=None, **kwargs):
        output, get = self._run(http(body or answer()), **kwargs)
        self.assertTrue(output["success"], output)
        return output, get

    def _fails(self, message, **kwargs):
        output, get = self._run(**kwargs)
        self.assertFalse(output["success"], output)
        self.assertIn(message, output["errorMessage"])
        self.assertNotIn(KEY, json.dumps(output))
        return output, get

    @staticmethod
    def _taxonomies(output):
        return [(t["predicate"], t["value"], t["level"]) for t in output["summary"]["taxonomies"]]

    # --- the request ---

    def test_key_goes_in_the_header_not_the_url(self):
        _, get = self._ok()
        get.assert_called_once()
        args, kwargs = get.call_args
        self.assertEqual(args[0], "https://api.ipwho.org/ip/76.102.11.203")
        self.assertEqual(kwargs["headers"]["X-API-Key"], KEY)
        self.assertNotIn(KEY, args[0])
        self.assertNotIn("params", kwargs)
        self.assertFalse(kwargs["allow_redirects"])
        self.assertIsNotNone(kwargs["timeout"])

    def test_key_is_trimmed(self):
        _, get = self._ok(key=f"  {KEY}\n")
        self.assertEqual(get.call_args.kwargs["headers"]["X-API-Key"], KEY)

    def test_ipv6_is_sent_as_is(self):
        body = answer(ip="2001:4860:4860::8888")
        _, get = self._ok(body, data="2001:4860:4860:0:0:0:0:8888")
        self.assertEqual(get.call_args.args[0], "https://api.ipwho.org/ip/2001:4860:4860::8888")

    def test_ipv4_mapped_ipv6_is_sent_as_ipv4(self):
        _, get = self._ok(data="::ffff:76.102.11.203")
        self.assertEqual(get.call_args.args[0], "https://api.ipwho.org/ip/76.102.11.203")

    # --- the report ---

    def test_report_holds_location_and_network_only(self):
        output, _ = self._ok()
        self.assertEqual(
            output["full"],
            {
                "ip": "76.102.11.203",
                "location": {
                    "country": "United States",
                    "country_code": "US",
                    "region": "California",
                    "city": "Los Altos",
                    "postal_code": "94022",
                    "latitude": 37.3793,
                    "longitude": -122.12,
                    "accuracy_radius": 10.0,
                },
                "network": {
                    "asn": 7922,
                    "as_name": "Comcast Cable Communications, LLC",
                    "isp": "Comcast Cable",
                    "organization": "Comcast Cable",
                },
            },
        )

    def test_security_fields_and_connection_type_never_reach_the_output(self):
        output, _ = self._ok()
        text = json.dumps(output)
        for leaked in ("isVpn", "isTor", "isThreat", "security", "connection_type", "Cable/DSL", "high", "userAgent"):
            self.assertNotIn(leaked, text)

    def test_summary_taxonomies(self):
        output, _ = self._ok()
        self.assertEqual(
            self._taxonomies(output),
            [
                ("Country", "United States", "info"),
                ("City", "Los Altos", "info"),
                ("ASN", "AS7922", "info"),
                ("Organization", "Comcast Cable", "info"),
            ],
        )
        self.assertEqual({t["namespace"] for t in output["summary"]["taxonomies"]}, {"IPWho"})

    def test_null_region_and_city(self):
        body = answer(geoLocation={"region": None, "city": None, "postal_Code": None})
        output, _ = self._ok(body)
        location = output["full"]["location"]
        self.assertIsNone(location["region"])
        self.assertIsNone(location["city"])
        self.assertIsNone(location["postal_code"])
        self.assertEqual(location["country"], "United States")
        self.assertEqual([t[0] for t in self._taxonomies(output)], ["Country", "ASN", "Organization"])

    def test_isp_stands_in_for_a_missing_organization(self):
        output, _ = self._ok(answer(connection={"org": None}))
        self.assertIn(("Organization", "Comcast Cable", "info"), self._taxonomies(output))
        self.assertIsNone(output["full"]["network"]["organization"])
        self.assertEqual(output["full"]["network"]["isp"], "Comcast Cable")

    def test_organization_is_preferred_over_the_isp(self):
        output, _ = self._ok(answer(connection={"org": "Example Org", "isp": "Example ISP"}))
        self.assertIn(("Organization", "Example Org", "info"), self._taxonomies(output))
        self.assertEqual(output["full"]["network"]["isp"], "Example ISP")

    def test_names_are_not_offered_as_observables(self):
        for isp, org in (("Amazon.com", "Amazon.com"), ("1.1.1.1 Resolver", "example.org")):
            with self.subTest(isp=isp):
                output, _ = self._ok(answer(connection={"isp": isp, "org": org}))
                self.assertEqual(output["artifacts"], [])

    def test_long_form_ipv6_observable_is_not_returned_as_an_artifact(self):
        body = answer(ip="2001:4860:4860:0:0:0:0:8888")
        output, _ = self._ok(body, data="2001:4860:4860:0:0:0:0:8888")
        self.assertEqual(output["artifacts"], [])
        self.assertEqual(output["full"]["ip"], "2001:4860:4860::8888")

    def test_ipv4_mapped_observable_reports_the_ipv4_address(self):
        output, _ = self._ok(data="::ffff:76.102.11.203")
        self.assertEqual(output["full"]["ip"], "76.102.11.203")

    def test_asn_sent_as_a_whole_float_is_kept(self):
        output, _ = self._ok(answer(connection={"asn_number": 7922.0}))
        self.assertEqual(output["full"]["network"]["asn"], 7922)
        self.assertIsInstance(output["full"]["network"]["asn"], int)

    def test_country_code_stands_in_for_a_missing_country_name(self):
        output, _ = self._ok(answer(geoLocation={"country": None}))
        self.assertEqual(self._taxonomies(output)[0], ("Country", "US", "info"))

    def test_nothing_known_reads_none(self):
        body = answer(geoLocation={}, connection={})
        body["data"]["geoLocation"] = {}
        body["data"]["connection"] = {}
        output, _ = self._ok(body)
        self.assertEqual(self._taxonomies(output), [("Location", "None", "info")])
        self.assertEqual(output["full"]["network"]["asn"], None)

    def test_missing_sections_are_tolerated(self):
        body = {"success": True, "data": {"ip": "76.102.11.203"}}
        output, _ = self._ok(body)
        self.assertEqual(self._taxonomies(output), [("Location", "None", "info")])

    def test_whole_number_coordinates_are_numbers(self):
        output, _ = self._ok(answer(geoLocation={"latitude": 40, "longitude": -74}))
        location = output["full"]["location"]
        self.assertEqual((location["latitude"], location["longitude"]), (40.0, -74.0))
        self.assertIsInstance(location["latitude"], float)
        self.assertIsInstance(location["longitude"], float)
        self.assertIsInstance(location["accuracy_radius"], float)

    def test_bad_coordinates_are_dropped_together(self):
        for latitude, longitude in (
            (True, -122.12),
            ("37.3", -122.12),
            (91, 10),
            (10, 181),
            (float("inf"), 10),
            (float("nan"), 10),
            (None, 10),
            (37.3, None),
        ):
            with self.subTest(latitude=latitude, longitude=longitude):
                output, _ = self._ok(answer(geoLocation={"latitude": latitude, "longitude": longitude}))
                self.assertIsNone(output["full"]["location"]["latitude"])
                self.assertIsNone(output["full"]["location"]["longitude"])

    def test_bad_accuracy_radius_is_dropped(self):
        for radius in (True, "10", -1, 20039, 10**400, float("inf"), None):
            with self.subTest(radius=radius):
                output, _ = self._ok(answer(geoLocation={"accuracy_radius": radius}))
                self.assertIsNone(output["full"]["location"]["accuracy_radius"])

    def test_bad_asn_is_dropped(self):
        for asn in (True, "7922", 0, -5, 2**32, 79.5, float("inf"), float("nan"), None):
            with self.subTest(asn=asn):
                output, _ = self._ok(answer(connection={"asn_number": asn}))
                self.assertIsNone(output["full"]["network"]["asn"])
                self.assertNotIn("ASN", [t[0] for t in self._taxonomies(output)])

    def test_bad_text_is_dropped(self):
        for value in (True, 5, "", "   ", ["x"], {"a": 1}):
            with self.subTest(value=value):
                output, _ = self._ok(answer(geoLocation={"city": value, "region": value}))
                self.assertIsNone(output["full"]["location"]["city"])
                self.assertIsNone(output["full"]["location"]["region"])

    def test_text_is_stripped(self):
        output, _ = self._ok(answer(geoLocation={"city": "  Los Altos "}))
        self.assertEqual(output["full"]["location"]["city"], "Los Altos")

    def test_sections_of_the_wrong_type_are_tolerated(self):
        body = answer(geoLocation="oops", connection=["x"])
        output, _ = self._ok(body)
        self.assertEqual(self._taxonomies(output), [("Location", "None", "info")])

    def test_summary_of_a_stored_report_without_sections(self):
        sys.stdin = io.StringIO(job())
        analyzer = ipwho.IPWhoAnalyzer()
        self.assertEqual(analyzer.summary({})["taxonomies"][0]["value"], "None")
        self.assertEqual(analyzer.summary({"location": None, "network": None})["taxonomies"][0]["value"], "None")

    # --- input that is refused before any request ---

    def test_addresses_that_are_not_public_are_refused_without_a_request(self):
        for value in (
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "224.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "ff02::1",
            "fe80::1%eth0",
            "2001:4860:4860::8888%eth0",
            "::ffff:10.0.0.1",
        ):
            with self.subTest(value=value):
                _, get = self._fails("not a public unicast address", data=value)
                get.assert_not_called()

    def test_not_an_ip_is_refused_without_a_request(self):
        for value in ("example.com", "999.1.1.1", "1.2.3", "", "76.102.11.203/24", "76.102.11.203,8.8.8.8", "../me"):
            with self.subTest(value=value):
                _, get = self._fails("is not a valid IP address", data=value)
                get.assert_not_called()

    def test_other_data_types_are_not_supported(self):
        for data_type in ("domain", "url", "hash"):
            with self.subTest(data_type=data_type):
                _, get = self._fails("not supported", data_type=data_type)
                get.assert_not_called()

    def test_missing_or_unusable_key_is_refused_without_a_request(self):
        for key in (None, "", "   ", "sk.ключ", "a\nb"):
            with self.subTest(key=key):
                output, get = self._run(http(answer()), key=key)
                self.assertFalse(output["success"])
                self.assertIn("Configure the IPWho.org API key", output["errorMessage"])
                get.assert_not_called()

    # --- failures ---

    def test_http_errors_name_the_status_only(self):
        hints = {401: "key was refused", 403: "key was refused", 404: "invalid IP", 429: "rate limit", 500: None}
        for status, hint in hints.items():
            with self.subTest(status=status):
                body = {"success": False, "message": f"Invalid API key {KEY} secret-api-message"}
                output, _ = self._fails(f"HTTP {status}", response=http(body, status))
                self.assertNotIn("secret-api-message", output["errorMessage"])
                if hint:
                    self.assertIn(hint, output["errorMessage"])

    def test_any_status_but_200_is_an_error_even_with_a_good_body(self):
        for status in (201, 204, 301, 302, 307, 400):
            with self.subTest(status=status):
                self._fails(f"HTTP {status}", response=http(answer(), status))

    def test_connection_error_does_not_leak_the_key(self):
        import requests

        output, _ = self._run(side_effect=requests.ConnectionError(f"failed for X-API-Key: {KEY}"))
        self.assertFalse(output["success"])
        self.assertIn("Could not reach", output["errorMessage"])
        self.assertNotIn(KEY, json.dumps(output))

    def test_timeout_is_an_error(self):
        import requests

        output, _ = self._run(side_effect=requests.Timeout("slow"))
        self.assertFalse(output["success"])
        self.assertIn("Could not reach", output["errorMessage"])

    def test_invalid_json(self):
        self._fails("did not return a successful lookup", response=http(json_error=True))

    def test_body_that_is_not_an_object(self):
        for body in ([], "ok", None, 5):
            with self.subTest(body=body):
                self._fails("did not return a successful lookup", response=http(body))

    def test_success_must_be_true(self):
        for flag in (False, "true", 1, None):
            with self.subTest(flag=flag):
                body = answer()
                body["success"] = flag
                self._fails("did not return a successful lookup", response=http(body))

    def test_reply_for_another_ip_is_refused(self):
        self._fails("did not return the requested IP", response=http(answer(ip="198.51.100.7")))

    def test_reply_without_a_usable_ip_is_refused(self):
        for value in (None, "", "nope", 5, ["76.102.11.203"]):
            with self.subTest(value=value):
                self._fails("did not return the requested IP", response=http(answer(ip=value)))

    def test_reply_without_data_is_refused(self):
        for data in (None, [], "x"):
            with self.subTest(data=data):
                self._fails("did not return the requested IP", response=http({"success": True, "data": data}))

    def test_equivalent_ipv6_spelling_matches(self):
        body = answer(ip="2001:4860:4860:0:0:0:0:8888")
        output, _ = self._ok(body, data="2001:4860:4860::8888")
        self.assertTrue(output["success"])


class TestDefinition(unittest.TestCase):
    def test_json_definition(self):
        with open(os.path.join(__abspath__, "IPWho.json"), encoding="utf-8") as handle:
            definition = json.load(handle)
        self.assertEqual(definition["name"], "IPWho")
        self.assertEqual(definition["dataTypeList"], ["ip"])
        self.assertTrue(
            os.path.exists(os.path.join(__abspath__, "..", definition["command"].split("/", 1)[0], "ipwho.py"))
        )
        self.assertEqual(definition["command"], "IPWho/ipwho.py")
        self.assertEqual([item["name"] for item in definition["configurationItems"]], ["key"])
        self.assertTrue(definition["configurationItems"][0]["required"])
        templates = os.path.join(__abspath__, "..", "..", "thehive-templates")
        folder = f"{definition['name']}_{definition['version'].replace('.', '_')}"
        for name in ("short.html", "long.html"):
            self.assertTrue(os.path.exists(os.path.join(templates, folder, name)), folder)


if __name__ == "__main__":
    unittest.main()
