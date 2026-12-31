#!/usr/bin/env python3
import re
from urllib.parse import urlsplit

import requests
from cortexutils.analyzer import Analyzer

API_URL = "https://automatio.ai/api/v1/tools/"
TIMEOUT = 100
USER_AGENT = "cortex-analyzers-automatio/1.0"
MAX_TEXT = 20000
MAX_LINKS = 100


class AutomatioError(Exception):
    pass


def outside_links(text, url):
    """The addresses on other hosts that a page links to. The API returns the text as Markdown."""
    links = []
    for link in re.findall(r"\]\((https?://[^)\s]+)", text):
        try:
            host = urlsplit(link).hostname
        except ValueError:
            continue
        if host and host != urlsplit(url).hostname and link not in links:
            links.append(link)
    return links[:MAX_LINKS]


class AutomatioAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.service = self.get_param("config.service", None, "The service is missing")
        self.key = self.get_param("config.key", None, "The Automatio API key is missing").strip()

    def call(self, tool, body):
        headers = {"Authorization": f"Bearer {self.key}", "User-Agent": USER_AGENT, "Accept": "application/json"}
        try:
            response = requests.post(API_URL + tool, json=body, headers=headers, timeout=TIMEOUT)
        except requests.Timeout:
            raise AutomatioError(f"no answer within {TIMEOUT} seconds")
        except requests.RequestException as e:
            raise AutomatioError(f"could not reach the API ({type(e).__name__})")
        try:
            answer = response.json()
        except ValueError:
            answer = None
        if response.status_code == 401:
            self.error("Automatio rejected the API key.")
        data = answer.get("data") if isinstance(answer, dict) else None
        if response.status_code != 200 or answer.get("success") is not True or not isinstance(data, dict):
            reason = answer.get("error") if isinstance(answer, dict) else None
            raise AutomatioError(str(reason or f"API error {response.status_code}"))
        return data

    def page(self, value):
        url = value if self.data_type == "url" else f"https://{value}"
        result = {"service": "page", "requested_url": url, "problems": []}
        # The text and the picture are two requests: when one fails the other is still worth reporting.
        try:
            data = self.call("web_read_url", {"url": url})
            text = data.get("content") or ""
            result.update(
                url=data.get("url"),
                title=data.get("title"),
                text=text[:MAX_TEXT],
                text_shortened=len(text) > MAX_TEXT,
                outside_links=outside_links(text, data.get("url") or url),
            )
        except AutomatioError as e:
            result["problems"].append(f"Text: {e}")
        try:
            data = self.call("web_screenshot", {"url": url})
            result.update(screenshot=data.get("screenshotUrl"), screenshot_expires=data.get("expiresAt"))
            result["url"] = result.get("url") or data.get("url")
            result["title"] = result.get("title") or data.get("title")
        except AutomatioError as e:
            result["problems"].append(f"Screenshot: {e}")
        if len(result["problems"]) == 2:
            self.error(f"Automatio could not open {url}. " + " ".join(result["problems"]))
        return result

    def search(self, value):
        query = '"' + value.replace('"', " ") + '"'  # quoted, so that the results contain the indicator itself
        try:
            data = self.call("web_search", {"query": query})
        except AutomatioError as e:
            self.error(f"Automatio could not search the web: {e}")
        results = [
            {key: item.get(key) for key in ("title", "url", "description", "date") if item.get(key)}
            for item in data.get("results") or []
            if isinstance(item, dict)
        ]
        return {"service": "search", "query": query, "results": results}

    def summary(self, raw):
        if raw.get("service") == "search":
            predicate, value = "WebSearch", f"{len(raw['results'])} result(s)"
        elif raw.get("problems"):
            predicate, value = "Page", "Partial"
        else:
            predicate, value = "Page", "Captured"
        return {"taxonomies": [self.build_taxonomy("info", "Automatio", predicate, value)]}

    def artifacts(self, raw):
        # Not the whole report: the picture's address and the addresses of search results are not observables.
        return Analyzer.artifacts(self, raw.get("outside_links") or [])

    def run(self):
        Analyzer.run(self)
        value = self.get_data().strip()
        if self.service == "page" and self.data_type in ("url", "domain", "fqdn"):
            self.report(self.page(value))
        elif self.service == "search":
            self.report(self.search(value))
        else:
            self.notSupported()


if __name__ == "__main__":
    AutomatioAnalyzer().run()
