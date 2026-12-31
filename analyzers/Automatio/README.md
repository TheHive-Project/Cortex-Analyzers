### Automatio

Look at a suspicious page without opening it, and find pages that mention an indicator, with [Automatio](https://automatio.ai).

#### Flavors

| Flavor | Observables | What it returns |
|---|---|---|
| `Automatio_Page` | `url`, `domain`, `fqdn` | The page's title, its text (up to 20,000 characters) and a screenshot. The page is loaded on Automatio's servers. Its links to other hosts (up to 100) are offered as artifacts. |
| `Automatio_WebSearch` | `ip`, `domain`, `fqdn`, `url`, `hash`, `mail`, `filename`, `other` | Title, address, preview and date of web pages found for the exact indicator in quotes |

The short report states what was done (`Automatio:Page="Captured"`, `Automatio:WebSearch="9 result(s)"`) and always has the level `info`: Automatio gives no verdict.

#### Configuration

`key`: an API key from [automatio.ai/integrations](https://automatio.ai/integrations?tab=api-keys) with the tools `web_search`, `web_read_url` and `web_screenshot` allowed. It is sent in the `Authorization` header. A free account starts with 1,000 credits; a page takes 3 credits (text and screenshot).

#### Before you use it

- The observable is sent to Automatio, and for a search to a web search service. Both flavors refuse TLP:RED.
- `Automatio_Page` contacts the site, so its owner can see a visit from Automatio's servers. It refuses PAP:AMBER and PAP:RED. Raise `max_pap` if your rules allow it.
- The screenshot is stored for 30 days at an address that is hard to guess but opens without a login. Do not use the flavor for an address that contains a personal token.
- A page can show an automatic visitor something other than it shows a person.

API reference: [automatio.ai/api-docs](https://automatio.ai/api-docs). Privacy: [automatio.ai/privacy](https://automatio.ai/privacy). Support: support@automatio.ai.
