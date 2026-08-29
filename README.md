# HTTP Fuzzer

HTTP Fuzzer is a modern, independent desktop tool for HTTP request fuzzing. It replaces
`§...§` markers in raw HTTP requests with payload values, sends requests concurrently, and helps
identify meaningful response differences from a single interface.

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![PySide6](https://img.shields.io/badge/GUI-PySide6-41CD52?logo=qt&logoColor=white)
![httpx](https://img.shields.io/badge/HTTP-httpx-35d0ba)
![Tests](https://img.shields.io/badge/tests-24%20passing-22c55e)

> [!IMPORTANT]
> Use this tool only against systems you own, systems you are explicitly authorized to test, or
> isolated CTF and lab environments. Sending requests to systems without authorization may
> violate laws and service terms.

## Screenshots

### Positions — raw request and injection fields

![Positions screen](docs/screenshots/positions.png)

### Payloads — payload set mapping for each field

![Payloads screen](docs/screenshots/payloads.png)

### Settings — request and response analysis options

![Settings screen](docs/screenshots/settings.png)

### Results — difference analysis and safe response preview

![Results screen](docs/screenshots/results.png)

All requests and results shown in these screenshots are isolated demo data. The screenshots were
created without sending any network requests.

## Features

- Raw HTTP request editor with multiple `§...§` injection fields
- Direct payload set selection for every fuzzing field
- Multiple named payload sets with local persistence and file loading
- Lazy, background import for large wordlists without rendering them in the editor
- Four fuzz strategies: **Snipe**, **Battle Ram**, **Forkstrike**, and **Cluster Blast**
- Concurrent request execution with `httpx.AsyncClient`
- Controlled cancellation, request timeout, global delay, and transport retries
- Optional UTF-8 URL encoding before payload insertion
- Literal or regex response matching, including inverted matching
- Regex extraction
- Sortable and filterable results table
- Visual highlighting for status, response length, and response time anomalies
- Request and response viewers with raw, headers, and body tabs
- Offline Chromium response preview with scripts and external networking disabled
- Compact dark interface designed to remain usable on smaller screens

## Requirements

- Python 3.10 or later
- Windows, Linux, or macOS
- Internet access for the initial dependency installation

Primary dependencies:

- `PySide6 >= 6.7, < 7`
- `httpx >= 0.27, < 1`

## Installation

Run the following commands from the repository root.

### Windows PowerShell

```powershell
py -3.10 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python main.py
```

If the PowerShell execution policy prevents virtual environment activation, run the environment's
Python executable directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python main.py
```

After installation, start the application with one command:

```powershell
python main.py
```

## Quick start

1. Paste a raw HTTP request into the **Positions** tab.
2. Select the value to replace and click **Add §**, or add balanced markers manually.
3. Create payload sets in the **Payloads** tab and select a set next to every fuzzing field.
4. Select a fuzz strategy from the top toolbar.
5. Review worker, timeout, TLS, and analysis options in the **Settings** tab.
6. Click **Run Fuzzing**.
7. Compare responses in the **Results** tab. Use **Stop** to cancel queued and in-flight requests
   in a controlled manner.

Example request:

```http
POST /login HTTP/1.1
Host: lab.example
Content-Type: application/x-www-form-urlencoded

username=§demo-user§&password=§FUZZ§
```

For a relative request target, the final URL is built from the `Host` header and the
**Target scheme** setting. Absolute request targets are also supported. `Content-Length` and
`Transfer-Encoding` are removed before sending so the HTTP client can calculate the body length
correctly.

## Fuzz strategies

| Strategy | Behavior | Request count |
| --- | --- | --- |
| **Snipe** | Replaces one position at a time while other positions keep their original values. Each position may use a different payload set. | Sum of the mapped set lengths |
| **Battle Ram** | Inserts the same payload into every position at once. All positions share one payload set. | Length of the shared set |
| **Forkstrike** | Advances the mapped sets together using `zip` behavior. | Length of the shortest mapped set |
| **Cluster Blast** | Generates every combination across the mapped position sets. | Product of the mapped set lengths |

**Cluster Blast** can produce a large number of requests very quickly. Review the calculated total
and the authorized capacity of the target environment before starting.

## Payload sets

- Select the active set from the list on the left.
- Use **+ Set**, **Rename**, and **− Set** to manage sets.
- Every non-empty editor line is treated as a separate payload.
- **Load File…** loads lines from a plain-text file into the active set.
- Files up to 2 MiB remain editable in the payload editor. Larger wordlists are counted in a
  background thread and kept as file-backed sources: the interface shows an import summary instead
  of rendering millions of lines, while fuzzing still reads every non-empty line lazily.
- **Add Payload** inserts a new line at the current cursor position.
- **Delete Selected** removes only the selected text or lines.
- Every `§...§` position appears as a separate row under **Fuzzing field → payload set**.
- The active mapping row uses a teal border and a darker background.

Payload sets and position mappings are stored only in the local user profile through Qt
`QSettings`. They are not written into the repository, README screenshots, or network logs by the
application. Previously stored local payload sets were cleared while preparing this repository.

## Request settings

| Setting | Default | Description |
| --- | ---: | --- |
| Concurrent workers | `5` | Number of asynchronous workers |
| Request timeout | `10.0 s` | Timeout applied to each request |
| Delay between requests | `0.000 s` | Minimum global delay between request starts |
| Follow HTTP redirects | Off | Automatically follows `3xx` responses |
| Verify TLS certificates | On | Validates the server certificate |
| Target scheme | Auto | Uses HTTPS for `:443`; otherwise uses HTTP |
| HTTP proxy | Empty | Optional proxy such as `http://127.0.0.1:8080` |
| User-Agent | `HTTPFuzzer/1.0` | Overrides the outgoing User-Agent header |
| Payload encoding | Off | URL-encodes payload values before insertion |
| Retry count | `0` | Additional attempts after transport errors |

When payload encoding is enabled, only the value inserted into an injection field is encoded with
UTF-8 percent-encoding. For example, `a b&é` becomes `a%20b%26%C3%A9`. The Results table keeps
the original payload value for readability.

## Match and extraction

Add one literal string or regular expression per line under **Match patterns**.

- **Treat match patterns as regex:** Interprets match lines as regular expressions.
- **Case sensitive:** Enables case-sensitive matching.
- **Invert match:** Marks responses that contain none of the configured patterns. For example,
  configuring `Invalid password` highlights responses where that text is absent.
- **Extraction regex:** Extracts response body values. If the expression contains a capture group,
  the captured value is reported; otherwise, the full match is reported.

Invalid regular expressions are rejected before fuzzing begins.

## Results and response viewer

The application records the following values for every completed request:

| Column | Content |
| --- | --- |
| `#` | Request sequence number |
| Payload | Payload value or position/payload combination |
| Status | HTTP status code, or `ERR` for a transport failure |
| Length | Response body length in bytes |
| Words | Number of words in the response text |
| Lines | Number of response lines |
| Time | Total request duration |
| Match | Match and extraction summary |

Column sorting and filtering remain available while fuzzing is active. Completed requests are
delivered to the results model in small batches so live sorting does not force a full table rebuild
for every response. The Filter field searches across every visible column.

Cells are highlighted when a status code, response length, or response duration differs
significantly from the majority. Highlighting is a review aid and does not by itself indicate a
security vulnerability.

Selecting a result provides the following views:

- **Request:** The rendered raw request that was sent
- **Response / Browser:** Offline HTML preview
- **Response / Raw:** Status line, headers, and body
- **Response / Headers:** Response headers only
- **Response / Body:** Response body only

The Browser preview starts only when it is first needed. JavaScript, plugins, local storage,
persistent cookies, external network requests, and page navigation are disabled. Large or non-HTML
responses are rendered as safe text. **View Source** switches directly to the Body tab.

## Project structure

```text
.
├── .github/
│   ├── workflows/
│   │   └── tests.yml
│   └── dependabot.yml
├── .gitattributes
├── .gitignore
├── CONTRIBUTING.md
├── LICENSE
├── SECURITY.md
├── main.py
├── requirements.txt
├── README.md
├── core/
│   ├── fuzz_engine.py
│   ├── payload_engine.py
│   ├── request_parser.py
│   └── response_analyzer.py
├── gui/
│   └── main_window.py
├── models/
│   └── entities.py
├── docs/
│   └── screenshots/
│       ├── positions.png
│       ├── payloads.png
│       ├── settings.png
│       └── results.png
└── tests/
    ├── test_core.py
    └── test_gui.py
```

### Modules

- `core/request_parser.py`: Parses the request line, headers, cookies, body, and target URL
- `core/payload_engine.py`: Parses markers and generates payload combinations
- `core/fuzz_engine.py`: Manages the async queue, workers, retries, delay, and cancellation
- `core/response_analyzer.py`: Handles matching, inverted matching, extraction, and text metrics
- `models/entities.py`: Contains shared enums and data models
- `gui/main_window.py`: Provides the PySide6 interface, local settings, and response viewer

## Tests

Run the complete test suite from the repository root:

```powershell
python -m unittest discover -s tests -v
```

The test suite covers:

- Raw request parsing and URL construction
- Marker validation and payload insertion
- Combination behavior for all four fuzz strategies
- URL encoding
- Matching, inverted matching, and regex extraction
- Async execution, retries, and controlled cancellation
- Live result sorting with batched, model-based table updates
- Lazy large-wordlist inspection, iteration, and editor bypass
- Real loopback HTTP server integration
- Payload set and mapping persistence
- GUI workflow and response viewer behavior

Headless QtWebEngine tests may print GPU fallback messages. If the test result is `OK`, these
messages only indicate that the rendering layer selected a fallback path.

GitHub Actions runs the same test suite on Python 3.10 and 3.13 for every push and pull request.
Dependabot checks the Python and GitHub Actions dependencies weekly.

## Public repository hygiene

- Local wordlists, captured traffic, result folders, environment files, private keys, virtual
  environments, caches, and logs are excluded through `.gitignore`.
- Do not upload raw requests or screenshots that contain authorization headers, cookies, tokens,
  internal hostnames, personal paths, or customer data.
- Report potential vulnerabilities through the process described in `SECURITY.md`.
- Review the final staged file list before every public release.

## Limitations

- Requests are reconstructed through `httpx`; this is not byte-for-byte raw socket transmission.
- Each fuzzing run processes one raw request template.
- Results are not persisted to a project file when the application closes.
- HTTP/2 selection, WebSocket fuzzing, and out-of-band callback infrastructure are not included.
- Large Cluster Blast combinations require careful review of memory, network, and target capacity.

## Safe-use checklist

- Confirm written authorization and the exact testing scope.
- Use only approved hosts, ports, and endpoints.
- Limit workers, delay, and retries according to target capacity.
- Disable TLS verification only when required in a controlled lab.
- Treat proxy logs, payload files, and response content as potentially sensitive.
- Remove tokens, cookies, and personal information before sharing findings.

## License

This project is released under the [MIT License](LICENSE).
