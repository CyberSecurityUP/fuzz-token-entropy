# fuzz_token_entropy — README.md

URL fuzzer with **token entropy manipulation**.
Generates tokens at different entropy levels (low, medium, high, hex, structured, sweep), measures **Shannon entropy** per token, and injects them into `{TOKEN}` in the URL, headers, and/or body. Includes **rate limiting (RPS)**, **concurrency**, **timeouts**, **retries**, **CSV reports**, and a **dry-run** mode.

> ⚠️ **Ethical use only.** Run this against systems you own or have **explicit written authorization** to test. The program requires `--i-understand-authorized` to send requests; otherwise it operates in `--dry-run`.

---

## Features

* Token generators: `low`, `medium`, `high`, `hex`, `structured`, `sweep`
* Entropy analysis:

  * **Measured** Shannon entropy per token
  * **Theoretical** entropy when the alphabet is known
* Flexible injection:

  * Replace `{TOKEN}` in URL, headers (`--header "K:V"`), and/or body (`--data`)
* Robust execution:

  * Rate limiting (RPS), concurrency, timeouts, retries
* Reporting:

  * CSV: `token, entropy_measured_bits, entropy_theoretical_bits, status, elapsed_ms, bytes, final_url`
* Safe defaults:

  * Dry-run unless `--i-understand-authorized` is present

---

## Requirements

* **Python 3.8+**
* Dependency: `aiohttp`

```bash
pip install aiohttp
```

---

## Installation

Save the script as `fuzz_token_entropy.py`.

---

## Quick start

### Dry-run (no network requests; just generate tokens and measure entropy)

```bash
python fuzz_token_entropy.py --mode sweep --count 10 --dry-run
```

### Run against a target (authorized)

```bash
python fuzz_token_entropy.py \
  --url "https://example.tld/api/{TOKEN}" \
  --mode high --count 100 \
  --rps 3 --concurrency 3 --timeout 10 --retries 1 \
  --i-understand-authorized \
  --out results.csv
```

---

## Practical examples

### Your case: URL with `{TOKEN}`

Target: `https://laburl.com/attachments/token/{TOKEN}`

**High entropy (urlsafe base64 of random bytes):**

```bash
python fuzz_token_entropy.py \
  --url "https://laburl.com/attachments/token/{TOKEN}" \
  --mode high --count 100 \
  --rps 3 --concurrency 3 --timeout 10 \
  --i-understand-authorized --out high.csv
```

**Medium entropy (16-char alphanumeric):**

```bash
python fuzz_token_entropy.py \
  --url "https://laburl.com/attachments/token/{TOKEN}" \
  --mode medium --length 16 --alphabet alnum \
  --count 50 --rps 2 --concurrency 2 \
  --i-understand-authorized --out medium.csv
```

**Hex (32 bytes → 64 hex chars):**

```bash
python fuzz_token_entropy.py \
  --url "https://laburl.com/attachments/token/{TOKEN}" \
  --mode hex --bytes-len 32 \
  --count 50 --rps 2 --concurrency 2 \
  --i-understand-authorized --out hex.csv
```

**Structured token (great to catch brittle parsing):**

```bash
python fuzz_token_entropy.py \
  --url "https://laburl.com/attachments/token/{TOKEN}" \
  --mode structured --prefix "usr" --length 12 --include-ts \
  --count 50 --rps 2 --concurrency 2 \
  --i-understand-authorized --out structured.csv
```

**Header injection (e.g., Authorization):**

```bash
python fuzz_token_entropy.py \
  --url "https://laburl.com/attachments/token/{TOKEN}" \
  --header "Authorization: Bearer {TOKEN}" \
  --mode high --count 50 --rps 2 --concurrency 2 \
  --i-understand-authorized --out auth_header.csv
```

**POST body JSON:**

```bash
python fuzz_token_entropy.py \
  --url "https://laburl.com/attachments/token/{TOKEN}" \
  --method POST \
  --data '{"token":"{TOKEN}"}' \
  --mode high --count 50 \
  --rps 2 --concurrency 2 \
  --i-understand-authorized --out post.csv
```

---

## Token profiles (entropy)

* `low` – intentionally weak (short numeric + partial timestamp) to test permissive backends.
* `medium` – random alphanumeric; control length and alphabet.
* `high` – `urlsafe_b64(os.urandom())`; strong randomness.
* `hex` – `os.urandom().hex()`.
* `structured` – `prefix.random[.t<timestamp>]`; mixes structure with randomness.
* `sweep` – a tiny curated set spanning low → high to quickly “sensitize” an endpoint.

**Measured entropy** uses Shannon entropy over the token string.
**Theoretical entropy** is `len * log2(|alphabet|)` (shown when the alphabet is known/declared).

---

## Output & interpretation

* Console shows a summary like:

  ```
  [*] Status distribution: {200: 10, 403: 35, 404: 5}
  ```
* CSV columns:

  * `token`
  * `entropy_measured_bits`
  * `entropy_theoretical_bits` (or empty if unknown)
  * `status` (HTTP code or `ERR:<Exception>`)
  * `elapsed_ms`
  * `bytes` (response body length)
  * `final_url` (after injecting `{TOKEN}`)

**What to look for**

* Consistent **200/302** on obviously weak tokens → potential **token oracle** or poor validation.
* Wide timing/size differences by token type → parsing quirks or secret-dependent behavior.
* Excessive **403/429** → throttling, WAF, or rate limits; reduce `--rps` / `--concurrency`.

---

## CLI options

```
--url STRING                  Target URL with {TOKEN} placeholder. If omitted, use --dry-run.
--param-name STRING           Query param to add when {TOKEN} isn't in the URL (default: token).

--method [GET|POST|PUT|DELETE|PATCH]   HTTP method (default: GET)
--header "K:V"                Repeatable. Headers with optional {TOKEN} placeholder.
--data STRING                 Request body (JSON or raw text). {TOKEN} placeholder supported.

--mode [low|medium|high|hex|structured|sweep]   Token profile (default: medium)
--alphabet [digits|hex|alnum|base64url]         Base alphabet for medium/structured (default: alnum)
--custom-alphabet STRING      Override alphabet with a custom character set.
--length INT                  Length for medium/structured (default: 12)
--bytes-len INT               Random byte length for high/hex (default: 24 for high; try 16 for hex)
--prefix STRING               Prefix for structured (default: usr)
--include-ts                  Include timestamp in structured.

--count INT                   Number of tokens/requests (default: 50)
--rps FLOAT                   Requests per second (default: 5)
--concurrency INT             Concurrent workers (default: 10)
--timeout FLOAT               Per-request timeout in seconds (default: 10)
--retries INT                 Retries per request (default: 1)

--out PATH                    Output CSV file.
--dry-run                     Generate tokens and measure entropy only (no requests).
--i-understand-authorized     Required to send real requests.
```

---

## Best practices

* Start with `--dry-run` to inspect entropy, then ramp up gradually.
* Keep `--rps` and `--concurrency` low on production systems.
* Consider time windows approved by stakeholders and notify SOC ahead of time.
* Store raw results (`--out`) for reproducibility; keep timestamps & config alongside.

---

## Troubleshooting

* **“Execution aborted: add --i-understand-authorized”**
  Add the flag or use `--dry-run`.
* **Frequent 429/403**
  Lower `--rps`/`--concurrency`; consider adding real auth headers if required.
* **Network/SSL errors**
  Check proxies, corporate TLS interception, or try a different network.
* **JSON body errors**
  Ensure `--data` is valid JSON when intended; otherwise it’s sent as raw text.

---

## License

Choose an appropriate license for your project (e.g., MIT, Apache-2.0).
