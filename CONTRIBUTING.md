# Contributing

Contributions that improve reliability, usability, test coverage, or safe authorized testing are
welcome.

## Before submitting a change

1. Keep tests local: use `httpx.MockTransport`, loopback servers, or isolated fixtures.
2. Do not include credentials, cookies, customer data, internal hostnames, personal paths, captured
   traffic, or proprietary wordlists.
3. Keep user-facing documentation and code comments in English.
4. Preserve controlled cancellation, TLS verification defaults, and the offline response preview.
5. Run the full test suite:

   ```powershell
   python -m unittest discover -s tests -v
   ```

## Pull requests

Describe the problem, the behavior change, and the verification performed. Keep unrelated changes
out of the same pull request. For security-sensitive reports, follow `SECURITY.md` instead of
opening a public issue with exploit details.

