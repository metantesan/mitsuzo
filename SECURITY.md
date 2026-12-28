# Security policy

Mitsuzo is designed so that the server does not receive paste plaintext or
user passwords. That reduces the impact of a server compromise, but it does
not make every deployment or client device automatically secure.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability. Contact the maintainer
privately at `me@metantesan.com` with:

- a description of the issue and its impact;
- the affected version or commit;
- clear reproduction steps or a proof of concept;
- any suggested mitigation.

Please allow time for investigation and a fix before public disclosure.

## Deployment guidance

- Serve the application over HTTPS.
- Keep passwords and generated links out of logs, analytics, and screenshots.
- Behind a reverse proxy, set `MITSUZO_TRUST_PROXY=1` so rate limiting keys on
  the real client address. Only enable it when the proxy overwrites inbound
  `X-Forwarded-For`/`X-Real-IP`; otherwise clients could spoof those headers.
- Restrict cross-origin API access with `MITSUZO_ALLOWED_ORIGINS`. By default
  the API is same-origin and emits no CORS headers.
- A self-hosted deployment is responsible for backups, access control, TLS,
  storage permissions, and dependency updates.
- Mitsuzo has not undergone an independent third-party security audit yet.

## Threat model

Mitsuzo is intended to protect paste plaintext and file metadata (names, MIME
types, directory paths, and bundle manifests) from the storage server and its
database backups. The browser or CLI encrypts content and metadata before
upload, and the server receives ciphertext plus only the minimal delivery,
auth, expiry, size, and storage state needed to serve, expire, and rate-limit
a paste. Legacy pastes created before v0.16 may still contain plaintext file
metadata. Offline capsules stored in Mitsuzo Local are portable files: they
cannot enforce server-side expiration, password attempt limits, or
burn-after-read policies, and local storage quotas or device compromise are the
device owner's responsibility. Service-worker caches contain only static shell
assets; plaintext, credentials, and sensitive API responses are never cached.

Mitsuzo does not protect against:

- a compromised browser, operating system, or CLI binary;
- a stolen password, seed phrase, or shared paste link;
- malicious JavaScript or a modified client served before encryption;
- traffic analysis, availability attacks, or all metadata leakage;
- weak passwords that can be guessed offline if the attacker obtains a paste.

Use a strong password, verify the client source when handling high-value
secrets, and self-host if the public service's operational trust boundary is
not appropriate for your use case.
