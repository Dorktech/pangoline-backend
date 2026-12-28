# Third-party notices — external security-test engines

The Pangoline backend's Security Test can invoke external
open-source security tools as **separate processes**
(`src/security-test.js`, `runExternalEngines`). No third-party tool
code is merged, copied, or embedded into the Pangoline library or
this backend, and Pangoline distributes no modified version of any
of these tools.

The Docker image **bundles** the tools below, unmodified, under
`/opt/pentest` (see `Dockerfile`): binaries/wrappers in
`/opt/pentest/bin`, the full Nuclei template library in
`/opt/pentest/nuclei-templates`, OWASP ZAP in `/opt/pentest/zap`,
the Semgrep/bandit Python venv in `/opt/pentest/venv`, ESLint in
`/opt/pentest/eslint`, the original Pangoline Semgrep rules in
`/opt/pentest/semgrep-rules`, Trivy's offline vulnerability DB +
checks bundle in `/opt/pentest/trivy-cache` (downloaded at build
time, about 1.9 GB; runtime scans are offline and never
download), licence texts in `/opt/pentest/licenses`, the exact
pinned versions and upstream commits in
`/opt/pentest/VERSIONS.txt`, and the template count in
`/opt/pentest/nuclei-templates-count.txt`.
Outside Docker, the same engines are used only when the operator
installs them and points `PANGOLINE_<TOOL>_BIN` at them (or they are
auto-detected); nothing is downloaded at runtime.

Licences below were verified against the licence files of the
pinned upstream releases/tags named here (the same files the image
ships in `/opt/pentest/licenses`).

| Tool | Pinned version | Licence | How Pangoline uses it | Source / attribution |
|---|---|---|---|---|
| Nuclei | 3.11.1 | MIT (`licenses/nuclei-LICENSE.md`, © ProjectDiscovery, Inc.) | Separate process (`/opt/pentest/bin/nuclei`) | https://github.com/projectdiscovery/nuclei |
| Nuclei templates | v10.5.4, full library (count in `/opt/pentest/nuclei-templates-count.txt`) | MIT (`licenses/nuclei-templates-LICENSE.md`, © ProjectDiscovery, Inc.) | Template files read by the Nuclei process from `/opt/pentest/nuclei-templates`; never copied into Pangoline | https://github.com/projectdiscovery/nuclei-templates |
| httpx | 1.13.1 | MIT (`licenses/httpx-LICENSE.md`, © ProjectDiscovery, Inc.) | Separate process, tech fingerprint | https://github.com/projectdiscovery/httpx |
| katana | 1.9.0 | MIT (`licenses/katana-LICENSE.md`, © ProjectDiscovery, Inc.) | Separate process, crawl | https://github.com/projectdiscovery/katana |
| ffuf | 2.3.0 | MIT (`licenses/ffuf-LICENSE`, © Joona Hoikkala) | Separate process, built-in original wordlist or operator wordlist | https://github.com/ffuf/ffuf |
| dalfox | 2.13.2 | MIT (`licenses/dalfox-LICENSE.txt`, © hahwul) | Separate process on one discovered parameter | https://github.com/hahwul/dalfox |
| OWASP ZAP | 2.17.1 | Apache-2.0 (`licenses/zap-LICENSE`, `licenses/zap-LEGALNOTICE.md`, and the `license/` texts shipped in the ZAP distribution, copied to `licenses/zap-license/`) | Separate process at `/opt/pentest/zap/zap.sh`, driven headless by the runner as a quick scan (`-cmd -dir <tmp>/zap-home -quickurl <target> -quickout <tmp>/report.json`); not embedded. Each run's `engine:zap` row states the result plainly | https://github.com/zaproxy/zaproxy |
| sqlmap | 1.10.12 | GPL-2.0-or-later with the clarifications in its licence file (`licenses/sqlmap-LICENSE`) | **Separate external process only** (`/opt/pentest/bin/sqlmap` wrapper); no code copied/embedded/merged into Pangoline | https://github.com/sqlmapproject/sqlmap |
| commix | 4.2 | GPL-3.0-or-later (`licenses/commix-LICENSE.txt`) | **Separate external process only** (`/opt/pentest/bin/commix` wrapper); no code copied/embedded/merged into Pangoline | https://github.com/commixproject/commix |
| nikto | 2.6.1 | Program: GPL-3.0 (`licenses/nikto-COPYING`); LibWhisker: see `licenses/nikto-COPYING.LibWhisker`. Nikto's database files are **not** GPL and may only be distributed as part of the official Nikto package, for use exclusively with Nikto — the image ships the official, unmodified Nikto tree, databases included, on exactly that basis | **Separate external process only** (`/opt/pentest/bin/nikto` wrapper); no code or database files copied/embedded/merged into Pangoline | https://github.com/sullo/nikto |

| Semgrep (Community Edition engine) | 1.190.0 | LGPL-2.1-or-later (`licenses/semgrep-LICENSE`) | **Separate external process only** (`/opt/pentest/bin/semgrep` → venv), metrics off. Rules: the **original Pangoline rules** in `/opt/pentest/semgrep-rules` (45 rules, counted at runtime), or an operator-mounted pack via `PANGOLINE_SEMGREP_RULES`. The Semgrep-maintained registry/community rules are licensed under the **Semgrep Rules License v1.0 (internal business use only; no redistribution, no offering as a service)** and are therefore **not bundled** and not fetched at runtime; an operator who mounts them is responsible for that licence | https://github.com/semgrep/semgrep |
| gitleaks | 8.30.1 | MIT (`licenses/gitleaks-LICENSE`) | Separate process (`/opt/pentest/bin/gitleaks`), `--redact=100`, default rule set (rule count not exposed by the binary, not claimed) | https://github.com/gitleaks/gitleaks |
| trufflehog | 3.101.0 | AGPL-3.0 (`licenses/trufflehog-LICENSE`) | **Separate external process only** (`/opt/pentest/bin/trufflehog`), **verification off** — no detected credential is ever sent to a provider. Detector count not exposed by the binary, not claimed | https://github.com/trufflesecurity/trufflehog |
| trivy | 0.77.0 | Apache-2.0 (`licenses/trivy-LICENSE`) | Separate process (`/opt/pentest/bin/trivy`), scanners `vuln,secret,misconfig`, offline DB/checks cache from the image (`/opt/pentest/trivy-cache`); check count not exposed by the binary, not claimed. The DB/checks bundle are Aqua Security data downloaded at image build time; rebuild to refresh | https://github.com/aquasecurity/trivy |
| bandit | 1.9.4 | Apache-2.0 (`licenses/bandit-LICENSE`) | Separate process (`/opt/pentest/bin/bandit` → venv), 82 test ids (B101–B704) | https://github.com/PyCQA/bandit |
| ESLint | 10.17.0 | MIT (`licenses/eslint-LICENSE`) | Separate process (`/opt/pentest/eslint/node_modules/.bin/eslint`), bundled config only; the scanned repo's ESLint config/ignores are never used | https://github.com/eslint/eslint |
| eslint-plugin-security | 4.2.1 | Apache-2.0 (`licenses/eslint-plugin-security-LICENSE`) | Loaded by the ESLint process above; all 15 rules enabled | https://github.com/eslint-community/eslint-plugin-security |
| @typescript-eslint/parser | 8.77.0 | MIT (`licenses/typescript-eslint-parser-LICENSE`) | Parser so ESLint lints TS/TSX files, not only JS | https://github.com/typescript-eslint/typescript-eslint |
| TypeScript | 5.9.3 | Apache-2.0 (`licenses/typescript-LICENSE`) | Parser peer dependency, separate process only | https://github.com/microsoft/TypeScript |

## GPL corresponding source and source offer

sqlmap, commix and nikto are GPL-licensed, Semgrep is
LGPL-2.1-or-later and trufflehog is AGPL-3.0, and all are bundled
in the image, so the image also ships their **complete
corresponding source**, unmodified, at the exact pinned tags:

- `/opt/pentest/src/sqlmap` — sqlmap 1.10.12
- `/opt/pentest/src/commix` — commix 4.2
- `/opt/pentest/src/nikto` — nikto 2.6.1 (official package tree,
  including its database files under the terms above)
- `/opt/pentest/src/semgrep` — Semgrep 1.190.0
- `/opt/pentest/src/trufflehog` — trufflehog 3.101.0

The upstream commit each tree was cloned from is recorded in
`/opt/pentest/VERSIONS.txt`, and the licence texts are in
`/opt/pentest/licenses` (and inside each source tree). The wrappers
in `/opt/pentest/bin` execute that shipped source directly
(`python3 …/sqlmap.py`, `python3 …/commix.py`,
`perl …/program/nikto.pl`), so the source in the image is the code
that runs — there is no separate binary build to correspond to.

**Written offer:** anyone who receives this image may obtain the
corresponding source of sqlmap, commix, nikto, Semgrep and
trufflehog from inside the image at the paths above, or from the
upstream projects at the URLs in the table at the pinned tags. If you redistribute the
image, keep `/opt/pentest/licenses`, `/opt/pentest/src`,
`/opt/pentest/VERSIONS.txt` and this file in it, and preserve all
copyright and licence notices. Do not strip the GPL/LGPL/AGPL source or
licence texts from a redistributed image, and do not redistribute
nikto's database files outside the official Nikto package.

## Built-in checks

The backend's built-in deep checks and the bundled Semgrep rules
(`engines/semgrep-rules/pangoline.yml`, 45 rules) are original
Pangoline implementations. Semgrep/bandit Python dependencies are
pinned with hashes in `engines/python/requirements.txt` (70
packages, amd64+arm64 wheels, `pip --require-hashes`); ESLint
dependencies are pinned by `engines/eslint/package-lock.json`
integrity hashes (`npm ci`). Binary engine downloads are
SHA-256-verified at build time.
Method/template-class ideas were informed by the tools above
(katana-style crawl, dalfox-style XSS context checks, ffuf-style
content discovery with a small original wordlist, Nuclei
template-class exposure/misconfig checks, httpx-style tech
fingerprinting, sqlmap/commix-style boolean/error injection
differentials). Running the built-in checks is not a Nuclei
template run and is never reported as one; result rows labelled
`engine:<tool>` state plainly whether that engine actually ran.

- SecLists common-paths wordlist (`engines/wordlists/common-paths.txt`, from danielmiessler/SecLists Discovery/Web-Content/common.txt, MIT licence) — used as the ffuf content-discovery wordlist.
- Nmap (Debian package, Nmap Public Source License) — run as a separate process for service/version + safe-script scanning of authorised targets only.
