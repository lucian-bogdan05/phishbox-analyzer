# PhishBox Analyzer

A Linux- and Docker-based security analysis tool for suspicious files and URLs, designed with container hardening and kernel-level SSRF protection.

## Features
- **Static File Analysis (`src/static_analyzer.py`)**: computes SHA-256 hash, detects real file type via magic bytes (`file`), extracts metadata (`exiftool`) and readable strings (`strings`), and scans with custom YARA rules (`rules/phishing.yar`) without executing the sample.
- **URL Analysis (`src/url_analyzer.py`)**: checks HTTPS usage, basic typosquatting heuristics, WHOIS domain age, SSL certificate details, and HTTP `HEAD` redirect chains.
- **Isolated Orchestrator (`src/phishbox.py`)**: runs analyses inside a hardened Docker sandbox and exports structured JSON reports to `reports/`.

## Security Architecture
- **Docker Hardening (`sandbox/Dockerfile`)**: minimal `python:3.12-slim` image running as a non-root user (`sandboxuser`).
- **Runtime Restrictions**: `--cap-drop=ALL`, `--read-only` filesystem with `--tmpfs /tmp`, read-only bind mounts (`:ro`), and resource limits (`--memory=512m`, `--cpus=1`, `--pids-limit=100`).
- **Network Isolation**: `--network none` for static file analysis.
- **Anti-SSRF at Kernel Level (`sandbox/phishbox-ssrf.nft`)**: persistent `nftables` rule dropping egress traffic from `docker0` toward private/internal ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254`).

## Usage

### 1. Build the sandbox image
```bash
docker build -t phishbox-sandbox -f sandbox/Dockerfile .
```

### 2. Apply the `nftables` anti-SSRF rule
```bash
sudo cp sandbox/phishbox-ssrf.nft /etc/nftables.d/phishbox-ssrf.nft
sudo nft -f /etc/nftables.d/phishbox-ssrf.nft
```

### 3. Run analyses
Analyze a file (no network):
```bash
python3 src/phishbox.py --file samples/test_phish.txt
```

Analyze a URL (SSRF-filtered):
```bash
python3 src/phishbox.py --url https://example.com
```

JSON reports are saved automatically in `reports/`.
