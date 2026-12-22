# Log-Based Intrusion Detection System (IDS)

[![Tests](https://github.com/aegisecc/sentinel-ids/actions/workflows/ci.yml/badge.svg)](https://github.com/aegisecc/sentinel-ids/actions/workflows/ci.yml)

A lightweight, Python 3.10+ **log-based Intrusion Detection System (IDS)** designed for small, single-server environments (<1 GB logs/day). It integrates with the Elastic Stack (Elasticsearch + Filebeat/Logstash), normalizes logs to **Elastic Common Schema (ECS)**, evaluates **Sigma** rules via `pySigma` + `pySigma-backend-elasticsearch`, enriches alerts with **MITRE ATT&CK** mappings, dispatches severity-routed alerts and opt-in automated responses, and generates **PDF, HTML, CSV, and JSON** security reports.

![SentinelIDS HTML security report (sample data)](docs/screenshots/report.png)

---

## Features

- **ECS Log Ingestion & Parsing:** Normalizes Linux auth logs (`/var/log/auth.log`, `/var/log/secure` — SSH, `sudo`, PAM) and web server logs (Apache/Nginx access & error logs) into ECS before detection.
- **Sigma Detection Engine:** Loads `.yml` Sigma rules from `sigma_rules/`, translates rules to Elasticsearch (`lucene`, `dsl`, `esql`) at runtime, and evaluates both pattern-based rules (SQLi) and windowed threshold rules (Brute Force).
- **MITRE ATT&CK Enrichment:** Configurable `mitre_mapping.yaml` maps alerts to ATT&CK tactics, technique/subtechnique IDs (`T1110`, `T1110.001`, `T1110.003`, `T1190`), names, and reference URLs.
- **Multi-Channel Alerting:** Severity-based routing (`low`, `medium`, `high`, `critical`) across **Elasticsearch (`ids-alerts-*`)**, **Syslog**, **Slack**, **Email (SMTP TLS)**, and **PagerDuty (Events API v2)**.
- **Opt-In Automated Response:** Hardened IP blocking (`ufw` / `iptables` with TTL auto-expiry), account lockout, custom webhooks, and sandboxed script execution with before/after audit logging (`data/response_audit.jsonl`).
- **Reporting:** On-demand CLI and APScheduler-based scheduled reports in **PDF**, **HTML** (interactive Jinja2), **CSV**, and **JSON**.

---

## Setup Instructions

### 1. Create Virtual Environment & Install Dependencies

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

### 2. Configure Secrets via Environment Variables

Never hardcode secrets in `config.yaml`. Export environment variables instead:

| Environment Variable | Purpose |
|---|---|
| `IDS_ES_PASSWORD` | Elasticsearch password |
| `IDS_ES_API_KEY` | Elasticsearch API key (alternative to username/password) |
| `IDS_ES_HOSTS` | Comma-separated Elasticsearch URLs override |
| `IDS_SLACK_WEBHOOK` | Slack incoming webhook URL (`https://...`) |
| `IDS_SMTP_USERNAME` | SMTP username |
| `IDS_SMTP_PASSWORD` | SMTP password |
| `IDS_PAGERDUTY_ROUTING_KEY` | PagerDuty Events API v2 routing key |
| `IDS_RESPONSE_WEBHOOK` | Custom automated response webhook URL |
| `IDS_LOCKOUT_API_URL` | Account lockout API endpoint |

---

## Filebeat & Logstash Configuration Examples

### Option A: Filebeat (`filebeat.yml`)

```yaml
filebeat.inputs:
  - type: filestream
    id: linux-auth
    paths:
      - /var/log/auth.log
      - /var/log/secure
    fields:
      log_source: auth

  - type: filestream
    id: nginx-web
    paths:
      - /var/log/nginx/access.log
      - /var/log/nginx/error.log
      - /var/log/apache2/access.log
      - /var/log/apache2/error.log
    fields:
      log_source: web

output.elasticsearch:
  hosts: ["https://localhost:9200"]
  username: "elastic"
  password: "${ES_PASSWORD}"
  ssl.certificate_authorities: ["/etc/elasticsearch/certs/http_ca.crt"]
```

### Option B: Logstash (`logstash-ids.conf`)

```ruby
input {
  beats {
    port => 5044
  }
}

filter {
  if [log][file][path] =~ /auth\.log|secure/ {
    grok {
      match => { "message" => "%{SYSLOGTIMESTAMP:syslog_timestamp} %{SYSLOGHOST:host.name} %{DATA:process.name}(?:\[%{POSINT:process.pid}\])?: %{GREEDYDATA:message}" }
      overwrite => [ "message" ]
    }
    mutate { add_field => { "[event][category]" => "authentication" } }
  } else if [log][file][path] =~ /access\.log/ {
    grok {
      match => { "message" => "%{COMBINEDAPACHELOG}" }
    }
    mutate { add_field => { "[event][category]" => "web" } }
  }
}

output {
  elasticsearch {
    hosts => ["https://localhost:9200"]
    index => "logstash-%{+YYYY.MM.dd}"
    user => "elastic"
    password => "${ES_PASSWORD}"
    ssl => true
    cacert => "/etc/elasticsearch/certs/http_ca.crt"
  }
}
```

---

## CLI Usage

```bash
# 1. Inspect loaded Sigma rules and translated Elasticsearch queries
python -m ids.main -c config.yaml rules --format dsl
python -m ids.main -c config.yaml rules --format esql

# 2. Test ECS log parsing on sample auth or web lines
python -m ids.main parse-test --source auth "Dec 15 08:12:01 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.50 port 51234 ssh2"
python -m ids.main parse-test --source web '203.0.113.50 - - [15/Dec/2026:08:15:00 +0000] "GET /search?q=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" 200 512 "-" "curl/8.0"'

# 3. Run the real-time detection loop (polls every 30s by default)
python -m ids.main -c config.yaml run

# Run a single detection cycle
python -m ids.main -c config.yaml run --once

# 4. Generate on-demand reports (from Elasticsearch or local JSON alerts)
python -m ids.main -c config.yaml report --days 7 --formats html pdf csv json --title "Weekly IDS Summary"
python -m ids.main -c config.yaml report --input-json sample_alerts.json --formats html pdf csv json
```

---

## Security Hardening Notes

- **YAML Safety:** All YAML configs, Sigma rules, and MITRE mappings use `yaml.safe_load`.
- **No Shell Injection:** Automated IP blocks (`ufw`/`iptables`), account lockouts, and custom scripts use `create_subprocess_exec` (`shell=False`) with strict IP (`ipaddress`) and POSIX username validation, protected IP/user allowlists, and script directory containment.
- **XSS & CSV Formula Injection Protection:** HTML reports enforce Jinja2 autoescaping and safe `<script type="application/json">` serialization (`<` escaped); CSV exports neutralize leading `=`, `+`, `-`, `@`, `\t`, `\r` characters.
- **Transport & Secrets:** TLS verification is enabled by default for Elasticsearch, SMTP (`STARTTLS`/SSL), Slack, PagerDuty, and response webhooks; JSON logs automatically redact secret fields.

---

## Running Tests

```bash
pytest -v
```

---

© 2026 Rafaiel Basem. All rights reserved. SentinelIDS™ is a trademark of Rafaiel Basem. This code is published for viewing only. See [LICENSE](LICENSE).
