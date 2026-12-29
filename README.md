# AI Security Analyzer — Portfolio Demo

A static, interactive demonstration of a web and network security assessment dashboard. Designed as a cost-free portfolio showcase after the original VPS deployment.

**[Launch the live demo](https://hliryaei.github.io/ai-security-analyzer-demo/)**

Select **Get inside**, then **Load sample** to explore the dashboard. No account or API key is required.

## What the demo shows

| Area | Demonstrated capability |
| --- | --- |
| Network reconnaissance | DNS, WHOIS and limited TCP port-check results |
| Web security | HTTP security-header assessment and technology fingerprinting |
| Risk analysis | Rule-based risk score and illustrative OWASP mapping |
| Reporting | Example structured assessment and recommendations |

The original project combines a Python/FastAPI backend with HTML, CSS and JavaScript. This public repository contains only the static presentation and a synthetic example report; the backend and private configuration are not included.

## Structure

```text
index.html          Dashboard markup
style.css           Responsive visual layout
app.js              Demo interaction and reporting UI
sample-report.json  Synthetic assessment fixture
.nojekyll           Static GitHub Pages publishing
```

## Local preview

From the repository root:

```bash
python3 -m http.server 8080 --bind 127.0.0.1
````

Open <http://127.0.0.1:8080/>. It can also be viewed via the hosted demo above.

## Security and scope

All report results are synthetic, not observations about a real target. The demo performs **no live scans, no DNS/WHOIS lookups and no AI calls**. It does not submit a target to an analysis API. The example risk score and OWASP mappings are illustrative, not evidence that a system is vulnerable or safe.

**Technologies:** HTML · CSS · JavaScript · JSON · GitHub Pages

**Project type:** Personal cybersecurity / network engineering portfolio project
