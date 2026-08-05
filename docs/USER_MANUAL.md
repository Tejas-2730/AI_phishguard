# PhishGuard — User Manual

> Everything an end user needs: accounts, scanning URLs, reading verdicts,
> understanding risk scores, and using reports.

---

## 1. Getting Started

1. Open the PhishGuard web app.
2. **Register** an account (email + password meeting the policy: ≥12 chars with
   upper/lower/digit/special).
3. **Verify** your email (link sent on registration).
4. **Log in**.
5. Optional: enable **MFA** under *Settings → Security* (scan the QR with an
   authenticator app, keep the recovery codes safe).

---

## 2. Scanning a URL

1. Navigate to **Analysis**.
2. Paste a URL (e.g. `https://login-paypal.secure-verify.example.com/`).
3. Click **Analyze**.

PhishGuard extracts 80 features, runs the ensemble models, and returns:

| Output            | Meaning                                              |
|-------------------|------------------------------------------------------|
| **Verdict**       | `Legitimate` / `Suspicious` / `Phishing`             |
| **Confidence**    | How sure the ensemble is (calibrated probability)    |
| **Risk score**    | 0–100 overall risk                                   |
| **Feature panel** | Which signals contributed (SHAP explanations)        |
| **Threat intel**  | VirusTotal/GSB/AbuseIPDB enrichment where available  |

### Reading the risk breakdown

The risk score is a weighted combination of:

- ML ensemble probability
- Threat-intelligence findings
- Feature heuristics (entropy, brand similarity, TLD risk, homographs…)
- Infrastructure signals (age, hosting, TLS)

Each component is displayed so you can see *why* a site was flagged.

---

## 3. Dashboard

- **Overview stats** — scans performed, phishing rate, today's activity
- **Prediction trends** — verdict distribution over time
- **Top domains / top attackers** — most-scanned and highest-risk hosts
- **System health** — backend health and API usage

---

## 4. History

- Every scan is saved to your history.
- Re-open any past analysis to view its full report.
- Delete analyses you no longer need.

---

## 5. Reports

From any analysis or the Reports page you can generate:

| Format  | What you get                                             |
|---------|----------------------------------------------------------|
| PDF     | Professional report with charts, statistics, and recommendations |
| Excel   | Multi-sheet workbook (features, verdicts, risk)          |
| CSV     | Tabular feature/verdict export                           |
| JSON    | Machine-readable full report                             |

SOC, executive, threat, compliance, and risk-assessment reports are available
to analyst+ roles from the SOC Reports page.

---

## 6. AI Features

- **Security Assistant** — ask questions about a scan in plain language
  ("Why is this flagged?", "What's the domain age?")
- **Website Advisor** — trust-focused Q&A about a website
- **Explanations** — SHAP/LIME breakdowns of the model's decision

---

## 7. Frequently Asked Questions

**Q: Can I scan without an account?**
Yes — the public scan endpoint works anonymously (rate-limited). Registered
users (or API-key clients) get higher limits and full history.

**Q: What does "suspicious" mean?**
Mixed signals — not enough evidence for a phishing verdict, but several risk
indicators present. Review the feature breakdown before visiting.

**Q: Does PhishGuard block sites?**
No — it detects and reports. Use the verdict to decide before visiting a URL.

**Q: How current are threat-intel lookups?**
Providers are queried live with caching; a provider being down never blocks a
scan (graceful degradation).

---

## 8. Account Management

- **Profile** — update name/email
- **Change password** — under Settings (policy enforced; all sessions revoked)
- **MFA** — enable/disable TOTP
- **API keys** — create/revoke for programmatic scanning (Settings → API Keys)
