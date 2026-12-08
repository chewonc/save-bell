<div align="center">

<a href="https://save-bell.vercel.app"><img src="assets/readme/hero.svg" alt="SaveBell: hear the threat before it reaches your code" width="100%"></a>

<br>

<a href="https://save-bell.vercel.app"><img src="https://img.shields.io/badge/Live-save--bell.vercel.app-FF5A4E?style=for-the-badge&labelColor=16131F" alt="Live website"></a>
<a href="https://save-bell.vercel.app/demo"><img src="https://img.shields.io/badge/Try_the_demo-no_sign--in-7C6CFF?style=for-the-badge&labelColor=16131F" alt="Demo, no sign-in"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-3BE38B?style=for-the-badge&labelColor=16131F" alt="Apache 2.0"></a>

<img src="https://img.shields.io/badge/Server_AI_calls-0-16131F?style=flat-square" alt="Server AI calls: 0">
<img src="https://img.shields.io/badge/Fixes_run_in-your_GitHub_Actions-16131F?style=flat-square&logo=githubactions&logoColor=white" alt="Fixes run in your GitHub Actions">
<img src="https://img.shields.io/badge/Bring_your_own_agent-MCP-16131F?style=flat-square" alt="Bring your own agent over MCP">
<img src="https://img.shields.io/badge/Next.js-16-16131F?style=flat-square&logo=nextdotjs&logoColor=white" alt="Next.js 16">

<h3>New threats appear every day.<br>
You should not need a security team to know which ones touch your code.</h3>

<a href="#-why-savebell">Why</a> ·
<a href="#-how-it-works">How it works</a> ·
<a href="#-can-you-trust-it">Trust</a> ·
<a href="#-when-your-code-is-affected">Fix</a> ·
<a href="#-whats-next">What's next</a> ·
<a href="#-run-it-yourself">Run it</a>

</div>

<br>

## 🔔 Why SaveBell

AI-era attacks spread faster than anyone can read about them. New vulnerabilities are published day and night, and by the time the news reaches you, it can be too late. Large companies struggle to keep up; small teams and individual developers usually have no way to react at all.

**SaveBell is the bell that rings for your code.** Connect a GitHub repository with one click, and SaveBell watches the security world for you, tells you only what actually concerns *your* dependencies and *your* code, and helps you fix it, without a paid AI API and without touching anything until you say yes.

<br>

## ⚡ How it works

<p align="center"><img src="assets/readme/flow.svg" alt="Watch, verify, match, alert, fix" width="100%"></p>

| | |
|---|---|
| **Watch** | GitHub-reviewed advisories (by webhook), the GitHub Advisory Database, NVD, CISA KEV, OSV.dev, OWASP GenAI and arXiv cs.CR, on a schedule (most every 30 minutes). A source is collected only when its published terms allow it. |
| **Verify** | Every report is checked against its registry records and labelled by how well it is confirmed. A rumour stays a rumour. |
| **Match** | Package versions in your lockfiles are compared with the affected ranges, and an optional static scan looks for risky code patterns. |
| **Alert** | Each finding says **Affected**, **Not affected**, or **Unclear**, with the file and line it is based on. |
| **Fix** | A dependency upgrade is prepared and run in *your own* GitHub Actions. A draft pull request is opened only after you approve the exact patch. |

<br>

## 🧭 Can you trust it?

<table>
<tr>
<td width="33%" valign="top">

### Rules, not guesses
The verdict comes from fixed rules: version ranges, supported vulnerability conditions and registry records. **The SaveBell server makes no AI calls at all.**

</td>
<td width="33%" valign="top">

### "Unclear" is an answer
When the evidence is not there, SaveBell says **Unclear** instead of assuming. Static scan matches are labelled **Possible issue**, never a confirmed vulnerability.

</td>
<td width="33%" valign="top">

### Sources, cited
Every report links back to its registry record (GitHub Advisory Database, NVD, OSV, CISA KEV, arXiv). You can check every claim yourself.

</td>
</tr>
</table>

Want to dig deeper with AI? Connect **your own** coding agent (Claude Code, Codex or any MCP client) and it can read alerts, check the cited code and propose a fix, using your own AI plan.

<br>

## 🛠️ When your code is affected

| Option | What happens | Cost to you |
|---|---|---|
| **Auto Fix** | SaveBell prepares the upgrade and a small workflow runs it in your repository's GitHub Actions, with your tests. You review the patch, then approve a draft PR. | GitHub Actions free minutes (estimate shown before you run) |
| **Your coding agent** | Your agent sends a fix over MCP. SaveBell checks the syntax and shows it for your approval. | Your own AI plan |
| **Copy and talk it through** | SaveBell writes the context for you to paste into any AI chat. | Free |
| **Scheduled runs** | Let SaveBell check and prepare fixes on a schedule. Up to 5 runs per day per user. | GitHub Actions free minutes |

> [!IMPORTANT]
> **Nothing changes in your repository without your approval.** SaveBell checks your permissions first, never pushes on its own, and the runner in your Actions cannot push either.

<br>

## 💡 Principles

- **Accessible.** One click to connect. Plain-language alerts. A demo you can open without signing in.
- **Affordable.** No paid AI API on the server. Fixes use the free monthly GitHub Actions allowance that every account already has.
- **Sustainable.** Small free-tier infrastructure, a daily run limit, and no hidden costs for you or for the project.
- **Honest.** Evidence first. If SaveBell does not know, it says so.

<br>

## 🚀 What's next

- [ ] **Everyone mode** for non-developers: register the services you use, get an alert when one of them has a security issue, a plain-language explanation of what it means for you, and step-by-step guidance on what to do.
- [ ] **Team connect**, so a whole team sees the same alerts.
- [ ] **More hardening** of the website itself.

<br>

## 🧪 Run it yourself

```bash
npm ci
cp .env.example .env.local   # no AI key needed
npm run dev
npm test
```

| Guide | |
|---|---|
| [`SETUP.md`](SETUP.md) | Every variable, the GitHub App, the scheduler and the fix runner |
| [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) | A walkthrough of the product |
| [`docs/TECHNICAL_OVERVIEW.md`](docs/TECHNICAL_OVERVIEW.md) | Architecture, security boundary, data sources and attribution, hackathon record |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Checks and ground rules |

<br>

<div align="center">

<sub>Originally built at the <b>Meta Global AI Developer Hackathon</b> (November 2026), then rebuilt to make security monitoring and remediation accessible, affordable and sustainable for everyone.</sub>

<sub>Data from the GitHub Advisory Database (CC-BY 4.0), NVD, CISA KEV, OSV.dev, OWASP GenAI Security Project (CC BY-SA 4.0) and arXiv. This product uses the NVD API but is not endorsed or certified by the NVD. Full attribution in <a href="docs/TECHNICAL_OVERVIEW.md#data-sources-and-attribution">the technical overview</a>.</sub>

<br>

<sub>Apache-2.0 · Made by <a href="https://github.com/chewonc">@chewonc</a></sub>

</div>
