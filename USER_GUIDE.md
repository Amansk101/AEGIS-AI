# AEGIS AI — User Guide

**DETECT. DEFEND. PROTECT.**

Welcome to AEGIS AI, an Indian digital-protection platform that helps you check
suspicious messages, links, screenshots, UPI requests, QR codes and voice calls for
fraud indicators — and understand *why* something looks risky.

---

## 1. What AEGIS AI is (and is not)

AEGIS AI analyses the content you give it and reports a **likelihood** that it is a
fraud attempt, based on the evidence it can see. It explains its reasoning and suggests
next steps.

**It is not:**
- a guarantee that something is safe or fraudulent,
- a replacement for your bank or the police,
- a service that will ever ask for your OTP, PIN, CVV, password or card number.

Results can be wrong in both directions. Treat a scan as one input, not a verdict.

## 2. Getting started

1. Open the site and choose **Register** (or **Login** if you already have an account).
2. Confirm the terms, create a password, and sign in.
3. You land on your **Dashboard**, which shows your recent activity and risk summary.

The left sidebar (on desktop) or the menu (on mobile) is organised into:

- **Overview** — Dashboard, Scan Centre, Scan History
- **Scanners** — Message, URL, Screenshot, UPI, QR, Voice
- **Support** — AI Assistant, AI Conversations
- **Account** — Notifications, Profile, Account Security

## 3. Before your first scan

- AEGIS AI works best with the **full original wording** of a suspicious message.
- You can adjust your **preferred language** (English / हिन्दी / मराठी) in your profile;
  it controls the language the AI Assistant replies in.
- Nothing you submit is ever used to ask you for a secret, and AEGIS AI will never
  contact you asking for an OTP or PIN.

## 4. The scanners

Open the **Scan Centre** to see all six modules, or use the sidebar.

### 4.1 Message Intelligence
Paste an SMS, WhatsApp message, e-mail, bank alert or chat message.
AEGIS AI looks for things like OTP/PIN requests, urgent payment demands, bank or
government impersonation, account-suspension threats, prize/investment/job/refund
lures, remote-access requests and secrecy demands — and it requires these signals to
appear in a credible **combination** before it raises them.

### 4.2 URL Phishing Intelligence
Paste a suspicious link. AEGIS AI examines the link's **structure** — the host, the
domain, subdomain depth, whether it is an IP address, look-alike or punycode domains,
URL shorteners, and whether it uses HTTPS.
**AEGIS AI never opens or visits the link.** If your administrator has configured a
reputation provider, it may be checked against that too; if not, the report says so.

### 4.3 Screenshot OCR Scanner
Upload a screenshot (PNG/JPG/WebP, up to the configured size limit). AEGIS AI reads the
text and analyses it like a message.
- If text extraction is unavailable on this deployment, you will be told, and you can
  **type the text yourself** in the correction box to get a full analysis.
- If the OCR mis-read something, correct it and choose **Re-analyse**.

### 4.4 UPI Shield
Enter a UPI ID and, optionally, the context of the request (what you were told).
AEGIS AI flags collect-request and payment-pressure patterns. Remember: **a UPI PIN is
only needed to send money, never to receive it**, and a "collect request" moves money
*out* of your account.

### 4.5 QR Code Security
Upload a photo of a QR code. AEGIS AI decodes the payload and classifies it (for
example, a payment payload or an unparseable one). **It never follows the payload.**
If no QR decoder is installed on this deployment, you will be told.

### 4.6 Voice Scam Intelligence
Upload a call recording. AEGIS AI transcribes it locally and analyses the language.
- If speech-to-text is unavailable, you can **paste a transcript** instead.
- Recordings and images you upload are stored privately and are deleted after the
  configured retention period (or sooner if you delete the scan).

## 5. Reading your result

Every scan produces a report page with:

- **Risk level** — `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` or `NEEDS_REVIEW`.
- **Risk score** (0–100) — the sum of the evidence weights.
- **Confidence** — how sure the engine is, given the evidence. This is a *separate*
  number from the score, and it is intentionally low when evidence is thin.
- **Indicators** — the specific things that were found, strongest first.
- **Supporting evidence** — each observation, with a masked excerpt and a severity.
- **Recommended actions** — what to do next.
- **Limitations** — anything AEGIS AI could not check (for example, an unavailable
  reputation provider or OCR engine).

### What the levels mean

| Level | What it suggests |
| --- | --- |
| **LOW** | No strong indicators were found. This is **not** a guarantee of safety. |
| **MEDIUM** | Some indicators; be cautious and verify through an official channel. |
| **HIGH** | Multiple corroborating indicators; treat as likely fraudulent. |
| **CRITICAL** | Strong, multi-signal evidence of fraud. |
| **NEEDS_REVIEW** | AEGIS AI could not responsibly reach a verdict (too little evidence, or a
required capability was unavailable). Do **not** treat this as "safe" or as "fraud". |

> **A low score is not a clean bill of health, and a high score is not proof.** AEGIS AI
> reports likelihood from the evidence it was given; there can be false positives and
> false negatives.

## 6. Correcting and re-analysing

For screenshot and voice scans you can edit the extracted text or transcript and choose
**Re-analyse**. AEGIS AI will re-run the analysis on your corrected text and record that
the source was user-supplied.

## 7. Reports

Open a scan's report, then:

- **Print view** — a clean layout for printing.
- **Save as PDF** — downloads a PDF if the deployment has a PDF renderer; if not, the
  print view opens and you can use your browser's *Save as PDF*.

All your reports are listed under **Reports** and are visible only to you (platform
administrators can also see them for support purposes).

## 8. AI Assistant

The assistant explains a report in plain language, in English, हिन्दी or मराठी.

- It works from the **evidence your scan already produced**. It cannot invent new
  indicators and will say when the analysis does not cover something.
- It will never ask for an OTP, PIN, CVV, password or card number. If a reply ever tried
  to, AEGIS AI blocks it and replaces it with a refusal.
- You can start a conversation with or without attaching a report. Conversations are
  saved under **AI Conversations** and can be archived or deleted.

If the assistant is not configured on this deployment, it will tell you — and your
report, score and recommendations are still fully available because they come from the
deterministic engine, not from the AI.

## 9. Notifications and history

- **Notifications** alerts you when a scan completes; the bell in the header shows unread
  counts.
- **Scan History** lists every scan with filters by type and pagination. You can open a
  report or delete a scan (which also deletes its uploaded files).

## 10. Your account and privacy

Under **Account**:

- **Profile** — display name, organisation, preferred language, e-mail.
- **Account Security** — change your password or delete your account.

Privacy in brief:

- AEGIS AI collects the minimum: a username, an optional e-mail, optional display
  preferences, plus scan metadata and structured evidence.
- Raw messages are stored only as a **masked, truncated** preview plus a hash.
- Uploaded images and audio are stored **privately**, are never publicly accessible, and
  are deleted after the retention period.
- You can delete any individual scan, or your entire account.

## 11. Reporting a threat to the community

If you believe something is a scam, you can **submit a threat report** (from the
intelligence area) describing it.

**Important:** submitting a report does **not** add anything to AEGIS AI's verified
threat list. Only an administrator can verify an indicator, and every verification is
logged. Your report is reviewed; it never changes anyone's scan results on its own.

## 12. If you have been scammed

AEGIS AI is a prevention and awareness tool. If you have already lost money or shared
credentials:

1. **Report immediately** to India's cybercrime portal, **cybercrime.gov.in**, or call
   **1930**.
2. **Inform your bank** right away and ask them to freeze or flag the transaction.
3. **Change passwords** for any account whose credentials you may have shared.
4. **Do not** pay anyone who claims they can "recover" your money — recovery scams are
   common.

AEGIS AI cannot recover money and will never ask for payment to do so.

## 13. Frequently asked questions

**Does AEGIS AI store my OTP or PIN?**
No. AEGIS AI never asks for, receives or stores an OTP, PIN, CVV, password or card
number.

**Does AEGIS AI open the links I submit?**
No. Links are analysed structurally. AEGIS AI never visits a submitted URL.

**Why did my obvious scam message get a lower score than I expected?**
The engine is deliberately conservative: it needs corroborating evidence and refuses to
escalate on a single signal. Check the indicators and limitations on the report.

**Why does my result say NEEDS_REVIEW?**
Either too little evidence was available to reach a responsible verdict, or a required
capability (OCR, speech-to-text or a reputation provider) was unavailable on this
deployment. The report tells you which.

**Can I use AEGIS AI in Hindi or Marathi?**
The interface is in English and the AI Assistant replies in English, हिन्दी or मराठी;
you can also paste content in any language for analysis.
