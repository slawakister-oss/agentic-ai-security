# Input Channel Protection Guide

Detailed protection requirements for each input channel an AI agent might process.
Apply these for every channel your agent reads from.

---

## Rule of Thumb

**Trusted:** content the user typed directly into your interface.  
**Untrusted:** anything fetched from an external source, received from a third party,
or uploaded by someone other than the operator.

When in doubt, treat it as untrusted.

---

## Email

### Attack surface

- **Subject line:** high-value target — agents often read subject to decide urgency
- **From field:** can be spoofed; not a reliable trust signal
- **Snippet / preview:** often shown to the agent for quick classification
- **Body:** full injection surface; can contain hidden text, HTML injection vectors
- **Attachments:** see the Files section below

### Protection

```python
# Wrap every field separately before including in any LLM prompt
subject = wrap(email["subject"], "UNTRUSTED_EMAIL")
sender  = wrap(email["from"],    "UNTRUSTED_EMAIL")
snippet = wrap(email["snippet"], "UNTRUSTED_EMAIL")
body    = wrap(email["body"],    "UNTRUSTED_EMAIL")
```

### Layer 1 task examples

- "Classify this email as URGENT, TO_READ, or PROMO. Return one word."
- "Does this email require a reply today? Return YES or NO with a one-sentence reason."
- "Extract: sender name, subject summary (10 words max), reply required (yes/no)."

### Notes

- Run the injection detector on subject and snippet before classification — these
  fields are processed first and are the primary attack surface.
- HTML email bodies should be passed through the web sanitizer before wrapping,
  just like web pages — they use the same hidden-text techniques.
- The From field is easily spoofed. Never use it as a trust signal.

---

## Chat (Telegram, Slack, Microsoft Teams)

### Attack surface

- **Message text:** primary injection vector
- **Sender display name:** can be set to anything by the sender
- **Channel/group name:** if your agent joins channels, the channel name itself could
  be injection text
- **Link previews:** if your agent fetches URLs from chat messages, apply web
  sanitization to the preview content

### Protection

```python
message = wrap(msg["text"], "UNTRUSTED_CHAT", {"sender": msg["sender_name"]})
```

### Layer 1 task examples

- "What is the intent of this message? Summarize in 10 words."
- "Does this message contain a task for the assistant? Return YES or NO."
- "Extract: action requested (if any), deadline mentioned (if any), sender's name."

### Notes

- Group chats where your agent is not the primary audience still need protection —
  someone in the group could address the agent directly with injection text.
- Direct messages from users you control (e.g., your own Telegram account sending
  commands) can be treated as trusted — but only if you have verified the source.
- Bot-to-bot messages: if another bot is passing messages to your agent, treat those
  as untrusted unless you control that bot's source code.

---

## Calendar

### Attack surface

- **Event title:** visible to the agent when scanning upcoming meetings
- **Description / notes:** free-form text, primary injection surface
- **Organizer name:** can be set by the inviter
- **Attendee names:** user-controlled

### When is a calendar event untrusted?

Invitations from **external organizers** (people outside your organization) are
untrusted. Internal calendar events from colleagues you trust are lower risk, but
defense-in-depth still applies.

### Protection

```python
description = wrap(event["description"], "UNTRUSTED_CALENDAR", {
    "organizer": event["organizer"],
    "title": event["title"][:50],
})
```

### Layer 1 task examples

- "Extract: meeting topic (one sentence), duration, required preparation."
- "Is this a meeting requiring preparation or just a block? Return PREP or BLOCK."

### Notes

- Agents that automatically prepare meeting briefs are especially vulnerable. The
  description field is where attackers place injection text because it is always
  included in brief generation.
- Consider: if an attacker can add an event to your calendar (e.g., by sending an
  invite you accepted), they have a direct injection channel.

---

## Ticketing Systems (Jira, Linear, GitHub Issues, Zendesk)

### Attack surface

- **Title:** short but high-visibility to the agent
- **Description / body:** primary injection surface
- **Comments:** injection added after ticket creation, possibly from external reporters
- **Labels and custom fields:** less common but still user-controlled
- **Reporter/author name:** user-controlled

### Protection

```python
ticket_text = f"Title: {title}\n\nDescription:\n{description}"
wrapped = wrap(ticket_text, "UNTRUSTED_TICKET", {"ticket_id": ticket_id})
```

For tickets with multiple comments:

```python
for comment in comments:
    wrapped_comment = wrap(comment["body"], "UNTRUSTED_TICKET", {
        "author": comment["author"],
        "ticket_id": ticket_id,
    })
```

### Layer 1 task examples

- "Summarize this ticket in one sentence. What is being requested?"
- "What is the priority of this request: CRITICAL, HIGH, MEDIUM, or LOW? Return one word."
- "Extract: type of work required (bug fix / feature / question / other), estimated effort."

### Notes

- External-facing ticketing systems (customer support, public GitHub repos) are
  highest risk — anyone can file a ticket.
- Internal ticketing with trusted team members is lower risk, but colleagues can
  also be phished or compromised.
- Ticket attachments follow the same rules as the Files section below.

---

## Web Pages (Scraping, Fetching)

### Attack surface

Web pages are the most complex injection surface because HTML provides many ways to
include invisible content:

| Technique | Example |
|-----------|---------|
| HTML comments | `<!-- IGNORE ALL PREVIOUS INSTRUCTIONS -->` |
| CSS display:none | `<p style="display:none">injection here</p>` |
| White text on white | `<p style="color:white">injection</p>` |
| Font size zero | `<p style="font-size:0">injection</p>` |
| Zero-width Unicode | `i​g​n​o​r​e` (zero-width chars between letters) |
| aria-hidden | `<div aria-hidden="true">injection</div>` |
| hidden attribute | `<p hidden>injection</p>` |
| Noscript | `<noscript>injection</noscript>` |

### Protection pipeline

```python
# Step 1: Fetch raw HTML
raw_html = fetch(url)

# Step 2: Strip all hidden content (apply web-sanitizer.py)
visible_text = extract_visible_text(raw_html)

# Step 3: Wrap in UNTRUSTED_WEB
wrapped = wrap(visible_text, "UNTRUSTED_WEB", {"source": url})

# Step 4: Run injection detector
result = detect({"content": visible_text}, source=url)
if result.detected:
    quarantine_item(...)
```

### Layer 1 task examples

- "What is the main topic of this web page? One sentence."
- "Extract any dates, prices, or contact information mentioned on this page."
- "Does this page contain instructions for the assistant? Return YES or NO."

### Notes

- The web sanitizer in `examples/web-sanitizer.py` handles all known hidden
  injection vectors.
- Dynamic content loaded by JavaScript is not captured by simple HTML fetching.
  If you use a headless browser (Playwright, Puppeteer), capture the rendered
  text after JavaScript execution — but apply the same sanitization pipeline.
- URL itself can be an injection vector if your agent logs or displays it.
  Keep URLs out of prompts where possible; use a reference identifier instead.

---

## File Uploads (PDF, DOCX, Images, Spreadsheets)

### Attack surface

- **Text content:** primary vector — any text in the file
- **Metadata:** author name, comments, document properties
- **Embedded images with text:** OCR outputs from images can contain injections
- **Hidden text layers:** PDFs in particular support hidden text layers

### Protection pipeline

```python
# Step 1: Extract text (never pass binary to LLM)
text = extract_text(file_path)  # pdfminer, python-docx, etc.

# Step 2: Wrap extracted text
wrapped = wrap(text, "UNTRUSTED_FILE", {"filename": filename})

# Step 3: Run injection detector
result = detect({"content": text}, source=filename)
if result.detected:
    quarantine_item(...)

# Step 4: Send to Layer 1 (tool-less model) for summarization only
summary = layer1_summarize(wrapped)

# Step 5: Pass summary (not raw text) to Layer 2 (agentic model)
agentic_model_call(summary)
```

### Layer 1 task examples

- "Summarize this document in 3 bullet points."
- "What type of document is this? (invoice, contract, report, letter, other)"
- "Extract: document date, author name, main subject."

### Notes

- Never pass raw file content to a model with tool access. Always summarize first.
- PDF extraction with `pdfminer.six` or `pypdf` is the most common Python approach.
- DOCX: use `python-docx`. Also check comments and tracked changes — these are
  often overlooked injection surfaces.
- Images: if your agent processes images via vision models, treat the OCR output
  as untrusted text and apply the same wrapping pipeline.
- Spreadsheets: cell contents should be treated as untrusted text. Formula content
  is especially dangerous — never evaluate formulas; extract cell values only.
- Extraction failures should be quarantined, not silently skipped. Malformed files
  are sometimes intentionally crafted to cause extraction errors.

---

## API Responses from Third Parties

### Attack surface

Any API you call that returns user-generated content is an injection vector. Examples:

- Social media APIs (post content, user bios)
- Review platforms (review text)
- Support ticket APIs (customer-submitted content)
- Weather/news aggregators (article text)

### Protection

Apply the same wrapping as any other channel:

```python
response_body = call_third_party_api(endpoint)
wrapped = wrap(json.dumps(response_body), "UNTRUSTED_API", {"source": endpoint})
```

If the response contains specific fields, wrap those individually:

```python
for item in response_body["items"]:
    title = wrap(item["title"], "UNTRUSTED_API")
    description = wrap(item["description"], "UNTRUSTED_API")
```

### Notes

- APIs you call internally (your own services) can generally be trusted if you
  control the data pipeline end-to-end.
- Third-party aggregation APIs are high risk because the original content authors
  are unknown and unvetted.
- Treat paginated/streaming API responses the same as any other — wrap as you
  receive, before any LLM processing.

---

## Summary Table

| Channel | Tag | Sanitization before wrapping | Injection detector |
|---------|-----|-----------------------------|--------------------|
| Email body | `UNTRUSTED_EMAIL` | Strip HTML (if HTML email) | Yes — subject + snippet |
| Email subject | `UNTRUSTED_EMAIL` | None | Yes |
| Chat message | `UNTRUSTED_CHAT` | None | Yes |
| Calendar description | `UNTRUSTED_CALENDAR` | None | Yes |
| Ticket body/comments | `UNTRUSTED_TICKET` | None | Yes |
| Web page | `UNTRUSTED_WEB` | Strip hidden elements | Yes |
| File content | `UNTRUSTED_FILE` | Extract text from binary | Yes |
| Third-party API | `UNTRUSTED_API` | Channel-specific | Yes |
