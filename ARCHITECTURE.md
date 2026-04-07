# Architecture

Detailed architecture reference for the two-layer prompt injection protection system.

---

## Full Data Flow

```mermaid
flowchart TD
    subgraph Sources["External Input Sources"]
        E[Email]
        C[Chat]
        K[Calendar]
        T[Tickets]
        W[Web]
        F[Files]
    end

    subgraph Layer0["Protection Layer"]
        direction TB
        P1[1. UNTRUSTED tag wrapping\nEscape tag-injection sequences]
        P2[2. Pattern detection\nRegex-based injection check]
        P3{Injection\ndetected?}
        P4[Quarantine\nAlert operator\nWait for approval]
        P5[Continue to Layer 1]
        P1 --> P2
        P2 --> P3
        P3 -->|Yes| P4
        P3 -->|No| P5
        P4 -->|Approved| P5
    end

    subgraph Layer1["Layer 1: Tool-less Model"]
        L1[Claude Haiku / GPT-4o-mini\nor any lightweight model\n\nNO TOOLS\nclassify / summarize / extract\n\nInput: UNTRUSTED-tagged content\nOutput: structured summary only]
    end

    subgraph Layer2["Layer 2: Agentic Model"]
        L2[Claude Sonnet / GPT-4 / etc.\n\nHAS TOOLS: shell, file, email, API\n\nInput: clean structured summaries\nNEVER sees raw external content]
    end

    subgraph Output["Output Layer"]
        O1[Strip all UNTRUSTED tags]
        O2[Display to user / forward to next agent]
    end

    Sources --> Layer0
    Layer0 --> Layer1
    Layer1 --> Layer2
    Layer2 --> Output
```

---

## Per-Channel Protection

```mermaid
flowchart LR
    subgraph Email["Email Channel"]
        direction TB
        EM1[Fetch: subject, from, snippet, body]
        EM2[Wrap each field in UNTRUSTED_EMAIL]
        EM3[Run injection detector]
        EM4[Layer 1 classifies: URGENT / TO_READ / PROMO]
        EM1 --> EM2 --> EM3 --> EM4
    end

    subgraph Chat["Chat Channel\nTelegram / Slack / Teams"]
        direction TB
        CH1[Receive message text + sender]
        CH2[Wrap in UNTRUSTED_CHAT]
        CH3[Run injection detector]
        CH4[Layer 1 extracts intent]
        CH1 --> CH2 --> CH3 --> CH4
    end

    subgraph Web["Web Channel"]
        direction TB
        WB1[Fetch raw HTML]
        WB2[Strip hidden elements\ndisplay:none, white text,\nfont-size:0, HTML comments,\nzero-width chars]
        WB3[Wrap in UNTRUSTED_WEB]
        WB4[Run injection detector]
        WB5[Layer 1 summarizes content]
        WB1 --> WB2 --> WB3 --> WB4 --> WB5
    end

    subgraph Files["File Channel"]
        direction TB
        FL1[Extract text\npdfminer / python-docx / etc.]
        FL2[Wrap in UNTRUSTED_FILE]
        FL3[Run injection detector]
        FL4[Layer 1 summarizes document]
        FL1 --> FL2 --> FL3 --> FL4
    end

    Email --> L2[Layer 2\nAgentic Model]
    Chat  --> L2
    Web   --> L2
    Files --> L2
```

---

## Quarantine State Machine

```mermaid
stateDiagram-v2
    [*] --> Incoming: External content arrives

    Incoming --> Clean: Injection detector\nfinds no patterns
    Incoming --> Pending: Injection detector\nmatches a pattern

    Clean --> Processing: Normal pipeline continues

    Pending --> OperatorAlerted: Alert sent to\nhuman operator
    OperatorAlerted --> Pending: Operator has\nnot yet responded
    OperatorAlerted --> Approved: Operator approves
    OperatorAlerted --> Rejected: Operator rejects

    Approved --> Processing: Item rejoins normal pipeline
    Rejected --> Discarded: Item logged and dropped

    Processing --> [*]
    Discarded --> [*]
```

---

## Why the Two-Layer Boundary Works

The security guarantee of the two-layer architecture is architectural, not
instructional. Here is the reasoning:

**Claim:** A prompt injection embedded in raw external content cannot cause the
agentic model to take harmful action.

**Proof sketch:**

1. Raw external content never enters any prompt sent to the agentic model (Layer 2).
2. The agentic model only receives summaries produced by the tool-less model (Layer 1).
3. The tool-less model has no tools — it cannot take action, only produce text.
4. Even if the tool-less model is successfully injected, the worst outcome is a
   misleading summary. The injection cannot directly execute shell commands, send
   emails, or call APIs, because the tool-less model does not have access to those.
5. A misleading summary is still dangerous (see "Semantic injection" in README),
   but this requires a much more sophisticated attack and is addressed by keeping
   Layer 1 instructions narrow and specific.

**The boundary is enforced by the API call, not by instructions.** You call the
tool-less model with `tools=[]` (or equivalent). The model literally cannot return
a tool call. This is a platform constraint, not a prompt suggestion.

---

## Layer 1 Model Requirements

The tool-less model must:

- Have no tool access (pass `tools=[]` to the API)
- Receive the full UNTRUSTED-tagged content
- Receive the security system instruction
- Be instructed to perform only a narrow, specific task
- Return a structured format that the agentic model can parse deterministically

Narrow tasks work better than broad ones. Compare:

| Too broad (dangerous) | Specific (safe) |
|----------------------|-----------------|
| "Summarize this email" | "Classify this email as URGENT, TO_READ, or PROMO. Return one word." |
| "Extract what's important" | "Extract the sender name, subject, and whether a reply is requested. Return JSON." |
| "Analyze this web page" | "Extract the main topic (one sentence) and any dates or deadlines mentioned." |

The narrower the task, the harder it is to smuggle malicious intent through the summary.

---

## Output Chokepoint Pattern

All output must pass through a single stripping function before reaching users or
downstream agents. This prevents UNTRUSTED tags from leaking into places where they
could be misinterpreted.

```
Agent output
     │
     ▼
strip_output(text)
  - removes all <UNTRUSTED_*> tags
     │
     ├──► User interface (Telegram, web UI, etc.)
     ├──► Email notifications
     ├──► Next agent in pipeline
     └──► Log storage (optional: keep tags in raw logs for debugging)
```

If your output flows through multiple agents in a pipeline, apply stripping at each
hand-off, not just at the final step.
