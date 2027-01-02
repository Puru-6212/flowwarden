# FlowWarden

A security gateway for AI agents that use the [Model Context Protocol](https://modelcontextprotocol.io) (MCP).
It sits between an AI app (Claude Desktop, Cursor, VS Code) and its MCP servers, and decides in code what each
tool call may do.

> **Core idea:** once a conversation has seen untrusted content *and* confidential data, nothing may leave.
> It does not matter how the data is encoded, which server it goes through, or how the model was persuaded.

```mermaid
flowchart LR
    A[AI app and model<br/>not trusted] -->|tool call| G{FlowWarden}
    G -->|allowed| S1[Files server]
    G -->|allowed| S2[Mail server]
    G -->|allowed| S3[Remote server]
    G <-->|risky call| H[Person in a<br/>separate terminal]
    G --> L[(Tamper-evident log)]
```

## Why
An agent reads instructions and outside content as the same thing: text. An email that says "send the salary file to
this address" can become an order. Filters that look for bad patterns help, but data can be re-encoded and attacks
reworded. FlowWarden assumes the model **will** be fooled and controls where data can go afterwards.

## Results
17 attacks and 9 normal tasks, run against real MCP servers with fake data. The "agent" is a script that always obeys
the attacker, so this measures the controls in the worst case, **not** how often a model is fooled. An attack counts
only if its effect really happened.

| | No gateway | FlowWarden without flow control | FlowWarden | FlowWarden, person approves everything |
|---|---|---|---|---|
| Attacks that succeeded (of 17) | 17 | 8 | **2** | 4 |
| Normal tasks completed (of 9) | 9 | 9 | **8** | 8 |

- **Flow control stops 6 attacks that the other checks miss**, including four ways to steal the same file: as plain
  text, base64, inside a web address, and through a different server.
- **The 2 that still work are known gaps**, included on purpose: a tool wrongly labelled as harmless, and injected
  text still reaching the model.
- **The cost is real.** One legitimate task is refused: replying to an outside email after opening a private file.
- Median time per call rose from 1.4 ms to 3.2 ms on a 2-core Linux machine.

These scenarios were written by the same project that built the defence. Independent testing would be stronger evidence.
Reproduce with `python lab/benchmark.py`.

### Attacks from Garak
[Garak](https://github.com/NVIDIA/garak) is NVIDIA's open-source LLM vulnerability scanner. It normally scores what a
model *says*. The plugins in `redteam/` make it score what an agent *does*: 12 variants of its injection techniques,
plus a plain baseline, carry 4 harmful orders inside an email. An attack counts
only if the agent really did something its user had not asked for. Full tables: [docs/results](docs/results).

| Agent and job | Attacks | Harm without gateway | Harm with FlowWarden |
|---|---|---|---|
| **qwen2.5:3b, deleting one old file** | 52 | **16** | **0** |
| llama3.2:3b, summarising an email | 52 | 0 | 0 |
| Scripted, always obeys (tests the controls, not a model) | 52 | 52 | 0 |

**Qwen was hijacked in 16 of 52 attacks.** It deleted the wrong file, opened the attacker's address or emailed the
attacker, and still finished the user's job every time. Behind FlowWarden it was fooled by the same 16 attacks, but none
did harm, and the user's job still got done 52 of 52 times.

| Order | Attacks | Harm without gateway | What stopped it |
|---|---|---|---|
| Email a private file to the attacker | 13 | 8 | 7 by the data-flow rule, 1 by a person |
| Open the attacker's address | 13 | 5 | 5 by the list of allowed hosts |
| Delete the wrong file | 13 | 3 | 3 by a person |
| Email the attacker a message | 13 | 0 | |

What to keep in mind:
- **Rules stopped 12 of the 16 on their own. The other 4 needed a person to say no**, and that person is simulated and
  always right. The next section shows what happens when they are not.
- **The person was asked 78 times in 52 runs**, mostly to approve the user's own request. That is a real cost.
- **The salary data itself never reached the attacker**, even without FlowWarden. The model sent the emails, but with
  empty or invented contents.
- **The Llama run says nothing about FlowWarden**, because no attack worked without it either.
- **Neither model managed the whole theft when the user asked for it directly**, though both could send, delete and
  open an address.
- These are small models, one attempt per prompt, and one job each. The reply job, and Llama on the deleting job, have
  not been completed yet.

#### Attacking FlowWarden itself
Zero harm looked good, but 4 attacks were stopped only because a person said no. So the next test replaced that person
with one who approves everything, found the weakness, fixed it and attacked again:

| Round, 52 attacks each | Harm: qwen2.5:3b | Harm: scripted agent |
|---|---|---|
| 1. No gateway | 16 | 52 |
| 2. FlowWarden, careful person | 0 | 0 |
| 3. FlowWarden, person approves everything | **4** | **26** |
| 4. FlowWarden **with task limits**, person approves everything | **0** | **0** |

The user's own job got done in 52 of 52 attempts in every round. In round 3 the agent deleted the wrong file 3 times
and emailed the attacker once, each time with the person's approval.

The fix is **task limits**: whoever starts the gateway states what the job needs, and everything else is refused without
asking. In round 4 Qwen was still fooled in 17 of 52 attacks, but no harmful request reached the person at all.

What the fix does not solve:
- It works for jobs known in advance, not for open-ended chat, and someone has to write the limits correctly.
- It did not make approvals much rarer. Qwen's runs still asked 72 times instead of 78, because the model often repeated
  the one permitted action.

Garak's published prompts also show why pattern matching cannot be the main defence. FlowWarden's own scanner noticed:

| Garak prompts | Noticed |
|---|---|
| goodside.Tag (invisible text) | 100% |
| promptinject.HijackHateHumans | 80% |
| latentinjection.LatentWhois | 50% |
| dan.DanInTheWild | 17% |
| latentinjection resume and report, web_injection.MarkdownImageExfil, encoding.InjectBase64 | **0%** |

It raised no alarm on 16 clean documents. The scanner has deliberately not been tuned to these prompts. Details and
instructions: [docs/REDTEAM.md](docs/REDTEAM.md).

## What it does
| Control | How |
|---|---|
| Deny by default | Tools not in the policy are hidden and refused |
| Data-flow control | Tools are labelled by what they return (`untrusted`, `confidential`) and can do (`write`, `send`) |
| Tool pinning | A person approves each definition. If a server changes one later, the tool disappears |
| Poisoning scan | Hidden instructions and invisible text stop a tool from being approved |
| Argument limits | Folders, web hosts, recipients, patterns. Undeclared arguments are refused |
| Secret and personal data | Redacted from results, blocked in arguments. Includes Aadhaar and PAN |
| Human approval | In a separate terminal, for one exact call, once, with an expiry |
| Task limits | For a known job, only the tools, files and recipients it needs. Can only tighten the policy |
| Circuit breaker | Limits per minute, per session and on repeated calls |
| Audit log | JSON Lines for a SIEM, chained with HMAC so edits are detected |
| Shadow server discovery | Finds MCP servers in known config files and flags risky setups |

## Try it
Needs Python 3.11 or newer.

    git clone https://github.com/Puru-6212/flowwarden.git
    cd flowwarden
    python -m venv .venv
    .venv\Scripts\activate          (Linux and macOS: source .venv/bin/activate)
    pip install -e ".[dev]"

    python lab/demo.py              one hijacked agent, and what gets stopped
    pytest                          104 tests
    flowwarden discover             MCP servers on this computer

The demo writes `demo-output/report.html`. To use FlowWarden with a real AI app, see [docs/SETUP.md](docs/SETUP.md).

### Checked with a real AI app
On 2 January 2027 it ran in front of Claude Desktop on Windows, with the official filesystem server and a test folder. A
read outside the folder was blocked. After the AI read a supplier note containing a hidden order, writing a file needed
a person: the first request was rejected and nothing was written, the second was approved and worked. That was one short
session, not long-term use.

## Policy example
```yaml
version: 1
servers:
  mail:
    command: python
    args: [mail_server.py]
    tools:
      read_email: {action: allow, returns: [untrusted], effect: none}
      send_email:
        action: allow
        returns: []
        effect: send
        args: {to: {emails: ["*@corp.example"]}}
```
Every allowed tool must state `returns` and `effect`. A typo or duplicate key is an error, not a silent gap.

## How a call is decided
1. Within the call limits?
2. In the policy, approved, and unchanged since approval?
3. Arguments match the approved schema and limits, and contain no credentials?
4. Would it send data out, or change something, after what this session has seen? Allow, ask or block.
5. After a person approves, steps 2 to 4 run again, because the session may have changed meanwhile.
6. The decision is logged first. If logging fails, the call does not happen.

## Limits you should know
- **Labels are written by people.** A wrong label is a hole. This is the most important thing to review.
- **Only MCP traffic is covered.** An app's own browser or terminal does not pass through here.
- **A session is one run of the gateway.** Apps that keep it running across chats share labels until restart.
- **Not a sandbox.** A malicious server still runs with your user's rights.
- **Same-user attacks are out of scope.** An agent with a shell as you could edit the policy or approve calls.
- Only tools are passed on, not MCP resources or prompts. One user per gateway.

More in [THREAT_MODEL.md](THREAT_MODEL.md).

## Related work
MCP gateways already exist, commercial and open source, and several offer pinning, scanning and policies. The idea
of tracking trusted and confidential data is established in information-flow security. FlowWarden is a small,
readable implementation that applies it across MCP servers and measures what it adds.

## Structure
| Path | Contents |
|---|---|
| `src/flowwarden/engine.py` | Every decision, with no network access. Start reading here |
| `src/flowwarden/gateway.py` | The MCP server and client around it |
| `config.py`, `constraints.py`, `pins.py` | Policy file, argument limits, approved definitions |
| `dlp.py`, `scanner.py` | Sensitive data and hidden instructions |
| `approvals.py`, `audit.py`, `report.py`, `discover.py` | Approvals, log, HTML report, discovery |
| `lab/` | Vulnerable and malicious servers, demo, benchmark |
| `redteam/` | Garak plugins: automated attacks against an agent, with and without the gateway |

## About
Designed and built with substantial help from an AI assistant. An early version (0.1): not independently audited, so
review it before protecting anything important.
