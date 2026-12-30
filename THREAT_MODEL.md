# Threat model

## Protected
Confidential data reachable through MCP tools, credentials, and the ability to send, change or delete.

## Attackers
| Attacker | Can |
|---|---|
| Content author | Put text in an email, page or file that the agent reads |
| Malicious MCP server | Describe tools dishonestly, change them later, return anything |
| Fooled model | Call any offered tool, with any arguments, in any order |

## Trusted
The gateway, its policy, lockfile and state folder, the operating system user, and the person approving.

## Threats
| Threat | OWASP MCP | Control | What remains |
|---|---|---|---|
| Data theft after injection | MCP10, MCP06 | Block sending once both labels are present | Wrong labels. Text shown to the user by the app |
| Theft with only one label | MCP10 | A person is asked | A person who does not read |
| Approval fatigue | MCP02, MCP06 | Task limits refuse what the job does not need, without asking | Jobs without a task. Harmful text sent to an allowed recipient |
| Poisoned tool definition | MCP03 | Scan, human review, pinning | Wording the scan does not know and the person misses |
| Definition changed later | MCP03 | Hash check, approved text served from the lockfile | Same definition, different behaviour |
| One server imitating another | MCP03 | Server name in every tool name | None known within MCP |
| Argument smuggling, path escape, SSRF | MCP05 | Schema and argument limits | Symlinks swapped after the check. Redirects and DNS on the server's side |
| Credentials in traffic | MCP01 | Redaction and blocking, one layer of base64 | Unknown formats, other encodings, split values |
| Runaway agent | MCP02 | Rate, session and repeat limits | Cost within the limits |
| Approval reuse | MCP07 | Bound to session, definition and arguments, single use, expiry | Same-user processes |
| Log tampering | MCP08 | HMAC chain, one file per session | Someone holding the key can rewrite it. Deleted files |
| Unknown servers | MCP09 | Discovery of known config files | Other locations, other computers |
| Malicious server code | MCP04, MCP05 | Pinned start command, minimal environment, no sampling | **Not sandboxed** |

## Design decisions
- **Labels are never removed.** Deciding that data is "clean" again is where such systems usually fail.
- **Labels are set before the call is sent**, so a parallel call cannot slip out first.
- **The pattern checks are helpers.** The benchmark turns flow control off to show what they miss alone.
- **Approval happens outside the AI app**, so the model cannot answer for the person.
- **Unknown means no:** failed checks, missing servers, broken schemas and logging errors all refuse the call.

## Improve the log's protection
By default the HMAC key is stored beside the log, which stops casual edits only. Set `FLOWWARDEN_AUDIT_KEY` from a
secret manager and forward the files to a SIEM as they are written.
