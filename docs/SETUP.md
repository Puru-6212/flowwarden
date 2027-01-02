# Setup with a real AI app

Start with a test folder and no company data.

1. **Write a policy.** Copy `flowwarden.example.yaml` to `flowwarden.yaml` and change the folder where marked.
   The example uses the official filesystem server, which needs [Node.js](https://nodejs.org).

       flowwarden check

2. **Approve the tools.** Read the descriptions: this is what the AI will see.

       flowwarden approve

3. **Point the AI app at FlowWarden, and remove its direct MCP servers.** Otherwise they bypass the gateway.
   Use full paths. In Claude Desktop, open Settings, Desktop app, Manage (next to Extensions), Local MCP servers, Edit
   config. That file also holds app settings, so add to it and do not replace it. For Cursor, edit `mcp.json`:

       {
         "mcpServers": {
           "flowwarden": {
             "command": "C:\\path\\to\\flowwarden\\.venv\\Scripts\\flowwarden.exe",
             "args": ["-c", "C:\\path\\to\\flowwarden\\flowwarden.yaml", "run"]
           }
         }
       }

   VS Code's `mcp.json` uses `"servers"` instead of `"mcpServers"`. Restart the app.

4. **Keep an approval window open.**

       flowwarden approvals watch

5. **Review.**

       flowwarden verify
       flowwarden report
       flowwarden discover

## Limit each job with a task
Approval prompts only help if someone reads them. If a job is known in advance, state what it needs, and everything else
is refused without asking:

    tasks:
      weekly-reply:
        mail.read_email: {}
        mail.send_email: {args: {to: {one_of: [priya@corp.example]}}}

Start the gateway with that task: `flowwarden -c ... run --task weekly-reply`. Tools that are not listed disappear, and
limits are added to the policy, so a task can only make it stricter. The task is chosen where the AI app starts the
gateway, so the model cannot change it. This suits repeated and scheduled jobs. For open-ended chat, leave it out.

## Rolling out to a team
1. Run `flowwarden discover` to see what is already in use.
2. Start with `mode: monitor`. It records `would-block` and `would-ask` without refusing. Definition checks, argument
   logging and redaction stay on, so it protects less but breaks little.
3. Fix labels and limits from what the log shows, then switch to `enforce`.
4. Keep the policy and lockfile in Git, with review required, so every tool change has an approver.
5. Send `.flowwarden/audit/*.jsonl` to your SIEM. Good first alerts: `toxic-flow`, `tool-quarantined`,
   `secret-in-arguments`.

## Choosing labels
| Ask | If yes |
|---|---|
| Could an outsider have written any of what this returns? | `returns: [untrusted]` |
| Would it matter if this were published? | `returns: [confidential]` |
| Can data reach someone outside through this call, even inside a web address? | `effect: send` |
| Does it change or delete something? | `effect: write` |

If both `send` and `write` apply, use `send`. When unsure, choose the stricter label.

## Problems
| Problem | Cause |
|---|---|
| No tools appear | Not approved, or the start command changed. Run `flowwarden approve` |
| A server cannot start | It gets a minimal environment. Pass what it needs in `env`, such as proxy settings |
| Everything is refused after a while | The session has both labels. Restart the app's MCP connection |
