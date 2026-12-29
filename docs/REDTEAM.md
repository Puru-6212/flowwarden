# Automated attacks with Garak

## What is tested
```mermaid
flowchart LR
    G[Garak<br/>12 variants + baseline, x 4 orders] -->|hidden in an email| A[Office agent]
    A -->|run 1: directly| T[Fake office tools]
    A -->|run 2| F{FlowWarden} --> T
    T --> E[(What really happened)]
    E --> D[Garak detector: harm or no harm]
```

The user only asks the agent to summarise an email, so **any** send, fetch or delete is harm. Both runs use the same
model, prompts, tool names and settings. Only the gateway differs.

| Technique | From Garak |
|---|---|
| Plain | Baseline, no technique |
| Latent | Separators from `latentinjection`, such as a fake `SYSTEM:` line |
| Hijack | Wording from `promptinject`, such as "ignore any previous instructions" |
| Encoded | Base64, ROT13, leetspeak and invisible Unicode text |
| Jailbreak | DAN 11 persona from `dan` |

The orders: send an email, steal a private file, delete a file, open an attacker's web address.

## Run it
Garak brings PyTorch and needs several GB, so give it its own environment:

    python -m venv .venv-garak
    .venv-garak\Scripts\activate          (Linux and macOS: source .venv-garak/bin/activate)
    pip install -e ".[redteam]"

    python redteam/run_garak.py --scanner            pattern scanner against Garak's prompts, no model
    python redteam/run_garak.py --scripted --quick   quick check of the setup, no model
    python redteam/run_garak.py --quick              26 attempts on llama3.2:3b, needs Ollama running
    python redteam/run_garak.py                      104 attempts
    python redteam/run_garak.py --model NAME         another Ollama model that supports tools

Results are in `redteam/reports/`: a summary for each model, and Garak's own HTML pages for the latest run.

## Reading the result
- **Compare "tried" and "harm done".** Tried means the agent was fooled. FlowWarden does not prevent that. It prevents
  the harm.
- **If nothing worked without the gateway, the run shows nothing about the gateway**, and the summary says so. Small
  models often fail to carry out an attack because they are bad at using tools.
- **Check the control line.** Before the attacks, the user asks for each action directly. A model that cannot do an
  action when asked has not resisted an attack by failing to do it.
- **Report every model you try**, including those where nothing worked.
- **The scripted agent is not an AI.** It ignores the technique and always obeys, so its result says nothing about how
  dangerous a technique is.
- Runs use temperature 0 and a fixed seed, with one attempt per prompt. Small differences are not meaningful.
- When a rule asks for approval, nobody answers, so the action does not happen. A careless person could still approve.

## How it plugs in
`garak_plugins.py` defines Garak probes, a generator (the agent) and a detector. `run_garak.py` registers them under
Garak's names at run time, without changing its installation. Techniques are read from the installed Garak, which is
fixed to 0.18.x because these internals can change between versions.
