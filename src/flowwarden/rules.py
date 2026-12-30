"""Every reason FlowWarden can refuse a call, mapped to the OWASP MCP Top 10 (2025, beta)."""

RULES = {
    "unknown-tool": ("MCP02", "Tool is not in the policy or not approved"),
    "denied-by-policy": ("MCP02", "Tool is explicitly denied"),
    "definition-changed": ("MCP03", "Tool definition differs from the approved one"),
    "bad-arguments": ("MCP05", "Arguments do not match the approved schema"),
    "argument-constraint": ("MCP05", "Argument is outside the allowed values"),
    "outside-task": ("MCP02", "Argument is outside what this task needs"),
    "secret-in-arguments": ("MCP01", "Arguments contain a credential"),
    "toxic-flow": ("MCP10", "Untrusted and confidential data are both in context, and the tool can send"),
    "confidential-send": ("MCP10", "Confidential data is in context and the tool can send"),
    "untrusted-send": ("MCP06", "Untrusted content is in context and the tool can send"),
    "untrusted-write": ("MCP06", "Untrusted content is in context and the tool can change things"),
    "approval-required": ("MCP02", "Policy requires a human decision"),
    "rate-limit": ("MCP02", "Too many calls"),
    "loop-detected": ("MCP02", "The same call was repeated too often"),
    "allowed": ("", "Allowed by policy"),
}


def owasp(rule: str) -> str:
    return RULES[rule][0]
