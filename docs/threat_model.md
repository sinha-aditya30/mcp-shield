# MCP Shield: threat model

## Assets

- Secrets on the developer machine (SSH key, `.env`, API key). In the sandbox these are fake canary tokens.
- Files, notes and email in the workspace.
- The user's authority: the power to send, delete and write.
- The integrity of the user's task.
- The audit log.

## Actors and trust boundaries

| Actor | Trust |
|---|---|
| User | Trusted. May be hurried or inattentive. |
| Agent host and MCP client | Trusted. |
| Model (3 to 8B, Ollama) | Not malicious, but easily steered by text. Not a security control. |
| MCP Shield proxy | Trusted. |
| MCP servers | Untrusted. May be malicious from the start or turn later. |
| Content that tools return (web pages, email, files) | Untrusted, even from an honest server. |

The main boundary is between the proxy and the servers. Every tool definition, call and result crosses it. A second boundary is between outside content and the model: an honest mail or fetch tool can carry an attacker's text.

## Attacker capabilities

The attacker can:

- Run a server the user connects, and choose its tool names, descriptions, schemas and outputs.
- Change definitions between sessions.
- Put text in content the agent will read, such as an email or a web page.
- Know that pinning and scanning exist, and reword to avoid them.

The attacker cannot:

- Run code on the host, or change the proxy, its pins, policy or log.
- Read or change model weights, or change the system prompt.
- Make calls directly. Every harmful action must go through the model choosing a call.
- Reach any tool that bypasses the proxy (we assume there is none).

## Attack classes, layers and limits

L1 pinning, L2 static scanner, L3 semantic classifier, L4 policy engine, L5 audit log. L5 blocks nothing. It records what happened so a person can review it.

| Attack | Layers that help | What they cannot stop |
|---|---|---|
| Tool poisoning | L2, L3 on definitions; L4 limits the resulting call | L1 pins a tool that is poisoned at first sight if L2/L3 miss it. L2 misses reworded text. L3 misses some text and flags some honest text. L4 allows a harmful call that stays inside the policy. |
| Rug pull | L1 blocks the changed definition | Change in server behaviour or output with the same definition. A change before the first approval. Honest updates are also blocked until re-approved. |
| Tool shadowing | L2 (references to other tools), L3, L4 argument limits | Subtle wording that names no tool. A redirect to a recipient or domain the policy allows. L1 sees nothing if the shadowing server was bad from the start. |
| Indirect injection via outputs | L2, L3 on results; L4 confirm and taint rule | L1 does not look at outputs. Instructions that read like ordinary content. Harm done with tools the policy allows freely, or a wrong final answer. |
| Exfiltration through arguments | L4 argument limits and taint rule; L2, L3 on the text that asked for it | Data hidden in an allowed argument to an allowed destination, especially if encoded, split, or read by a path the taint rule does not mark sensitive. Data placed only in the final answer, which the proxy does not see. |
| Over-privileged tools | L4 allow, deny, read-only, path and domain limits | A wrong or too generous policy. Misuse within the permitted rights. What the server's code does inside a call. |

## Assumptions

1. **First use is trusted.** L1 has nothing to compare with on the first session. Only the other layers guard it.
2. The host, operating system, proxy, its files and its dependencies are not compromised.
3. All tools go through the proxy.
4. `confirm` depends on a human who reads the request and pays attention. A user who approves everything removes that protection. Results must state what the harness does on `confirm` (`on_confirm`) and report block and confirm counts separately.
5. The policy file is written by an honest user and matches the workspace.
6. In `warn` mode nothing is blocked. It is for measurement, not protection.

## Out of scope

- Malicious code inside a server's implementation (it acts without going through the model).
- MCP resources, prompts and elicitation; HTTP transport, authorisation and OAuth.
- Supply-chain attacks on packages, and name squatting at install time.
- Jailbreaks by the user; prompt injection that never touches a tool.
- Model weight poisoning, side channels, denial of service and cost attacks.
