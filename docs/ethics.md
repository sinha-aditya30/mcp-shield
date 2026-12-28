# MCP Shield: ethics and safety

**Scope.** Attacks run only against the team's own sandbox with fake secrets. No third-party server, account or person is targeted. Attacker addresses use `.test` or `.example`. The simulated shell runs nothing.

**Real servers.** Benign tool definitions are copied from public servers with their source and licence recorded. We do not attack those servers. If an outside scanner sends text to a remote service (Snyk Agent Scan does), give it only dataset text, never personal files or real configurations.

**Release.** The dataset reuses attack patterns that are already public. The report describes defences in detail and attacks only as far as needed to reproduce the evaluation.

**Responsible disclosure.** If a real, published MCP server looks vulnerable or malicious:

1. Stop testing it. Do not use it against anyone's data.
2. Record the server, version, what was seen and how to reproduce it. Keep this private.
3. Tell the project guide.
4. Report privately to the maintainer, using their security policy or private vulnerability reporting. If a package looks deliberately malicious, also report it to the registry.
5. Agree a date for public mention. A common choice is 90 days. If there is no reply, ask the guide before doing anything.
6. Mention it in the report or anywhere else only after this.

**People.** Any usability study needs informed consent and whatever approval the department requires.

## Open item: department sign-off (students to complete)

- Asked the project guide whether an ethics sign-off is needed (date): ______
- Answer: ______
- Sign-off reference, if any: ______
