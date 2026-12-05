# Security Policy

pi-verdict decides which tool calls a coding agent may run, so a way around its decisions is a security problem.
Please report one privately, not in a public issue.

## Reporting a vulnerability

Report it through GitHub's private vulnerability reporting:
[open a draft security advisory](https://github.com/jonatsu/pi-verdict/security/advisories/new).
Only the maintainer can see it.

Reports in scope include:

- a tool call that the gate allows although its rules or the built-in floor should deny or ask about it;
- a protected path, or its contents, that reaches the agent, a notification or a model provider;
- an error, timeout or missing UI that ends in an allow instead of a deny or an ask.

Out of scope is an escape from OS-level isolation. The gate is not a sandbox, so such an escape is not a finding against it.

Some path and command spellings are known and accepted as residuals. [Accepted residuals](docs/accepted-residuals.md) lists
each one with the decision record that accepts it. A spelling that is not listed there is in scope.

Please include:

- the pi-verdict version or commit, the host (pi or omp) and its version;
- the tool call or command, and the configuration that matters;
- what the gate decided and what it should have decided.

## Supported versions

Only the latest release gets fixes. The maintainer handles reports when time allows and makes no promise of a
response time. A fix ships as a new release, and its changelog entry credits the reporter unless they ask not to
be named.
