# Documentation index

pi-verdict is a permission gate for the pi coding agent and oh-my-pi (`omp`). Start with the [README](../README.md) to see what it does and how to install it. This page says which document to open next, grouped by what you need.

## Use it

- [configuration.md](configuration.md): set up or tune the gate, with every config key, its default and its effect.
- [security-principles.md](security-principles.md): decide whether to trust the gate, with its principles and what it does not promise.
- [accepted-residuals.md](accepted-residuals.md): see which gaps the gate knowingly leaves open, each linked to the record that accepts it.
- [CONTEXT.md](../CONTEXT.md): look up a term the documents use, such as gray zone, `denyPaths` or jev.
- [SECURITY.md](../SECURITY.md): report a way around the gate privately.
- [CHANGELOG.md](../CHANGELOG.md): see what changed in each release.

## Understand it

- [architecture.md](architecture.md): follow where the gate sits in the host and how a call is decided.
- [layers.md](layers.md): learn which layer decided a call, and in what order the layers run.
- [host-contract.md](host-contract.md): see what the gate relies on in pi and omp, from imports and the handler budget to ask dialogs.
- [modules.md](modules.md): find the module that owns a concern and the modules it may import.

## Contribute

- [AGENTS.md](../AGENTS.md): the contributor rules, commands and checks, for people and agents alike.
- [../TODO.md](../TODO.md): the ranked open work. Read it before you start new work.
- [../probe/README.md](../probe/README.md): add a case to the table that asserts which layer decides a call.
- [coverage.md](coverage.md): see which behavior has a probe case. The file is generated, so `bun run coverage` regenerates it and you do not edit it.
- `docs/agents/`: configuration for the repository's agent skills, not product documentation.

## Records

- [adr/README.md](adr/README.md): the decision records, one per significant decision, with the alternatives rejected.
- [plans/](plans/): plans for multi-step work. Finished plans are in [plans/archive/](plans/archive/).
- [../research/README.md](../research/README.md): dated research notes on the hosts, other projects and classifier models.
- [../research/2026-10-04-live-verification.md](../research/2026-10-04-live-verification.md): a dated record of one live verification, for tracing a claim made before v0.17.0.
