# Documentation index

pi-verdict is a permission gate for the Pi coding agent and oh-my-pi. Start with the [README](../README.md) to see
what it does and how to install it. This page says which document to open next.

## Use it

- [configuration.md](configuration.md): every config key with its default and effect. Read it when you set up or tune the gate.
- [security-principles.md](security-principles.md): the principles behind the gate and what it does not promise. Read it when you decide whether to trust it.
- [CONTEXT.md](../CONTEXT.md): short definitions of the terms the documents use, such as gray zone, `denyPaths` and jev. Read it when a term is unfamiliar.

## Understand it

- [architecture.md](architecture.md): where the gate sits in the host, how a call is decided, and which module owns which concern. Read it before you change how a call flows through the gate.
- [modules.md](modules.md): which module does what and which modules each may import, with a diagram per module group. Read it when you look for the module that owns a concern.
- [layers.md](layers.md): the order of the decision layers and what each one decides. Read it to learn which layer decided a call.
- [host-contract.md](host-contract.md): what the gate relies on in pi and omp, from imports and the handler budget to ask dialogs. Read it before you change a host import or a dialog.

## Decisions and plans

- [adr/README.md](adr/README.md): the decision records, one per significant decision, with the alternatives rejected. Read it to learn why the gate behaves as it does.
- [plans/](plans/): plans for multi-step work. Read them when you pick up a change that spans several commits.
- [../TODO.md](../TODO.md): the ranked open work. Read it before you start new work.

## Test and evidence

- [../probe/README.md](../probe/README.md): the case table that asserts which layer decides a call. Read it before you add a probe case.
- [coverage.md](coverage.md): the probe's case table as a generated report. Read it to see which behavior has a case. Do not edit it; `bun run coverage` regenerates it.
- [../research/README.md](../research/README.md): dated research notes on the hosts, other projects and classifier models. Read them when an ADR cites one.
- [../research/2026-10-04-live-verification.md](../research/2026-10-04-live-verification.md): a dated record of one live verification. Read it only to trace a claim made before v0.17.0.
