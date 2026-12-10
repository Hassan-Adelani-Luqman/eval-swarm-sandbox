# eval-swarm-sandbox

Multi-agent evaluation sandbox, supervision harness and oversight analyzer built on the
UK AI Security Institute's [`inspect_ai`](https://inspect.aisi.org.uk/) framework.

> Status: under active construction. A quickstart, scenario catalogue and demo walkthrough
> will be added once the end-to-end pipeline is complete.

## Development

```bash
make setup        # install locked Python dependencies
make lint         # ruff check + format check
make typecheck    # mypy --strict
make test-unit    # fast tests, zero Docker, zero network
```

See [AGENTS.md](AGENTS.md) for the rules that apply to any change in this repository.
