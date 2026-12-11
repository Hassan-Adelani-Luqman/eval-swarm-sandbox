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
make ui-build     # install locked UI deps, typecheck, build ui/dist
make serve        # oversight API + built UI on http://127.0.0.1:8000
make api-schema   # after changing api/schemas.py: refresh the UI's generated types
```

For UI development, run `make serve` and, in `ui/`, `npm run dev` (Vite on
http://127.0.0.1:5173, proxying `/api` to the server).

See [AGENTS.md](AGENTS.md) for the rules that apply to any change in this repository.
