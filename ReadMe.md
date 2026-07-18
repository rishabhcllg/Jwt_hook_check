# JWT & API Security Auditor

A pentest tool for HTTP APIs that use JWTs. Finds JWT verification bugs
(alg:none, algorithm confusion, weak HMAC secrets, kid injection, missing
expiry checks) and OWASP-API-Top-10 bugs (BOLA, excessive data exposure,
broken function-level auth, mass assignment, security misconfig, improper
inventory).

Two ways to run it:

- `./auditor` - one-file CLI at the project root.
- `./auditor-app` - CustomTkinter desktop app.

Both talk to the same local FastAPI daemon (auto-started when needed) with
a shared SQLite history at `data/scans.db`. Rendered HTML and PDF reports
land in `public/reports/` and can be opened directly from either interface.

Optional: local Ollama with `gemma3:4b` for AI narratives on each finding.
Nothing leaves your machine.

## Quick start

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -e ".[dev]"
    chmod +x ./auditor ./auditor-app

    bash examples/run_all.sh
    # copy Token A and Token B for vulnerable_bank from the output

    ./auditor \
      --url http://localhost:5556/accounts/1002 \
      --token "<Token A>" \
      --token-b "<Token B>"

    ./auditor --list
    ./auditor --show <id> --open

    ./auditor-app

## CLI at a glance

    ./auditor                        help hint
    ./auditor --flags                every option, one line each
    ./auditor --man                  full manual (Man.md)
    ./auditor --url ... --token ...  run a scan
    ./auditor --list                 scan history
    ./auditor --show ID              print a past report
    ./auditor --delete ID            remove a scan and its report files
    ./auditor --serve                run the daemon in the foreground
    ./auditor --stop                 stop the background daemon

## Runtime layout

    data/scans.db          SQLite history (WAL mode)
    data/auditor.pid       daemon PID
    data/server.log        uvicorn stdout/stderr
    public/reports/*.html  rendered HTML reports
    public/reports/*.pdf   PDF reports

## Docs

- [Setup.md](Setup.md) - install and first-run walkthrough.
- [Man.md](Man.md) - full manual, same content as `./auditor --man`.
- [examples/TARGETS.md](examples/TARGETS.md) - every vulnerable demo endpoint,
  plus the secure comparison API, with copy-paste curls.

## Ethics

Aggressive mode issues brute-force and mutation requests. Use it against
your own systems, CTFs, or engagements you're authorised to test.
