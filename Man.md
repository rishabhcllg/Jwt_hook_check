# auditor - manual

A pentest tool for HTTP APIs that use JWTs. Give it a URL and a token, get
back a report of the JWT-specific and OWASP-API-Top-10 bugs it can prove.

Only run this against your own APIs, CTF targets, or things you've been
paid to test.

## Install

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -e ".[dev]"
    chmod +x ./auditor ./auditor-app

Optional bits:

- Ollama running locally with `gemma3:4b` pulled - adds an AI narrative to
  each finding. Without it the reports still render.
- pango (`brew install pango` on macOS) - enables PDF export. Without it
  you still get HTML.

## First scan

Start the bundled demo servers:

    bash examples/run_all.sh

The script prints two tokens per app. Grab Token A and Token B from the
vulnerable_bank block, then:

    ./auditor \
      --url http://localhost:5556/accounts/1002 \
      --token "<A>" \
      --token-b "<B>"

You should see a summary table, one line per finding, and two paths at the
bottom pointing at `public/reports/<id>.html` and `.pdf`.

## Flags

Scan inputs:

    --url URL             target endpoint (required for a scan)
    --token TOKEN         JWT for user A (required for a scan)
    --token-b TOKEN       optional second JWT - enables two-token BOLA
    --method METHOD       HTTP method, default GET
    --body JSON           request body for POST/PUT/PATCH
    -twordlist PATH       extra HMAC wordlist, repeatable
    --safe                skip brute-force and mutation checks
    --only NAMES          comma-separated list of checks to run
    --skip NAMES          comma-separated list of checks to skip
    --no-llm              skip Ollama enrichment
    --llm-model NAME      override Ollama model, default gemma3:4b
    --pdf                 generate PDF alongside HTML
    --open                open the HTML report in a browser

History:

    --list                list past scans
    --show ID             print a past scan; --open to view HTML too
    --delete ID           delete a scan and its report files

Daemon:

    --serve               run the daemon in the foreground
    --stop                stop the background daemon

Info:

    --flags               print every flag with a one-liner
    --man                 print this manual
    --version             print version

Exit code 1 if any HIGH or CRITICAL findings, 0 otherwise. Useful in CI.

## Two-token BOLA

BOLA (Broken Object-Level Authorization, OWASP API #1) is the class of bug
where a server checks that you're a valid user but forgets to check that
the specific resource you asked for is actually yours. With one token, the
scanner has to guess by mutating IDs and looking for suspicious 200s.
With two tokens - one for user A and one for user B - it can prove the
bug directly: request the same URL with both tokens, and if A gets B's
data back, that's a signed screenshot of the vulnerability.

Get two real tokens from the target the same way you'd get one - log in
twice with two accounts, grab both from DevTools. Pass them as `--token`
and `--token-b`.

## Where things live

    data/scans.db          SQLite history, all scans and findings
    data/auditor.pid       daemon PID (for --stop)
    data/server.log        uvicorn stdout/stderr
    public/reports/*.html  rendered HTML reports
    public/reports/*.pdf   PDF reports (only if pango is installed)

Both `data/` and `public/reports/` are gitignored. Delete either to wipe
state.

## Desktop app

    ./auditor-app

Same data as the CLI. Sidebar shows history, form runs new scans, findings
show up as expandable cards. "Open HTML" opens the file the CLI would
have written, in the browser.

## Extending

To add a new check, drop a file in `src/jwt_auditor/checks/` implementing
the `Check` protocol from `checks/base.py`, then register it in
`checks/__init__.py`. To add a report format, add a `render_and_write`
function in `src/jwt_auditor/report/` and call it from `web/routes.py`.

## Ethics

Aggressive mode issues brute-force and mutation requests. Point it at
your own systems, CTFs, or authorized engagements. Nothing else.
