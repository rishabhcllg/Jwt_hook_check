# Setup

Install and first-run walkthrough. macOS or Linux.

## 1. Prerequisites

### Python 3.11+

    python3 --version

### Ollama with gemma3:4b (optional)

Enables AI narratives on findings and JWT commentary in the desktop app.
Skip if you don't want it.

    brew install --cask ollama          # macOS
    ollama serve                        # in another terminal
    ollama pull gemma3:4b

Without Ollama the scan still runs, the report just doesn't have the AI
paragraphs.

### pango (optional)

WeasyPrint needs pango and cairo to generate PDFs. Without them HTML
reports still work; PDF is skipped.

    brew install pango                                    # macOS
    sudo apt install libpango-1.0-0 libpangoft2-1.0-0     # Debian/Ubuntu

## 2. Install

    git clone <repo> cyber_attack_2
    cd cyber_attack_2

    python3 -m venv .venv
    source .venv/bin/activate

    pip install -e ".[dev]"
    chmod +x ./auditor ./auditor-app

Sanity check:

    ./auditor --version
    ./auditor --flags

## 3. First scan against the demo target

Terminal 1 - start the bundled demo apps (four vulnerable targets and one secure comparison API):

    bash examples/run_all.sh

The script prints Token A and Token B for each. Copy the pair from the
`vulnerable_bank` block.

Terminal 2 - run the scan:

    ./auditor \
      --url http://localhost:5556/accounts/1002 \
      --token "<Token A>" \
      --token-b "<Token B>"

You should see a severity table, a list of findings, and two file paths at
the bottom pointing at `public/reports/<scan_id>.html` and `.pdf`.

Open the report:

    ./auditor --list
    ./auditor --show <id> --open

## 4. Desktop app

    ./auditor-app

Starts the daemon if it isn't running, shows your history in the sidebar
(the CLI scan from step 3 is in there). Fill in a URL and JWT, click Run
scan, click Open HTML when it's done.

## 5. Stop

    ./auditor --stop
    bash examples/run_all.sh stop

Scan history persists across runs. `./auditor --delete <id>` removes one
scan; deleting `data/scans.db` wipes everything.

## Troubleshooting

- `daemon did not become healthy` - check `data/server.log`. Usually a
  port collision on 8765: `./auditor --stop`, then `lsof -i :8765`.
- PDF report says "not generated" - install pango. HTML report is still
  complete.
- AI enrichment blank - Ollama isn't running or the model isn't pulled.
  The scan itself is unaffected.
- `./auditor-app` fails with "no module named customtkinter" - venv isn't
  active. `source .venv/bin/activate`.
