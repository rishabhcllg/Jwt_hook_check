CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    method TEXT NOT NULL,
    token TEXT NOT NULL,
    token_b TEXT,
    body TEXT,
    status TEXT NOT NULL,
    error TEXT,
    created_at REAL NOT NULL,
    completed_at REAL,
    report_json TEXT,
    html_path TEXT,
    pdf_path TEXT
);

CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
