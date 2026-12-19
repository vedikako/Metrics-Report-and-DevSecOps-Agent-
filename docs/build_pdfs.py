"""Rebuild the PDFs in docs/ from docs/pdf-source/. Needs Microsoft Edge or Chrome."""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DOCS = Path(__file__).resolve().parent
PAGES = {
    "how-it-works.html": "How-It-Works.pdf",
    "design-and-decisions.html": "Design-and-Decisions.pdf",
}
BROWSERS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    *filter(None, map(shutil.which, ("google-chrome", "chromium", "chromium-browser"))),
]

browser = next((b for b in BROWSERS if Path(b).is_file()), None)
if browser is None:
    sys.exit("Microsoft Edge or Chrome was not found")

for source, target in PAGES.items():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        made = Path(tmp) / target
        subprocess.run(
            [
                browser,
                "--headless",
                "--disable-gpu",
                "--no-pdf-header-footer",
                "--generate-pdf-document-outline",
                f"--user-data-dir={Path(tmp) / 'profile'}",
                f"--print-to-pdf={made}",
                (DOCS / "pdf-source" / source).as_uri(),
            ],
            check=True,
            capture_output=True,
            timeout=90,
        )
        if not made.is_file():
            sys.exit(f"the browser did not write {target}")
        shutil.copyfile(made, DOCS / target)
    print("wrote", DOCS / target)
