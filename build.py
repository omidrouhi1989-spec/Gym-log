"""Rebuild index.html from src/index.template.html and src/program.json."""
from pathlib import Path
root = Path(__file__).parent
html = (root / "src/index.template.html").read_text().replace("__PROGRAM__", (root / "src/program.json").read_text())
(root / "index.html").write_text(html)
