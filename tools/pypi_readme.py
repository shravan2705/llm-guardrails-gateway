"""Rewrite README.md for the PyPI page. Run by the release build, never commit the result.

PyPI can't resolve relative links, so images and pages point at the release tag on GitHub.
The install commands become the short PyPI ones.
"""
import re
import sys
from pathlib import Path

REPO = "https://github.com/shravan2705/llm-guardrails-gateway"
RAW = REPO.replace("github.com", "raw.githubusercontent.com")


def convert(text: str, version: str) -> str:
    text = re.sub(r"^\s*(</?picture>|<source .*>)\n", "", text, flags=re.M)
    text = re.sub(r'^\s*<img src="docs/', f'<img src="{RAW}/v{version}/docs/', text, flags=re.M)
    text = text.replace("](docs/", f"]({REPO}/blob/v{version}/docs/")
    text = text.replace(f'"llm-guardrails-gateway[claude] @ git+{REPO}"', '"llm-guardrails-gateway[claude]"')
    text = text.replace(f"pip install git+{REPO}", "pip install llm-guardrails-gateway")
    text = text.replace("You need Python 3.10 or newer, and git.", "You need Python 3.10 or newer.")
    left = re.findall(r'(?:src|srcset)="docs/|\]\(docs/|git\+https', text)
    if left:
        sys.exit(f"README still has links or commands that don't work on PyPI: {left}")
    return text


if __name__ == "__main__":
    version = re.search(r'__version__ = "(.+?)"', Path("guardrails_gateway/__init__.py").read_text()).group(1)
    readme = Path("README.md")
    readme.write_text(convert(readme.read_text(encoding="utf-8"), version), encoding="utf-8")
    print(f"README.md converted for PyPI, version {version}")
