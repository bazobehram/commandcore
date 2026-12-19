import os

__version__ = "0.9.6"


def build_sha() -> str:
    raw = os.environ.get("COMMANDCORE_BUILD_SHA", "").strip()
    if 7 <= len(raw) <= 40 and all(c in "0123456789abcdefABCDEF" for c in raw):
        return raw[:7].lower()
    return ""
