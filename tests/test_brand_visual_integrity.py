"""Regressions for the transparent CommandCore mascot and brand references.

Use only the standard library so public CI can detect dark corner artifacts
without downloading an image-processing dependency.
"""

from __future__ import annotations

import base64
import re
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PNG = ROOT / "assets/branding/commandcore-mark.png"


def corner_alpha(path: Path) -> list[int]:
    data = path.read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    offset = 8
    idat = bytearray()
    width = height = None
    while offset < len(data):
        length = struct.unpack(">I", data[offset : offset + 4])[0]
        kind = data[offset + 4 : offset + 8]
        content = data[offset + 8 : offset + 8 + length]
        offset += 12 + length
        if kind == b"IHDR":
            width, height, depth, color, compression, filtering, interlace = (
                struct.unpack(">IIBBBBB", content)
            )
            assert (
                depth == 8 and color == 6 and compression == filtering == interlace == 0
            )
        elif kind == b"IDAT":
            idat.extend(content)
        elif kind == b"IEND":
            break
    assert width == height == 512
    raw = zlib.decompress(idat)
    stride = width * 4
    previous = bytearray(stride)
    alpha = []
    index = 0
    for y in range(height):
        mode = raw[index]
        index += 1
        row = bytearray(raw[index : index + stride])
        index += stride
        assert mode in (0, 1, 2, 3, 4)
        for p in range(stride):
            left = row[p - 4] if p >= 4 else 0
            above = previous[p]
            upper_left = previous[p - 4] if p >= 4 else 0
            if mode == 1:
                predictor = left
            elif mode == 2:
                predictor = above
            elif mode == 3:
                predictor = (left + above) // 2
            elif mode == 4:
                estimate = left + above - upper_left
                distance = (
                    abs(estimate - left),
                    abs(estimate - above),
                    abs(estimate - upper_left),
                )
                predictor = (left, above, upper_left)[distance.index(min(distance))]
            else:
                predictor = 0
            row[p] = (row[p] + predictor) & 255
        if y in (0, height - 1):
            alpha.extend((row[3], row[(width - 1) * 4 + 3]))
        previous = row
    assert index == len(raw)
    return alpha


def test_mascot_has_no_dark_corner_or_stale_brand_copies():
    assert corner_alpha(PNG) == [0, 0, 0, 0]
    mark = PNG.read_bytes()
    for relative in (
        "apps/workspace-angular/public/brand/commandcore-mark.png",
        "apps/workspace-angular/public/commandcore-icon.png",
        "apps/web/commandcore-icon.png",
    ):
        assert (ROOT / relative).read_bytes() == mark
    svg = (ROOT / "apps/workspace-angular/public/commandcore-mark.svg").read_text()
    match = re.search(r"data:image/png;base64,([A-Za-z0-9+/=]+)", svg)
    assert match is not None and base64.b64decode(match.group(1)) == mark
    favicon = (ROOT / "apps/workspace-angular/public/favicon.ico").read_bytes()
    assert favicon[:4] == b"\x00\x00\x01\x00"
    # Hosts that place favicons on a white tile need an opaque background.
    size, offset = struct.unpack_from("<II", favicon, 14)
    png = favicon[offset : offset + size]
    assert png[:8] == b"\x89PNG\r\n\x1a\n" and png[25] == 6  # RGBA
    pos, data = 8, b""
    while pos < len(png):
        length = struct.unpack_from(">I", png, pos)[0]
        if png[pos + 4 : pos + 8] == b"IDAT":
            data += png[pos + 8 : pos + 8 + length]
        pos += length + 12
    assert zlib.decompress(data)[4] == 255  # alpha of the top-left pixel


def test_new_brand_version_is_used_in_site_workspace_and_identity():
    for relative in (
        "deploy/public/site/index.html",
        "apps/workspace-angular/src/index.html",
        "apps/identity/ui/login.html",
        "apps/identity/ui/consent.html",
        "apps/identity/ui/complete.html",
    ):
        source = (ROOT / relative).read_text()
        assert "clean-teal-v2" in source
        assert "turquoise-v1" not in source
    workspace_html = (ROOT / "apps/workspace-angular/src/app/app.html").read_text()
    assert "commandcore-mark-light.png?v=cc-logo-v3" in workspace_html
    assert "commandcore-mark-dark.png?v=cc-logo-v3" in workspace_html
    assert "turquoise-v1" not in workspace_html
    landing = (ROOT / "deploy/public/site/site/landing.css").read_text()
    assert "background:#f7f9fc" in landing
    assert "color:#2a3b54" in landing
    landing_html = (ROOT / "deploy/public/site/index.html").read_text()
    assert "commandcore-mark-light.png?v=cc-logo-v4" in landing_html
    assert "commandcore-mark-dark.png?v=cc-logo-v4" in landing_html
    assert "octopus-online.svg" not in landing_html
    assert "octopus-loading.svg" not in landing_html
