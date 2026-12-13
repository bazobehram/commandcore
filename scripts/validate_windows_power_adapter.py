"""Compile/parse generated Windows power scripts without any power operations."""

from __future__ import annotations

import base64
import gzip
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> None:
    if sys.platform != "win32":
        raise SystemExit("Windows-only syntax and interop compilation gate")
    root = Path(__file__).resolve().parents[1]
    source = root / "apps/server/commandcore_server/power.py"
    spec = importlib.util.spec_from_file_location("cc_power_adapter", source)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    command = module.suspend_command("Windows", 240)
    assert len(command) < 8191
    bootstrap = base64.b64decode(command.split()[-1]).decode("utf-16le")
    encoded = re.search(r"FromBase64String\('([^']+)'\)", bootstrap)
    assert encoded
    parent = gzip.decompress(base64.b64decode(encoded.group(1))).decode()
    child = module._WINDOWS_RECOVERY_CHILD.replace("__SECONDS__", "240").replace(
        "__ID__", "fixture"
    )
    assert child.replace("fixture", "__ID__") in parent
    code = re.search(r'Add-Type -TypeDefinition @"\n(.*?)\n"@', child, re.DOTALL)
    assert code
    # Only parse the scripts and compile inert interop declarations. The
    # generated scripts, native methods and suspend operations never execute.
    validator = r"""
$ErrorActionPreference='Stop'
foreach ($name in @('bootstrap.ps1','parent.ps1','child.ps1')) {
 $tokens=$null;$errors=$null
 $null=[System.Management.Automation.Language.Parser]::ParseFile(
   (Join-Path $env:CC_POWER_FIXTURE $name),[ref]$tokens,[ref]$errors)
 if($errors.Count -gt 0){throw ($name+': '+$errors[0].Message)}
}
Add-Type -TypeDefinition (Get-Content (Join-Path $env:CC_POWER_FIXTURE 'interop.cs') -Raw)
Write-Output 'PASS Windows wake timer PowerShell syntax and inert interop compilation'
"""
    with tempfile.TemporaryDirectory(prefix="cc-power-validation-") as path:
        folder = Path(path)
        for name, text in (
            ("bootstrap.ps1", bootstrap),
            ("parent.ps1", parent),
            ("child.ps1", child),
            ("interop.cs", code.group(1)),
        ):
            (folder / name).write_text(text, encoding="utf-8")
        safe_command = base64.b64encode(validator.encode("utf-16le")).decode()
        subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                safe_command,
            ],
            env={**os.environ, "CC_POWER_FIXTURE": path},
            check=True,
            timeout=60,
        )


if __name__ == "__main__":
    main()
