"""Read-only interface discovery for per-account Wake-on-LAN candidates.

Subnet overlap produces candidates, NOT proof of a common LAN or physical wake.
No port scanning, third-party broadcasts, or automatic power-state changes.
"""

from __future__ import annotations

import base64
import ipaddress
import json
from typing import Any

from .wake import normalize_broadcast, normalize_mac

# Interface metadata is sourced from the authenticated Agent, never web input.
# Avoid virtual interfaces/tunnels; Wi-Fi may relay to wired sleeping devices.
_LINUX_PROBE = r"""
import json, os, subprocess
def run(args):
    r=subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                     timeout=4, text=True, check=True)
    return r.stdout
rows=json.loads(run(["ip","-j","-4","address","show"]))
out=[]
for d in rows:
    name=str(d.get("ifname",""))
    if not name or name.startswith(("lo","docker","br-","veth","virbr","tailscale","tun","tap","wg","zt","podman","cni","flannel","kube")):
        continue
    if d.get("operstate","").upper() not in ("UP","UNKNOWN"):
        continue
    # ip -j -4 address may omit link-layer address/link_type entirely.
    # sysfs contains the NIC address and a physical device binding.
    if not os.path.exists("/sys/class/net/"+name+"/device"):
        continue
    try:
        with open("/sys/class/net/"+name+"/address",encoding="ascii") as fd:
            mac=fd.read().strip()
    except (OSError,UnicodeError):
        continue
    if not mac or mac=="00:00:00:00:00:00":
        continue
    for a in d.get("addr_info",[]):
        if a.get("family")=="inet" and a.get("scope")=="global":
            medium="wifi" if name.lower().startswith(("wl","wifi")) or os.path.exists("/sys/class/net/"+name+"/wireless") else "ethernet"
            out.append({"mac":mac,"ip":a.get("local"),"prefix":a.get("prefixlen"),
                        "iface":name,"medium":medium})
print("CC_NETWORK_V1:"+json.dumps({"interfaces":out[:16]},separators=(",",":")))
"""
_WINDOWS_PROBE = r"""
$ErrorActionPreference='Stop'
$rows=@()
foreach($nic in @(Get-NetAdapter | Where-Object {$_.Status -eq 'Up' -and $_.HardwareInterface -eq $true})){
  foreach($a in @(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {$_.PrefixOrigin -ne 'WellKnown'})){
    $medium=if($nic.NdisPhysicalMedium -match '802.11|Wireless' -or $nic.Name -match 'Wi-Fi|Wireless'){'wifi'}else{'ethernet'}
    $rows += @{mac=$nic.MacAddress;ip=$a.IPAddress;prefix=$a.PrefixLength;iface=$nic.Name;medium=$medium}
  }
}
$body=@{interfaces=@($rows | Select-Object -First 16)} | ConvertTo-Json -Compress -Depth 5
Write-Output ('CC_NETWORK_V1:'+$body)
"""
_EXCLUDED_IFACE_PARTS = (
    "docker",
    "veth",
    "br-",
    "tailscale",
    "vpn",
    "loopback",
    "tun",
    "wg",
    "virtual",
)
_PRIVATE_LAN = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def network_probe_command(platform: str) -> str:
    """Print a small structured interface snapshot, without changing settings."""
    if "linux" in platform.lower():
        # Base64-encoded constant avoids shell injection or quoting surprises.
        payload = base64.b64encode(_LINUX_PROBE.encode()).decode("ascii")
        return (
            'python3 -c "import base64;exec(compile(base64.b64decode('
            + repr(payload)
            + "),'cc_network_discovery','exec'))\""
        )
    if "win" in platform.lower():
        payload = base64.b64encode(_WINDOWS_PROBE.encode("utf-16le")).decode("ascii")
        return "powershell -NoProfile -NonInteractive -EncodedCommand " + payload
    raise ValueError("unsupported_discovery_platform")


def parse_interfaces(stdout: str) -> list[dict[str, Any]]:
    """Validate a bounded Agent snapshot; treat all Agent output as untrusted."""
    if len(stdout) > 65_536:
        raise ValueError("network_probe_output_too_large")
    rows = [
        s[len("CC_NETWORK_V1:") :]
        for s in stdout.splitlines()
        if s.startswith("CC_NETWORK_V1:")
    ]
    if len(rows) != 1:
        raise ValueError("network_probe_output_missing")
    try:
        info = json.loads(rows[0])
    except json.JSONDecodeError as exc:
        raise ValueError("invalid_network_probe_output") from exc
    if not isinstance(info, dict) or not isinstance(info.get("interfaces"), list):
        raise TypeError("invalid_network_probe_output")
    if len(info["interfaces"]) > 16:
        raise ValueError("network_probe_too_many_interfaces")
    valid = []
    seen: set[tuple[str, str]] = set()
    for row in info["interfaces"]:
        if not isinstance(row, dict):
            continue
        try:
            mac = normalize_mac(str(row.get("mac", "")))
            iface = str(row.get("iface", ""))[:128].lower()
            if any(fragment in iface for fragment in _EXCLUDED_IFACE_PARTS):
                continue
            prefix = row.get("prefix")
            if type(prefix) is not int or not 8 <= prefix <= 30:
                continue
            address = ipaddress.IPv4Interface(f"{row['ip']}/{prefix}")
            if not any(address.ip in net for net in _PRIVATE_LAN):
                continue
            # Directed broadcasts currently require the existing strict
            # wake_command validator (RFC1918 with .255 suffix).
            broadcast = normalize_broadcast(str(address.network.broadcast_address))
            if (
                address.ip == address.network.network_address
                or address.ip == address.network.broadcast_address
            ):
                continue
        except (ValueError, KeyError, TypeError, ipaddress.AddressValueError):
            continue
        key = (mac, str(address.ip))
        if key in seen:
            continue
        seen.add(key)
        valid.append(
            {
                "mac_address": mac,
                "ip_address": str(address.ip),
                "network": str(address.network),
                "broadcast_address": broadcast,
                "medium": "wifi"
                if row.get("medium") == "wifi" or iface.startswith(("wl", "wifi"))
                else "ethernet",
            }
        )
    return valid


def matching_paths(
    target: list[dict[str, Any]], relay: list[dict[str, Any]]
) -> list[dict[str, str]]:
    matches = []
    for t in target:
        for r in relay:
            if (
                t.get("medium") == "ethernet"
                and t["network"] == r["network"]
                and t["ip_address"] != r["ip_address"]
                and t["mac_address"] != r["mac_address"]
            ):
                matches.append(
                    {
                        "mac_address": t["mac_address"],
                        "broadcast_address": t["broadcast_address"],
                        "network": t["network"],
                    }
                )
    # Multiple target NICs are ambiguous even if on the same subnet.
    return list(
        {(m["mac_address"], m["broadcast_address"]): m for m in matches}.values()
    )
