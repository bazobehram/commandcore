"""Owner-managed Wake-on-LAN configuration and safe packet commands."""
from __future__ import annotations

import ipaddress
import re

_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def normalize_mac(value: str) -> str:
    cleaned = value.strip().replace("-", ":").lower()
    if not _MAC_RE.fullmatch(cleaned):
        raise ValueError("invalid_wake_mac")
    octets = bytes.fromhex(cleaned.replace(":", ""))
    if octets == bytes(6) or octets == b"\xff" * 6 or octets[0] & 1:
        raise ValueError("invalid_wake_mac")
    return cleaned


def normalize_broadcast(value: str) -> str:
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError("invalid_wake_broadcast") from exc
    # Never allow public, loopback or ordinary unicast destinations.
    private_lan = (
        ipaddress.IPv4Network("10.0.0.0/8"),
        ipaddress.IPv4Network("172.16.0.0/12"),
        ipaddress.IPv4Network("192.168.0.0/16"),
    )
    if addr != ipaddress.IPv4Address("255.255.255.255") and (
        addr.packed[-1] != 255 or not any(addr in net for net in private_lan)
    ):
        raise ValueError("invalid_wake_broadcast")
    return str(addr)


def wake_command(*, platform: str, mac_address: str, broadcast_address: str) -> str:
    mac = normalize_mac(mac_address)
    broadcast = normalize_broadcast(broadcast_address)
    octets = [int(part, 16) for part in mac.split(":")]
    if "win" in platform.lower():
        array = ",".join(f"0x{o:02x}" for o in octets)
        return (
            "powershell -NoProfile -NonInteractive -Command "
            f"\"$m=[byte[]]({array});"
            "$p=([byte[]](0xFF)*6)+($m*16);"
            "$s=New-Object System.Net.Sockets.UdpClient;"
            "$s.EnableBroadcast=$true;"
            f"for($i=0;$i -lt 3;$i++){{[void]$s.Send($p,$p.Length,'{broadcast}',9);"
            "Start-Sleep -Milliseconds 250};"
            "$s.Close();Write-Output WOL_SENT\""
        )
    if "linux" not in platform.lower():
        raise ValueError("unsupported_wake_relay_platform")
    hex_mac = mac.replace(":", "")
    return (
        "python3 -c 'import socket,time;"
        f"m=bytes.fromhex(\"{hex_mac}\");p=bytes([255])*6+m*16;"
        "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
        "s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1);"
        f"[(s.sendto(p,(\"{broadcast}\",9)),time.sleep(.25)) for _ in range(3)];"
        "s.close();print(\"WOL_SENT\")'"
    )
