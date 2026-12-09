#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WLAN-Audit (macOS) — passives WLAN-Sicherheits-Audit mit MAC-Verschleierung
===========================================================================

Zweck
-----
Passiv auslesen, welche WLAN-Netze in Reichweite sind, und deren
Sicherheitskonfiguration bewerten (Verschlüsselung, offene Netze, versteckte
SSIDs, Kanalbelegung, Signal). Zusätzlich kann die MAC-Adresse der
Audit-Schnittstelle zufällig gesetzt werden ("verschleiern"), damit das
Prüfgerät beim Scannen nicht als fester Rechner wiedererkennbar ist.

Was dieses Tool NICHT tut
-------------------------
Kein Passwort-Cracking, kein Handshake-Capture, keine Deauth-/Störangriffe,
kein aktives Hineinwählen in fremde Netze. Es liest nur das, was jedes
WLAN-Gerät ohnehin über die Luft sieht (Beacons), und bewertet es.

Nur für eigene oder ausdrücklich beauftragte Netze verwenden.

Voraussetzungen
---------------
- macOS (getestet gegen die `system_profiler`-Ausgabe moderner Versionen)
- Python 3 (bei Bedarf: `xcode-select --install`)
- Für den vollständigen Scan fremder SSIDs verlangt macOS die Freigabe der
  Ortungsdienste für das Terminal (Systemeinstellungen → Datenschutz &
  Sicherheit → Ortungsdienste). Ohne die Freigabe sieht man meist nur das
  aktuell verbundene Netz.
- Das Setzen der MAC-Adresse erfordert `sudo`.

Benutzung
---------
    python3 wlan_audit.py scan                 # Scan + Report in der Konsole
    python3 wlan_audit.py scan --md bericht.md # zusätzlich Markdown-Report
    python3 wlan_audit.py scan --json out.json # zusätzlich JSON-Export

    python3 wlan_audit.py mac --show           # aktuelle MAC anzeigen
    sudo python3 wlan_audit.py mac --randomize # MAC zufällig setzen (sichern)
    sudo python3 wlan_audit.py mac --restore   # ursprüngliche MAC zurück
"""

import argparse
import datetime as _dt
import json
import os
import plistlib
import random
import re
import subprocess
import sys

# ---------------------------------------------------------------------------
# Hilfsfunktionen
# ---------------------------------------------------------------------------

STATE_DIR = os.path.join(os.path.expanduser("~"), ".wlan_audit")
MAC_BACKUP = os.path.join(STATE_DIR, "mac_backup.json")


def _run(cmd, **kw):
    """Befehl ausführen, (returncode, stdout, stderr) zurückgeben."""
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=kw.get("timeout", 30)
        )
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"Befehl nicht gefunden: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "Zeitüberschreitung"


def _is_macos():
    return sys.platform == "darwin"


def default_interface():
    """Namen der WLAN-Schnittstelle ermitteln (meist en0)."""
    rc, out, _ = _run(["networksetup", "-listallhardwareports"])
    if rc == 0:
        # Blöcke: "Hardware Port: Wi-Fi\nDevice: en0\n..."
        blocks = out.split("Hardware Port:")
        for b in blocks:
            if "Wi-Fi" in b or "AirPort" in b:
                m = re.search(r"Device:\s*(\S+)", b)
                if m:
                    return m.group(1)
    return "en0"


# ---------------------------------------------------------------------------
# Sicherheits-Normalisierung und Bewertung
# ---------------------------------------------------------------------------

# Rohwerte aus system_profiler -> (Klartext, Risikostufe)
#   Risikostufe: "kritisch" | "schwach" | "ok" | "gut" | "info"
SECURITY_MAP = {
    "spairport_security_mode_none": ("Offen (keine Verschlüsselung)", "kritisch"),
    "spairport_security_mode_wep": ("WEP", "kritisch"),
    "spairport_security_mode_wpa_personal": ("WPA Personal", "schwach"),
    "spairport_security_mode_wpa_personal_mixed": ("WPA/WPA2 Personal (gemischt)", "schwach"),
    "spairport_security_mode_wpa2_personal": ("WPA2 Personal", "ok"),
    "spairport_security_mode_wpa2_personal_mixed": ("WPA2 Personal (gemischt)", "ok"),
    "spairport_security_mode_wpa3_personal": ("WPA3 Personal", "gut"),
    "spairport_security_mode_wpa3_transition": ("WPA2/WPA3 Übergang", "ok"),
    "spairport_security_mode_wpa2_enterprise": ("WPA2 Enterprise", "ok"),
    "spairport_security_mode_wpa3_enterprise": ("WPA3 Enterprise", "gut"),
    "spairport_security_mode_wpa_enterprise": ("WPA Enterprise", "schwach"),
}

RISK_ORDER = {"kritisch": 0, "schwach": 1, "ok": 2, "gut": 3, "info": 4}

RISK_LABEL = {
    "kritisch": "KRITISCH",
    "schwach": "SCHWACH",
    "ok": "OK",
    "gut": "GUT",
    "info": "INFO",
}


def normalize_security(raw):
    if not raw:
        return ("Unbekannt", "info")
    key = str(raw).strip().lower()
    if key in SECURITY_MAP:
        return SECURITY_MAP[key]
    # Heuristik für unbekannte, aber lesbare Strings
    low = key
    if "wpa3" in low:
        return (raw, "gut")
    if "wpa2" in low:
        return (raw, "ok")
    if "wpa" in low:
        return (raw, "schwach")
    if "wep" in low:
        return ("WEP", "kritisch")
    if "none" in low or low in ("open", "offen"):
        return ("Offen (keine Verschlüsselung)", "kritisch")
    return (raw, "info")


def assess(net):
    """Liste von Befund-Strings für ein Netz erzeugen."""
    findings = []
    sec_label, risk = net["security_risk"]

    if risk == "kritisch":
        if "Offen" in sec_label:
            findings.append("Offenes Netz: Datenverkehr unverschlüsselt und mitlesbar.")
        elif sec_label == "WEP":
            findings.append("WEP ist seit Jahren gebrochen und binnen Minuten knackbar. Dringend auf WPA3/WPA2 umstellen.")
    elif risk == "schwach":
        findings.append("Veralteter WPA-Standard. Auf WPA3, mindestens WPA2 (AES/CCMP) umstellen.")
    elif risk == "ok" and "WPA3" not in sec_label:
        findings.append("WPA2 ist solide, aber WPA3 bietet besseren Schutz gegen Offline-Angriffe. Upgrade prüfen.")

    if net.get("hidden"):
        findings.append("Versteckte SSID: bietet keinen echten Schutz, erschwert aber Inventarisierung.")

    rssi = net.get("rssi")
    if isinstance(rssi, int) and rssi > -50:
        findings.append("Sehr starkes Signal nach außen — Reichweite/Sendeleistung prüfen (Abstrahlung über die Grundstücksgrenze).")

    return findings


def detect_evil_twins(nets):
    """SSIDs, die mit unterschiedlicher Verschlüsselung auftreten.

    Klassischer Hinweis auf einen untergeschobenen Access Point (Evil Twin):
    derselbe Netzname, aber z. B. einmal WPA2 und einmal offen. Mehrere APs
    mit identischer SSID und identischer Verschlüsselung sind normal (Mesh,
    Roaming, Band-Steering) und werden NICHT gemeldet.
    """
    groups = {}
    for n in nets:
        if n.get("hidden"):
            continue
        groups.setdefault(n["ssid"], []).append(n)

    twins = []
    for ssid, members in groups.items():
        distinct_sec = {m["security"] for m in members}
        if len(distinct_sec) > 1:
            twins.append({"ssid": ssid, "members": members})
    return twins


def analyze_24ghz(nets):
    """Kanalbelegung und Überlappung im 2,4-GHz-Band bewerten.

    Im 2,4-GHz-Band überlappen sich 20-MHz-Kanäle, die weniger als 5 Kanäle
    auseinanderliegen. Nur 1, 6 und 11 sind vollständig überlappungsfrei.
    """
    nets24 = [n for n in nets if n.get("channel_num") and n["channel_num"] <= 14]
    if not nets24:
        return None

    hist = {}
    for n in nets24:
        hist[n["channel_num"]] = hist.get(n["channel_num"], 0) + 1

    # Last auf den drei sauberen Ankerkanälen (±4 Kanäle = Überlappungsbereich)
    anchors = {1: 0, 6: 0, 11: 0}
    for n in nets24:
        for a in anchors:
            if abs(n["channel_num"] - a) <= 4:
                anchors[a] += 1

    off_anchor = sorted(
        {n["channel_num"] for n in nets24 if n["channel_num"] not in (1, 6, 11)}
    )
    best = min(anchors, key=lambda a: anchors[a])

    return {
        "count": len(nets24),
        "hist": hist,
        "anchors": anchors,
        "off_anchor": off_anchor,
        "best": best,
    }


# ---------------------------------------------------------------------------
# Scannen
# ---------------------------------------------------------------------------

def scan_system_profiler():
    """Moderner, zuverlässiger Weg: system_profiler SPAirPortDataType -json."""
    rc, out, err = _run(["system_profiler", "SPAirPortDataType", "-json"], timeout=45)
    if rc != 0 or not out.strip():
        return None, err or "system_profiler lieferte keine Daten"
    try:
        data = json.loads(out)
    except json.JSONDecodeError as e:
        return None, f"JSON konnte nicht gelesen werden: {e}"

    try:
        airport = data["SPAirPortDataType"][0]
        interfaces = airport.get("spairport_airport_interfaces", [])
    except (KeyError, IndexError):
        return None, "Unerwartetes Format von system_profiler"

    current = None
    others = []

    for iface in interfaces:
        # Aktuell verbundenes Netz
        cur = iface.get("spairport_current_network_information")
        if cur:
            current = _parse_sp_network(cur, connected=True)
        # Andere sichtbare Netze
        for n in iface.get("spairport_airport_other_local_wireless_networks", []):
            others.append(_parse_sp_network(n, connected=False))

    return {"current": current, "others": others}, None


def _parse_sp_network(n, connected=False):
    name = n.get("_name", "").strip()
    raw_sec = n.get("spairport_security_mode", "")
    label, risk = normalize_security(raw_sec)

    # Signal/Noise: Format meist "-58 dBm / -90 dBm"
    rssi = None
    sig = n.get("spairport_signal_noise") or n.get("spairport_signal_noise_db")
    if sig:
        m = re.search(r"(-?\d+)", str(sig))
        if m:
            rssi = int(m.group(1))

    channel = n.get("spairport_network_channel", "")
    cnum = _channel_num(channel)

    return {
        "ssid": name or "(versteckt)",
        "hidden": name == "",
        "security_raw": raw_sec,
        "security": label,
        "security_risk": (label, risk),
        "risk": risk,
        "channel": str(channel).strip(),
        "channel_num": cnum,
        "band": _band(cnum),
        "rssi": rssi,
        "connected": connected,
    }


def _channel_num(s):
    """Führende Kanalnummer aus einem Kanal-String extrahieren."""
    m = re.search(r"\d+", str(s))
    return int(m.group()) if m else None


def _band(cnum):
    if cnum is None:
        return "?"
    if cnum <= 14:
        return "2,4 GHz"
    return "5 GHz"


def scan_airport_fallback():
    """Fallback für ältere macOS mit vorhandenem airport-Binary."""
    airport = ("/System/Library/PrivateFrameworks/Apple80211.framework/"
               "Versions/Current/Resources/airport")
    if not os.path.exists(airport):
        return None, "airport-Binary nicht vorhanden (bei neueren macOS entfernt)"
    rc, out, err = _run([airport, "-s"], timeout=45)
    if rc != 0 or not out.strip():
        return None, err or "airport -s lieferte keine Daten"

    others = []
    lines = out.splitlines()
    for line in lines[1:]:  # Kopfzeile überspringen
        if not line.strip():
            continue
        # Spalten: SSID BSSID RSSI CHANNEL HT CC SECURITY
        m = re.match(r"\s*(.+?)\s+([0-9a-fA-F:]{17})\s+(-?\d+)\s+(\S+)\s+.*?\s+(\S.*)$", line)
        if not m:
            continue
        ssid, _bssid, rssi, channel, sec = m.groups()
        label, risk = normalize_security(_airport_sec_to_key(sec))
        cnum = _channel_num(channel)
        others.append({
            "ssid": ssid.strip() or "(versteckt)",
            "hidden": not ssid.strip(),
            "security_raw": sec,
            "security": label,
            "security_risk": (label, risk),
            "risk": risk,
            "channel": channel,
            "channel_num": cnum,
            "band": _band(cnum),
            "rssi": int(rssi),
            "connected": False,
        })
    return {"current": None, "others": others}, None


def _airport_sec_to_key(sec):
    s = sec.lower()
    if "wpa3" in s:
        return "spairport_security_mode_wpa3_personal"
    if "wpa2" in s:
        return "spairport_security_mode_wpa2_personal"
    if "wpa" in s:
        return "spairport_security_mode_wpa_personal"
    if "wep" in s:
        return "spairport_security_mode_wep"
    if "none" in s or s == "":
        return "spairport_security_mode_none"
    return sec


def do_scan():
    result, err = scan_system_profiler()
    if result is None:
        # Fallback versuchen
        result, err2 = scan_airport_fallback()
        if result is None:
            return None, f"{err} / {err2}"
    return result, None


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def _sorted_nets(result):
    nets = []
    if result.get("current"):
        nets.append(result["current"])
    nets.extend(result.get("others", []))
    # dedupe nach SSID (bei mehreren APs gleicher SSID)
    seen = {}
    for n in nets:
        key = (n["ssid"], n["security"])
        if key not in seen or (n["rssi"] or -999) > (seen[key]["rssi"] or -999):
            seen[key] = n
    uniq = list(seen.values())
    uniq.sort(key=lambda n: (RISK_ORDER.get(n["risk"], 9), -(n["rssi"] or -999)))
    return uniq


def print_report(result):
    nets = _sorted_nets(result)
    now = _dt.datetime.now().strftime("%Y-%m-%d %H:%M")

    print("=" * 72)
    print(f"  WLAN-SICHERHEITS-AUDIT   ·   {now}")
    print("=" * 72)

    counts = {}
    for n in nets:
        counts[n["risk"]] = counts.get(n["risk"], 0) + 1
    summ = "  ".join(
        f"{RISK_LABEL[k]}: {counts[k]}"
        for k in ["kritisch", "schwach", "ok", "gut", "info"]
        if counts.get(k)
    )
    print(f"Gefundene Netze: {len(nets)}   |   {summ}")
    if result.get("current"):
        print(f"Aktuell verbunden: {result['current']['ssid']}")
    print("-" * 72)

    for n in nets:
        flag = RISK_LABEL.get(n["risk"], "?")
        conn = " [verbunden]" if n["connected"] else ""
        rssi = f"{n['rssi']} dBm" if n["rssi"] is not None else "n/a"
        ch = n["channel"] or "?"
        print(f"[{flag:8}] {n['ssid']}{conn}")
        print(f"            Verschlüsselung: {n['security']}   |   Kanal: {ch}   |   Signal: {rssi}")
        for f in assess(n):
            print(f"            → {f}")
        print()

    # --- Evil-Twin-Erkennung ---
    twins = detect_evil_twins(nets)
    if twins:
        print("-" * 72)
        print("WARNUNG — MÖGLICHE EVIL TWINS (gleiche SSID, andere Verschlüsselung):")
        for t in twins:
            print(f"  ! {t['ssid']}")
            for m in t["members"]:
                rssi = f"{m['rssi']} dBm" if m["rssi"] is not None else "n/a"
                print(f"      - {m['security']}  |  Kanal {m['channel'] or '?'}  |  {rssi}")
            print("      → Derselbe Netzname mit unterschiedlicher Verschlüsselung.")
            print("        Prüfen, ob ein fremder Access Point euer WLAN nachahmt.")
        print()

    # --- 2,4-GHz-Kanalüberlappung ---
    band = analyze_24ghz(nets)
    if band:
        print("-" * 72)
        print(f"2,4-GHz-KANALBELEGUNG ({band['count']} Netze):")
        for ch in sorted(band["hist"]):
            bar = "#" * band["hist"][ch]
            print(f"  Kanal {ch:>2}: {bar} ({band['hist'][ch]})")
        a = band["anchors"]
        print(f"  Last auf Ankerkanälen — 1: {a[1]}   6: {a[6]}   11: {a[11]}")
        if band["off_anchor"]:
            print(f"  Netze auf überlappenden Kanälen: {', '.join(map(str, band['off_anchor']))}")
            print("  → Diese erzeugen Störungen quer über das Band. Möglichst nur 1/6/11 nutzen.")
        print(f"  → Empfehlung für euer eigenes Netz: Kanal {band['best']} (aktuell am wenigsten belegt).")
        print()

    print("-" * 72)
    print("Hinweis: Passiver Scan (nur Beacon-Auswertung). Nur für eigene oder")
    print("ausdrücklich beauftragte Netze. Keine Angriffe, kein Cracking.")
    print("=" * 72)


def write_markdown(result, path):
    nets = _sorted_nets(result)
    now = _dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = []
    lines.append(f"# WLAN-Sicherheits-Audit\n")
    lines.append(f"**Erstellt:** {now}  ")
    if result.get("current"):
        lines.append(f"**Aktuell verbunden:** {result['current']['ssid']}  ")
    lines.append(f"**Gefundene Netze:** {len(nets)}\n")
    lines.append("| Risiko | SSID | Verschlüsselung | Kanal | Signal |")
    lines.append("|---|---|---|---|---|")
    for n in nets:
        rssi = f"{n['rssi']} dBm" if n["rssi"] is not None else "n/a"
        ssid = n["ssid"].replace("|", "\\|")
        lines.append(
            f"| {RISK_LABEL.get(n['risk'],'?')} | {ssid} | {n['security']} "
            f"| {n['channel'] or '?'} | {rssi} |"
        )
    lines.append("\n## Befunde & Empfehlungen\n")
    any_finding = False
    for n in nets:
        fs = assess(n)
        if fs:
            any_finding = True
            lines.append(f"### {n['ssid']} — {RISK_LABEL.get(n['risk'],'?')}")
            for f in fs:
                lines.append(f"- {f}")
            lines.append("")
    if not any_finding:
        lines.append("Keine auffälligen Befunde.\n")

    twins = detect_evil_twins(nets)
    if twins:
        lines.append("## Mögliche Evil Twins\n")
        lines.append("Gleiche SSID mit unterschiedlicher Verschlüsselung — prüfen, "
                     "ob ein fremder Access Point ein Netz nachahmt.\n")
        for t in twins:
            lines.append(f"**{t['ssid']}**")
            for m in t["members"]:
                rssi = f"{m['rssi']} dBm" if m["rssi"] is not None else "n/a"
                lines.append(f"- {m['security']} · Kanal {m['channel'] or '?'} · {rssi}")
            lines.append("")

    band = analyze_24ghz(nets)
    if band:
        lines.append("## 2,4-GHz-Kanalbelegung\n")
        lines.append("| Kanal | Netze |")
        lines.append("|---|---|")
        for ch in sorted(band["hist"]):
            lines.append(f"| {ch} | {band['hist'][ch]} |")
        a = band["anchors"]
        lines.append(f"\nLast auf Ankerkanälen — 1: {a[1]}, 6: {a[6]}, 11: {a[11]}.  ")
        if band["off_anchor"]:
            lines.append(f"Netze auf überlappenden Kanälen: "
                         f"{', '.join(map(str, band['off_anchor']))}. Möglichst nur 1/6/11 nutzen.  ")
        lines.append(f"**Empfehlung für das eigene Netz: Kanal {band['best']}** "
                     f"(aktuell am wenigsten belegt).\n")

    lines.append("---")
    lines.append("_Passiver Scan (Beacon-Auswertung). Nur für eigene oder "
                 "ausdrücklich beauftragte Netze._")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


# ---------------------------------------------------------------------------
# MAC-Verschleierung
# ---------------------------------------------------------------------------

def get_mac(iface):
    rc, out, _ = _run(["ifconfig", iface])
    if rc != 0:
        return None
    m = re.search(r"ether\s+([0-9a-fA-F:]{17})", out)
    return m.group(1) if m else None


def random_mac():
    """Zufällige, lokal verwaltete Unicast-MAC erzeugen."""
    first = random.randint(0, 255)
    first = (first & 0b11111100) | 0b00000010  # LAA-Bit setzen, Multicast-Bit löschen
    octets = [first] + [random.randint(0, 255) for _ in range(5)]
    return ":".join(f"{o:02x}" for o in octets)


def _require_root():
    if os.geteuid() != 0:
        print("Fehler: Das Ändern der MAC-Adresse erfordert sudo.")
        print("Beispiel:  sudo python3 wlan_audit.py mac --randomize")
        sys.exit(1)


def mac_randomize(iface):
    _require_root()
    original = get_mac(iface)
    if not original:
        print(f"Konnte MAC von {iface} nicht lesen.")
        sys.exit(1)

    # Original sichern (nur wenn noch keine Sicherung existiert)
    os.makedirs(STATE_DIR, exist_ok=True)
    if not os.path.exists(MAC_BACKUP):
        with open(MAC_BACKUP, "w", encoding="utf-8") as fh:
            json.dump({"interface": iface, "original_mac": original}, fh)
        print(f"Ursprüngliche MAC gesichert: {original}")

    new = random_mac()
    print(f"Setze zufällige MAC auf {iface}: {new}")

    # WLAN kurz trennen, MAC setzen, wieder einschalten
    _run(["networksetup", "-setairportpower", iface, "off"])
    rc, _, err = _run(["ifconfig", iface, "ether", new])
    _run(["networksetup", "-setairportpower", iface, "on"])

    if rc != 0:
        print(f"Fehler beim Setzen der MAC: {err.strip()}")
        print("Hinweis: Auf manchen Apple-Silicon-Macs lässt der WLAN-Treiber")
        print("das Überschreiben der MAC nicht zu. Alternativ die von macOS")
        print("eingebaute 'Private WLAN-Adresse' pro Netz nutzen.")
        sys.exit(1)

    check = get_mac(iface)
    if check and check.lower() == new.lower():
        print(f"Erfolg. Aktive MAC: {check}")
    else:
        print(f"MAC wurde gesetzt, aktueller Wert laut System: {check}")
    print("Zurücksetzen mit:  sudo python3 wlan_audit.py mac --restore")
    print("(Ein Neustart stellt die Hardware-MAC ohnehin wieder her.)")


def mac_restore(iface):
    _require_root()
    if not os.path.exists(MAC_BACKUP):
        print("Keine gesicherte MAC gefunden. Ein Neustart stellt die")
        print("Hardware-MAC automatisch wieder her.")
        sys.exit(1)
    with open(MAC_BACKUP, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    orig = data["original_mac"]
    iface = data.get("interface", iface)
    print(f"Stelle ursprüngliche MAC wieder her: {orig} auf {iface}")
    _run(["networksetup", "-setairportpower", iface, "off"])
    rc, _, err = _run(["ifconfig", iface, "ether", orig])
    _run(["networksetup", "-setairportpower", iface, "on"])
    if rc != 0:
        print(f"Fehler: {err.strip()}")
        sys.exit(1)
    os.remove(MAC_BACKUP)
    print(f"Erledigt. Aktive MAC: {get_mac(iface)}")


def mac_show(iface):
    mac = get_mac(iface)
    if mac:
        print(f"{iface}: {mac}")
        if os.path.exists(MAC_BACKUP):
            with open(MAC_BACKUP, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            print(f"(gesicherte Original-MAC: {data['original_mac']})")
    else:
        print(f"Keine MAC für {iface} gefunden.")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Passives WLAN-Sicherheits-Audit für macOS mit MAC-Verschleierung.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="Netze scannen und bewerten")
    p_scan.add_argument("--json", metavar="DATEI", help="Ergebnis als JSON exportieren")
    p_scan.add_argument("--md", metavar="DATEI", help="Report als Markdown exportieren")

    p_mac = sub.add_parser("mac", help="MAC-Adresse anzeigen/ändern/zurücksetzen")
    p_mac.add_argument("--interface", default=None, help="Schnittstelle (Standard: automatisch)")
    g = p_mac.add_mutually_exclusive_group(required=True)
    g.add_argument("--show", action="store_true", help="Aktuelle MAC anzeigen")
    g.add_argument("--randomize", action="store_true", help="Zufällige MAC setzen (sudo)")
    g.add_argument("--restore", action="store_true", help="Ursprüngliche MAC zurück (sudo)")

    args = parser.parse_args()

    if not _is_macos():
        print("Dieses Tool ist für macOS gebaut. Erkanntes System:", sys.platform)
        sys.exit(1)

    if args.command is None or args.command == "scan":
        result, err = do_scan()
        if result is None:
            print("Scan fehlgeschlagen:", err)
            print("\nTipp: macOS zeigt fremde Netze nur, wenn die Ortungsdienste")
            print("für das Terminal freigegeben sind (Systemeinstellungen →")
            print("Datenschutz & Sicherheit → Ortungsdienste).")
            sys.exit(1)
        print_report(result)
        if getattr(args, "json", None):
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(_sorted_nets(result), fh, ensure_ascii=False, indent=2)
            print(f"\nJSON geschrieben: {args.json}")
        if getattr(args, "md", None):
            write_markdown(result, args.md)
            print(f"Markdown geschrieben: {args.md}")
        return

    if args.command == "mac":
        iface = args.interface or default_interface()
        if args.show:
            mac_show(iface)
        elif args.randomize:
            mac_randomize(iface)
        elif args.restore:
            mac_restore(iface)
        return


if __name__ == "__main__":
    main()
