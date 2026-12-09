# WLAN-Audit (macOS)

Passives WLAN-Sicherheits-Audit mit MAC-Verschleierung. Liest aus, welche
WLAN-Netze in Reichweite sind, und bewertet deren Sicherheit. Die MAC-Adresse
des Prüfgeräts kann zufällig gesetzt werden, damit es beim Scannen nicht als
fester Rechner wiedererkennbar ist.

**Nur für eigene oder ausdrücklich beauftragte Netze.**

## Was es tut
- Netze scannen: SSID, Verschlüsselung, Kanal, Signal, versteckte SSIDs
- Bewertung pro Netz: KRITISCH (offen/WEP) → SCHWACH (altes WPA) → OK (WPA2) → GUT (WPA3)
- **Evil-Twin-Erkennung**: warnt, wenn dieselbe SSID mit abweichender
  Verschlüsselung auftaucht (Hinweis auf einen untergeschobenen Access Point)
- **2,4-GHz-Kanalüberlappung**: Kanal-Histogramm, Last auf den Ankerkanälen
  1/6/11 und Empfehlung für den freiesten Kanal
- Konkrete Empfehlungen je Befund
- Export als Markdown oder JSON (für Kundenberichte)
- MAC-Adresse zufällig setzen / zurücksetzen („verschleiern")

## Was es NICHT tut
Kein Passwort-Cracking, kein Handshake-Capture, keine Deauth-/Störangriffe,
kein aktives Hineinwählen in fremde Netze. Reine Beacon-Auswertung — nur das,
was jedes WLAN-Gerät ohnehin über die Luft sieht.

## Voraussetzungen
- macOS mit Python 3 (bei Bedarf: `xcode-select --install`)
- **Ortungsdienste** fürs Terminal freigeben, sonst sieht macOS nur das
  aktuell verbundene Netz:
  Systemeinstellungen → Datenschutz & Sicherheit → Ortungsdienste → Terminal/iTerm aktivieren
- MAC ändern braucht `sudo`

## Benutzung
```bash
# Scan + Report in der Konsole
python3 wlan_audit.py scan

# zusätzlich Bericht als Markdown (z. B. für Kundenunterlagen)
python3 wlan_audit.py scan --md bericht.md

# zusätzlich als JSON
python3 wlan_audit.py scan --json ergebnis.json

# MAC anzeigen
python3 wlan_audit.py mac --show

# MAC zufällig setzen (verschleiern) — Original wird automatisch gesichert
sudo python3 wlan_audit.py mac --randomize

# ursprüngliche MAC zurück (ein Neustart stellt sie ohnehin wieder her)
sudo python3 wlan_audit.py mac --restore
```

## Hinweis zur MAC-Verschleierung
Die zufällige MAC ist eine korrekt gebildete, lokal verwaltete Unicast-Adresse
und hält bis zum nächsten Neustart oder `--restore`. Auf manchen Apple-Silicon-
Macs lässt der WLAN-Treiber das Überschreiben der MAC nicht zu — dann greift
alternativ die in macOS eingebaute „Private WLAN-Adresse" pro Netz
(WLAN-Einstellungen → Netz → Privat).

## Rechtlicher Rahmen
Passives Mithören von Beacons ist unkritisch. Das aktive Prüfen, Verbinden oder
Angreifen fremder Netze ist es nicht — darum kann dieses Tool das bewusst nicht.
Einsatz nur im eigenen Netz oder mit schriftlichem Auftrag des Netzbetreibers.
