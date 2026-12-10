# Hinweise für die Arbeit an diesem Repository

## Kontext und Ziel

Dieses Repository gehört zu einem benoteten Hochschulprojekt im Modul Advanced IT Security. Wir untersuchen im eigenen Labor mit einem ChipWhisperer-Lite und STM32F3-Target die Seitenkanalresilienz einer ChaCha20-Implementierung. Die Ergebnisse sollen nachvollziehbar in einem Paper dargestellt werden. Mit dem Nutzer auf Deutsch kommunizieren.

Das geplante Szenario verwendet einen innerhalb einer Messreihe festen 256-Bit-Schlüssel, Counter `1` pro erstem Datenblock, zufällige und gespeicherte 96-Bit-Nonces sowie Hamming-Gewicht als Modellfamilie. Die Einzelheiten und Ausnahmen stehen im aktuellen Plan. Eine beobachtete Leakage betrifft zunächst die konkrete Implementierung und Messumgebung; daraus keine allgemeine Schwäche des ChaCha20-Algorithmus ableiten.

## Einstieg und maßgebliche Dokumente

Vor Implementierungsarbeiten in dieser Reihenfolge lesen:

1. `attack/README.md`: Ausgangspunkt, bisherige Ergebnisse und Grenzen.
2. `attack/PLAN.md`: aktueller Ablauf, Mathematik, Datenvertrag, vorgesehene Dateien und Übergangskriterien.
3. `attack/PLAN-REVIEW.md`: ergänzende Begründungen und Modellprüfungen, sofern vorhanden.
4. `docs/CPA-Angriffsmodell-und-Ablauf.md`: Theorie und Zustandszuordnung.
5. Die tatsächlich verwendeten Skripte und Notebookzellen sowie bei Hardwarefragen die Firmware.

Der Plan enthält auch **zukünftige Arbeit**. Eine dort genannte Datei, Funktion oder Stufe ist nicht automatisch implementiert. Vor Aussagen zum Stand immer Dateisystem und Code prüfen. Bei Widersprüchen zwischen Dokumentation und Code den Unterschied benennen und anhand der vorhandenen Belege auflösen. Bestehende Nutzeränderungen erhalten.

## Bekannter Ausgangsstand und offene Arbeit

- Die historischen Hardwaremessreihen verwendeten variierende Counter. Sie dürfen nicht als Messungen des neuen festen-Counter-Szenarios bezeichnet werden.
- Die dokumentierte ältere Validierung mit 14/16 richtigen Byte-Paaren und 2/4 führenden Wortklassen ist kein vollständiger Schlüsselgewinn.
- `Jupyter/user/cpa_simulated_rounds.py` ist eine Rechenreferenz mit idealer Byte-HW-Leakage. Modellbreite, Signalvorzeichen und die Auswahl einzelner Kandidaten begrenzen die Übertragbarkeit auf Hardware.
- `attack/ChaCha20-Modellpruefung.ipynb` enthält Modell- und Datenprüfungen. Seine bloße Existenz belegt keine vollständig implementierte Hardware-CPA. Vor Weiterarbeit Zellen und Ausgaben lesen. Am 10. November 2026 wurde es vollständig von oben nach unten mit 512 simulierten Beobachtungen und der historischen Messreihe (1.000 × 5.000 Samples, variierender Counter) erfolgreich ausgeführt. Das bestätigt die enthaltenen Modellprüfungen, keine vollständige Hardware-CPA.
- Der Nutzer möchte ein ausführbares Notebook für mindestens die ersten Schlüsselwörter. Ob diese Erweiterung bereits existiert, muss der nächste Bearbeiter am Code prüfen.

Diese Bestandsangaben bei weiterem Fortschritt aktualisieren; sie sind keine dauerhaften Einschränkungen des Projekts.

## Fachliche Punkte, die erhalten bleiben müssen

- Auf ausdrücklichen Nutzerwunsch verwendet `attack/PLAN.md` wie der PoC nullbasierte Schlüsselwörter `k0..k7` und Zustandsindizes `s0..s15`. Ältere Dokumente und die Referenzsimulation verwenden weiterhin K1..K8 einsbasiert; die Zuordnung `k_j = K(j+1) = s[4+j]` im Anfangszustand ausdrücklich beachten. Anfangsmatrix und Little-Endian-Interpretation explizit zuordnen.
- Bei festem Schlüssel und Counter ist die erste Spalten-Quarterround über die Traces konstant. Der gesamte ChaCha-Block bleibt bei wechselnder Nonce nicht konstant. Pearson-Korrelation braucht variierende Vorhersagen; konstante Modelle als ungültig kennzeichnen.
- Die diagonale Stufe hängt von den gemeinsamen Kandidaten der vorherigen Spalten ab. Falsche frühe Kandidaten und ein falsches späteres Modell sind getrennte Fehlerursachen.
- Für U12 unterscheidet der Plan den XOR-Wert vor der Rotation vom folgenden rotierten Wert. Die vorhandene Simulation modelliert dort Byte-HW vor der Rotation. HW32 bleibt unter Rotation erhalten; Bytezuordnungen können sich ändern.
- Additionen/Subtraktionen modulo `2^32`, Überträge, Rotationen und Indexreihenfolge exakt behandeln. Aus Byte-Paaren nicht ohne gemeinsame Wortbewertung eindeutige Schlüsselbytes ableiten.
- HW8 und HW32 sowie positive und negative Signalrichtung begründet prüfen. Vier getrennte ideale Bytekanäle nicht als ein reales Wortsignal darstellen. Betragskorrelation kann Komplementmehrdeutigkeiten behalten.
- Instruktionszuordnung, Zeitfenster und beobachtete Leakage müssen die Hardwaremodelle stützen. Historische Samplepunkte nicht ungeprüft auf einen neuen Build oder neue Aufnahmen übertragen.

## Wissenschaftliche Auswertung

Simulation, explorative Hardwareentwicklung und unabhängige Validierung in Text, Dateien und Ergebnissen eindeutig benennen. Ideal simulierte Erfolge belegen zunächst den Rechenweg.

Der bekannte Laborschlüssel darf zur ausdrücklich gekennzeichneten Diagnose und nachträglichen Erfolgskontrolle dienen. Eine blind bezeichnete Kandidatenauswahl darf ihn nicht lesen. Regeln für Fenster, Vorzeichen, Kandidatenzahl und Rangbewertung vor unabhängiger Validierung festlegen. Nach Einsicht in deren Ergebnisse geänderte Regeln sind wieder Entwicklung.

Kandidatenlisten, Herkunft, Scores, Ränge, verworfene Alternativen, Laufzeit und vollständige Kandidatenzahlen dokumentieren. Byte-Paare, Wörter, Wortpaare und vollständige Schlüssel auseinanderhalten. Ein vollständiger Schlüssel benötigt eine Prüfung gegen getrennte Ein-/Ausgaben. Fehlschläge und Modellgrenzen gehören ins Paper.

Öffentliche Vergleichsmodelle und Permutationskontrollen nach Plan verwenden. Ein Korrelationspeak allein beweist weder geheime Leakage noch einen richtigen Schlüssel. Benötigte Tracezahl experimentell begründen; mehr Traces beheben nicht automatisch ein falsches Modell.

## Änderungen, Daten und Ausführung

- Neue Arbeit bevorzugt unter `attack/` anlegen. Historische Skripte, Notebooks und Messreihen als Baseline erhalten; nur aufgabenbezogene Änderungen vornehmen.
- Bestehende Dokumente direkt aktualisieren, wenn der Nutzer keine neue Datei verlangt. Keine redundanten Plankopien anlegen.
- Rohtraces und Laborschlüssel nicht überschreiben oder versehentlich committen. Eindeutige Dateinamen, getrennte Schlüsselablage und `.gitignore` verwenden. Existenz vor dem Speichern prüfen.
- Firmware- und Datenhashes, Takte, Verstärkung, Trigger, Samples, Offset, Softwareversionen, Seeds und Aufnahmefehler protokollieren. Zuordnung zwischen öffentlichen Eingaben und Trace auch nach Fehlern erhalten.
- Notebooks müssen mit dokumentierten Abhängigkeiten von oben nach unten ausführbar sein. Konfiguration zentral halten, Projektpfade robust bestimmen und fehlende lokale Daten verständlich melden. Hardwareaktionen ausdrücklich als solche kennzeichnen.
- Eine Syntaxprüfung ist keine Ausführung. Vor Abschluss die zur Änderung passenden Prüfungen durchführen und genau berichten, was tatsächlich lief. Gespeicherte alte Notebookausgaben nicht als Ergebnis des aktuellen Codes behandeln.
- Bei Quellenübernahmen Herkunft und eigene Anpassungen nennen. Bestehende Projektsimulation darf wiederverwendet werden; fremde Ergebnisse oder Struktur nicht als Eigenleistung ausgeben. Hinweise zur Firmwareherkunft im Plan beachten.
- Commit und Push nur bei entsprechender Nutzeranweisung ausführen. Vorher Status und Diff prüfen; keine fremden Änderungen verwerfen.

## Fortschritt und Unterbrechungen

Bei längeren Arbeiten kurze, konkrete Fortschrittsmeldungen geben. Nach Änderungen die betroffene Datei erneut prüfen. Bei Unterbrechungen zuerst feststellen, ob der letzte Schreibvorgang tatsächlich abgeschlossen wurde.

`.codex/ARBEITSSTATUS.md` kann bestätigte lokale Schritte und die nächste offene Aufgabe festhalten; `.codex/` ist derzeit ignoriert. Eine Anzeige- oder Filtermeldung beweist weder einen erfolgreichen noch einen fehlgeschlagenen Dateizugriff. Den tatsächlichen Zustand mit Werkzeugen prüfen, keine internen Filterursachen behaupten und keine Umgehung durch Umbenennen oder Aufteilen von Inhalten versuchen.
