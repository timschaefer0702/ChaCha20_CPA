# Ergänzungen zum ChaCha20-CPA-Arbeitsplan

Stand: 4. November 2026. Prüfung von [PLAN.md](PLAN.md), [Angriffstheorie](../docs/CPA-Angriffsmodell-und-Ablauf.md), Firmware, Simulation und bisherigen Validierungsprotokollen. Dies sind Befunde und Vorschläge für die nächsten Schritte; es wurden keine neuen Hardware-Traces aufgenommen.

Der Plan beschreibt die wesentliche Angriffskette korrekt: fester Counter `1`, neue bekannte Nonce pro Trace, zunächst drei Nonce-Spalten, anschließend diagonale Zwischenwerte und inverse Quarterround für K1/K5. Auch Kandidatenlisten, Überträge und unabhängige Validierung sind bereits vorgesehen. Die folgenden Ergänzungen betreffen vor allem den Übergang vom idealen Modell zur Hardware.

## 1. Den Piloten früher in die Modellprüfung einbauen

**Betroffen: Schritte 1 und 4.** Die alten Daten helfen bei der Orientierung, stammen aber aus einem anderen Eingabemuster. Falls die diagonalen Ziele außerhalb ihrer 5.000 Samples liegen, können wir sie damit nicht beurteilen. Der Plan sollte einen kleinen Piloten mit festem Counter bereits während Schritt 1 zulassen, sobald Firmware und mögliche Zieloperationen zugeordnet sind. Eine abgeschlossene Hardware-Kandidatensuche ist dafür keine Voraussetzung.

Vor diesem Piloten noch eine offene Eingabeentscheidung festhalten: Für die frühen Runden zunächst einen festen 16-Byte-Klartext verwenden, beispielsweise 16 Nullbytes. Das ist eine Laborentscheidung; die ChaCha-Zwischenwerte vor dem abschließenden XOR hängen nicht vom Klartext ab. Das historische Notebook nutzte zufällige Klartexte. Ein späterer Vergleich kann prüfen, ob diese zusätzliche Variation die Messung beeinflusst.

Neben den schon geplanten Metadaten auch ADC-Verstärkung, auffällige Begrenzung der Messwerte und zeitliche Verschiebungen dokumentieren. Die Zuordnung von Nonce, Klartext, Antwort und Trace muss auch nach Timeouts stimmen. Falls eine Ausrichtung der Traces nötig ist, ihre Regel im Piloten bestimmen und vor der unabhängigen Auswertung festhalten.

**Ergebnis:** Ein Pilot, der die benötigten Spalten- und diagonalen Operationen erfasst und eine begründete Wahl von Modell und Aufnahmefenster ermöglicht.

## 2. Signalvorzeichen und gemeinsame 32-Bit-Leakage prüfen

**Betroffen: Schritte 2 und 3.** Die [Simulation](../Jupyter/user/cpa_simulated_rounds.py) erzeugt getrennte, positiv mit HW zusammenhängende Byte-Beobachtungen. `recover_addend()` maximiert die vorzeichenbehaftete Korrelation; auch `recover_d12()` bewertet den späteren Wert mit vorzeichenbehafteten Korrelationen. Ein realer Messpunkt muss diese positive Richtung nicht haben.

Eine kleine Prüfung der vorhandenen Funktion mit je 512 synthetischen Beobachtungen und Zufallsseeds `1`, `2`, `3` ergab:

| Beobachtung für denselben Zwischenwert | Richtige Wiedergewinnung durch `recover_addend()` |
| --- | --- |
| `+HW8(Operand + Geheimwort)` | 3 von 3 |
| `-HW8(Operand + Geheimwort)` | 0 von 3 |

Das begrenzt die Übertragbarkeit der Simulation; es ist kein neuer Hardwarebefund. Für die Hardwareauswertung entweder die Vorzeichenregel je Zielpunkt im Entwicklungspiloten begründen oder mit Beträgen und mehreren Kandidaten arbeiten. Vorzeichen dürfen nicht anhand des späteren Validierungsschlüssels gewählt werden. Beim XOR-HW-Modell bleiben globale Komplemente bei Betragswertung gleichwertig.

Zusätzlich einen synthetischen Kontrollfall mit **einem gemeinsamen HW32-Signal pro Zieloperation**, umgekehrtem Vorzeichen und hinzugefügtem Rauschen vorsehen. Byte-HW kann dabei weiterhin ein Teilmodell sein, erhält aber keine vier getrennten idealen Messkanäle. Die vollständigen Wortkandidaten anschließend gemeinsam bewerten. Rotationen erhalten das HW des gesamten Worts; die Zuordnung seiner Bytes kann sich trotzdem ändern.

Für Kandidatenlisten müssen außerdem Überträge zu jedem jeweiligen Byte-Präfix gehören. Vor der gesamten diagonalen Suche eine einzelne Eingangskombination rechnen und Zeit sowie Speicherbedarf messen. Das Produkt der Listenlängen im Plan wird sonst schnell teuer; eine Begrenzung sollte den Verlust des richtigen Kandidaten in der Entwicklungsanalyse sichtbar machen.

## 3. Kontrollieren, ob ein Peak tatsächlich Schlüsselhypothesen unterscheidet

**Betroffen: Schritte 1 und 5.** Im historischen [Validierungsprotokoll](../docs/CPA-Validierungsprotokoll.md) ist bereits dokumentiert, dass große Korrelationen zur Auswahl falscher Samples führten. Der neue Plan braucht dafür eine ausdrückliche Gegenprüfung.

- **Öffentliche Eingaben als Vergleich:** Im selben Zeitfenster auch Modelle wie `HW(Nonce-Wort)` beziehungsweise `HW(Nonce-Byte)` auswerten. Die Verarbeitung öffentlicher Eingaben kann starke Korrelation erzeugen. Ein hoher CPA-Score allein belegt deshalb keine Schlüsselrekonstruktion. Dies ist ein Vergleich, keine starre Ausschlussregel für einen bestimmten Schlüsselwert.
- **Zuordnung absichtlich vertauschen:** Nonce-Zeilen mehrfach zufällig den falschen Traces zuordnen und dieselbe Suchregel ausführen. Dabei auch die Maximierung über Kandidaten und Samples wiederholen. So sieht man, welche Höchstwerte allein durch die Suche entstehen können.
- **Festgelegte Kandidaten erneut bewerten:** Auf zurückgehaltenen Traces dieselben Kandidaten und Zeitfenster prüfen. Dort keine günstigeren Samples nachwählen.

Eine vertauschte Zuordnung zerstört auch echte Leakage öffentlicher Eingaben. Diese Kontrolle zeigt daher noch nicht, ob die ursprüngliche Korrelation schlüsselabhängig war; dafür bleiben Zwischenwert, Instruktionsbezug und Kandidatenprüfung nötig.

## 4. Einzelne Stufen diagnostizieren, bevor die ganze Kette laufen muss

**Betroffen: Schritte 2, 3 und 5.** Eine gescheiterte Diagonale kann entweder von falschen Eingangskandidaten oder von einem ungeeigneten diagonalen Leakage-Modell kommen. Dafür im Entwicklungspiloten eine ausdrücklich gekennzeichnete Diagnose mit bekannten früheren Schlüsselwörtern vorsehen. Die endgültige Angriffskette muss diese Wörter anschließend aus ihren eigenen Kandidatenlisten übernehmen.

Der Vergleich mit dem tschechischen Paper ist hier hilfreich: Auf STM32F3 wurden für die beiden untersuchten Schlüssel nur **1 beziehungsweise 0 von 24** frühen Schlüsselbytes richtig wiedergewonnen. Für den erfolgreichen Versuch an den 16 Zustandsbytes der ersten Spalte wurden die anderen Spalten mit den **korrekten, bekannten Schlüsselbytes** vorbereitet. Das ist eine Prüfung der zweiten Stufe; vollständige Schlüsselrekonstruktion unter frischen Nonces wurde nicht erreicht. [Daněk et al., Abschnitt VII-B, Tabelle II](https://crypto.fit.cvut.cz/sites/default/files/publications/fulltexts/DSD_2025___ChaCha20.pdf)

Für unsere Ausgaben deshalb angeben: „Stufe mit bekannten Eingängen geprüft“ oder „Stufe mit zuvor gewonnenen Kandidaten geprüft“. Auch ein sauber eingegrenzter Fehlschlag ist ein verwertbares Versuchsergebnis.

## 5. Counter-Verhalten bei der Umsetzung eindeutig halten

**Bereits im Plan richtig, für den Messcode noch umzusetzen:** Jeder neue 16-Byte-Aufruf verwendet `CTR=1` und eine neue Nonce. In [ChaCha20XOR()](../firmware/mcu/simpleserial-chacha20/chacha20.c) wird der lokale Zustand mit `s[12]++` pro erzeugtem 64-Byte-Block erhöht. [encrypt()](../firmware/mcu/simpleserial-chacha20/simpleserial-chacha20.c) verarbeitet aber nur 16 Byte und führt den erhöhten Wert nicht zum nächsten Aufruf weiter. Für den geplanten Versuch ist das passend.

Der Startwert `1` ist hier eine bewusste Wahl für reines IETF-ChaCha20. Bei ChaCha20-Poly1305 ist er für Nutzdaten vorgesehen; unsere Firmware implementiert Poly1305 nicht. [RFC 8439, Abschnitte 2.4 und 2.8](https://www.rfc-editor.org/rfc/rfc8439.html)

Ein Versuch mit wiederverwendeter Nonce ist optional und kein notwendiger Vorbereitungsschritt. Bei gleichem Schlüssel, Counter und gleicher Nonce wäre die CPA am abschließenden Klartext-XOR ein Angriff auf den Keystream. Bekannter Klartext und zugehöriges Chiffrat liefern diesen bereits durch XOR; daraus folgt noch keine Wiedergewinnung des geheimen Schlüssels. Für die Schlüssel-CPA bleibt die neue Nonce pro Trace maßgeblich.

## Nächste Schritte mit diesen Ergänzungen

1. Zieloperationen und vorhandenes Zeitfenster prüfen; bei fehlenden Daten früh einen Piloten mit `CTR=1` aufnehmen.
2. Im Piloten Modellbreite, Vorzeichen und öffentliche Vergleichsmodelle untersuchen; spätere Stufen bei Bedarf mit bekannten Eingängen diagnostizieren.
3. Kandidatenlisten samt Überträgen und Aufwand prüfen, danach die vollständige Kette verbinden.
4. Regeln festhalten und mit einer neuen Messreihe unabhängig validieren, wie bereits im Plan vorgesehen.
