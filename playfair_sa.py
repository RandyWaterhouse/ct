#!/usr/bin/env python3
"""
Playfair-Chiffre: Ver-/Entschlüsselung und Angriff per Simulated Annealing
(deutsche Trigramm-Statistik).

Beispiele:
    python playfair_sa.py --encrypt --keyword PLAYFAIR
    python playfair_sa.py --decrypt --keyword PLAYFAIR --ciphertext c.txt
    python playfair_sa.py --attack --trigrams german_trigrams.txt --debug
"""
import argparse
import math
import random
import re
import sys
import textwrap

playfair_alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"   # 25 Buchstaben, J -> I
debug = False
COST_UNIT = 10                                    # Kosten werden auf je 10 Trigramme normiert


# ---------------------------------------------------------------------------
# Playfair-Chiffre
# ---------------------------------------------------------------------------

class PlayfairKey:
    """
    Schlüssel der Playfair-Chiffre = 5x5-Polybius-Quadrat, intern als String
    aus 25 verschiedenen Buchstaben (zeilenweise). Ver- und Entschlüsselung
    nutzen dieselbe Routine crypt(); sie unterscheiden sich nur in der
    Verschieberichtung (+1 / -1) bei Zeilen- und Spaltenpaaren.
    """

    def __init__(self, seq):
        if sorted(seq) != sorted(playfair_alphabet):
            raise ValueError("Quadrat muss jeden der 25 Buchstaben genau einmal enthalten")
        self.seq = seq
        self.pos = {ch: divmod(i, 5) for i, ch in enumerate(seq)}   # Buchstabe -> (Zeile, Spalte)

    @classmethod
    def from_keyword(cls, keyword):
        """Quadrat aus Schlüsselwort aufbauen (J wird zu I, Rest alphabetisch)."""
        seq = ""
        for c in keyword.upper().replace('J', 'I') + playfair_alphabet:
            if c in playfair_alphabet and c not in seq:
                seq += c
        return cls(seq)

    def __str__(self):
        return '\n'.join(textwrap.wrap(self.seq, 5))

    def crypt(self, text, shift):
        """
        Kernroutine: <text> (nur Buchstaben des Playfair-Alphabets, gerade
        Länge) bigrammweise ver- (shift=+1) oder entschlüsseln (shift=-1).
        """
        seq, pos = self.seq, self.pos
        out = []
        for i in range(0, len(text), 2):
            r1, c1 = pos[text[i]]
            r2, c2 = pos[text[i + 1]]
            if c1 == c2:                       # gleiche Spalte: Buchstabe darunter/darüber
                r1, r2 = (r1 + shift) % 5, (r2 + shift) % 5
            elif r1 == r2:                     # gleiche Zeile: Buchstabe rechts/links
                c1, c2 = (c1 + shift) % 5, (c2 + shift) % 5
            else:                              # Rechteck: Spalten tauschen
                c1, c2 = c2, c1
            out.append(seq[r1 * 5 + c1])
            out.append(seq[r2 * 5 + c2])
        return ''.join(out)

    @staticmethod
    def clean_cipher(cipher):
        """Whitespace und Fremdzeichen entfernen, J -> I."""
        cipher = cipher.upper().replace('J', 'I')
        return ''.join(c for c in cipher if c in playfair_alphabet)

    @staticmethod
    def clean_plain(msg):
        """Klartext bereinigen: Großbuchstaben, J -> I, Umlaute/ß auflösen, Fremdzeichen entfernen."""
        msg = msg.upper().replace('J', 'I')
        for a, b in [("Ä", "AE"), ("Ö", "OE"), ("Ü", "UE"), ("ß", "SS")]:
            msg = msg.replace(a, b)
        return ''.join(c for c in msg if c in playfair_alphabet)

    @staticmethod
    def make_bigrams(msg):
        """
        Klartext bereinigen (Umlaute auflösen, J -> I) und in Bigramme zerlegen;
        gleiche Buchstaben im Bigramm werden durch 'X' getrennt, ein
        unvollständiges letztes Bigramm wird mit 'Q' aufgefüllt.
        """
        msg = PlayfairKey.clean_plain(msg)
        if debug:
            print("cleaned-up message:", msg)
        bigrams = []
        while len(msg) >= 2:
            bigram = msg[:2]
            if bigram[0] == bigram[1]:
                bigrams.append(bigram[0] + 'X')
                msg = msg[1:]
            else:
                bigrams.append(bigram)
                msg = msg[2:]
        if msg:
            bigrams.append(msg[0] + 'Q')
        if debug:
            print("bigrams:", ' '.join(bigrams))
        return bigrams

    def encode(self, msg):
        """Klartext verschlüsseln; Ausgabe in durch Leerzeichen getrennten Bigrammen."""
        cipher = self.crypt(''.join(self.make_bigrams(msg)), +1)
        return ' '.join(textwrap.wrap(cipher, 2))

    def decode(self, cipher):
        """Geheimtext (mit oder ohne Leerzeichen) entschlüsseln."""
        return self.crypt(self.clean_cipher(cipher), -1)


# ---------------------------------------------------------------------------
# Trigramm-Scoring
# ---------------------------------------------------------------------------

class TrigramScorer:
    """
    Liest deutsche Trigramm-Häufigkeiten und bewertet Texte mit der Summe der
    -log10-Wahrscheinlichkeiten ("Kosten": kleiner = deutscher).

    Erwartetes Dateiformat: pro Zeile ein Trigramm und eine Häufigkeit,
    getrennt durch Whitespace, Semikolon, Komma oder Tab, z.B. "EIN 12345"
    oder "ein;0,0123". Trigramme mit Umlauten/ß oder anderen Zeichen
    außerhalb des Playfair-Alphabets werden ignoriert; J wird zu I.
    """

    def __init__(self, filename):
        counts = {}
        skipped = 0
        with open(filename, encoding="utf-8") as f:
            for line in f:
                parts = [p for p in re.split(r"[\s;,:|]+", line.strip()) if p]
                # Dezimalkomma ("0,0123") wird oben zerlegt, daher Sonderfall:
                if len(parts) < 2:
                    continue
                tri = parts[0].upper().replace('J', 'I')
                if len(tri) != 3 or any(c not in playfair_alphabet for c in tri):
                    skipped += 1       # Umlaute, ß, Satzzeichen, ...
                    continue
                try:
                    cnt = float(parts[1])
                except ValueError:
                    continue
                counts[tri] = counts.get(tri, 0.0) + cnt
        if not counts:
            sys.exit(f"Keine brauchbaren Trigramme in {filename} gefunden.")
        total = sum(counts.values())
        self.cost = {t: -math.log10(c / total) for t, c in counts.items()}
        # Strafwert für unbekannte Trigramme: seltener als das seltenste bekannte
        self.default = -math.log10(0.1 / total) if total >= 1 else max(self.cost.values()) + 1
        self.default = max(self.default, max(self.cost.values()) + 0.5)
        if debug:
            print(f"{len(self.cost)} Trigramme geladen, {skipped} ignoriert; "
                  f"Strafwert unbekannt: {self.default:.2f}")

    def score(self, text):
        """Summe der -log10-Wahrscheinlichkeiten aller Trigramme in <text>."""
        cost, default = self.cost, self.default
        return sum(cost.get(text[i:i+3], default) for i in range(len(text) - 2))


# ---------------------------------------------------------------------------
# Simulated Annealing
# ---------------------------------------------------------------------------

class PlayfairAnnealer:
    """Simulated-Annealing-Angriff: Zustand = Polybius-Quadrat (25 Buchstaben)."""

    def __init__(self, cipher, scorer, t_start=3.0, t_end=0.07, cooling=0.95,
                 steps=2000, restarts=5, seed=None):
        self.cipher = PlayfairKey.clean_cipher(cipher)
        if len(self.cipher) % 2:
            sys.exit("Geheimtext hat ungerade Länge.")
        if len(self.cipher) < 4:
            sys.exit("Geheimtext zu kurz.")
        self.norm = COST_UNIT / (len(self.cipher) - 2)    # Normierung auf COST_UNIT Trigramme
        self.scorer = scorer
        self.t_start, self.t_end, self.cooling = t_start, t_end, cooling
        self.steps, self.restarts = steps, restarts
        self.rng = random.Random(seed)

    # -- Entschlüsselung und Kosten (Kernroutine aus PlayfairKey) -----------
    def decrypt(self, key):
        return PlayfairKey(key).crypt(self.cipher, -1)

    def cost(self, key):
        """Kosten pro 10 Trigramme (längenunabhängig, damit T nicht von der Textlänge abhängt)."""
        return self.scorer.score(self.decrypt(key)) * self.norm

    # -- Nachbarschaft ------------------------------------------------------
    def neighbour(self, key):
        """Zufällige Modifikation des Quadrats (meist Buchstabentausch)."""
        rng = self.rng
        p = rng.random()
        k = list(key)
        if p < 0.90:                                   # zwei Buchstaben tauschen
            i, j = rng.sample(range(25), 2)
            k[i], k[j] = k[j], k[i]
        elif p < 0.92:                                 # zwei Zeilen tauschen
            a, b = rng.sample(range(5), 2)
            for c in range(5):
                k[a*5+c], k[b*5+c] = k[b*5+c], k[a*5+c]
        elif p < 0.94:                                 # zwei Spalten tauschen
            a, b = rng.sample(range(5), 2)
            for r in range(5):
                k[r*5+a], k[r*5+b] = k[r*5+b], k[r*5+a]
        elif p < 0.96:                                 # Zeilenreihenfolge umkehren
            k = [k[(4 - r)*5 + c] for r in range(5) for c in range(5)]
        elif p < 0.98:                                 # Spaltenreihenfolge umkehren
            k = [k[r*5 + (4 - c)] for r in range(5) for c in range(5)]
        else:                                          # ganzes Quadrat umkehren
            k.reverse()
        return ''.join(k)

    # -- Hauptschleife --------------------------------------------------------
    def run_once(self, run_no):
        rng = self.rng
        letters = list(playfair_alphabet)
        rng.shuffle(letters)
        key = ''.join(letters)
        cur = self.cost(key)
        best_key, best = key, cur
        t = self.t_start
        level = 0
        while t > self.t_end:
            accepted = 0
            for _ in range(self.steps):
                cand = self.neighbour(key)
                c = self.cost(cand)
                delta = c - cur
                # Verbesserung (delta < 0): immer annehmen. Verschlechterung: mit Wahrscheinlichkeit
                # exp(-delta/T). exp wird nur für delta >= 0 aufgerufen, das Argument ist also <= 0.
                if delta < 0 or rng.random() < math.exp(-delta / t):
                    key, cur = cand, c
                    accepted += 1
                    if cur < best:
                        best_key, best = key, cur
            if debug:
                print(f"[Lauf {run_no}] T={t:7.3f}  akzeptiert={accepted/self.steps:5.1%}  "
                      f"aktuell={cur:8.2f}  best={best:8.2f}")
                if level % 10 == 0:
                    print("   ", self.decrypt(best_key)[:70])
            t *= self.cooling
            level += 1
        return best_key, best

    def attack(self):
        overall_key, overall = None, float("inf")
        for run in range(1, self.restarts + 1):
            key, c = self.run_once(run)
            print(f"Lauf {run}/{self.restarts}: Kosten {c:.2f}, "
                  f"Klartext: {self.decrypt(key)[:60]}...")
            if c < overall:
                overall_key, overall = key, c
        return overall_key, overall


# ---------------------------------------------------------------------------
# Kommandozeile
# ---------------------------------------------------------------------------

def read_file(name):
    try:
        with open(name, encoding="utf-8") as f:
            return f.read()
    except OSError as e:
        sys.exit(f"Datei {name!r} nicht lesbar: {e}")


def parse_args():
    ap = argparse.ArgumentParser(
        description="Playfair-Chiffre: Ver-/Entschlüsselung und Simulated-Annealing-Angriff")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--encrypt", action="store_true",
                      help="Klartext verschlüsseln (Default-Datei: plaintext.txt)")
    mode.add_argument("--decrypt", action="store_true",
                      help="Geheimtext entschlüsseln (Default-Datei: ciphertext.txt)")
    mode.add_argument("--attack", action="store_true",
                      help="Simulated-Annealing-Angriff auf den Geheimtext")
    ap.add_argument("--plaintext", metavar="FILE", default="plaintext.txt",
                    help="Klartextdatei (default: plaintext.txt)")
    ap.add_argument("--ciphertext", metavar="FILE", default="ciphertext.txt",
                    help="Geheimtextdatei (default: ciphertext.txt)")
    ap.add_argument("--keyword", metavar="WORD",
                    help="Schlüsselwort (für --encrypt und --decrypt)")
    ap.add_argument("--trigrams", metavar="FILE",
                    help="Datei mit deutschen Trigramm-Häufigkeiten (für --attack)")
    ap.add_argument("--debug", action="store_true", default=False,
                    help="Statusinformationen ausgeben")
    sa = ap.add_argument_group("Simulated Annealing")
    sa.add_argument("--temp-start", type=float, default=3.0,
                    help="Starttemperatur, Kosten pro 10 Trigramme (default: 3)")
    sa.add_argument("--temp-end", type=float, default=0.07,
                    help="Endtemperatur (default: 0.07)")
    sa.add_argument("--cooling", type=float, default=0.95,
                    help="Abkühlfaktor pro Temperaturstufe, 0<f<1 (default: 0.95)")
    sa.add_argument("--steps", type=int, default=2000,
                    help="Iterationen pro Temperaturstufe (default: 2000)")
    sa.add_argument("--restarts", type=int, default=5,
                    help="Anzahl unabhängiger Läufe (default: 5)")
    sa.add_argument("--seed", type=int, default=None,
                    help="Seed für den Zufallsgenerator (default: zufällig)")
    return ap.parse_args()


def main():
    global debug
    args = parse_args()
    debug = args.debug

    if args.encrypt or args.decrypt:
        if not args.keyword:
            sys.exit("--keyword ist für --encrypt/--decrypt erforderlich.")
        pk = PlayfairKey.from_keyword(args.keyword)
        if debug:
            print("Polybius square:")
            print(pk)
        if args.encrypt:
            print(pk.encode(read_file(args.plaintext)))
        else:
            print(pk.decode(read_file(args.ciphertext)))
    else:
        if not args.trigrams:
            sys.exit("--trigrams <file> ist für --attack erforderlich.")
        if not 0 < args.cooling < 1:
            sys.exit("--cooling muss zwischen 0 und 1 liegen.")
        scorer = TrigramScorer(args.trigrams)
        annealer = PlayfairAnnealer(
            read_file(args.ciphertext), scorer,
            t_start=args.temp_start, t_end=args.temp_end, cooling=args.cooling,
            steps=args.steps, restarts=args.restarts, seed=args.seed)
        key, cost = annealer.attack()
        print(f"\nBester Schlüssel (Kosten {cost:.2f} pro {COST_UNIT} Trigramme):")
        print(PlayfairKey(key))
        print("\nKlartext:")
        print(annealer.decrypt(key))


if __name__ == "__main__":
    main()
