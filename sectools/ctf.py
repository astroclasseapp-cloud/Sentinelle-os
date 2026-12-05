"""Labo d'entraînement CTF : défis générés localement, avec indices et correction."""

from __future__ import annotations

import base64
import codecs
import random
from dataclasses import dataclass

WORDS = ("sentinelle", "bouclier", "cerbere", "forteresse", "citadelle", "rempart", "veilleur", "gardien")


@dataclass(frozen=True)
class Challenge:
    id: str
    title: str
    level: int
    prompt: str
    hint: str
    flag: str
    lesson: str


def caesar(text: str, shift: int) -> str:
    out = []
    for char in text:
        if "a" <= char <= "z":
            out.append(chr((ord(char) - 97 + shift) % 26 + 97))
        elif "A" <= char <= "Z":
            out.append(chr((ord(char) - 65 + shift) % 26 + 65))
        else:
            out.append(char)
    return "".join(out)


def vigenere(text: str, key: str) -> str:
    out, index = [], 0
    for char in text:
        if "a" <= char <= "z":
            out.append(chr((ord(char) - 97 + ord(key[index % len(key)]) - 97) % 26 + 97))
            index += 1
        else:
            out.append(char)
    return "".join(out)


def make_challenges(seed: int = 0) -> list[Challenge]:
    rng = random.Random(seed)
    word = lambda: rng.choice(WORDS)  # noqa: E731
    flags = [f"FLAG{{{word()}_{rng.randrange(1000, 9999)}}}" for _ in range(8)]
    shift = rng.randrange(3, 23)
    xor_key = rng.randrange(1, 255)
    vkey = rng.choice(["cle", "mur", "tour"])
    challenges = [
        Challenge("base64", "Boîte de Pandore", 1, f"Décode ceci :\n{base64.b64encode(flags[0].encode()).decode()}",
                  "Les '=' à la fin sont un indice classique.", flags[0],
                  "Base64 n'est pas du chiffrement : c'est un simple encodage, réversible par tous."),
        Challenge("hex", "Seize sous le capot", 1, f"Que dit ce message ?\n{flags[1].encode().hex()}",
                  "Chaque paire de chiffres = un octet.", flags[1],
                  "L'hexadécimal sert à lire des octets ; il ne cache rien."),
        Challenge("rot13", "Rotation facile", 1, f"Trouve le drapeau :\n{codecs.encode(flags[2], 'rot13')}",
                  "Appliquer deux fois la même opération revient au départ.", flags[2],
                  "ROT13 est son propre inverse ; ne l'utilise jamais pour protéger quoi que ce soit."),
        Challenge("caesar", "César s'est trompé", 2, f"Décalage inconnu (entre 1 et 25) :\n{caesar(flags[3].lower().replace('flag', 'flag'), shift)}",
                  "Essaie les 25 décalages ; le drapeau commence par 'flag'.", flags[3].lower(),
                  "Un chiffrement avec 25 clés possibles se casse en quelques secondes."),
        Challenge("xor", "Ou exclusif", 2,
                  f"Chaque octet a été combiné par XOR avec UNE clé d'un octet (1-255) :\n{bytes(b ^ xor_key for b in flags[4].encode()).hex()}",
                  "Le drapeau commence par 'FLAG{' : le premier octet donne la clé.", flags[4],
                  "Un XOR à clé courte est cassable par attaque sur le texte connu."),
        Challenge("vigenere", "Le chiffre indéchiffrable (pas tant)", 3,
                  f"Clé de {len(vkey)} lettres minuscules :\n{vigenere(flags[5].lower(), vkey)}",
                  "Le début 'flag{' est connu : compare-le au texte chiffré pour retrouver la clé.", flags[5].lower(),
                  "Vigenère résiste à l'analyse de fréquence simple mais pas à l'attaque sur texte connu."),
        Challenge("mot_de_passe", "Hachage trop faible", 2,
                  "Un site stocke le mot de passe de son admin en SHA-256 sans sel :\n"
                  "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8\n(Un mot de passe de la liste des plus courants. Quel est-il ?)",
                  "Calcule le SHA-256 de mots de passe très courants.", "password",
                  "Sans sel et avec un hachage rapide, les mots de passe courants tombent instantanément. Utilise argon2/bcrypt + sel."),
        Challenge("logs", "Qui est entré ?", 3,
                  "Journal : 12 échecs de connexion 'admin' depuis 10.0.0.7 en 30 s, puis un succès 'admin' depuis 10.0.0.7.\n"
                  "Quel nom d'attaque (en un mot, en français) décrit ça ? (indice : on essaie plein de mots de passe)",
                  "Beaucoup d'essais sur un même compte.", "force brute",
                  "Défense : limiter les essais, verrouiller temporairement, alerter sur les rafales d'échecs."),
    ]
    return challenges


def check(challenge: Challenge, answer: str) -> bool:
    return answer.strip().lower() == challenge.flag.lower() or (
        challenge.id == "logs" and answer.strip().lower() in ("force brute", "forcebrute", "brute force", "bruteforce"))
