"""
attack_simulator.py
Simulation d'attaques hybrides classiques & quantiques
Projet Cryptographie - IACS ENSA BM - 2025/26
"""

import random
import time
import numpy as np
from dataclasses import dataclass, field
from typing import List

# ──────────────────────────────────────────────
# Dataclass représentant un paquet/événement réseau
# ──────────────────────────────────────────────
@dataclass
class NetworkEvent:
    event_id: int
    attack_type: str          # label réel (pour évaluation)
    category: str             # 'classical', 'quantum', 'normal'
    # Features numériques extraites
    packet_size: float
    frequency: float          # requêtes/sec
    entropy: float            # entropie du payload (0-8 bits)
    key_reuse_rate: float     # taux réutilisation de clé (0-1)
    timing_anomaly: float     # déviation temporelle (ms)
    signature_length: int     # longueur signature (octets)
    error_rate: float         # taux d'erreur réseau (0-1)
    quantum_indicator: float  # score quantique (0-1)
    label: int = 0            # 0=normal, 1=attaque classique, 2=attaque quantique


# ──────────────────────────────────────────────
# Générateurs d'attaques
# ──────────────────────────────────────────────

def _rand(mu, sigma, lo=0.0, hi=1.0):
    """Gaussienne clampée."""
    return float(np.clip(np.random.normal(mu, sigma), lo, hi))


def generate_normal_traffic(n: int = 50) -> List[NetworkEvent]:
    events = []
    for i in range(n):
        events.append(NetworkEvent(
            event_id=i,
            attack_type="Normal",
            category="normal",
            packet_size=_rand(512, 100, 64, 1500),
            frequency=_rand(10, 3, 1, 50),
            entropy=_rand(4.5, 0.5, 2, 7),
            key_reuse_rate=_rand(0.02, 0.01, 0, 0.1),
            timing_anomaly=_rand(2, 1, 0, 20),
            signature_length=int(_rand(256, 10, 128, 512)),
            error_rate=_rand(0.01, 0.005, 0, 0.05),
            quantum_indicator=_rand(0.05, 0.02, 0, 0.2),
            label=0,
        ))
    return events


# ── ATTAQUES CLASSIQUES ──────────────────────

def generate_brute_force_attack(n: int = 20) -> List[NetworkEvent]:
    """RSA / AES brute-force : fréquence élevée, petits paquets répétitifs."""
    events = []
    for i in range(n):
        events.append(NetworkEvent(
            event_id=i,
            attack_type="Brute-Force (RSA/AES)",
            category="classical",
            packet_size=_rand(80, 20, 40, 200),
            frequency=_rand(500, 80, 200, 1000),
            entropy=_rand(2.0, 0.5, 0.5, 4),
            key_reuse_rate=_rand(0.9, 0.05, 0.7, 1.0),
            timing_anomaly=_rand(50, 15, 10, 150),
            signature_length=int(_rand(128, 20, 64, 256)),
            error_rate=_rand(0.3, 0.1, 0.1, 0.7),
            quantum_indicator=_rand(0.05, 0.02, 0, 0.15),
            label=1,
        ))
    return events


def generate_mitm_attack(n: int = 20) -> List[NetworkEvent]:
    """Man-in-the-Middle : entropie suspecte, timing élevé."""
    events = []
    for i in range(n):
        events.append(NetworkEvent(
            event_id=i,
            attack_type="MITM",
            category="classical",
            packet_size=_rand(900, 150, 400, 1500),
            frequency=_rand(30, 8, 10, 80),
            entropy=_rand(7.5, 0.3, 6, 8),
            key_reuse_rate=_rand(0.5, 0.1, 0.2, 0.8),
            timing_anomaly=_rand(120, 30, 50, 300),
            signature_length=int(_rand(300, 40, 128, 512)),
            error_rate=_rand(0.15, 0.05, 0.05, 0.4),
            quantum_indicator=_rand(0.1, 0.03, 0, 0.25),
            label=1,
        ))
    return events


def generate_replay_attack(n: int = 20) -> List[NetworkEvent]:
    """Replay : key_reuse élevé, entropie faible, timing régulier."""
    events = []
    for i in range(n):
        events.append(NetworkEvent(
            event_id=i,
            attack_type="Replay Attack",
            category="classical",
            packet_size=_rand(512, 30, 300, 700),
            frequency=_rand(80, 20, 30, 200),
            entropy=_rand(1.5, 0.4, 0.5, 3),
            key_reuse_rate=_rand(0.95, 0.03, 0.85, 1.0),
            timing_anomaly=_rand(5, 2, 0, 20),
            signature_length=int(_rand(256, 10, 200, 350)),
            error_rate=_rand(0.05, 0.02, 0, 0.15),
            quantum_indicator=_rand(0.04, 0.02, 0, 0.12),
            label=1,
        ))
    return events


# ── ATTAQUES QUANTIQUES ──────────────────────

def generate_shor_attack(n: int = 20) -> List[NetworkEvent]:
    """Algorithme de Shor simulé : casse RSA/ECC, quantum_indicator élevé."""
    events = []
    for i in range(n):
        events.append(NetworkEvent(
            event_id=i,
            attack_type="Shor's Algorithm (RSA/ECC)",
            category="quantum",
            packet_size=_rand(2048, 300, 512, 4096),
            frequency=_rand(5, 2, 1, 20),
            entropy=_rand(7.8, 0.1, 7, 8),
            key_reuse_rate=_rand(0.1, 0.05, 0, 0.3),
            timing_anomaly=_rand(200, 50, 80, 500),
            signature_length=int(_rand(4096, 200, 2048, 8192)),
            error_rate=_rand(0.02, 0.01, 0, 0.08),
            quantum_indicator=_rand(0.92, 0.04, 0.8, 1.0),
            label=2,
        ))
    return events


def generate_grover_attack(n: int = 20) -> List[NetworkEvent]:
    """Algorithme de Grover simulé : accélère brute-force symétrique."""
    events = []
    for i in range(n):
        events.append(NetworkEvent(
            event_id=i,
            attack_type="Grover's Algorithm (AES)",
            category="quantum",
            packet_size=_rand(300, 60, 100, 700),
            frequency=_rand(250, 50, 100, 600),
            entropy=_rand(6.5, 0.5, 5, 8),
            key_reuse_rate=_rand(0.4, 0.1, 0.1, 0.7),
            timing_anomaly=_rand(80, 20, 20, 200),
            signature_length=int(_rand(256, 30, 128, 512)),
            error_rate=_rand(0.08, 0.03, 0.01, 0.2),
            quantum_indicator=_rand(0.85, 0.05, 0.7, 1.0),
            label=2,
        ))
    return events


def generate_harvest_now_decrypt_later(n: int = 20) -> List[NetworkEvent]:
    """HNDL : collecte massive de trafic chiffré pour décryptage futur."""
    events = []
    for i in range(n):
        events.append(NetworkEvent(
            event_id=i,
            attack_type="Harvest-Now-Decrypt-Later",
            category="quantum",
            packet_size=_rand(1400, 100, 800, 1500),
            frequency=_rand(200, 40, 80, 500),
            entropy=_rand(7.9, 0.05, 7.5, 8),
            key_reuse_rate=_rand(0.2, 0.07, 0.05, 0.5),
            timing_anomaly=_rand(10, 5, 0, 40),
            signature_length=int(_rand(512, 50, 256, 1024)),
            error_rate=_rand(0.005, 0.002, 0, 0.02),
            quantum_indicator=_rand(0.88, 0.05, 0.75, 1.0),
            label=2,
        ))
    return events


# ──────────────────────────────────────────────
# Génération d'un dataset complet
# ──────────────────────────────────────────────

ATTACK_GENERATORS = {
    "Normal Traffic":               (generate_normal_traffic,             "normal"),
    "Brute-Force (RSA/AES)":        (generate_brute_force_attack,         "classical"),
    "MITM":                         (generate_mitm_attack,                "classical"),
    "Replay Attack":                (generate_replay_attack,              "classical"),
    "Shor's Algorithm":             (generate_shor_attack,                "quantum"),
    "Grover's Algorithm":           (generate_grover_attack,              "quantum"),
    "Harvest-Now-Decrypt-Later":    (generate_harvest_now_decrypt_later,  "quantum"),
}


def generate_full_dataset(n_per_class: int = 40) -> List[NetworkEvent]:
    all_events = []
    offset = 0
    for name, (gen_fn, _) in ATTACK_GENERATORS.items():
        events = gen_fn(n_per_class)
        for e in events:
            e.event_id += offset
        offset += len(events)
        all_events.append(events)
    # Flatten + shuffle
    flat = [e for group in all_events for e in group]
    random.shuffle(flat)
    return flat


FEATURE_COLS = [
    "packet_size", "frequency", "entropy",
    "key_reuse_rate", "timing_anomaly", "signature_length",
    "error_rate", "quantum_indicator",
]

LABEL_NAMES = {0: "Normal", 1: "Attaque Classique", 2: "Attaque Quantique"}