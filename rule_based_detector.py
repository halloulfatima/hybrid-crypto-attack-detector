"""
rule_based_detector.py
Détection par règles expertes (signatures d'attaques)
Projet Cryptographie - IACS ENSA BM - 2025/26
"""

from attack_simulator import NetworkEvent, LABEL_NAMES


# ──────────────────────────────────────────────
# Règles expertes
# ──────────────────────────────────────────────

RULES = [
    # (nom_règle, prédicat, label_prédit, description)
    (
        "R1 – Quantum Indicator élevé",
        lambda e: e.quantum_indicator > 0.7,
        2,
        "quantum_indicator > 0.70 → probable attaque quantique (Shor/Grover/HNDL)",
    ),
    (
        "R2 – Entropie maximale + Quantum",
        lambda e: e.entropy > 7.4 and e.quantum_indicator > 0.5,
        2,
        "Entropie ≥ 7.4 ET quantum_indicator > 0.5 → collecte HNDL ou Shor",
    ),
    (
        "R3 – Fréquence élevée + Réutilisation clé",
        lambda e: e.frequency > 150 and e.key_reuse_rate > 0.8,
        1,
        "Fréquence > 150 req/s ET key_reuse > 0.80 → Brute-Force ou Replay",
    ),
    (
        "R4 – Timing anomaly + Entropie suspecte",
        lambda e: e.timing_anomaly > 80 and 6.5 < e.entropy <= 7.4,
        1,
        "Timing > 80 ms ET entropie [6.5, 7.4] → MITM probable",
    ),
    (
        "R5 – Réutilisation clé très haute",
        lambda e: e.key_reuse_rate > 0.88,
        1,
        "key_reuse_rate > 0.88 → Replay Attack ou Brute-Force",
    ),
    (
        "R6 – Signature très longue + Quantum",
        lambda e: e.signature_length > 2000 and e.quantum_indicator > 0.6,
        2,
        "Signature > 2000 octets ET quantum > 0.6 → algorithme Shor (clé RSA/ECC)",
    ),
    (
        "R7 – Taux d'erreur élevé + Fréquence",
        lambda e: e.error_rate > 0.25 and e.frequency > 100,
        1,
        "Erreur > 25% ET fréquence > 100 → Brute-Force agressif",
    ),
]


# ──────────────────────────────────────────────
# Moteur de détection
# ──────────────────────────────────────────────

def detect_event(event: NetworkEvent) -> dict:
    """
    Applique toutes les règles sur un événement.
    Retourne le label prédit, les règles déclenchées et un score de confiance.
    """
    triggered = []
    votes = {0: 0, 1: 0, 2: 0}

    for rule_name, predicate, pred_label, description in RULES:
        if predicate(event):
            triggered.append({"rule": rule_name, "label": pred_label, "desc": description})
            votes[pred_label] += 1

    if not triggered:
        predicted_label = 0
        confidence = 0.95
    else:
        predicted_label = max(votes, key=votes.get)
        total_votes = sum(votes.values())
        confidence = votes[predicted_label] / total_votes

    return {
        "event_id": event.event_id,
        "true_label": event.label,
        "true_name": LABEL_NAMES[event.label],
        "predicted_label": predicted_label,
        "predicted_name": LABEL_NAMES[predicted_label],
        "correct": predicted_label == event.label,
        "confidence": round(confidence, 3),
        "triggered_rules": triggered,
        "votes": votes,
    }


def detect_batch(events: list) -> list:
    return [detect_event(e) for e in events]


def compute_metrics(results: list) -> dict:
    """Calcule accuracy, précision, rappel par classe."""
    n = len(results)
    correct = sum(1 for r in results if r["correct"])
    accuracy = correct / n if n else 0

    classes = [0, 1, 2]
    metrics = {}
    for c in classes:
        tp = sum(1 for r in results if r["predicted_label"] == c and r["true_label"] == c)
        fp = sum(1 for r in results if r["predicted_label"] == c and r["true_label"] != c)
        fn = sum(1 for r in results if r["predicted_label"] != c and r["true_label"] == c)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0
        recall    = tp / (tp + fn) if (tp + fn) > 0 else 0
        f1        = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
        metrics[LABEL_NAMES[c]] = {
            "TP": tp, "FP": fp, "FN": fn,
            "Précision": round(precision, 3),
            "Rappel": round(recall, 3),
            "F1": round(f1, 3),
        }

    return {"accuracy": round(accuracy, 3), "per_class": metrics}