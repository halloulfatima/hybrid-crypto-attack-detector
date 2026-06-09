"""
ml_detector.py
Détection par Machine Learning (Random Forest + SVM)
Projet Cryptographie - IACS ENSA BM - 2025/26
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.svm import SVC
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.pipeline import Pipeline

from attack_simulator import NetworkEvent, FEATURE_COLS, LABEL_NAMES, generate_full_dataset


# ──────────────────────────────────────────────
# Conversion events → DataFrame
# ──────────────────────────────────────────────

def events_to_df(events: list) -> pd.DataFrame:
    rows = []
    for e in events:
        row = {col: getattr(e, col) for col in FEATURE_COLS}
        row["label"] = e.label
        row["attack_type"] = e.attack_type
        rows.append(row)
    return pd.DataFrame(rows)


# ──────────────────────────────────────────────
# Modèles disponibles
# ──────────────────────────────────────────────

def build_models():
    return {
        "Random Forest": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", RandomForestClassifier(
                n_estimators=200,
                max_depth=10,
                random_state=42,
                class_weight="balanced",
            )),
        ]),
        "Gradient Boosting": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", GradientBoostingClassifier(
                n_estimators=150,
                learning_rate=0.1,
                max_depth=5,
                random_state=42,
            )),
        ]),
        "SVM (RBF)": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", SVC(
                kernel="rbf",
                C=10,
                gamma="scale",
                probability=True,
                random_state=42,
                class_weight="balanced",
            )),
        ]),
    }


# ──────────────────────────────────────────────
# Entraînement & évaluation
# ──────────────────────────────────────────────

class HybridMLDetector:
    """
    Encapsule l'entraînement de plusieurs modèles ML
    et expose la prédiction unifiée.
    """

    def __init__(self, n_per_class: int = 200):
        self.n_per_class = n_per_class
        self.models = build_models()
        self.best_model_name = None
        self.best_model = None
        self.scaler = StandardScaler()
        self.is_trained = False
        self.results = {}
        self.df_train = None
        self.df_test = None
        self.X_train = self.X_test = self.y_train = self.y_test = None

    def train(self):
        # Génération du dataset
        events = generate_full_dataset(self.n_per_class)
        df = events_to_df(events)

        X = df[FEATURE_COLS].values
        y = df["label"].values

        self.X_train, self.X_test, self.y_train, self.y_test = train_test_split(
            X, y, test_size=0.25, random_state=42, stratify=y
        )

        best_acc = 0
        for name, pipe in self.models.items():
            pipe.fit(self.X_train, self.y_train)
            y_pred = pipe.predict(self.X_test)
            acc = accuracy_score(self.y_test, y_pred)
            cv_scores = cross_val_score(pipe, X, y, cv=5, scoring="accuracy")

            self.results[name] = {
                "accuracy": round(acc, 4),
                "cv_mean": round(cv_scores.mean(), 4),
                "cv_std": round(cv_scores.std(), 4),
                "y_pred": y_pred,
                "report": classification_report(
                    self.y_test, y_pred,
                    target_names=[LABEL_NAMES[i] for i in range(3)],
                    output_dict=True,
                ),
                "confusion_matrix": confusion_matrix(self.y_test, y_pred),
            }

            if acc > best_acc:
                best_acc = acc
                self.best_model_name = name
                self.best_model = pipe

        self.is_trained = True
        return self.results

    def predict_event(self, event: NetworkEvent) -> dict:
        if not self.is_trained:
            raise RuntimeError("Modèle non entraîné. Appelez .train() d'abord.")
        x = np.array([[getattr(event, col) for col in FEATURE_COLS]])
        pred = self.best_model.predict(x)[0]
        proba = self.best_model.predict_proba(x)[0]
        return {
            "predicted_label": int(pred),
            "predicted_name": LABEL_NAMES[int(pred)],
            "probabilities": {LABEL_NAMES[i]: round(float(p), 3) for i, p in enumerate(proba)},
            "confidence": round(float(proba.max()), 3),
        }

    def get_feature_importance(self) -> dict:
        """Retourne l'importance des features pour le meilleur modèle (si RF/GB)."""
        clf = self.best_model.named_steps["clf"]
        if hasattr(clf, "feature_importances_"):
            return dict(zip(FEATURE_COLS, clf.feature_importances_))
        return {}