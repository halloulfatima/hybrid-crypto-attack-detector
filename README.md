# 🔐 Détection d'Attaques Hybrides Classiques & Quantiques

> Mini Projet — Module Cryptographie | Filière CI IACS | ENSA Béni Mellal | S2 2025/26  
> Réalisé par **Halloul Fatima** | Encadrant : **Prof. OUNACHAD**

---

## 📌 Description

Système de détection automatique d'attaques cryptographiques **hybrides**
(classiques ET quantiques) combinant deux approches complémentaires :
- **Règles expertes** cryptographiques (7 règles)
- **Machine Learning** (Random Forest, Gradient Boosting, SVM)

Interface interactive développée avec **Streamlit**.

---

## ⚠️ Attaques couvertes

### Attaques classiques
| Attaque | Cible | Description |
|---|---|---|
| Brute-Force | RSA / AES | Essai systématique de toutes les clés |
| Man-in-the-Middle | TLS / ECC | Interception de la communication |
| Replay Attack | Protocoles | Rejeu de messages légitimes capturés |

### Attaques quantiques
| Attaque | Cible | Description |
|---|---|---|
| Algorithme de Shor | RSA / ECC | Factorisation rapide des grandes clés |
| Algorithme de Grover | AES | Réduction de moitié de la sécurité symétrique |
| Harvest-Now-Decrypt-Later | Tout trafic chiffré | Collecte aujourd'hui, déchiffrement futur |

---

## 🤖 Méthodes de détection

### 1. Règles expertes
7 règles basées sur des seuils cryptographiques :
```
R1 : quantum_indicator > 0.70       → Attaque Quantique
R2 : entropy > 7.4 ET quantum > 0.5 → Attaque Quantique
R3 : frequency > 150 ET key_reuse > 0.80 → Attaque Classique
R4 : timing > 80ms ET entropy ∈ [6.5, 7.4] → Attaque Classique
R5 : key_reuse_rate > 0.88          → Attaque Classique
R6 : signature > 2000 ET quantum > 0.6 → Attaque Quantique
R7 : error_rate > 0.25 ET frequency > 100 → Attaque Classique
```

### 2. Machine Learning
- **Random Forest** — 200 arbres, class_weight balanced
- **Gradient Boosting** — 150 estimateurs, learning_rate 0.1
- **SVM RBF** — noyau gaussien, C=10

---

## 📊 Features analysées

| Feature | Description |
|---|---|
| `packet_size` | Taille moyenne des paquets (octets) |
| `frequency` | Fréquence des requêtes (req/sec) |
| `entropy` | Entropie du payload (bits) |
| `key_reuse_rate` | Taux de réutilisation des clés |
| `timing_anomaly` | Déviation temporelle (ms) |
| `signature_length` | Longueur des signatures cryptographiques |
| `error_rate` | Taux d'erreur réseau |
| `quantum_indicator` | Score indicateur d'activité quantique |

---

## 🏗️ Structure du projet

```
hybrid-crypto-attack-detector/
├── app.py                   # Interface Streamlit (5 pages)
├── attack_simulator.py      # Simulation des 6 types d'attaques
├── rule_based_detector.py   # Moteur de règles expertes
├── ml_detector.py           # Entraînement et prédiction ML
├── requirements.txt         # Dépendances Python
└── README.md
```

---

## 🚀 Installation et lancement

### Prérequis
- Python 3.9 ou supérieur
- pip

### Installation

```bash
# 1. Cloner le repository
git clone https://github.com/TON_USERNAME/hybrid-crypto-attack-detector.git
cd hybrid-crypto-attack-detector

# 2. Installer les dépendances
pip install -r requirements.txt

# 3. Lancer l'application
streamlit run app.py
```

L'application s'ouvre automatiquement sur `http://localhost:8501`

---

## 📱 Pages de l'application

| Page | Description |
|---|---|
| 🏠 Accueil | Architecture, features, objectifs |
| ⚡ Simulation | Génère des attaques et visualise les profils |
| 📏 Règles | Détection par règles expertes avec métriques |
| 🤖 ML | Entraînement des modèles et matrice de confusion |
| 🔬 Analyse Live | Test manuel d'un événement en temps réel |
| 📊 Benchmark | Comparaison graphique Règles vs ML |

---

## 📈 Résultats obtenus

| Méthode | Accuracy | Notes |
|---|---|---|
| Règles expertes | 91.4% | Interprétable, rapide |
| Random Forest | 100% | CV 5-folds : 100% ± 0% |
| Gradient Boosting | 100% | CV 5-folds : 99.8% ± 0.4% |
| SVM RBF | 100% | CV 5-folds : 100% ± 0% |

**Features les plus importantes :** `quantum_indicator` > `key_reuse_rate` > `frequency`

---

## 🛠️ Technologies utilisées

![Python](https://img.shields.io/badge/Python-3.9+-blue?logo=python)
![Streamlit](https://img.shields.io/badge/Streamlit-1.32+-red?logo=streamlit)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.4+-orange?logo=scikit-learn)
![pandas](https://img.shields.io/badge/pandas-2.2+-green?logo=pandas)

---

## 📚 Références

- Shor, P.W. (1994). Algorithms for quantum computation.
- Grover, L.K. (1996). A fast quantum mechanical algorithm for database search.
- NIST (2024). Post-Quantum Cryptography Standardization.
- Bernstein & Lange (2017). Post-quantum cryptography. Nature, 549, 188–194.

---

## 📧 Contact

**Halloul Fatima** — IACS, ENSA Béni Mellal  
Encadrant : Prof. OUNACHAD — k.ounachad@usms.ac.ma

---

*Projet académique — Module Cryptographie — S2 2025/26*
