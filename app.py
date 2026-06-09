"""
app.py  –  Application principale Streamlit
Détection d'attaques hybrides classiques & quantiques
Projet Cryptographie IACS – ENSA BM – S2 2025/26
Prof : OUNACHAD
"""

import streamlit as st
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import seaborn as sns
from dataclasses import asdict

from attack_simulator import (
    NetworkEvent, FEATURE_COLS, LABEL_NAMES,
    generate_normal_traffic, generate_brute_force_attack,
    generate_mitm_attack, generate_replay_attack,
    generate_shor_attack, generate_grover_attack,
    generate_harvest_now_decrypt_later,
    generate_full_dataset, ATTACK_GENERATORS,
)
from rule_based_detector import detect_event, detect_batch, compute_metrics
from ml_detector import HybridMLDetector, events_to_df

# ─────────────────────────────────────────────────────────
# CONFIG PAGE
# ─────────────────────────────────────────────────────────
st.set_page_config(
    page_title="HybridCryptoDetector",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────────────────
# STYLES
# ─────────────────────────────────────────────────────────
st.markdown("""
<style>
    .main-title   { font-size:2.2rem; font-weight:700; color:#1a237e; }
    .sub-title    { font-size:1rem;   color:#555; margin-bottom:1rem; }
    .metric-card  { background:#f0f4ff; border-radius:10px; padding:12px 18px;
                    border-left:5px solid #3949ab; margin:6px 0; }
    .attack-classical { color:#d32f2f; font-weight:600; }
    .attack-quantum   { color:#7b1fa2; font-weight:600; }
    .attack-normal    { color:#388e3c; font-weight:600; }
    .rule-box { background:#fff8e1; border-radius:8px; padding:8px 12px;
                border-left:4px solid #f9a825; margin:4px 0; font-size:.85rem; }
</style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────
# SIDEBAR
# ─────────────────────────────────────────────────────────
with st.sidebar:
    st.image("https://upload.wikimedia.org/wikipedia/commons/thumb/1/1b/Lock_and_key_icon.svg/240px-Lock_and_key_icon.svg.png", width=60)
    st.markdown("## 🔐 HybridCryptoDetector")
    st.caption("IACS – ENSA BM – S2 2025/26")
    st.divider()

    page = st.radio(
        "Navigation",
        [
            "🏠 Accueil",
            "⚡ Simulation d'attaques",
            "📏 Détection par Règles",
            "🤖 Détection par ML",
            "🔬 Analyse Live",
            "📊 Comparaison & Benchmark",
        ],
    )
    st.divider()
    st.caption("Halloul Fatima\nProf : OUNACHAD\nModule : Cryptographie")

# ─────────────────────────────────────────────────────────
# SESSION STATE – ML detector persistant
# ─────────────────────────────────────────────────────────
if "ml_detector" not in st.session_state:
    st.session_state.ml_detector = None
if "ml_results" not in st.session_state:
    st.session_state.ml_results = None


# ═══════════════════════════════════════════════════════════
# PAGE 0 – ACCUEIL
# ═══════════════════════════════════════════════════════════
if page == "🏠 Accueil":
    st.markdown('<p class="main-title">🔐 Détection d\'Attaques Hybrides</p>', unsafe_allow_html=True)
    st.markdown('<p class="sub-title">Classiques & Quantiques · Intelligence Artificielle · Cryptographie Post-Quantique</p>', unsafe_allow_html=True)

    c1, c2, c3 = st.columns(3)
    with c1:
        st.info("### 🎯 Objectif\nDétecter automatiquement des attaques cryptographiques hybrides (classiques ET quantiques) via règles expertes et machine learning.")
    with c2:
        st.warning("### ⚠️ Menaces couvertes\n- Brute-Force RSA/AES\n- Man-in-the-Middle\n- Replay Attack\n- Algorithme de Shor\n- Algorithme de Grover\n- Harvest-Now-Decrypt-Later")
    with c3:
        st.success("### 🤖 Méthodes IA\n- **Règles expertes** : 7 règles cryptographiques\n- **Random Forest** : 200 arbres\n- **Gradient Boosting** : 150 estimateurs\n- **SVM RBF** : noyau gaussien")

    st.divider()
    st.markdown("### 🏗️ Architecture du système")

    # Diagramme simple avec colonnes
    ca, cb, cc, cd = st.columns(4)
    with ca:
        st.markdown("**1️⃣ Capture**\n\nÉvénements réseau simulés (8 features extraites)")
    with cb:
        st.markdown("**2️⃣ Pré-traitement**\n\nNormalisation StandardScaler, feature engineering")
    with cc:
        st.markdown("**3️⃣ Détection**\n\nRègles expertes + modèles ML (RF, GB, SVM)")
    with cd:
        st.markdown("**4️⃣ Alerte**\n\nClassification : Normal / Classique / Quantique")

    st.divider()
    st.markdown("### 📖 Features analysées")
    feat_df = pd.DataFrame({
        "Feature": FEATURE_COLS,
        "Description": [
            "Taille moyenne des paquets (octets)",
            "Fréquence des requêtes (req/sec)",
            "Entropie du payload (bits)",
            "Taux de réutilisation des clés",
            "Déviation temporelle (ms)",
            "Longueur des signatures cryptographiques",
            "Taux d'erreur réseau",
            "Score indicateur d'activité quantique",
        ],
        "Attaque révélatrice": [
            "MITM (gros paquets), Brute-Force (petits)",
            "Brute-Force, Grover (fréquence élevée)",
            "HNDL, Shor (entropie max ~8)",
            "Replay, Brute-Force (réutilisation élevée)",
            "MITM, Shor (timing élevé)",
            "Shor (signatures RSA/ECC très longues)",
            "Brute-Force (erreurs élevées)",
            "Shor, Grover, HNDL (valeur proche de 1)",
        ],
    })
    st.dataframe(feat_df, use_container_width=True, hide_index=True)


# ═══════════════════════════════════════════════════════════
# PAGE 1 – SIMULATION
# ═══════════════════════════════════════════════════════════
elif page == "⚡ Simulation d'attaques":
    st.markdown("## ⚡ Simulation d'attaques cryptographiques")

    col1, col2 = st.columns([1, 2])
    with col1:
        attack_choice = st.selectbox("Type d'attaque à simuler", list(ATTACK_GENERATORS.keys()))
        n_events = st.slider("Nombre d'événements", 5, 100, 20)
        generate_btn = st.button("🚀 Générer", use_container_width=True)

    GEN_MAP = {
        "Normal Traffic":            generate_normal_traffic,
        "Brute-Force (RSA/AES)":     generate_brute_force_attack,
        "MITM":                      generate_mitm_attack,
        "Replay Attack":             generate_replay_attack,
        "Shor's Algorithm":          generate_shor_attack,
        "Grover's Algorithm":        generate_grover_attack,
        "Harvest-Now-Decrypt-Later": generate_harvest_now_decrypt_later,
    }

    if generate_btn or "sim_events" not in st.session_state:
        gen_fn = GEN_MAP.get(attack_choice, generate_normal_traffic)
        st.session_state.sim_events = gen_fn(n_events)
        st.session_state.sim_attack = attack_choice

    events = st.session_state.sim_events
    df = events_to_df(events)

    with col2:
        cat = ATTACK_GENERATORS[st.session_state.sim_attack][1]
        color = {"normal": "🟢", "classical": "🔴", "quantum": "🟣"}.get(cat, "⚪")
        st.markdown(f"### {color} {st.session_state.sim_attack}")
        if cat == "classical":
            st.error("Attaque **classique** détectée — algorithmes symétriques/asymétriques menacés.")
        elif cat == "quantum":
            st.warning("Attaque **quantique** simulée — RSA/ECC potentiellement cassé par ordinateur quantique.")
        else:
            st.success("Trafic **normal** — aucune menace détectée.")

    st.divider()
    st.markdown("### 📋 Données brutes simulées")
    st.dataframe(df[FEATURE_COLS + ["attack_type"]].round(3), use_container_width=True, hide_index=True)

    # Radar chart des moyennes
    st.markdown("### 📡 Profil moyen des features (normalisé 0-1)")
    means = df[FEATURE_COLS].mean()
    # Normalisation min-max approximative pour affichage
    norm_vals = (means - means.min()) / (means.max() - means.min() + 1e-9)

    fig, ax = plt.subplots(figsize=(8, 3))
    bars = ax.barh(FEATURE_COLS, norm_vals.values,
                   color=["#3949ab" if v > 0.5 else "#90caf9" for v in norm_vals.values])
    ax.set_xlim(0, 1)
    ax.set_xlabel("Valeur normalisée")
    ax.set_title(f"Profil moyen – {st.session_state.sim_attack}")
    ax.axvline(0.5, color="red", linestyle="--", alpha=0.4, label="Seuil médian")
    ax.legend(fontsize=8)
    plt.tight_layout()
    st.pyplot(fig)
    plt.close()


# ═══════════════════════════════════════════════════════════
# PAGE 2 – RÈGLES
# ═══════════════════════════════════════════════════════════
elif page == "📏 Détection par Règles":
    st.markdown("## 📏 Détection par Règles Expertes")

    n_per = st.slider("Événements par classe", 10, 100, 30)
    run_btn = st.button("▶️ Lancer la détection", use_container_width=False)

    if run_btn or "rule_results" not in st.session_state:
        with st.spinner("Génération des attaques et détection..."):
            events = generate_full_dataset(n_per)
            results = detect_batch(events)
            metrics = compute_metrics(results)
            st.session_state.rule_results = results
            st.session_state.rule_metrics = metrics
            st.session_state.rule_events = events

    results = st.session_state.rule_results
    metrics = st.session_state.rule_metrics

    # KPIs
    st.markdown("### 📈 Métriques globales")
    c1, c2, c3 = st.columns(3)
    c1.metric("🎯 Accuracy globale", f"{metrics['accuracy']*100:.1f}%")
    c2.metric("📦 Événements analysés", len(results))
    c3.metric("✅ Correctement classifiés", sum(1 for r in results if r["correct"]))

    # Par classe
    st.markdown("### 📊 Métriques par classe")
    rows = []
    for cls_name, m in metrics["per_class"].items():
        rows.append({"Classe": cls_name, **{k: v for k, v in m.items()}})
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    # Tableau résultats
    st.markdown("### 🔍 Résultats détaillés")
    df_res = pd.DataFrame([{
        "ID": r["event_id"],
        "Réel": r["true_name"],
        "Prédit": r["predicted_name"],
        "Confiance": r["confidence"],
        "✓": "✅" if r["correct"] else "❌",
        "Règles déclenchées": len(r["triggered_rules"]),
    } for r in results])
    st.dataframe(df_res, use_container_width=True, hide_index=True, height=300)

    # Exemple règles déclenchées
    st.markdown("### 📋 Exemple : règles déclenchées sur un événement")
    idx = st.number_input("Numéro d'événement", 0, len(results)-1, 0, step=1)
    r = results[int(idx)]
    st.markdown(f"**Réel :** `{r['true_name']}` | **Prédit :** `{r['predicted_name']}` | **{'✅ Correct' if r['correct'] else '❌ Erreur'}**")
    if r["triggered_rules"]:
        for rule in r["triggered_rules"]:
            st.markdown(f'<div class="rule-box">🔸 <b>{rule["rule"]}</b> → {LABEL_NAMES[rule["label"]]}<br><small>{rule["desc"]}</small></div>', unsafe_allow_html=True)
    else:
        st.success("Aucune règle déclenchée → classifié Normal")


# ═══════════════════════════════════════════════════════════
# PAGE 3 – ML
# ═══════════════════════════════════════════════════════════
elif page == "🤖 Détection par ML":
    st.markdown("## 🤖 Détection par Machine Learning")

    n_per = st.slider("Échantillons d'entraînement par classe", 50, 500, 200)
    train_btn = st.button("🏋️ Entraîner les modèles", use_container_width=False)

    if train_btn:
        with st.spinner("Entraînement en cours (RF · GB · SVM)..."):
            detector = HybridMLDetector(n_per_class=n_per)
            results = detector.train()
            st.session_state.ml_detector = detector
            st.session_state.ml_results = results
        st.success(f"✅ Entraînement terminé ! Meilleur modèle : **{detector.best_model_name}** (accuracy = {results[detector.best_model_name]['accuracy']*100:.1f}%)")

    if st.session_state.ml_results:
        results = st.session_state.ml_results
        detector: HybridMLDetector = st.session_state.ml_detector

        # Comparaison modèles
        st.markdown("### 🏆 Comparaison des modèles")
        comp_df = pd.DataFrame([{
            "Modèle": name,
            "Accuracy Test": f"{r['accuracy']*100:.2f}%",
            "CV Mean": f"{r['cv_mean']*100:.2f}%",
            "CV Std": f"±{r['cv_std']*100:.2f}%",
        } for name, r in results.items()])
        st.dataframe(comp_df, use_container_width=True, hide_index=True)

        # Rapport meilleur modèle
        best = detector.best_model_name
        st.markdown(f"### 📋 Rapport de classification – {best}")
        rep = results[best]["report"]
        rep_rows = []
        for cls, vals in rep.items():
            if isinstance(vals, dict):
                rep_rows.append({"Classe": cls, **{k: round(v, 3) for k, v in vals.items()}})
        st.dataframe(pd.DataFrame(rep_rows), use_container_width=True, hide_index=True)

        # Matrice de confusion
        col1, col2 = st.columns(2)
        with col1:
            st.markdown(f"### 🟦 Matrice de confusion – {best}")
            cm = results[best]["confusion_matrix"]
            fig, ax = plt.subplots(figsize=(5, 4))
            sns.heatmap(cm, annot=True, fmt="d", cmap="Blues",
                        xticklabels=[LABEL_NAMES[i] for i in range(3)],
                        yticklabels=[LABEL_NAMES[i] for i in range(3)], ax=ax)
            ax.set_xlabel("Prédit")
            ax.set_ylabel("Réel")
            ax.set_title(f"Confusion Matrix – {best}")
            plt.tight_layout()
            st.pyplot(fig)
            plt.close()

        # Feature importance
        with col2:
            fi = detector.get_feature_importance()
            if fi:
                st.markdown("### 🌟 Importance des features")
                fi_df = pd.DataFrame(list(fi.items()), columns=["Feature", "Importance"]).sort_values("Importance", ascending=True)
                fig2, ax2 = plt.subplots(figsize=(5, 4))
                ax2.barh(fi_df["Feature"], fi_df["Importance"], color="#3949ab")
                ax2.set_xlabel("Importance")
                ax2.set_title("Feature Importances (Random Forest / GB)")
                plt.tight_layout()
                st.pyplot(fig2)
                plt.close()
    else:
        st.info("👆 Cliquez sur **Entraîner les modèles** pour commencer.")


# ═══════════════════════════════════════════════════════════
# PAGE 4 – ANALYSE LIVE
# ═══════════════════════════════════════════════════════════
elif page == "🔬 Analyse Live":
    st.markdown("## 🔬 Analyse d'un événement en temps réel")

    if st.session_state.ml_detector is None:
        st.warning("⚠️ Veuillez d'abord entraîner les modèles dans la page **🤖 Détection par ML**.")
    else:
        detector: HybridMLDetector = st.session_state.ml_detector
        st.markdown("Entrez manuellement les valeurs d'un événement réseau :")

        col1, col2 = st.columns(2)
        with col1:
            packet_size   = st.number_input("packet_size (octets)", 40.0, 8192.0, 512.0, step=10.0)
            frequency     = st.number_input("frequency (req/s)", 1.0, 1000.0, 15.0, step=5.0)
            entropy       = st.slider("entropy (bits)", 0.0, 8.0, 4.5)
            key_reuse     = st.slider("key_reuse_rate", 0.0, 1.0, 0.02)
        with col2:
            timing        = st.number_input("timing_anomaly (ms)", 0.0, 500.0, 3.0, step=1.0)
            sig_len       = st.number_input("signature_length (octets)", 64, 8192, 256, step=64)
            error_rate    = st.slider("error_rate", 0.0, 1.0, 0.01)
            q_indicator   = st.slider("quantum_indicator", 0.0, 1.0, 0.05)

        analyze_btn = st.button("🔍 Analyser cet événement", use_container_width=True)

        if analyze_btn:
            event = NetworkEvent(
                event_id=9999,
                attack_type="Inconnu",
                category="unknown",
                packet_size=packet_size,
                frequency=frequency,
                entropy=entropy,
                key_reuse_rate=key_reuse,
                timing_anomaly=timing,
                signature_length=int(sig_len),
                error_rate=error_rate,
                quantum_indicator=q_indicator,
                label=0,
            )

            # Règles
            rule_res = detect_event(event)
            # ML
            ml_res = detector.predict_event(event)

            st.divider()
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("### 📏 Résultat – Règles expertes")
                label = rule_res["predicted_label"]
                colors = {0: "success", 1: "error", 2: "warning"}
                getattr(st, colors[label])(f"**{rule_res['predicted_name']}** (confiance : {rule_res['confidence']*100:.0f}%)")
                if rule_res["triggered_rules"]:
                    for r in rule_res["triggered_rules"]:
                        st.markdown(f'<div class="rule-box">🔸 {r["rule"]}</div>', unsafe_allow_html=True)
                else:
                    st.info("Aucune règle déclenchée → Normal")

            with c2:
                st.markdown(f"### 🤖 Résultat – {detector.best_model_name}")
                label_ml = ml_res["predicted_label"]
                getattr(st, colors[label_ml])(f"**{ml_res['predicted_name']}** (confiance : {ml_res['confidence']*100:.0f}%)")
                st.markdown("**Probabilités :**")
                for cls_name, prob in ml_res["probabilities"].items():
                    st.progress(prob, text=f"{cls_name} : {prob*100:.1f}%")

            # Verdict final
            st.markdown("### 🏁 Verdict combiné")
            if rule_res["predicted_label"] == ml_res["predicted_label"]:
                label_final = ml_res["predicted_label"]
                if label_final == 0:
                    st.success("✅ **NORMAL** — Les deux systèmes concordent : trafic légitime.")
                elif label_final == 1:
                    st.error("🚨 **ATTAQUE CLASSIQUE** détectée avec haute certitude !")
                else:
                    st.warning("⚛️ **ATTAQUE QUANTIQUE** détectée — activez des contre-mesures PQC !")
            else:
                st.info(f"⚠️ Divergence : Règles → **{rule_res['predicted_name']}** / ML → **{ml_res['predicted_name']}**. Analyse humaine recommandée.")


# ═══════════════════════════════════════════════════════════
# PAGE 5 – COMPARAISON
# ═══════════════════════════════════════════════════════════
elif page == "📊 Comparaison & Benchmark":
    st.markdown("## 📊 Comparaison Règles vs ML")

    if st.session_state.ml_detector is None:
        st.warning("⚠️ Entraînez les modèles d'abord (page 🤖 Détection par ML).")
    else:
        detector: HybridMLDetector = st.session_state.ml_detector
        n_test = st.slider("Événements de test", 50, 300, 100)
        bench_btn = st.button("🏁 Lancer le benchmark")

        if bench_btn:
            with st.spinner("Benchmark en cours..."):
                events = generate_full_dataset(n_test // 7 + 1)[:n_test]
                # Règles
                rule_res = detect_batch(events)
                rule_m = compute_metrics(rule_res)
                # ML
                import numpy as np
                X = np.array([[getattr(e, f) for f in FEATURE_COLS] for e in events])
                y_true = np.array([e.label for e in events])
                y_pred_ml = detector.best_model.predict(X)
                from sklearn.metrics import accuracy_score
                ml_acc = accuracy_score(y_true, y_pred_ml)

            # Graphique comparatif
            fig, axes = plt.subplots(1, 2, figsize=(12, 4))

            # Accuracy globale
            methods = ["Règles Expertes", f"ML – {detector.best_model_name}"]
            accs = [rule_m["accuracy"], ml_acc]
            bars = axes[0].bar(methods, [a*100 for a in accs], color=["#3949ab", "#e53935"], width=0.5)
            axes[0].set_ylim(0, 110)
            axes[0].set_ylabel("Accuracy (%)")
            axes[0].set_title("Accuracy globale")
            for bar, acc in zip(bars, accs):
                axes[0].text(bar.get_x() + bar.get_width()/2, bar.get_height() + 1.5,
                             f"{acc*100:.1f}%", ha="center", fontweight="bold")

            # F1 par classe – règles
            cls_names = [LABEL_NAMES[i] for i in range(3)]
            f1_rules = [rule_m["per_class"][n]["F1"] for n in cls_names]
            from sklearn.metrics import f1_score
            f1_ml = f1_score(y_true, y_pred_ml, average=None, labels=[0, 1, 2])

            x = np.arange(len(cls_names))
            w = 0.35
            axes[1].bar(x - w/2, f1_rules, w, label="Règles", color="#3949ab")
            axes[1].bar(x + w/2, f1_ml,    w, label=f"ML ({detector.best_model_name})", color="#e53935")
            axes[1].set_xticks(x)
            axes[1].set_xticklabels(cls_names)
            axes[1].set_ylabel("F1-Score")
            axes[1].set_title("F1-Score par classe")
            axes[1].legend()
            axes[1].set_ylim(0, 1.15)

            plt.tight_layout()
            st.pyplot(fig)
            plt.close()

            # Tableau synthèse
            st.markdown("### 📋 Tableau de synthèse")
            synth = pd.DataFrame({
                "Critère": ["Accuracy", "Interprétabilité", "Adaptabilité", "Vitesse", "Faux positifs"],
                "Règles Expertes": ["Bonne", "⭐⭐⭐⭐⭐", "Faible (manuelle)", "⚡ Très rapide", "Élevés si seuils mal réglés"],
                f"ML – {detector.best_model_name}": ["Excellente", "⭐⭐ (boîte noire)", "⭐⭐⭐⭐ (re-entraînable)", "⚡ Rapide", "Faibles après entraînement"],
            })
            st.dataframe(synth, use_container_width=True, hide_index=True)

            st.markdown("### 💡 Recommandation")
            st.success("**Approche hybride recommandée** : utiliser les règles expertes pour les attaques connues (rapide, interprétable) et le ML pour détecter les patterns nouveaux et les attaques hybrides complexes.")