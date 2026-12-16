# -*- coding: utf-8 -*-
"""
Runner nao-interativo para extrair as matrizes de confusao dos baselines
(Random Forest e XGBoost) no teste zero-day NTP.

Diferencas em relacao ao random_forest_multiclasses_zero_day.py:
  - Reconstroi o CSV de teste a partir do .jsonl (mesmas amostras vistas pelo LLM),
    ja que o test_dataset_multiclass_with_ntp.csv nao existe localmente.
  - Salva as matrizes de confusao em PNG (sem plt.show() bloqueante).
  - Imprime as matrizes de confusao no console.
"""

import json
import re
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier


HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent

TRAIN_DATASET_PATH = PROJECT_ROOT / "Multiclasses" / "datasets" / "UDPLag_balanced_1873_each.csv"
TEST_JSONL_PATH = HERE / "test_dataset_multiclass_with_ntp.jsonl"
OUT_DIR = HERE

FEATURES = [
    "Min Packet Length",
    "Avg Fwd Segment Size",
    "Flow Bytes/s",
    "URG Flag Count",
    "Fwd Packets/s",
]

LABELS_ZERO_DAY = ["BENIGN", "Syn", "UDP", "UDPLag", "NTP"]
RANDOM_SEED = 42

NUMBER = r"([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)"


def reconstruct_test_df(jsonl_path):
    """Extrai as 5 features + Label de cada registro do jsonl."""
    rows = []
    with open(jsonl_path, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            record = json.loads(line)
            messages = {m["role"]: m["content"] for m in record["messages"]}
            user = messages["user"]
            label = json.loads(messages["assistant"])["classification"]

            def grab(name):
                m = re.search(rf"{re.escape(name)}:\s*{NUMBER}", user, re.IGNORECASE)
                if not m:
                    raise ValueError(f"Nao achei '{name}' em:\n{user}")
                return float(m.group(1))

            rows.append(
                {
                    "Min Packet Length": grab("Min Packet Length"),
                    "Avg Fwd Segment Size": grab("Avg Fwd Segment Size"),
                    "Flow Bytes/s": grab("Flow Bytes/s"),
                    "URG Flag Count": grab("URG Flag Count"),
                    "Fwd Packets/s": grab("Fwd Packets/s"),
                    "Label": label,
                }
            )
    return pd.DataFrame(rows, columns=FEATURES + ["Label"])


def save_confusion(cm, labels, title, filename):
    cm_df = pd.DataFrame(cm, index=labels, columns=labels)
    plt.figure(figsize=(8, 6))
    sns.heatmap(cm_df, annot=True, fmt="d", cmap="Blues")
    plt.title(title)
    plt.xlabel("Predito")
    plt.ylabel("Real")
    plt.tight_layout()
    out = OUT_DIR / filename
    plt.savefig(out, dpi=150)
    plt.close()
    print(f"[PNG] {out}")
    print(cm_df.to_string())
    print()


def main():
    # ----- treino -----
    df = pd.read_csv(TRAIN_DATASET_PATH)
    X = df[FEATURES].replace([np.inf, -np.inf], np.nan)
    y = df["Label"].astype(str).str.strip()

    print("===== DATASET DE TREINO =====")
    print(df.shape)
    print(y.value_counts().to_string())
    print()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=RANDOM_SEED, stratify=y
    )

    imputer = SimpleImputer(strategy="median")
    X_train = pd.DataFrame(imputer.fit_transform(X_train), columns=FEATURES)
    X_test = pd.DataFrame(imputer.transform(X_test), columns=FEATURES)

    # ----- Random Forest -----
    rf = RandomForestClassifier(
        n_estimators=200, max_depth=None, n_jobs=-1, random_state=RANDOM_SEED
    )
    rf.fit(X_train, y_train)

    # ----- XGBoost -----
    le = LabelEncoder()
    y_train_enc = le.fit_transform(y_train)
    xgb = XGBClassifier(
        n_estimators=200,
        max_depth=6,
        learning_rate=0.1,
        n_jobs=-1,
        random_state=RANDOM_SEED,
        eval_metric="mlogloss",
    )
    xgb.fit(X_train, y_train_enc)

    # ----- teste zero-day (reconstruido do jsonl) -----
    zero_df = reconstruct_test_df(TEST_JSONL_PATH)
    print("===== DATASET ZERO-DAY (reconstruido do jsonl) =====")
    print(zero_df["Label"].value_counts().to_string())
    print()

    X_zero = zero_df[FEATURES].replace([np.inf, -np.inf], np.nan)
    X_zero = pd.DataFrame(imputer.transform(X_zero), columns=FEATURES)
    y_zero = zero_df["Label"]

    # RF
    y_zero_pred_rf = rf.predict(X_zero)
    print("===== RANDOM FOREST - ZERO-DAY NTP =====")
    print(
        classification_report(
            y_zero, y_zero_pred_rf, labels=LABELS_ZERO_DAY, zero_division=0, digits=4
        )
    )
    cm_rf = confusion_matrix(y_zero, y_zero_pred_rf, labels=LABELS_ZERO_DAY)
    save_confusion(
        cm_rf,
        LABELS_ZERO_DAY,
        "Random Forest - Zero-Day NTP",
        "confusion_matrix_random_forest_ntp.png",
    )

    # XGBoost
    y_zero_pred_xgb = le.inverse_transform(xgb.predict(X_zero).astype(int))
    print("===== XGBOOST - ZERO-DAY NTP =====")
    print(
        classification_report(
            y_zero, y_zero_pred_xgb, labels=LABELS_ZERO_DAY, zero_division=0, digits=4
        )
    )
    cm_xgb = confusion_matrix(y_zero, y_zero_pred_xgb, labels=LABELS_ZERO_DAY)
    save_confusion(
        cm_xgb,
        LABELS_ZERO_DAY,
        "XGBoost - Zero-Day NTP",
        "confusion_matrix_xgboost_ntp.png",
    )


if __name__ == "__main__":
    main()
