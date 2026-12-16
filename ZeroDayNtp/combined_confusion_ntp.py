# -*- coding: utf-8 -*-
"""Gera uma figura unica com as 3 matrizes de confusao (LLaMA, RF, XGBoost)
para o teste zero-day NTP, lado a lado."""

import json
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

from run_baselines_confusion import (
    FEATURES,
    LABELS_ZERO_DAY,
    RANDOM_SEED,
    TRAIN_DATASET_PATH,
    reconstruct_test_df,
    TEST_JSONL_PATH,
)

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent
LLAMA_LOG = PROJECT_ROOT / "logs" / "multiclass_test_log_finetuned_ntp.json"


def llama_cm():
    data = json.load(open(LLAMA_LOG, encoding="utf-8"))
    y_true = [d["true_label"] for d in data]
    y_pred = [d["predicted"] for d in data]
    return confusion_matrix(y_true, y_pred, labels=LABELS_ZERO_DAY)


def baseline_cms():
    df = pd.read_csv(TRAIN_DATASET_PATH)
    X = df[FEATURES].replace([np.inf, -np.inf], np.nan)
    y = df["Label"].astype(str).str.strip()
    X_train, _, y_train, _ = train_test_split(
        X, y, test_size=0.2, random_state=RANDOM_SEED, stratify=y
    )
    imputer = SimpleImputer(strategy="median")
    X_train = pd.DataFrame(imputer.fit_transform(X_train), columns=FEATURES)

    rf = RandomForestClassifier(
        n_estimators=200, n_jobs=-1, random_state=RANDOM_SEED
    ).fit(X_train, y_train)

    le = LabelEncoder()
    xgb = XGBClassifier(
        n_estimators=200, max_depth=6, learning_rate=0.1, n_jobs=-1,
        random_state=RANDOM_SEED, eval_metric="mlogloss",
    ).fit(X_train, le.fit_transform(y_train))

    zero_df = reconstruct_test_df(TEST_JSONL_PATH)
    X_zero = pd.DataFrame(
        imputer.transform(zero_df[FEATURES].replace([np.inf, -np.inf], np.nan)),
        columns=FEATURES,
    )
    y_zero = zero_df["Label"]

    cm_rf = confusion_matrix(y_zero, rf.predict(X_zero), labels=LABELS_ZERO_DAY)
    cm_xgb = confusion_matrix(
        y_zero, le.inverse_transform(xgb.predict(X_zero).astype(int)),
        labels=LABELS_ZERO_DAY,
    )
    return cm_rf, cm_xgb


def main():
    cm_llama = llama_cm()
    cm_rf, cm_xgb = baseline_cms()

    panels = [
        ("LLaMA 3.2-1B Finetuned", cm_llama),
        ("Random Forest", cm_rf),
        ("XGBoost", cm_xgb),
    ]

    fig, axes = plt.subplots(1, 3, figsize=(21, 6))
    for ax, (title, cm) in zip(axes, panels):
        sns.heatmap(
            pd.DataFrame(cm, index=LABELS_ZERO_DAY, columns=LABELS_ZERO_DAY),
            annot=True, fmt="d", cmap="Blues", ax=ax, cbar=False,
        )
        acc = np.trace(cm) / cm.sum()
        ax.set_title(f"{title}\nAccuracy = {acc:.2%}")
        ax.set_xlabel("Predito")
        ax.set_ylabel("Real")

    fig.suptitle(
        "Zero-Day NTP — Comparativo LLaMA vs Random Forest vs XGBoost",
        fontsize=15, y=1.02,
    )
    plt.tight_layout()
    out = PROJECT_ROOT / "confusion_matrix_zero_day_ntp_comparison.png"
    plt.savefig(out, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"[PNG] {out}")


if __name__ == "__main__":
    main()
