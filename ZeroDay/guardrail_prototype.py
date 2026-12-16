# -*- coding: utf-8 -*-
"""
Prototipo do guardrail OOD (prova de conceito, SEM servidor).

Usa SO dados ja existentes:
  - features de treino (4 classes conhecidas) para treinar um detector de OOD;
  - as predicoes do LLaMA ja logadas (logs/multiclass_test_log_finetuned_<cenario>.json)
    + as features dos jsonl de teste.

Simula o gate: se o LLM diz BENIGN mas o fluxo e OOD -> trata como ameaca.
Mede deteccao do zero-day ANTES vs DEPOIS do guardrail, e o custo em falso
positivo sobre o trafego BENIGN conhecido.
"""

import json
import re
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TRAIN_CSV = ROOT / "Multiclasses" / "datasets" / "UDPLag_balanced_1873_each.csv"

FEATURES = ["Min Packet Length", "Avg Fwd Segment Size", "Flow Bytes/s",
            "URG Flag Count", "Fwd Packets/s"]
NUMBER = r"([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)"

# cenario -> (jsonl de teste, log do LLaMA, nome do ataque)
SCENARIOS = {
    "NTP":   (ROOT / "ZeroDayNtp" / "test_dataset_multiclass_with_ntp.jsonl",
              ROOT / "logs" / "multiclass_test_log_finetuned_ntp.json", "NTP"),
    "LDAP":  (HERE / "datasets" / "test_multiclass_with_LDAP.jsonl",
              ROOT / "logs" / "multiclass_test_log_finetuned_ldap.json", "LDAP"),
    "SNMP":  (HERE / "datasets" / "test_multiclass_with_SNMP.jsonl",
              ROOT / "logs" / "multiclass_test_log_finetuned_snmp.json", "SNMP"),
    "MSSQL": (HERE / "datasets" / "test_multiclass_with_MSSQL.jsonl",
              ROOT / "logs" / "multiclass_test_log_finetuned_mssql.json", "MSSQL"),
    "TFTP":  (HERE / "datasets" / "test_multiclass_with_TFTP.jsonl",
              ROOT / "logs" / "multiclass_test_log_finetuned_tftp.json", "TFTP"),
}


def feats_from_user(user):
    def g(name):
        return float(re.search(rf"{re.escape(name)}:\s*{NUMBER}", user, re.I).group(1))
    return [g("Min Packet Length"), g("Avg Fwd Segment Size"), g("Flow Bytes/s"),
            g("URG Flag Count"), g("Fwd Packets/s")]


def load_scenario(jsonl_path, log_path):
    recs = [json.loads(l) for l in open(jsonl_path, encoding="utf-8") if l.strip()]
    log = json.loads(Path(log_path).read_text(encoding="utf-8"))
    assert len(recs) == len(log), f"{jsonl_path}: {len(recs)} vs {len(log)}"
    rows = []
    for rec, lg in zip(recs, log):
        X = feats_from_user(rec["messages"][1]["content"])
        rows.append((X, lg["true_label"], lg["predicted"]))
    return rows


def main():
    # --- treina o detector OOD nas 4 classes conhecidas ---
    df = pd.read_csv(TRAIN_CSV)
    df.columns = [c.strip() for c in df.columns]
    Xtr = df[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(df[FEATURES].median())
    # log1p nas features de escala grande para o IF nao ser dominado por Flow Bytes/s
    def tf(X):
        X = np.asarray(X, float)
        X[:, [2, 4]] = np.log1p(np.clip(X[:, [2, 4]], 0, None))  # Flow Bytes/s, Fwd Packets/s
        return X
    iso = IsolationForest(n_estimators=300, contamination=0.02, random_state=42)
    iso.fit(tf(Xtr.values))

    # Mahalanobis (ciente de COVARIANCIA): pega combinacoes que quebram a
    # correlacao do treino, mesmo que cada feature esteja em faixa plausivel.
    Z = tf(Xtr.values)
    mu = Z.mean(axis=0)
    cov_inv = np.linalg.pinv(np.cov(Z, rowvar=False) + np.eye(Z.shape[1]) * 1e-6)

    def maha(Xraw):
        d = tf(np.asarray(Xraw, float)) - mu
        return np.einsum("ij,jk,ik->i", d, cov_inv, d)  # distancia^2

    thr = np.quantile(maha(Xtr.values), 0.98)  # calibra ~2% FP no treino

    def ood_flags(Xraw):
        by_iso = iso.predict(tf(np.asarray(Xraw, float))) == -1
        by_maha = maha(Xraw) > thr
        return by_iso, by_maha

    def detect(rows, atk):
        atk_rows = [r for r in rows if r[1] == atk]
        Xraw = [r[0] for r in atk_rows]
        pred = [r[2] for r in atk_rows]
        iso_o, maha_o = ood_flags(Xraw)
        n = len(atk_rows)
        llm = sum(p != "BENIGN" for p in pred) / n * 100
        g_maha = sum((p != "BENIGN") or m for p, m in zip(pred, maha_o)) / n * 100
        g_full = sum((p != "BENIGN") or a or m
                     for p, a, m in zip(pred, iso_o, maha_o)) / n * 100
        return llm, g_maha, g_full

    print(f"{'cenario':<8}{'LLM':>8}{'+Maha':>9}{'+IF+Maha':>11}")
    print("-" * 40)
    for name, (jp, lp, atk) in SCENARIOS.items():
        llm, g_maha, g_full = detect(load_scenario(jp, lp), atk)
        print(f"{name:<8}{llm:>7.1f}%{g_maha:>8.1f}%{g_full:>10.1f}%")

    ben = [r[0] for r in load_scenario(*SCENARIOS["LDAP"][:2]) if r[1] == "BENIGN"]
    iso_o, maha_o = ood_flags(ben)
    print("-" * 40)
    print(f"FP BENIGN  — Maha: {maha_o.mean()*100:.1f}%  | "
          f"IF+Maha: {(iso_o | maha_o).mean()*100:.1f}%")


if __name__ == "__main__":
    main()
