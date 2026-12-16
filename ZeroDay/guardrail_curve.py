# -*- coding: utf-8 -*-
"""
Curva deteccao x falso-positivo do guardrail OOD (ROC-like).

Varre o limiar do detector OOD (distancia de Mahalanobis treinada nas 4 classes
conhecidas) e, para cada limiar, mede:
  - DETECCAO do zero-day: fracao de fluxos do ataque marcados como ameaca
    = (LLM diz != BENIGN) OU (OOD dispara)
  - FALSO POSITIVO: fracao de fluxos BENIGN reais marcados como ameaca
    = (LLM diz != BENIGN) OU (OOD dispara)

Usa so dados ja existentes (predicoes do LLaMA logadas + features dos jsonl).
"""

import json
import re
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TRAIN_CSV = ROOT / "Multiclasses" / "datasets" / "UDPLag_balanced_1873_each.csv"
OUT = HERE / "results" / "guardrail_detection_fp_curve.png"

FEATURES = ["Min Packet Length", "Avg Fwd Segment Size", "Flow Bytes/s",
            "URG Flag Count", "Fwd Packets/s"]
NUMBER = r"([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)"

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


def feats(user):
    def g(name):
        return float(re.search(rf"{re.escape(name)}:\s*{NUMBER}", user, re.I).group(1))
    return [g(f) for f in FEATURES]


def load(jsonl_path, log_path):
    recs = [json.loads(l) for l in open(jsonl_path, encoding="utf-8") if l.strip()]
    log = json.loads(Path(log_path).read_text(encoding="utf-8"))
    return [(feats(r["messages"][1]["content"]), lg["true_label"], lg["predicted"])
            for r, lg in zip(recs, log)]


def tf(X):
    X = np.asarray(X, float).copy()
    X[:, [2, 4]] = np.log1p(np.clip(X[:, [2, 4]], 0, None))
    return X


def main():
    df = pd.read_csv(TRAIN_CSV)
    df.columns = [c.strip() for c in df.columns]
    Xtr = df[FEATURES].replace([np.inf, -np.inf], np.nan)
    Xtr = Xtr.fillna(Xtr.median()).values
    Z = tf(Xtr)
    mu = Z.mean(axis=0)
    cov_inv = np.linalg.pinv(np.cov(Z, rowvar=False) + np.eye(Z.shape[1]) * 1e-6)

    def maha(Xraw):
        d = tf(Xraw) - mu
        return np.einsum("ij,jk,ik->i", d, cov_inv, d)

    # BENIGN (compartilhado) com predicoes do LLM
    base_rows = load(*SCENARIOS["LDAP"][:2])
    ben = [(r[0], r[2]) for r in base_rows if r[1] == "BENIGN"]
    ben_maha = maha([x for x, _ in ben])
    ben_llm_threat = np.array([p != "BENIGN" for _, p in ben])

    # limiares varridos (escala de distancia^2)
    alld = [ben_maha]
    scen_data = {}
    for name, (jp, lp, atk) in SCENARIOS.items():
        rows = [r for r in load(jp, lp) if r[1] == atk]
        dist = maha([r[0] for r in rows])
        llm_threat = np.array([r[2] != "BENIGN" for r in rows])
        scen_data[name] = (dist, llm_threat)
        alld.append(dist)
    hi = np.quantile(np.concatenate(alld), 0.999)
    thrs = np.concatenate([[-1], np.linspace(0, hi, 400), [1e18]])

    def fp_at(t):
        return np.mean(ben_llm_threat | (ben_maha > t)) * 100

    fps = np.array([fp_at(t) for t in thrs])

    plt.figure(figsize=(8, 6.5))
    colors = {"NTP": "#555", "LDAP": "#d62728", "SNMP": "#2ca02c",
              "MSSQL": "#1f77b4", "TFTP": "#9467bd"}
    rows_tbl = []
    for name, (dist, llm_threat) in scen_data.items():
        det = np.array([np.mean(llm_threat | (dist > t)) * 100 for t in thrs])
        plt.plot(fps, det, label=name, color=colors[name], lw=2)
        # ponto LLM-only (gate desligado)
        plt.scatter([fp_at(1e18)], [det[-1]], color=colors[name], s=25, zorder=5)
        # deteccao em alguns pontos de FP
        rows_tbl.append((name, det, llm_threat.mean() * 100))

    plt.scatter([], [], color="k", s=25, label="LLM sozinho (gate off)")
    plt.xlabel("Falso positivo sobre BENIGN conhecido (%)")
    plt.ylabel("Detecção do zero-day (%)")
    plt.title("Guardrail OOD (Mahalanobis) — Detecção × Falso Positivo\n"
              "por tipo de ataque zero-day")
    plt.xlim(0, 30)
    plt.ylim(0, 102)
    plt.grid(alpha=0.3)
    plt.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig(OUT, dpi=150)
    plt.close()
    print(f"[PNG] {OUT}")

    # tabela: deteccao em FP ~ 1,5,10%
    print(f"\n{'ataque':<8}{'LLM-only':>10}", end="")
    targets = [1, 5, 10]
    for fp in targets:
        print(f"{'FP='+str(fp)+'%':>9}", end="")
    print()
    for name, det, llm_only in rows_tbl:
        print(f"{name:<8}{llm_only:>9.1f}%", end="")
        for fp in targets:
            idx = int(np.argmin(np.abs(fps - fp)))
            print(f"{det[idx]:>8.1f}%", end="")
        print()


if __name__ == "__main__":
    main()
