# -*- coding: utf-8 -*-
"""Analisa as features dos candidatos a zero-day e compara com os centroides
das classes de treino (UDP, UDPLag, Syn, BENIGN).

Objetivo: escolher ataques zero-day que estressem a generalizacao de formas
diferentes, olhando as 5 features usadas pelo modelo.
"""

import io
import os
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TRAIN_CSV = PROJECT_ROOT / "Multiclasses" / "datasets" / "UDPLag_balanced_1873_each.csv"
DOWNLOADS = Path(os.path.expanduser("~")) / "Downloads"

FEATURES = [
    "Min Packet Length",
    "Avg Fwd Segment Size",
    "Flow Bytes/s",
    "URG Flag Count",
    "Fwd Packets/s",
]

# (zip, entry, label_value_no_arquivo, nome_curto)
CANDIDATES = [
    ("CSV-01-12.zip", "01-12/DrDoS_DNS.csv", "DrDoS_DNS", "DNS"),
    ("CSV-01-12.zip", "01-12/DrDoS_LDAP.csv", "DrDoS_LDAP", "LDAP"),
    ("CSV-01-12.zip", "01-12/DrDoS_MSSQL.csv", "DrDoS_MSSQL", "MSSQL"),
    ("CSV-01-12.zip", "01-12/DrDoS_NetBIOS.csv", "DrDoS_NetBIOS", "NetBIOS"),
    ("CSV-01-12.zip", "01-12/DrDoS_SNMP.csv", "DrDoS_SNMP", "SNMP"),
    ("CSV-01-12.zip", "01-12/DrDoS_SSDP.csv", "DrDoS_SSDP", "SSDP"),
    ("CSV-01-12.zip", "01-12/TFTP.csv", "TFTP", "TFTP"),
    ("CSV-03-11.zip", "03-11/Portmap.csv", "Portmap", "Portmap"),
]

SAMPLE_ROWS = 120000  # linhas lidas do topo de cada arquivo


def norm(cols):
    return [c.strip() for c in cols]


def read_sample(zip_path, entry, nrows):
    with zipfile.ZipFile(zip_path) as zf:
        with zf.open(entry) as raw:
            text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace")
            df = pd.read_csv(text, nrows=nrows, low_memory=False)
    df.columns = norm(df.columns)
    return df


def feature_summary(df):
    sub = df[FEATURES].replace([np.inf, -np.inf], np.nan)
    for f in FEATURES:
        sub[f] = pd.to_numeric(sub[f], errors="coerce")
    return sub.median()


def main():
    pd.set_option("display.width", 200)
    pd.set_option("display.max_columns", 20)

    # ---- centroides de treino ----
    train = pd.read_csv(TRAIN_CSV)
    train.columns = norm(train.columns)
    print("===== CENTROIDES DE TREINO (mediana por classe) =====")
    train_centroids = train.groupby("Label")[FEATURES].median()
    print(train_centroids.to_string())
    print()

    # ---- candidatos ----
    rows = []
    for zip_name, entry, label_val, short in CANDIDATES:
        zip_path = DOWNLOADS / zip_name
        try:
            df = read_sample(zip_path, entry, SAMPLE_ROWS)
            label_col = "Label"
            df[label_col] = df[label_col].astype(str).str.strip()
            dist = df[label_col].value_counts().to_dict()
            attack = df[df[label_col] == label_val]
            n_attack = len(attack)
            med = feature_summary(attack) if n_attack else pd.Series(dtype=float)
            print(f"--- {short} ({label_val}) | linhas lidas={len(df)} | "
                  f"amostras do ataque={n_attack}")
            print(f"    distribuicao no topo: {dist}")
            if n_attack:
                rows.append({"attack": short, **{f: med[f] for f in FEATURES},
                             "n": n_attack})
        except Exception as e:
            print(f"!! erro em {short}: {e}")
        print()

    print("===== MEDIANAS DAS FEATURES POR ATAQUE CANDIDATO =====")
    summary = pd.DataFrame(rows).set_index("attack")
    print(summary.to_string())


if __name__ == "__main__":
    main()
