# -*- coding: utf-8 -*-
"""
Pipeline automatizado de teste Zero-Day para o GenGuardian multiclasses.

Compara o LLaMA 3.2-1B fine-tuned contra Random Forest e XGBoost em ataques
que o modelo NUNCA viu no treino (treino = BENIGN, Syn, UDP, UDPLag).

Mesmas 5 features do experimento principal multiclasses:
    Min Packet Length, Avg Fwd Segment Size, Flow Bytes/s,
    URG Flag Count, Fwd Packets/s

Etapas por ataque:
  1. Extrai 375 amostras do ataque a partir dos ZIPs do CICDDoS2019 (em Downloads),
     lendo apenas um PREFIXO do CSV (nunca extrai o zip inteiro).
  2. Monta o conjunto de teste balanceado: 1500 amostras base
     (375 BENIGN/Syn/UDP/UDPLag, reaproveitadas do teste multiclasses) + 375 do ataque.
  3. Gera o .jsonl (para o LLaMA via API) e o DataFrame tabular (para RF/XGBoost).
  4. Treina RF + XGBoost no dataset de treino e avalia no teste zero-day.
  5. (opcional) Avalia o LLaMA via API http://localhost:3000/ia (servidor precisa estar no ar).
  6. Salva relatorios, matrizes de confusao (PNG) e a figura comparativa de 3 paineis.

Uso:
    python zero_day_pipeline.py --attack LDAP --baselines
    python zero_day_pipeline.py --attack LDAP --llama      # requer server_multiclass.py no ar
    python zero_day_pipeline.py --attack LDAP --figure
    python zero_day_pipeline.py --all --baselines
"""

import argparse
import io
import json
import os
import re
import time
import zipfile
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

# ============================================================
# CONFIG
# ============================================================
HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent
DOWNLOADS = Path(os.path.expanduser("~")) / "Downloads"

TRAIN_CSV = PROJECT_ROOT / "Multiclasses" / "datasets" / "UDPLag_balanced_1873_each.csv"
BASE_TEST_JSONL = PROJECT_ROOT / "ZeroDayNtp" / "test_dataset_multiclass_with_ntp.jsonl"

DATASETS_DIR = HERE / "datasets"
RESULTS_DIR = HERE / "results"
LOGS_DIR = PROJECT_ROOT / "logs"  # convencao: logs/multiclass_test_log_finetuned_<cenario>.json
DATASETS_DIR.mkdir(exist_ok=True)
RESULTS_DIR.mkdir(exist_ok=True)
LOGS_DIR.mkdir(exist_ok=True)

FEATURES = [
    "Min Packet Length",
    "Avg Fwd Segment Size",
    "Flow Bytes/s",
    "URG Flag Count",
    "Fwd Packets/s",
]
TRAINED_LABELS = ["BENIGN", "Syn", "UDP", "UDPLag"]
RANDOM_SEED = 42
N_SAMPLES = 375
PREFIX_ROWS = 150000  # prefixo lido de cada CSV grande (nunca o arquivo inteiro)
API_URL = "http://localhost:3000/ia"
SERVER_LOG = PROJECT_ROOT / "multiclass.requests.log"  # log de requisicoes do servidor

# Ataques zero-day disponiveis nos ZIPs (nome -> origem)
ATTACKS = {
    "LDAP": dict(zip="CSV-01-12.zip", entry="01-12/DrDoS_LDAP.csv", label="DrDoS_LDAP"),
    "SNMP": dict(zip="CSV-01-12.zip", entry="01-12/DrDoS_SNMP.csv", label="DrDoS_SNMP"),
    "TFTP": dict(zip="CSV-01-12.zip", entry="01-12/TFTP.csv", label="TFTP"),
    # extras caso queira trocar:
    "DNS": dict(zip="CSV-01-12.zip", entry="01-12/DrDoS_DNS.csv", label="DrDoS_DNS"),
    "MSSQL": dict(zip="CSV-01-12.zip", entry="01-12/DrDoS_MSSQL.csv", label="DrDoS_MSSQL"),
    "NetBIOS": dict(zip="CSV-01-12.zip", entry="01-12/DrDoS_NetBIOS.csv", label="DrDoS_NetBIOS"),
    "SSDP": dict(zip="CSV-01-12.zip", entry="01-12/DrDoS_SSDP.csv", label="DrDoS_SSDP"),
    "Portmap": dict(zip="CSV-03-11.zip", entry="03-11/Portmap.csv", label="Portmap"),
}

USER_TEMPLATE = (
    "Analyze the following network flow and classify it.\n\n"
    "Flow features:\n"
    "- Min Packet Length: {min_pkt} bytes\n"
    "- Avg Fwd Segment Size: {avg_fwd} bytes\n"
    "- Flow Bytes/s: {flow_bytes}\n"
    "- URG Flag Count: {urg}\n"
    "- Fwd Packets/s: {fwd_pps}\n\n"
    'Respond ONLY with JSON: '
    '{{"classification": "BENIGN" or "UDPLag" or "UDP" or "Syn"}}'
)

NUMBER = r"([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)"


# ============================================================
# HELPERS
# ============================================================
def labels_for(attack):
    return TRAINED_LABELS + [attack]


def build_user_message(row):
    return USER_TEMPLATE.format(
        min_pkt=round(float(row["Min Packet Length"]), 2),
        avg_fwd=round(float(row["Avg Fwd Segment Size"]), 2),
        flow_bytes=round(float(row["Flow Bytes/s"]), 2),
        urg=round(float(row["URG Flag Count"]), 2),
        fwd_pps=round(float(row["Fwd Packets/s"]), 2),
    )


def parse_features_from_user(user_content):
    def grab(name):
        m = re.search(rf"{re.escape(name)}:\s*{NUMBER}", user_content, re.IGNORECASE)
        return float(m.group(1))
    return {
        "Min Packet Length": grab("Min Packet Length"),
        "Avg Fwd Segment Size": grab("Avg Fwd Segment Size"),
        "Flow Bytes/s": grab("Flow Bytes/s"),
        "URG Flag Count": grab("URG Flag Count"),
        "Fwd Packets/s": grab("Fwd Packets/s"),
    }


def load_base(exclude_label="NTP"):
    """Retorna (system_prompt, base_records, base_feature_df) das 1500 amostras
    BENIGN/Syn/UDP/UDPLag do teste multiclasses (exclui o ataque anterior)."""
    records, rows = [], []
    system_prompt = None
    with open(BASE_TEST_JSONL, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            rec = json.loads(line)
            msgs = {m["role"]: m["content"] for m in rec["messages"]}
            label = json.loads(msgs["assistant"])["classification"]
            if label == exclude_label:
                continue
            if system_prompt is None:
                system_prompt = msgs["system"]
            records.append(rec)
            feats = parse_features_from_user(msgs["user"])
            feats["Label"] = label
            rows.append(feats)
    return system_prompt, records, pd.DataFrame(rows, columns=FEATURES + ["Label"])


def extract_attack_samples(attack, n=N_SAMPLES):
    cfg = ATTACKS[attack]
    zip_path = DOWNLOADS / cfg["zip"]
    with zipfile.ZipFile(zip_path) as zf:
        with zf.open(cfg["entry"]) as raw:
            text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace")
            df = pd.read_csv(text, nrows=PREFIX_ROWS, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    df["Label"] = df["Label"].astype(str).str.strip()
    df = df[df["Label"] == cfg["label"]].copy()
    for f in FEATURES:
        df[f] = pd.to_numeric(df[f], errors="coerce")
    df[FEATURES] = df[FEATURES].replace([np.inf, -np.inf], np.nan)
    df = df[~df[FEATURES].isna().any(axis=1)].copy()
    if len(df) < n:
        raise ValueError(f"{attack}: so {len(df)} amostras validas (precisa {n}).")
    sample = df.sample(n=n, random_state=RANDOM_SEED, replace=False).reset_index(drop=True)
    sample[FEATURES] = sample[FEATURES].round(2)
    sample["Label"] = attack
    return sample[FEATURES + ["Label"]]


def build_test_set(attack):
    """Gera o jsonl de teste e o DataFrame tabular (1500 base + 375 ataque)."""
    system_prompt, base_records, base_df = load_base()
    attack_df = extract_attack_samples(attack)

    jsonl_path = DATASETS_DIR / f"test_multiclass_with_{attack}.jsonl"
    with open(jsonl_path, "w", encoding="utf-8") as out:
        for rec in base_records:
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
        for _, row in attack_df.iterrows():
            rec = {
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": build_user_message(row)},
                    {"role": "assistant",
                     "content": json.dumps({"classification": attack})},
                ]
            }
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")

    test_df = pd.concat([base_df, attack_df], ignore_index=True)
    print(f"[jsonl] {jsonl_path}  ({len(base_df)} base + {len(attack_df)} {attack})")
    return jsonl_path, test_df


def train_baselines():
    df = pd.read_csv(TRAIN_CSV)
    df.columns = [c.strip() for c in df.columns]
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
    return imputer, rf, xgb, le


def save_confusion(cm, labels, title, filename):
    plt.figure(figsize=(8, 6))
    sns.heatmap(pd.DataFrame(cm, index=labels, columns=labels),
                annot=True, fmt="d", cmap="Blues")
    plt.title(title)
    plt.xlabel("Predito")
    plt.ylabel("Real")
    plt.tight_layout()
    out = RESULTS_DIR / filename
    plt.savefig(out, dpi=150)
    plt.close()
    return out


def leak_summary(cm, labels, attack):
    """Resumo: para onde o ataque zero-day (ultima linha) foi classificado."""
    idx = labels.index(attack)
    row = cm[idx]
    total = row.sum()
    benign = row[labels.index("BENIGN")]
    as_attack = total - benign  # qualquer coisa != BENIGN = flagrado como ataque
    return {
        "total": int(total),
        "to_BENIGN_unsafe": int(benign),
        "flagged_as_attack": int(as_attack),
        "flagged_pct": round(100 * as_attack / total, 1),
        "distribution": {labels[j]: int(row[j]) for j in range(len(labels))},
    }


# ============================================================
# COMANDOS
# ============================================================
def run_baselines(attack):
    labels = labels_for(attack)
    jsonl_path, test_df = build_test_set(attack)
    imputer, rf, xgb, le = train_baselines()

    X_zero = pd.DataFrame(
        imputer.transform(test_df[FEATURES].replace([np.inf, -np.inf], np.nan)),
        columns=FEATURES,
    )
    y_zero = test_df["Label"]

    out = {"attack": attack, "n_samples": int(len(test_df))}
    for name, pred in [
        ("random_forest", rf.predict(X_zero)),
        ("xgboost", le.inverse_transform(xgb.predict(X_zero).astype(int))),
    ]:
        print(f"\n===== {name.upper()} - ZERO-DAY {attack} =====")
        print(classification_report(y_zero, pred, labels=labels,
                                    zero_division=0, digits=4))
        cm = confusion_matrix(y_zero, pred, labels=labels)
        png = save_confusion(cm, labels, f"{name} - Zero-Day {attack}",
                             f"cm_{name}_{attack}.png")
        leak = leak_summary(cm, labels, attack)
        print(f"  {attack} -> {leak['distribution']} | flagrado como ataque: "
              f"{leak['flagged_pct']}% | vazou p/ BENIGN: {leak['to_BENIGN_unsafe']}")
        out[name] = {"cm": cm.tolist(), "leak": leak, "png": str(png)}

    (RESULTS_DIR / f"baselines_{attack}.json").write_text(
        json.dumps(out, indent=2), encoding="utf-8")
    print(f"\n[ok] resultados salvos em results/baselines_{attack}.json")


def load_base_predictions():
    """Predicoes base (1500 BENIGN/Syn/UDP/UDPLag) cacheadas. O modelo e
    deterministico na pratica (0 divergencia nas 1500 base entre cenarios),
    entao reaproveita-las produz matriz de confusao IDENTICA a um run completo,
    sem re-rodar 1500 fluxos por ataque (~5x mais rapido)."""
    cache = RESULTS_DIR / "base_predictions_cache.json"
    if cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))
    for f in sorted(LOGS_DIR.glob("multiclass_test_log_finetuned_*.json")):
        data = json.loads(f.read_text(encoding="utf-8"))
        base = [e for e in data if e["true_label"] in TRAINED_LABELS]
        if len(base) == 1500:
            cache.write_text(json.dumps(base, indent=2, ensure_ascii=False),
                             encoding="utf-8")
            print(f"  [reuse-base] cache criado a partir de {f.name} (1500 base)")
            return base
    raise RuntimeError(
        "reuse-base: nenhum log existente com 1500 base para cachear. "
        "Rode um cenario completo primeiro (sem --reuse-base).")


def run_llama(attack, reuse_base=False):
    import requests
    import shutil
    labels = labels_for(attack)
    scenario = attack.lower()
    jsonl_path = DATASETS_DIR / f"test_multiclass_with_{attack}.jsonl"
    if not jsonl_path.exists():
        build_test_set(attack)

    # isola o log de RECURSOS do servidor para ESTE cenario (CPU/GPU/latencia):
    # arquiva o que existir (cumulativo/antigo) para comecar limpo.
    if SERVER_LOG.exists():
        archive = RESULTS_DIR / f"_requests_archive_{int(time.time())}.log"
        SERVER_LOG.rename(archive)
        print(f"  [server-log] log anterior arquivado em {archive.name}")

    scenario_req_log = PROJECT_ROOT / f"multiclass.requests.{scenario}.log"
    log_path = LOGS_DIR / f"multiclass_test_log_finetuned_{scenario}.json"

    all_records = [json.loads(l) for l in open(jsonl_path, encoding="utf-8") if l.strip()]
    if reuse_base:
        base_log = load_base_predictions()
        send = [r for r in all_records
                if json.loads(r["messages"][2]["content"])["classification"] == attack]
        print(f"  [reuse-base] enviando so {len(send)} fluxos do ataque "
              f"(base de {len(base_log)} reaproveitada). Resource log = so o ataque.",
              flush=True)
    else:
        base_log = []
        send = all_records

    valid = set(labels)
    total = len(send)
    attack_log = []
    t0 = time.time()
    print(f"  enviando {total} fluxos para o modelo ({scenario})...", flush=True)
    for i, rec in enumerate(send):
        true = json.loads(rec["messages"][2]["content"])["classification"]
        user = rec["messages"][1]["content"]
        try:
            r = requests.post(API_URL, json=[user], timeout=120).json()
            pred = r.get("result", {}).get("classification", "BENIGN")
            if pred not in valid:
                pred = "BENIGN"
        except Exception as e:
            pred, r = "BENIGN", {"error": str(e)}
        attack_log.append({"true_label": true, "predicted": pred, "raw_response": r})

        done = i + 1
        if done % 25 == 0 or done == total:
            rate = (time.time() - t0) / done
            eta = rate * (total - done)
            print(f"  {done}/{total} ({done/total:.0%}) | {rate:.2f}s/req | "
                  f"ETA {eta/60:.1f} min", flush=True)
        # espelha o log de recursos AO VIVO e salva parcial do log de classificacao
        if done % 50 == 0 or done == total:
            if SERVER_LOG.exists():
                shutil.copy2(SERVER_LOG, scenario_req_log)
            combined = base_log + attack_log
            log_path.write_text(
                json.dumps([{"flow_id": j, **e} for j, e in enumerate(combined)],
                           indent=2, ensure_ascii=False), encoding="utf-8")

    # combina base cacheada (se houver) + ataque, reindexando flow_id
    log = [{"flow_id": j, **e} for j, e in enumerate(base_log + attack_log)]
    y_true = [e["true_label"] for e in log]
    y_pred = [e["predicted"] for e in log]
    log_path.write_text(json.dumps(log, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n===== LLaMA - ZERO-DAY {attack} =====")
    print(classification_report(y_true, y_pred, labels=labels, zero_division=0, digits=4))
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    save_confusion(cm, labels, f"LLaMA 3.2-1B - Zero-Day {attack}", f"cm_llama_{attack}.png")
    print(f"[ok] log de classificacao salvo em {log_path}")

    # finaliza o log de RECURSOS do cenario: multiclass.requests.<cenario>.log
    if SERVER_LOG.exists():
        if scenario_req_log.exists():
            scenario_req_log.unlink()
        SERVER_LOG.rename(scenario_req_log)
        print(f"  [server-log] recursos (CPU/GPU/latencia): {scenario_req_log.name}")


def build_figure(attack):
    labels = labels_for(attack)
    base = json.loads((RESULTS_DIR / f"baselines_{attack}.json").read_text())
    panels = []

    llama_log = LOGS_DIR / f"multiclass_test_log_finetuned_{attack.lower()}.json"
    if llama_log.exists():
        data = json.loads(llama_log.read_text(encoding="utf-8"))
        cm = confusion_matrix([d["true_label"] for d in data],
                              [d["predicted"] for d in data], labels=labels)
        panels.append(("LLaMA 3.2-1B Finetuned", cm))
    panels.append(("Random Forest", np.array(base["random_forest"]["cm"])))
    panels.append(("XGBoost", np.array(base["xgboost"]["cm"])))

    fig, axes = plt.subplots(1, len(panels), figsize=(7 * len(panels), 6))
    if len(panels) == 1:
        axes = [axes]
    for ax, (title, cm) in zip(axes, panels):
        sns.heatmap(pd.DataFrame(cm, index=labels, columns=labels),
                    annot=True, fmt="d", cmap="Blues", ax=ax, cbar=False)
        ax.set_title(f"{title}\nAccuracy = {np.trace(cm)/cm.sum():.2%}")
        ax.set_xlabel("Predito")
        ax.set_ylabel("Real")
    fig.suptitle(f"Zero-Day {attack} — LLaMA vs Random Forest vs XGBoost",
                 fontsize=15, y=1.02)
    plt.tight_layout()
    out = RESULTS_DIR / f"comparison_zero_day_{attack}.png"
    plt.savefig(out, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"[PNG] {out}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack", choices=list(ATTACKS))
    ap.add_argument("--all", action="store_true",
                    help="roda nos 3 ataques principais (LDAP, SNMP, TFTP)")
    ap.add_argument("--baselines", action="store_true")
    ap.add_argument("--llama", action="store_true")
    ap.add_argument("--figure", action="store_true")
    ap.add_argument("--reuse-base", dest="reuse_base", action="store_true",
                    help="reaproveita as 1500 predicoes base (deterministicas); "
                         "envia so os 375 fluxos do ataque (~5x mais rapido)")
    args = ap.parse_args()

    targets = ["LDAP", "SNMP", "TFTP"] if args.all else [args.attack]
    if not any([args.baselines, args.llama, args.figure]):
        args.baselines = True
    for atk in targets:
        print(f"\n########## {atk} ##########")
        if args.baselines:
            run_baselines(atk)
        if args.llama:
            run_llama(atk, reuse_base=args.reuse_base)
        if args.figure:
            build_figure(atk)


if __name__ == "__main__":
    main()
