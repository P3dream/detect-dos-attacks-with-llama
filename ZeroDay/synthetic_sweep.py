# -*- coding: utf-8 -*-
"""
Sweep sintetico: isola o efeito do TAMANHO DO PACOTE na decisao do LLM.

Fixa as outras features (Flow Bytes/s, Fwd Packets/s, URG) em niveis definidos
e varre Min Packet Length (= Avg Fwd Segment Size) de 0 a 1500. Para cada ponto
consulta o modelo e registra a classe predita.

Hipotese: sob taxa de ATAQUE, o LLM so classifica como ataque quando o tamanho
do pacote cai na "banda" aprendida (~300-550); nos extremos reverte p/ BENIGN,
MESMO com a taxa gritando ataque -> prova que o tamanho do pacote domina.

Requer o servidor no ar (http://localhost:3000).
"""

import json
import time
from pathlib import Path

import numpy as np
import requests
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
API_URL = "http://localhost:3000/ia"
OUT_PNG = HERE / "results" / "synthetic_sweep_packet_size.png"
OUT_JSON = HERE / "results" / "synthetic_sweep.json"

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
VALID = {"BENIGN", "UDPLag", "UDP", "Syn"}

# (label, Flow Bytes/s, Fwd Packets/s) — niveis de taxa fixados
SETTINGS = [
    ("taxa de ataque (UDPLag)", 2.5e8, 666666.67),
    ("taxa UDP", 1.4e4, 38.0),
    ("taxa benigna", 1.1e4, 96.0),
]
PKT_SIZES = list(range(0, 1501, 25))  # 0..1500 passo 25

# cores por classe predita
CLS_COLOR = {"BENIGN": "#7f7f7f", "Syn": "#ff7f0e",
             "UDP": "#1f77b4", "UDPLag": "#d62728"}


def query(min_pkt, flow_bytes, fwd_pps):
    user = USER_TEMPLATE.format(
        min_pkt=round(float(min_pkt), 2), avg_fwd=round(float(min_pkt), 2),
        flow_bytes=round(float(flow_bytes), 2), urg=0.0,
        fwd_pps=round(float(fwd_pps), 2))
    try:
        r = requests.post(API_URL, json=[user], timeout=120).json()
        pred = r.get("result", {}).get("classification", "BENIGN")
        return pred if pred in VALID else "BENIGN"
    except Exception as e:
        return f"ERR:{e}"


def main():
    results = {}
    total = len(SETTINGS) * len(PKT_SIZES)
    t0 = time.time()
    done = 0
    for label, fb, fpps in SETTINGS:
        preds = []
        for size in PKT_SIZES:
            preds.append(query(size, fb, fpps))
            done += 1
            if done % 15 == 0 or done == total:
                rate = (time.time() - t0) / done
                print(f"  {done}/{total} ({done/total:.0%}) | ETA "
                      f"{rate*(total-done)/60:.1f} min", flush=True)
        results[label] = preds
        OUT_JSON.write_text(json.dumps(
            {"pkt_sizes": PKT_SIZES, "results": results}, indent=2,
            ensure_ascii=False), encoding="utf-8")

    # ---------- figura ----------
    fig, axes = plt.subplots(2, 1, figsize=(11, 8),
                             gridspec_kw={"height_ratios": [2, 1.3]})

    # painel 1: fracao "classificado como ataque" (1=ataque, 0=BENIGN)
    ax = axes[0]
    for label, fb, fpps in SETTINGS:
        y = [0 if p == "BENIGN" else 1 for p in results[label]]
        ax.step(PKT_SIZES, y, where="mid", lw=2, label=label)
    for x, name in [(6, "treino BENIGN/Syn=6"), (330, "treino UDP=330"),
                    (377, "treino UDPLag=377")]:
        ax.axvline(x, color="k", ls=":", alpha=0.4)
    ax.set_yticks([0, 1]); ax.set_yticklabels(["BENIGN", "ataque"])
    ax.set_ylim(-0.15, 1.15)
    ax.set_xlabel("Min Packet Length = Avg Fwd Segment Size (bytes)")
    ax.set_title("Decisão do LLaMA ao variar SÓ o tamanho do pacote\n"
                 "(taxa fixa — mesmo com taxa de ataque, extremos viram BENIGN)")
    ax.legend(loc="center right"); ax.grid(alpha=0.3)

    # painel 2: classe predita (strip colorido) por setting
    ax2 = axes[1]
    for i, (label, fb, fpps) in enumerate(SETTINGS):
        for size, p in zip(PKT_SIZES, results[label]):
            c = CLS_COLOR.get(p, "#000")
            ax2.scatter(size, i, color=c, marker="s", s=60)
    ax2.set_yticks(range(len(SETTINGS)))
    ax2.set_yticklabels([s[0] for s in SETTINGS])
    ax2.set_xlabel("Min Packet Length (bytes)")
    ax2.set_title("Classe predita")
    handles = [plt.Line2D([0], [0], marker="s", ls="", color=c, label=k)
               for k, c in CLS_COLOR.items()]
    ax2.legend(handles=handles, loc="upper right", ncol=4, fontsize=8)
    ax2.grid(alpha=0.3)

    plt.tight_layout()
    plt.savefig(OUT_PNG, dpi=150)
    plt.close()
    print(f"[PNG] {OUT_PNG}")

    # resumo textual das transicoes sob taxa de ataque
    atk = results[SETTINGS[0][0]]
    print("\nSob taxa de ataque — classe por tamanho de pacote:")
    prev = None
    for size, p in zip(PKT_SIZES, atk):
        if p != prev:
            print(f"  pkt>={size:>4}: {p}")
            prev = p


if __name__ == "__main__":
    main()
