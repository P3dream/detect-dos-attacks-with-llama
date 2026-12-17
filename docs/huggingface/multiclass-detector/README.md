---
license: llama3.2
library_name: gguf
base_model: meta-llama/Llama-3.2-1B-Instruct
language:
- en
pipeline_tag: text-generation
tags:
- gguf
- llama
- llama-3.2
- ollama
- qlora
- unsloth
- network-security
- intrusion-detection
- ddos
- cicddos2019
---

# GenGuardian — multiclass DDoS detector (Llama 3.2 1B, GGUF Q4_K_M)

Classifies a network flow as `BENIGN`, `Syn`, `UDP` or `UDPLag`. It is Llama 3.2 1B Instruct fine-tuned with QLoRA on flow features from CICDDoS2019 and exported to GGUF for local inference with [Ollama](https://ollama.com) or llama.cpp.

> Research prototype from an undergraduate thesis (CEFET/RJ, 2026). It is **not** a production-ready intrusion detection system. Evaluate it on your own traffic before relying on it.

## Usage

Use **greedy decoding (temperature 0)**. The `Modelfile` in this repository sets `temperature 0.0` and `top_k 1`; if you run the GGUF with another tool, set the same values.

```bash
ollama create genguardian-multiclass -f Modelfile
ollama run genguardian-multiclass
```

Prompt format used in training (system + user), with a JSON-only answer:

```text
SYSTEM: You are a network security analyst specialized in detecting DDoS attacks. Analyze the network flow features and respond only with a valid JSON object containing the field 'classification', which must be one of the following: 'BENIGN', 'UDPLag', 'UDP', or 'Syn'.

USER: Analyze the following network flow and classify it.

Flow features:
- Min Packet Length: 375.0 bytes
- Avg Fwd Segment Size: 375.0 bytes
- Flow Bytes/s: 250000000.0
- URG Flag Count: 0.0
- Fwd Packets/s: 666666.67

Respond ONLY with JSON: {"classification": "BENIGN" or "UDPLag" or "UDP" or "Syn"}

ASSISTANT: {"classification": "UDPLag"}
```

Features (CICFlowMeter): Min Packet Length, Avg Fwd Segment Size, Flow Bytes/s, URG Flag Count, Fwd Packets/s.

## Training

Same recipe as the other GenGuardian models (QLoRA 4-bit, r = 16, 3 epochs, learning rate 2e-4, effective batch 16, 512 tokens, Colab T4), with different data:

| | |
|---|---|
| Base model | Llama 3.2 1B Instruct |
| Data | CICDDoS2019, undersampled to the smallest class: 1,873 flows per class (7,492) |
| Split | 5,992 train (1,498 per class) and 1,500 test (375 per class) |

## Evaluation

Results from the thesis (March 2026), on 1,500 flows (375 per class) held out from training.

| Class | Precision | Recall | F1 |
|---|---|---|---|
| BENIGN | 0.98 | 0.99 | 0.98 |
| UDPLag | 0.96 | 0.95 | 0.95 |
| UDP | 0.97 | 0.98 | 0.97 |
| Syn | 0.99 | 0.99 | 0.99 |

Accuracy: **98%**. Most errors are between UDPLag and UDP, which look alike statistically.

## Limitations

- It only knows these four classes. Traffic from attacks it never saw (for example LDAP, MSSQL, NTP, SNMP or TFTP amplification) is not recognised as a new class: it ends up labelled as one of the four, and often as `BENIGN`. Do not use its `BENIGN` answer alone as proof that a flow is safe; combine it with an out-of-distribution check.
- Single dataset (CICDDoS2019) and a small training set.

## License

Built with Llama. This model is a derivative of Llama 3.2 and is distributed under the [Llama 3.2 Community License](https://www.llama.com/llama3_2/license/).

## Project

Code, training notebooks, experiments and a dashboard: <https://github.com/P3dream/detect-dos-attacks-with-llama>

Author: Pedro Carneiro Pizzi (CEFET/RJ). Advisor: Prof. Dalbert Matos Mascarenhas.
