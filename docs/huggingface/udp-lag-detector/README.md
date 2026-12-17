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

# GenGuardian — UDPLag detector (Llama 3.2 1B, GGUF Q4_K_M)

Binary classifier that labels a network flow as `BENIGN` or `UDPLag`. It is Llama 3.2 1B Instruct fine-tuned with QLoRA on flow features from CICDDoS2019 and exported to GGUF for local inference with [Ollama](https://ollama.com) or llama.cpp.

> Research prototype from an undergraduate thesis (CEFET/RJ, 2026). It is **not** a production-ready intrusion detection system. Evaluate it on your own traffic before relying on it.

## Usage

Use **greedy decoding (temperature 0)**. The `Modelfile` in this repository sets `temperature 0` and `top_k 1`; if you run the GGUF with another tool, set the same values.

```bash
ollama create genguardian-udplag -f Modelfile
ollama run genguardian-udplag
```

Prompt format used in training (system + user), with a JSON-only answer:

```text
SYSTEM: You are a network security analyst specialized in detecting UDPLag DDoS attacks. Analyze network flow features and respond only with a valid JSON object containing the field 'classification', which must be either 'BENIGN' or 'UDPLag'.

USER: You are analyzing a captured network flow.

Features:
Min Packet Length=0.0, Avg Fwd Segment Size=134.11, Flow Bytes/s=769.81, URG Flag Count=0.0, Fwd Packets/s=2.48

Respond with JSON only: {"classification": "BENIGN" or "UDPLag"}

ASSISTANT: {"classification": "UDPLag"}
```

Features (CICFlowMeter): Min Packet Length, Avg Fwd Segment Size, Flow Bytes/s, URG Flag Count, Fwd Packets/s. They were picked by Pearson correlation with the label (0.918, 0.721, 0.727, 0.456 and 0.335 respectively), dropping redundant ones.

## Training

Same recipe as the SYN model (QLoRA 4-bit, r = 16, 3 epochs, learning rate 2e-4, effective batch 16, 512 tokens, Colab T4), with different data:

| | |
|---|---|
| Base model | Llama 3.2 1B Instruct |
| Data | CICDDoS2019, 20% subset, undersampled to 50/50: 1,873 flows per class (3,746) |
| Split | stratified 80/20: 750 test flows (375 per class) |

## Evaluation

Results from the thesis (March 2026), on 750 flows not seen during training.

| Class | Precision | Recall | F1 |
|---|---|---|---|
| BENIGN | 0.984 | 0.987 | 0.985 |
| UDPLag | 0.987 | 0.984 | 0.985 |

Accuracy: **98.53%** (370 correct BENIGN, 369 correct UDPLag).

## Limitations

- Single dataset (CICDDoS2019) and a small training set (3,746 flows).
- Two classes only. Other UDP-based attacks are not part of what it learned.
- This card documents the thesis version. The repository was updated on 2026-04-29, so check the commit history if you need to know exactly which weights were evaluated.

## License

Built with Llama. This model is a derivative of Llama 3.2 and is distributed under the [Llama 3.2 Community License](https://www.llama.com/llama3_2/license/).

## Project

Code, training notebooks, experiments and a dashboard: <https://github.com/P3dream/detect-dos-attacks-with-llama>

Author: Pedro Carneiro Pizzi (CEFET/RJ). Advisor: Prof. Dalbert Matos Mascarenhas.
