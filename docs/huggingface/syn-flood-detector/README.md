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

# GenGuardian — SYN Flood detector (Llama 3.2 1B, GGUF Q4_K_M)

Binary classifier that labels a network flow as `BENIGN` or `SYN` (SYN flood). It is Llama 3.2 1B Instruct fine-tuned with QLoRA on flow features from CICDDoS2019 and exported to GGUF for local inference with [Ollama](https://ollama.com) or llama.cpp.

> Research prototype from an undergraduate thesis (CEFET/RJ, 2026). It is **not** a production-ready intrusion detection system. Evaluate it on your own traffic before relying on it.

## Usage

Use **greedy decoding (temperature 0)**. The `Modelfile` in this repository already sets `temperature 0` and `top_k 1`; if you run the GGUF with another tool, set the same values.

```bash
ollama create genguardian-syn -f Modelfile
ollama run genguardian-syn
```

The model was trained with this exact prompt format (system + user), and answers only with JSON:

```text
SYSTEM: You are a network security analyst specialized in detecting SYN TCP flooding DDoS attacks. Analyze network flow features and respond only with a valid JSON object with the field 'classification', which must be exactly 'BENIGN' or 'SYN'.

USER: Analyze the following network flow and classify it as BENIGN or SYN DoS attack.

Flow features:
- Flow Duration: 107.0 µs
- Flow Packets/s: 37383.18
- Avg Fwd Segment Size: 6.0 bytes
- Average Packet Size: 7.5 bytes
- Init_Win_bytes_forward: 5840.0 bytes

Respond ONLY with JSON: {"classification": "BENIGN" or "SYN"}

ASSISTANT: {"classification": "SYN"}
```

Features (CICFlowMeter): Flow Duration, Flow Packets/s, Avg Fwd Segment Size, Average Packet Size, Init_Win_bytes_forward.

## Training

| | |
|---|---|
| Base model | Llama 3.2 1B Instruct |
| Method | QLoRA (4-bit), loss only on the assistant answer |
| LoRA | r = 16, alpha = 16, all attention and MLP projections |
| Trainable parameters | 11,272,192 (0.90% of 1,247,086,592) |
| Epochs / steps | 3 / 1,935 |
| Batch size | 16 effective (4 × 4 gradient accumulation) |
| Learning rate | 2e-4, cosine schedule, AdamW 8-bit |
| Max sequence length | 512 tokens |
| Hardware | Google Colab, NVIDIA Tesla T4 |
| Data | CICDDoS2019 (day 03-11), undersampled to 50/50: 14,320 flows |
| Split | stratified 80/20: 11,456 train (10% held out for validation) and 2,864 test |

## Evaluation

Test set: 2,864 flows (1,432 BENIGN, 1,432 SYN), not seen during training. Results from the thesis (March 2026).

| Class | Precision | Recall | F1 |
|---|---|---|---|
| BENIGN | 0.9993 | 0.9986 | 0.9990 |
| SYN | 0.9986 | 0.9993 | 0.9990 |

Accuracy: **99.90%** (2 false positives, 1 false negative). The base model without fine-tuning scored about 50% on the same data.

## Limitations

- Trained and tested on a single dataset (CICDDoS2019), whose attack and benign flows come from a lab setup. Real traffic can differ.
- It only knows two classes. Other attack types are not part of its vocabulary.
- Features must be computed like CICFlowMeter does, and written with the prompt format above.

## License

Built with Llama. This model is a derivative of Llama 3.2 and is distributed under the [Llama 3.2 Community License](https://www.llama.com/llama3_2/license/).

## Project

Code, training notebooks, experiments and a dashboard: <https://github.com/P3dream/detect-dos-attacks-with-llama>

Author: Pedro Carneiro Pizzi (CEFET/RJ). Advisor: Prof. Dalbert Matos Mascarenhas.
