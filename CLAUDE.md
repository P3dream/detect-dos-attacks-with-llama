# CLAUDE.md — GenGuardian

Guia de contexto e pipelines para trabalhar neste repositório sem precisar reexplicar.

## O projeto

**GenGuardian** — IDS/IPS que usa um **LLaMA 3.2 (1B) fine-tuned** (QLoRA, 4-bit) para
classificar fluxos de rede do **CICDDoS2019** como benignos ou ataques DDoS.
Tese de bacharelado (CEFET/RJ, 2026) — autor: Pedro Carneiro Pizzi.

Modelos (Hugging Face / Ollama GGUF Q4_K_M):
- `genguardian-syn-1b` — SYN Flood
- `genguardian-udplag-1b` — UDPLag
- `genguardian-multiclass-1b` — multiclasses (**BENIGN / Syn / UDP / UDPLag**)

## As 5 features (SEMPRE use estas no cenário multiclasses/UDPLag)

```
Min Packet Length, Avg Fwd Segment Size, Flow Bytes/s, URG Flag Count, Fwd Packets/s
```

Centróides de treino (mediana por classe, do `Multiclasses/datasets/UDPLag_balanced_1873_each.csv`):

| Classe | Min Pkt Len | Avg Fwd Seg | Flow Bytes/s | URG | Fwd Pkts/s |
|---|---|---|---|---|---|
| BENIGN | 6 | 31 | 1.1e4 | 0 | 96 |
| Syn | 6 | 6 | 4.3e5 | 0 | 35 714 |
| UDP | 330 | 362 | 1.4e4 | 0 | 38 |
| UDPLag | 377 | 377 | 2.5e8 | 0 | 666 667 |

## Rodar o servidor (necessário para avaliar o LLaMA)

```powershell
# 1. Ollama precisa estar rodando com o modelo genguardian-multiclass:latest
# 2. subir a API (FastAPI em http://localhost:3000)
python server_multiclass.py
```
Endpoint: `POST /ia` com corpo `["<user_content>"]` → resposta `{"result": {"classification": ...}}`.
Healthcheck: `GET /test`. Labels válidos de saída: BENIGN, UDPLag, UDP, Syn.

## Ambiente Python

Use o venv do projeto. Pacotes extras instalados para os experimentos de baseline:
`pandas, seaborn, xgboost`.
```powershell
& venv\Scripts\python.exe <script>.py
```
(No bash deste ambiente `python`/`git` não existem — use PowerShell + venv.)

---

## Experimento Zero-Day (objetivo central atual)

**Hipótese:** o LLaMA fine-tuned pode generalizar melhor que modelos clássicos
(Random Forest, XGBoost) em **ataques que nenhum deles viu no treino** (zero-day),
especialmente quando as features caem **fora do range de treino** (árvores não
extrapolam — saturam no valor da folha).

**Baselines:** RF (`n_estimators=200`) e XGBoost (`n_estimators=200, max_depth=6,
lr=0.1`), treinados nas mesmas 5 features, `train_test_split(test_size=0.2,
random_state=42, stratify)`, `SimpleImputer(median)`.

**Conjunto de teste por ataque (balanceado, 1875 amostras):**
1500 base (375 BENIGN/Syn/UDP/UDPLag, reaproveitadas do teste multiclasses)
+ 375 do ataque zero-day. Seed 42, features arredondadas a 2 casas (igual ao jsonl do LLM).

### Dados brutos (CICDDoS2019) — em `~/Downloads`, dentro de ZIPs (NÃO extrair inteiro)

- `CSV-01-12.zip`: DrDoS_DNS, DrDoS_LDAP, DrDoS_MSSQL, DrDoS_NetBIOS, DrDoS_NTP,
  DrDoS_SNMP, DrDoS_SSDP, DrDoS_UDP, TFTP, Syn, UDPLag
- `CSV-03-11.zip`: LDAP, MSSQL, NetBIOS, Portmap, Syn, UDP, UDPLag

> ⚠️ Arquivos de centenas de MB a ~9 GB. Ler **apenas um prefixo** (`nrows`) direto do
> zip stream; nunca extrair o arquivo inteiro. Os ataques dominam o topo dos CSVs.

Medianas das features dos candidatos (regime vs treino):

| Ataque | Min Pkt Len | Flow Bytes/s | Regime |
|---|---|---|---|
| LDAP / DNS | 1472 | 2.9e9 | muito acima do teto |
| MSSQL | 549 | 9.6e8 | acima do teto |
| SSDP | 383 | 7.5e8 | ≈ UDPLag |
| NetBIOS / SNMP / Portmap | 229 | 4.6e8 | entre BENIGN/Syn e UDP |
| TFTP | 0 | 0 | degenerado (abaixo do piso) + taxa extrema |

### Ataques escolhidos (cobrem regimes distintos)
- **NTP** (já testado, pasta `ZeroDayNtp/`) — amplificação UDP.
- **LDAP** — pacotes gigantes (1472), extrapolação **acima** do teto.
- **SNMP** — pacotes pequenos (229), **interpolação ambígua**.
- **TFTP** — features degeneradas (0/0/0), anomalia **fora da distribuição**.

---

## Pipeline automatizado — `ZeroDay/zero_day_pipeline.py`

Parametrizado por ataque. Adicionar novos ataques = nova entrada no dict `ATTACKS`.

```powershell
cd ZeroDay
# 1) baselines (RF+XGBoost) + gera jsonl do LLaMA + matrizes:
& ..\venv\Scripts\python.exe zero_day_pipeline.py --all --baselines
#    (ou --attack LDAP)
# 2) avaliar o LLaMA (servidor PRECISA estar no ar):
& ..\venv\Scripts\python.exe zero_day_pipeline.py --attack LDAP --llama
# 3) figura comparativa de 3 paineis (LLaMA vs RF vs XGBoost):
& ..\venv\Scripts\python.exe zero_day_pipeline.py --attack LDAP --figure
```

Saídas (convenção por **cenário** = nome do ataque em minúsculo, igual ao NTP):
- `ZeroDay/datasets/test_multiclass_with_<ATK>.jsonl` — teste para o LLaMA
- `ZeroDay/results/baselines_<ATK>.json` — matrizes/relatórios RF+XGBoost
- `logs/multiclass_test_log_finetuned_<cenario>.json` — predições do LLaMA (true/pred)
- `multiclass.requests.<cenario>.log` — **log de recursos do servidor** (CPU/GPU/latência),
  um por cenário, isolado automaticamente pelo pipeline. Lido pelo `analyze_log.py`:
  `python analyze_log.py multiclass.requests.<cenario>.log`
- `ZeroDay/results/cm_*_<ATK>.png` — matrizes individuais
- `ZeroDay/results/comparison_zero_day_<ATK>.png` — figura de 3 paineis

### Métrica-chave: "leak" do zero-day
Como nenhum modelo tem a classe zero-day no vocabulário, o recall da classe é sempre 0.
O que importa é **para onde o ataque desconhecido vaza**:
- `flagged_as_attack %` = fração classificada como *algum* ataque (seguro).
- `to_BENIGN_unsafe` = falsos negativos de segurança (ruim).

---

## Resultados até agora

### NTP (pasta `ZeroDayNtp/`)
Accuracy global: LLaMA 77.4% · RF 79.0% · XGBoost 78.8%.
Distribuição do NTP (375): nenhum prevê "NTP" (recall 0 nos três).
- LLaMA → 74.7% flagrado como ataque (95 p/ BENIGN)
- RF → 79.7% (76 p/ BENIGN) · XGBoost → 66.7% (125 p/ BENIGN)
Figura: `confusion_matrix_zero_day_ntp_comparison.png`.

### RESULTADO FINAL — 5 zero-days (fração flagrada como ataque, ↑ melhor)

| Zero-day | Regime | LLaMA | RF | XGBoost | Vencedor |
|---|---|---|---|---|---|
| NTP | amplificação UDP | 74.7% | 79.7% | 66.7% | empate (RF leve) |
| LDAP | pacote 1472 ≫ teto (OOD alto) | **3.5%** | 100% | 100% | clássicos (disparado) |
| MSSQL | pacote 549, acima do teto | 80% | 99.5% | 99.5% | clássicos |
| SNMP | pacote 229 intermediário/ambíguo | **88.3%** | 81.1% | 13.6% | **LLM** |
| TFTP | degenerado 0/0 (OOD baixo) | 0.5% | 1.1% | 0.8% | todos falham |

Distribuição do ataque (375 cada):
- LDAP → LLaMA: 362 BENIGN / 10 UDPLag / 3 UDP · RF e XGB: 375 UDPLag.
- SNMP → LLaMA: 266 UDP / 65 UDPLag / 44 BENIGN · RF: 304 UDPLag/71 BENIGN · XGB: 324 BENIGN.
- TFTP → LLaMA: 373 BENIGN / 2 UDPLag · RF: 371 BENIGN · XGB: 372 BENIGN.

### Conclusão da tese (honesta)
A hipótese "LLM supera clássicos em zero-day" **NÃO se sustenta de forma geral**: o LLaMA
vence só em 1 de 4 (SNMP), perde feio em 1 (LDAP) e empata/fracassa em 2 (NTP, TFTP).
Os dois casos OOD (LDAP, TFTP), que eram a aposta pró-LLM, foram onde o LLM falhou.

> **Padrão central:** o LLaMA manda os DOIS extremos de tamanho de pacote para BENIGN
> (TFTP=0 bytes e LDAP=1472 bytes) e só acerta na faixa intermediária (SNMP=229). Ele
> **não extrapola** além das fronteiras de tamanho das 4 classes de treino — mesma
> fraqueza das árvores. Diferença: a árvore satura na folha mais próxima (no LDAP por
> acaso = ataque); o LLM assume BENIGN no desconhecido. Vantagem do LLM é **situacional**.

### Figuras comparativas (3 paineis cada)
`confusion_matrix_zero_day_ntp_comparison.png` (raiz) e
`ZeroDay/results/comparison_zero_day_{LDAP,MSSQL,SNMP,TFTP}.png`.

### Guardrail OOD (protótipo, sem servidor) — `ZeroDay/guardrail_prototype.py`, `guardrail_curve.py`
Detector OOD treinado só nas 4 classes conhecidas; se o LLM diz BENIGN mas o fluxo é OOD → ameaça.
Isolation Forest pega ataques fora de faixa (LDAP, MSSQL); Mahalanobis pega combinações impossíveis
(TFTP: 0 byte + taxa altíssima). A ~5% de FP sobre BENIGN (Mahalanobis):
LDAP 3.5%→99.7% · TFTP 0.5%→93.3% · MSSQL 80%→95.7% · NTP ~75% · SNMP 88.3% (erros do SNMP não são OOD).
Figura: `ZeroDay/results/guardrail_detection_fp_curve.png`.

### Sweep sintético — `ZeroDay/synthetic_sweep.py` (precisa do servidor)
Varia só Min Packet Length (= Avg Fwd Seg) 0–1500, com 3 níveis de taxa fixos.
Resultado (`results/synthetic_sweep.{json,png}`): **não confirma a "banda" pura por tamanho**.
Com taxa de ataque o LLM marca ataque de ~125 a ~1475 bytes (com buracos BENIGN esparsos:
fronteira fragmentada); só 0–100 e 1500 viram BENIGN. Com taxa UDP há banda ~300–900; com taxa
benigna é sempre BENIGN. Logo o colapso do LDAP real (1472→BENIGN) deve vir do Flow Bytes/s fora
do teto (2.9e9 vs 2.5e8), não do tamanho. Próximo passo: sweep de Flow Bytes/s com pkt=1472.
(O título atual da figura, "extremos viram BENIGN", exagera.)

## Scripts auxiliares (pasta `ZeroDayNtp/`)
- `run_baselines_confusion.py` — RF+XGBoost no NTP (reconstrói CSV do jsonl).
- `combined_confusion_ntp.py` — figura de 3 paineis do NTP.
- `analyze_candidates.py` — amostra prefixos dos ZIPs e compara medianas das features.
- `test_evaluation_finetuned.py` — avaliação original do LLaMA no NTP via API.

---

## Painel web — `web/` (API .NET + front React)

Visualiza os experimentos e simula o fluxo de treino. Detalhes de uso em `web/README.md`.

- **API** `web/api`: ASP.NET Core (.NET 10, minimal API) + EF Core SQLite, porta **5080**. O banco
  (`web/api/Data/*.db`, ignorado pelo git) é só cache: importa `logs/*_test_log_finetuned*.json`,
  `ZeroDay/results/baselines_*.json` e `multiclass.requests*.log`; `--reimport` recria. Testes xUnit em
  `web/api.tests` (`dotnet test web/GenGuardian.sln`, 15 testes).
- **Front** `web/ui`: React 19 + TypeScript + Vite 8, oxlint, sem biblioteca de UI, CSS em `src/index.css`,
  porta **5173** (proxy `/api` → 5080). **Só tema claro.** Rotas por caminho, sem `#`: `/`, `/treino`,
  `/treino/<id>`, `/experimentos`, `/experimentos/<cenario>`, `/execucoes`, `/recursos`
  (`router.ts` + `Link.tsx`).
- **Endpoints**: `/api/experiments`, `/api/executions`, `/api/executions/filters`, `/api/resources`,
  `/api/training/{base-classes,datasets,runs,runs/{id},runs/{id}/cancel}`. Escritas exigem o header
  `X-GenGuardian`.
- **Treino é SIMULADO**: o CSV (CICFlowMeter, colunas aceitas nos dois estilos de nome) é analisado de
  verdade (inválidas, duplicadas, sem rótulo), mas etapas e métricas são inventadas (`Training/Simulation.cs`).
  Configurável: classes (mín. 2), features, quantização (Q4_K_M/Q5_K_M/Q8_0/F16), teste %, seed, balanceamento
  e ponto de partida (modelo base = recomendado, ou continuar de um treino concluído + % de exemplos antigos).
  O treino real (QLoRA no Docker na RTX 2060 6GB) ainda não foi feito; Postgres só faria sentido nele.
- **Cenário "Avulso"** no painel = `multiclass.requests.log` sem renomear; hoje são as 183 chamadas do
  `ZeroDay/synthetic_sweep.py` (sem rótulo real).
- **Coleta de recursos**: `resource_monitor.py` + `server_multiclass.py` (COLLECTOR_VERSION=2) somam o processo
  do Ollama e o filho que roda o modelo. Os logs antigos (versão 1) medem só um processo e não são comparáveis;
  `server_syn.py` e `server_udp_lag.py` ainda usam o método antigo.

### GitHub Pages e CI/CD

- Site: https://p3dream.github.io/detect-dos-attacks-with-llama/ — **estático, sem API**. `vite --mode pages`
  (`npm run build:pages`) lê os JSON de `web/snapshot/` (gerados por `npm run export-data` com a API no ar;
  commitar o resultado) e mostra um aviso de demonstração. Envio de CSV só existe localmente.
- `.github/workflows/web.yml`: PR em `web/` → testes da API, lint, build e build do Pages; push na `master` →
  deploy no Pages (só se o CI passar). Fonte do Pages = GitHub Actions. Links diretos dão 404 com a página
  servida (truque do `404.html`).

### Armadilhas deste ambiente (Windows)

- `web/.gitignore` ignora só `*.db*`: um `data/` antigo casava com `web/api/Data/` (código!) por causa do
  `core.ignorecase`. Não crie pastas `Models/` (o `.gitignore` da raiz ignora `models/`).
- O Vite perde mudanças de arquivo no Windows. Se a tela não refletir a edição: confira com
  `curl localhost:5173/src/<arquivo>`, pare a tarefa **e** o processo `node` na porta 5173, e suba de novo.
- Pare a API antes de `dotnet build/test` (o exe fica travado). `TaskStop` às vezes deixa o processo vivo:
  confira as portas 5080/5173.
- `git switch` aborta com mudanças locais conflitantes; `-F -` do PowerShell não lê a mensagem de commit — use
  um arquivo temporário. `gh` fica em `C:\Program Files\GitHub CLI\gh.exe` (logado como P3dream).
- Commits terminam com `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`; PRs com
  `🤖 Generated with [Claude Code](https://claude.com/claude-code)`.

### Achado importante para a tese

948 dos 1500 fluxos do teste multiclasses têm entrada **idêntica** a um fluxo de treino (Syn 334/375, UDPLag
328/375, UDP 183/375, BENIGN 103/375): as acurácias altas estão infladas por repetição. Fluxos nunca vistos:
~95% de acerto nas classes base no NTP, e só 55% no UDPLag. Por isso a página Início não mostra números de
acurácia. Pendente: reavaliar o modelo sem fluxos repetidos.
