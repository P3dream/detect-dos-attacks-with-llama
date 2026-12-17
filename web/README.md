# GenGuardian Web

Painel de leitura dos resultados do GenGuardian: experimentos, execuções e uso de recursos. Não precisa de Ollama nem do servidor Python.

- `api/`: ASP.NET Core (.NET 10) + SQLite
- `api.tests/`: testes (xUnit)
- `ui/`: React + TypeScript (Vite)

## Rodar

A partir da raiz do repositório, em dois terminais:

```powershell
dotnet run --project web/api
```

```powershell
npm install --prefix web/ui; npm run dev --prefix web/ui
```

Abra http://localhost:5173. A API escuta em http://localhost:5080.

## Treino (simulado)

A tela **Treino** mostra o fluxo para ensinar classes novas ao modelo. O CSV (formato CICFlowMeter) é lido e
analisado de verdade, e você escolhe ponto de partida, classes, features e quantização, mas **nada é treinado**: o andamento e as métricas são inventados por
`api/Training/Simulation.cs`. Há um exemplo em `samples/exemplo_classes_novas.csv`, com fluxos de LDAP, MSSQL e
SNMP do CICDDoS2019. As execuções ficam em `api/data/training.db`.

## Dados

Na primeira execução a API importa, sem alterar os arquivos:

| Origem | Conteúdo |
|---|---|
| `logs/*_test_log_finetuned*.json` | predições do LLaMA com rótulo real |
| `multiclass.requests*.log` | entrada, resposta, latência e recursos de cada chamada |
| `ZeroDay/results/baselines_*.json` | matrizes do Random Forest e do XGBoost |

O banco (`web/api/data/`) é só um cache. Depois de gerar resultados novos, recrie-o:

```powershell
dotnet run --project web/api -- --reimport
```

A coluna **Coleta** da tela de recursos separa os registros antigos dos medidos pelo `resource_monitor.py`
(na raiz), que acompanha todos os processos do Ollama e a GPU durante a inferência. Números das duas coletas não
são comparáveis.

Os `*.log` não são versionados, então em um clone novo a tela de execuções fica vazia.

## Publicação (GitHub Pages)

O Pages só serve arquivos estáticos, então a API não roda lá. A versão publicada usa **dados salvos**
(`web/snapshot/`, gerados a partir da API) e mostra Experimentos, Execuções, Recursos e as execuções de treino de
exemplo. O envio de CSV e o treino simulado só funcionam rodando localmente.

Para atualizar os dados publicados, com a API no ar:

```powershell
cd web/ui
npm run export-data   # grava web/snapshot/*.json
```

Faça o commit dos arquivos e o deploy acontece quando o código entra na `master`
(workflow `.github/workflows/web.yml`). Para testar a versão publicada localmente:

```powershell
npm run build:pages
npx vite preview --mode pages   # http://localhost:4173/detect-dos-attacks-with-llama/
```

## CI

A cada pull request que mexe em `web/`, o workflow roda os testes da API (.NET), o lint e o build do front, e o build
da versão do Pages. Ao entrar na `master`, publica no Pages.
