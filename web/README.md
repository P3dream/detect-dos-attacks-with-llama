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

Os `*.log` não são versionados, então em um clone novo a tela de execuções fica vazia.
