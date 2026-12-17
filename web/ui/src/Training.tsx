import { useState } from 'react'
import { useApi } from './api.ts'
import RunView from './RunView.tsx'
import { Link } from './Link.tsx'
import { navigate } from './router.ts'
import { STATIC } from './staticApi.ts'
import { call, type ClassCount, type Dataset, type Run } from './training.ts'

const QUANTIZATIONS = [
  { id: 'Q4_K_M', text: 'Q4_K_M: cerca de 0,8 GB, a que você usa hoje' },
  { id: 'Q5_K_M', text: 'Q5_K_M: cerca de 0,9 GB' },
  { id: 'Q8_0', text: 'Q8_0: cerca de 1,3 GB' },
  { id: 'F16', text: 'F16: cerca de 2,5 GB, sem quantização' },
]

const count = (value: number) => value.toLocaleString('pt-BR')

export default function Training({ runId }: { runId?: string }) {
  const base = useApi<ClassCount[]>('/api/training/base-classes')
  const [history, setHistory] = useState(0)
  const runs = useApi<Run[]>(`/api/training/runs?v=${history}`)
  const [dataset, setDataset] = useState<Dataset>()
  const setRunId = (id?: string) => navigate(id ? `/treino/${id}` : '/treino')
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)

  const attempt = async (action: () => Promise<void>) => {
    setError(undefined)
    setBusy(true)
    try {
      await action()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const upload = (file: File) =>
    attempt(async () => {
      const body = new FormData()
      body.append('file', file)
      setDataset(undefined)
      setRunId(undefined)
      setDataset(await call<Dataset>('/api/training/datasets', { method: 'POST', body }))
    })

  const start = (config: object) =>
    attempt(async () => {
      const run = await call<{ id: string }>('/api/training/runs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(config),
      })
      setRunId(run.id)
      setHistory((v) => v + 1)
    })

  return (
    <>
      <p className="card simulated">
        <strong>Modo simulação.</strong>{' '}
        {STATIC
          ? 'Nenhum modelo é treinado: o andamento e as métricas são inventados. O envio de CSV só funciona rodando o projeto localmente; aqui você vê execuções simuladas de exemplo.'
          : 'O arquivo é lido e analisado de verdade, mas nenhum modelo é treinado: o andamento e as métricas são inventados.'}
      </p>

      {!STATIC && (
      <section className="card">
        <h2>1. Enviar o CSV</h2>
        <p className="muted">
          Formato CICFlowMeter, com a coluna Label preenchida, até 100 MB. Há um arquivo de exemplo em web/samples.
        </p>
        <label className="dropzone">
          <input
            type="file"
            accept=".csv"
            aria-label="Arquivo CSV"
            disabled={busy}
            onChange={(e) => e.target.files?.[0] && upload(e.target.files[0])}
          />
          <strong>{dataset ? dataset.fileName : 'Escolha um arquivo CSV'}</strong>
          <span className="muted">Clique ou arraste o arquivo até aqui</span>
        </label>
        {busy && <p className="muted">Processando…</p>}
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
      </section>
      )}

      {dataset && (
        <Configure
          key={dataset.id}
          dataset={dataset}
          base={base.data ?? []}
          trained={(runs.data ?? []).filter((r) => r.status === 'completed')}
          busy={busy}
          onStart={start}
        />
      )}

      {runId && <RunView key={runId} id={runId} onChange={() => setHistory((v) => v + 1)} />}

      {runs.data && runs.data.length > 0 && (
        <section className="card scroll">
          <h2>Execuções anteriores</h2>
          <table className="list">
            <thead>
              <tr>
                <th>Modelo</th>
                <th>Início</th>
                <th>Classes novas</th>
                <th>Situação</th>
              </tr>
            </thead>
            <tbody>
              {runs.data.map((r) => (
                <tr key={r.id}>
                  <td>
                    <Link href={`/treino/${r.id}`}>{r.modelName}</Link>
                  </td>
                  <td>{new Date(r.createdAt).toLocaleString('pt-BR')}</td>
                  <td>{r.config.newClasses.join(', ') || '—'}</td>
                  <td>{{ running: 'Em andamento', completed: 'Concluída', cancelled: 'Cancelada' }[r.status]}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </>
  )
}

type ConfigureProps = { dataset: Dataset; base: ClassCount[]; trained: Run[]; busy: boolean; onStart: (config: object) => void }

function Configure({ dataset, base: baseClasses, trained, busy, onStart }: ConfigureProps) {
  const { summary } = dataset
  const [modelName, setModelName] = useState('genguardian-novo')
  const [testPercent, setTestPercent] = useState(20)
  const [seed, setSeed] = useState(42)
  const [balance, setBalance] = useState(false)
  const [features, setFeatures] = useState(summary.columns.map((c) => c.feature))

  const [quantization, setQuantization] = useState('Q4_K_M')
  const [excluded, setExcluded] = useState<string[]>([])
  const [startFrom, setStartFrom] = useState<string>()
  const [continuing, setContinuing] = useState(false)
  const [replayPercent, setReplayPercent] = useState(30)

  // Ao continuar de um modelo, as classes atuais são as dele.
  const parent = continuing ? trained.find((r) => r.id === (startFrom ?? trained[0]?.id)) : undefined
  const base = parent ? parent.config.classes : baseClasses

  const known = new Set(base.map((c) => c.label))
  const labels = [...new Set([...base.map((c) => c.label), ...summary.classes.map((c) => c.label)])]
  const classes = labels.filter((l) => !excluded.includes(l))
  const allFeatures = [...summary.columns.map((c) => c.feature), ...summary.extraColumns]
  const rows = (list: ClassCount[], label: string) => list.find((c) => c.label === label)?.rows ?? 0

  const toggle = (feature: string) =>
    setFeatures(features.includes(feature) ? features.filter((f) => f !== feature) : [...features, feature])

  const renamed = summary.columns.filter((c) => c.column !== c.feature)

  return (
    <>
      <section className="card">
        <h2>2. O que há em {dataset.fileName}</h2>
        <p className="muted">
          {count(summary.totalRows)} linhas lidas: {count(summary.validRows)} válidas, {count(summary.invalidRows)}{' '}
          com valor inválido, {count(summary.duplicateRows)} duplicadas e {count(summary.unlabeledRows)} sem rótulo.
          Duplicadas consideram as 5 features padrão e a classe.
        </p>
        {summary.duplicateRows > summary.totalRows / 4 && (
          <p className="error">
            Muitas linhas repetidas. Elas são removidas para que o mesmo fluxo não caia no treino e no teste, mas
            sobram poucos exemplos. Envie mais dados ou escolha mais features.
          </p>
        )}
        {renamed.length > 0 && (
          <p className="muted">Colunas convertidas: {renamed.map((c) => `${c.column} → ${c.feature}`).join('; ')}.</p>
        )}
        <div className="scroll">
          <table className="list">
            <thead>
              <tr>
                <th>Treinar</th>
                <th>Classe</th>
                <th className="num">No seu arquivo</th>
                <th className="num">No dataset atual</th>
              </tr>
            </thead>
            <tbody>
              {labels.map((label) => (
                <tr key={label}>
                  <td>
                    <input
                      type="checkbox"
                      aria-label={`Treinar a classe ${label}`}
                      checked={!excluded.includes(label)}
                      onChange={() =>
                        setExcluded(excluded.includes(label) ? excluded.filter((l) => l !== label) : [...excluded, label])
                      }
                    />
                  </td>
                  <td>
                    {label} {!known.has(label) && <span className="badge">nova</span>}
                  </td>
                  <td className="num">{count(rows(summary.classes, label))}</td>
                  <td className="num">{count(rows(base, label))}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className={classes.length < 2 ? 'error' : 'muted'}>
          {classes.length} de {labels.length} classes no treino (mínimo 2).
        </p>
        {summary.classes.every((c) => known.has(c.label)) && (
          <p className="muted">O arquivo não traz classe nova: o treino só reforçaria as atuais.</p>
        )}
      </section>

      <form
        className="card"
        onSubmit={(e) => {
          e.preventDefault()
          onStart({ datasetId: dataset.id, modelName, testPercent, seed, features, balance, classes, quantization, startFrom: parent?.id, replayPercent })
        }}
      >
        <h2>3. Configurar o treino</h2>
        <p className="muted">
          Random Forest e XGBoost são treinados junto, para comparação. As classes do seu arquivo são somadas às atuais,
          para o modelo não esquecê-las.
        </p>
        <fieldset className="start">
          <legend>Ponto de partida</legend>
          <label>
            <input type="radio" name="start" checked={!continuing} onChange={() => setContinuing(false)} /> Modelo base
            LLaMA 3.2 1B <span className="badge">recomendado</span>
            <span className="muted">
              Treina de novo com todas as classes juntas. Não esquece as antigas e o resultado é reproduzível.
            </span>
          </label>
          <label>
            <input
              type="radio"
              name="start"
              checked={continuing}
              disabled={trained.length === 0}
              onChange={() => setContinuing(true)}
            />{' '}
            Continuar de um modelo já treinado
            <span className="muted">
              {trained.length === 0
                ? 'Nenhum modelo treinado por aqui ainda. O genguardian-multiclass atual só existe em GGUF e não pode ser continuado, porque o notebook não guarda o adaptador.'
                : 'Parte dos pesos de um treino anterior. Mais rápido, mas pode esquecer as classes antigas.'}
            </span>
          </label>
          {continuing && parent && (
            <div className="filters">
              <label>
                Modelo de partida{' '}
                <select value={parent.id} onChange={(e) => setStartFrom(e.target.value)}>
                  {trained.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.modelName} ({new Date(r.createdAt).toLocaleString('pt-BR')})
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Exemplos antigos misturados (%){' '}
                <input type="number" min={0} max={100} value={replayPercent} onChange={(e) => setReplayPercent(Number(e.target.value))} />
              </label>
              {replayPercent < 20 && (
                <p className="error">Com pouca mistura de exemplos antigos, o modelo tende a esquecer as classes antigas.</p>
              )}
            </div>
          )}
        </fieldset>
        <div className="filters">
          <label>
            Nome do modelo{' '}
            <input value={modelName} onChange={(e) => setModelName(e.target.value)} maxLength={60} required />
          </label>
          <label>
            Teste (%){' '}
            <input type="number" min={5} max={50} value={testPercent} onChange={(e) => setTestPercent(Number(e.target.value))} />
          </label>
          <label>
            Semente <input type="number" value={seed} onChange={(e) => setSeed(Number(e.target.value))} />
          </label>
          <label>
            Quantização{' '}
            <select value={quantization} onChange={(e) => setQuantization(e.target.value)}>
              {QUANTIZATIONS.map((q) => (
                <option key={q.id} value={q.id}>
                  {q.text}
                </option>
              ))}
            </select>
          </label>
          <label>
            <input type="checkbox" checked={balance} onChange={(e) => setBalance(e.target.checked)} /> Balancear as
            classes
          </label>
        </div>
        {balance && classes.length > 0 && (
          <p className="muted">
            Balancear corta todas as classes para o tamanho da menor:{' '}
            {count(Math.min(...classes.map((l) => rows(summary.classes, l) + rows(base, l))))} linhas por classe.
          </p>
        )}
        <fieldset>
          <legend>
            Features: {features.length} de {allFeatures.length}
          </legend>
          <div className="quick">
            <button type="button" onClick={() => setFeatures(summary.columns.map((c) => c.feature))}>
              As 5 padrão
            </button>
            <button type="button" onClick={() => setFeatures(allFeatures)}>
              Todas
            </button>
            <button type="button" onClick={() => setFeatures([])}>
              Nenhuma
            </button>
          </div>
          {allFeatures.map((feature) => (
            <label key={feature}>
              <input type="checkbox" checked={features.includes(feature)} onChange={() => toggle(feature)} /> {feature}
            </label>
          ))}
        </fieldset>
        {summary.extraColumns.length === 0 && (
          <p className="muted">Este arquivo só traz as 5 padrão. Com um CSV completo do CICFlowMeter aparecem as demais.</p>
        )}
        {features.length > 20 && (
          <p className="error">Com tantas features, o texto de cada fluxo pode passar do limite de 512 tokens do treino atual.</p>
        )}
        <button type="submit" className="button primary" disabled={busy || features.length === 0 || classes.length < 2}>
          Iniciar treino simulado
        </button>
      </form>
    </>
  )
}
