import { useEffect, useState } from 'react'
import ConfusionMatrix from './ConfusionMatrix.tsx'
import { call, type Run } from './training.ts'

const percent = (value: number | null) =>
  value === null ? 'não conhece' : `${(value * 100).toLocaleString('pt-BR', { maximumFractionDigits: 1 })}%`

const STAGE_ICON = { pending: '○', running: '◐', done: '✓', cancelled: '✕' }

/** Acompanha uma execução, consultando a API enquanto ela estiver em andamento. */
export default function RunView({ id, onChange }: { id: string; onChange: () => void }) {
  const [run, setRun] = useState<Run>()
  const [error, setError] = useState<string>()

  useEffect(() => {
    let timer: number | undefined
    let stopped = false
    let previous: Run['status'] | undefined

    const poll = async () => {
      try {
        const next = await call<Run>(`/api/training/runs/${id}`)
        if (stopped) return
        setRun(next)
        setError(undefined)
        if (previous && previous !== next.status) onChange()
        previous = next.status
        if (next.status !== 'running') return
      } catch (e) {
        if (stopped) return
        setError((e as Error).message)
      }
      timer = window.setTimeout(poll, 1000)
    }
    poll()

    return () => {
      stopped = true
      clearTimeout(timer)
    }
    // onChange muda a cada renderização; só o id deve reiniciar o acompanhamento.
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [id])

  const cancel = async () => {
    try {
      await call(`/api/training/runs/${id}/cancel`, { method: 'POST' })
    } catch (e) {
      setError((e as Error).message)
    }
  }

  if (!run) return <p>{error ?? 'Carregando…'}</p>

  return (
    <>
      <section className="card" aria-live="polite">
        <h2>4. {run.modelName}: andamento</h2>
        <p className="muted">
          {run.config.startFromName
            ? `Continuando de ${run.config.startFromName} (${run.config.replayPercent}% de exemplos antigos)`
            : 'Partindo do modelo base'}{' '}
          · {run.config.quantization} · {run.config.features.length} features ·{' '}
          {run.config.classes.map((c) => c.label).join(', ')}
        </p>
        <ul className="stages">
          {run.stages.map((s) => (
            <li key={s.name} className={s.status}>
              <span>
                {STAGE_ICON[s.status]} {s.name}
              </span>
              <progress value={s.percent} max={100} aria-label={s.name} />
            </li>
          ))}
        </ul>
        {run.status === 'running' && (
          <button type="button" onClick={cancel}>
            Cancelar
          </button>
        )}
        {run.status === 'cancelled' && <p className="muted">Execução cancelada.</p>}
        {error && <p className="error">{error}</p>}
      </section>

      {run.result && (
        <section className="card">
          <h2>5. Resultados (simulados)</h2>
          <p className="error">Números inventados para mostrar o formato. Não use como resultado.</p>
          <p className="muted">Recall por classe: quanto de cada classe o modelo acertou.</p>
          <div className="scroll">
            <table className="list">
              <thead>
                <tr>
                  <th>Classe</th>
                  <th className="num">LLaMA atual</th>
                  <th className="num">LLaMA novo</th>
                  <th className="num">Random Forest</th>
                  <th className="num">XGBoost</th>
                </tr>
              </thead>
              <tbody>
                {run.result.classes.map((c) => (
                  <tr key={c.label}>
                    <td>
                      {c.label} {c.isNew && <span className="badge">nova</span>}
                    </td>
                    <td className="num">{percent(c.previousRecall)}</td>
                    <td className="num">{percent(c.newRecall)}</td>
                    <td className="num">{percent(c.randomForestRecall)}</td>
                    <td className="num">{percent(c.xgboostRecall)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="matrices">
            <ConfusionMatrix
              title="LLaMA novo"
              subtitle={`Teste de ${run.config.testPercent}%`}
              labels={run.result.labels}
              matrix={run.result.matrix}
            />
          </div>
        </section>
      )}
    </>
  )
}
