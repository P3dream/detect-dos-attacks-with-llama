import { useState } from 'react'
import { MODEL_NAMES, scenarioName, useApi, type Experiment, type ModelId } from './api.ts'
import ConfusionMatrix from './ConfusionMatrix.tsx'

const MODELS: ModelId[] = ['llama', 'random_forest', 'xgboost']

const percent = (value: number) => `${value.toLocaleString('pt-BR', { maximumFractionDigits: 1 })}%`

export default function Experiments() {
  const { data, error } = useApi<Experiment[]>('/api/experiments')
  const [selected, setSelected] = useState<string>()

  if (error) return <p className="error">Não foi possível carregar os experimentos: {error}</p>
  if (!data) return <p>Carregando…</p>
  if (data.length === 0) return <p>Nenhum log de avaliação foi importado.</p>

  const zeroDays = data.filter((e) => e.zeroDayLabel)
  const current = data.find((e) => e.scenario === selected) ?? zeroDays[0] ?? data[0]

  return (
    <>
      {zeroDays.length > 0 && (
        <section className="card">
          <h2>Ataques zero-day sinalizados como ataque</h2>
          <p className="muted">
            Fração dos fluxos de um ataque fora do treino que não foi classificada como BENIGN. Maior é melhor.
          </p>
          <div className="legend">
            {MODELS.map((m) => (
              <span key={m}>
                <i className={`swatch ${m}`} />
                {MODEL_NAMES[m]}
              </span>
            ))}
          </div>
          {zeroDays.map((e) => (
            <div className="bar-group" key={e.scenario}>
              <button type="button" className="link" onClick={() => setSelected(e.scenario)}>
                {e.zeroDayLabel}
              </button>
              <div>
                {e.models.map((m) => (
                  <div
                    className="bar-row"
                    key={m.model}
                    title={`${MODEL_NAMES[m.model]}: ${m.zeroDay!.flaggedAsAttack} de ${m.zeroDay!.total} fluxos`}
                  >
                    <div className="track">
                      <div className={`bar ${m.model}`} style={{ width: `${m.zeroDay!.flaggedPercent}%` }} />
                    </div>
                    <span>{percent(m.zeroDay!.flaggedPercent)}</span>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </section>
      )}

      <section className="card">
        <h2>Matrizes de confusão</h2>
        <label>
          Cenário{' '}
          <select value={current.scenario} onChange={(e) => setSelected(e.target.value)}>
            {data.map((e) => (
              <option key={e.scenario} value={e.scenario}>
                {scenarioName(e.scenario)}
                {e.zeroDayLabel ? ' (zero-day)' : ''}
              </option>
            ))}
          </select>
        </label>
        {current.reusedPredictions > 0 && (
          <p className="muted">
            {current.reusedPredictions} predições deste cenário foram reaproveitadas de outra execução (opção
            --reuse-base do pipeline).
          </p>
        )}
        <div className="matrices">
          {current.models.map((m) => (
            <ConfusionMatrix
              key={m.model}
              title={MODEL_NAMES[m.model]}
              subtitle={`Acurácia ${percent(m.accuracy * 100)} em ${m.total} fluxos`}
              labels={current.labels}
              matrix={m.matrix}
            />
          ))}
        </div>
      </section>
    </>
  )
}
