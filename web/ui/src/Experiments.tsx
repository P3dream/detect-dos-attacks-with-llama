import { MODEL_NAMES, scenarioName, useApi, type Experiment, type ModelId, type ModelResult } from './api.ts'
import ConfusionMatrix from './ConfusionMatrix.tsx'
import { navigate } from './router.ts'

const MODELS: ModelId[] = ['llama', 'random_forest', 'xgboost']

// Ordem dos cenários só com classes do treino.
const TRAINED_ORDER = ['multiclass', 'syn', 'udplag', 'hping']

const percent = (value: number) => `${value.toLocaleString('pt-BR', { maximumFractionDigits: 1 })}%`

export default function Experiments({ scenario: selected }: { scenario?: string }) {
  const { data, error } = useApi<Experiment[]>('/api/experiments')
  const setSelected = (scenario: string) => navigate(`/experimentos/${encodeURIComponent(scenario)}`)

  if (error) return <p className="error">Não foi possível carregar os experimentos: {error}</p>
  if (!data) return <p>Carregando…</p>
  if (data.length === 0) return <p>Nenhum log de avaliação foi importado.</p>

  const zeroDays = data.filter((e) => e.zeroDayLabel)
  const known = data
    .filter((e) => !e.zeroDayLabel)
    .sort((a, b) => TRAINED_ORDER.indexOf(a.scenario) - TRAINED_ORDER.indexOf(b.scenario))
  const groups = [
    { title: 'Zero-day (ataque fora do treino)', items: zeroDays },
    { title: 'Classes do treino', items: known },
  ].filter((g) => g.items.length > 0)
  const current = data.find((e) => e.scenario === selected) ?? zeroDays[0] ?? data[0]

  // Em zero-day a acurácia quase não separa os modelos (a classe nova nunca é acertada),
  // então o critério é quanto do ataque desconhecido foi sinalizado.
  const score = (m: ModelResult) => (current.zeroDayLabel ? m.zeroDay!.flaggedAsAttack : m.accuracy)
  const top = Math.max(...current.models.map(score))
  const best = current.models.length > 1 ? current.models.filter((m) => score(m) === top) : []

  return (
    <>
      {zeroDays.length > 0 && (
        <section className="card">
          <h2>Ataques zero-day sinalizados como ataque</h2>
          <p className="muted">
            Fração dos fluxos de um ataque fora do treino que não foi classificada como BENIGN. Maior é melhor; ★ marca o melhor de cada ataque.
          </p>
          <div className="legend">
            {MODELS.map((m) => (
              <span key={m}>
                <i className={`swatch ${m}`} />
                {MODEL_NAMES[m]}
              </span>
            ))}
          </div>
          {zeroDays.map((e) => {
            const top = Math.max(...e.models.map((m) => m.zeroDay!.flaggedPercent))
            const winners = e.models.filter((m) => m.zeroDay!.flaggedPercent === top)
            return (
            <div className="bar-group" key={e.scenario}>
              <button type="button" className="link" onClick={() => setSelected(e.scenario)}>
                {e.zeroDayLabel}
              </button>
              <div>
                {e.models.map((m) => {
                  const isBest = e.models.length > 1 && winners.includes(m)
                  return (
                  <div
                    className={`bar-row${isBest ? ' best' : ''}`}
                    key={m.model}
                    title={`${MODEL_NAMES[m.model]}: ${m.zeroDay!.flaggedAsAttack} de ${m.zeroDay!.total} fluxos`}
                  >
                    <div className="track">
                      <div className={`bar ${m.model}`} style={{ width: `${m.zeroDay!.flaggedPercent}%` }} />
                    </div>
                    <span>
                      {isBest && <b aria-label={winners.length > 1 ? 'empate no melhor' : 'melhor'}>★ </b>}
                      {percent(m.zeroDay!.flaggedPercent)}
                    </span>
                  </div>
                  )
                })}
              </div>
            </div>
            )
          })}
        </section>
      )}

      <section className="card">
        <h2>Matrizes de confusão</h2>
        <label>
          Cenário{' '}
          <select value={current.scenario} onChange={(e) => setSelected(e.target.value)}>
            {groups.map((g) => (
              <optgroup key={g.title} label={g.title}>
                {g.items.map((e) => (
                  <option key={e.scenario} value={e.scenario}>
                    {scenarioName(e.scenario)}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
        </label>
        {current.reusedPredictions > 0 && (
          <p className="muted">
            {current.reusedPredictions} predições deste cenário foram reaproveitadas de outra execução (opção
            --reuse-base do pipeline).
          </p>
        )}
        {best.length > 0 && (
          <p className="muted">
            {current.zeroDayLabel
              ? `Destaque: quem mais sinalizou o ${current.zeroDayLabel} como ataque.`
              : 'Destaque: maior acurácia.'}
          </p>
        )}
        <div className="matrices">
          {current.models.map((m) => (
            <ConfusionMatrix
              key={m.model}
              title={MODEL_NAMES[m.model]}
              subtitle={
                (m.zeroDay ? `${percent(m.zeroDay.flaggedPercent)} do ${m.zeroDay.label} sinalizado · ` : '') +
                `Acurácia ${percent(m.accuracy * 100)} em ${m.total} fluxos`
              }
              badge={best.includes(m) ? (best.length > 1 ? 'Empate no melhor' : 'Melhor') : undefined}
              labels={current.labels}
              matrix={m.matrix}
            />
          ))}
        </div>
      </section>
    </>
  )
}
