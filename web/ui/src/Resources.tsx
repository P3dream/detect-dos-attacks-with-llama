import { scenarioName, useApi, type ScenarioResources, type Stats } from './api.ts'

type MetricKey = 'latency' | 'cpuAvg' | 'cpuPeak' | 'gpu' | 'vram' | 'ram'
type Metric = { key: MetricKey; title: string; short: string; unit: string; digits: number; note: string }

const METRICS: Metric[] = [
  { key: 'latency', title: 'Latência', short: 'Latência', unit: 's', digits: 2, note: 'Tempo total de cada chamada.' },
  { key: 'cpuAvg', title: 'CPU média do Ollama', short: 'CPU média', unit: '%', digits: 1, note: 'Dividida pelo número de núcleos.' },
  { key: 'cpuPeak', title: 'CPU de pico do Ollama', short: 'CPU de pico', unit: '%', digits: 1, note: 'Maior amostra de cada chamada.' },
  { key: 'gpu', title: 'Uso de GPU', short: 'GPU', unit: '%', digits: 1, note: 'Vale para a placa toda.' },
  { key: 'vram', title: 'VRAM em uso', short: 'VRAM', unit: 'MB', digits: 0, note: 'Placa toda, inclusive outros programas.' },
  { key: 'ram', title: 'RAM do Ollama', short: 'RAM', unit: 'MB', digits: 0, note: 'Memória residente.' },
]

const format = (value: number, digits: number) => value.toLocaleString('pt-BR', { maximumFractionDigits: digits })
const day = (value: string) => new Date(value).toLocaleDateString('pt-BR')

export default function Resources() {
  const { data, error } = useApi<ScenarioResources[]>('/api/resources')

  if (error) return <p className="error">Não foi possível carregar os recursos: {error}</p>
  if (!data) return <p>Carregando…</p>
  if (data.length === 0) return <p>Nenhum log de requisições foi importado.</p>

  // "Avulso" (chamadas fora de um experimento) vai para o fim.
  const rows = data.toSorted((a, b) => Number(a.scenario === 'avulso') - Number(b.scenario === 'avulso'))

  return (
    <>
      <p className="callout">
        Os cenários foram medidos em datas e condições diferentes, então compare com cuidado. Na coleta antiga, CPU e
        RAM são de um só processo do Ollama (que pode não ser o que executa o modelo) e a GPU é lida depois da
        inferência. A coluna Coleta mostra qual foi usada em cada cenário.
      </p>

      <div className="metric-grid">
        {METRICS.map((metric) => (
          <MetricChart key={metric.key} metric={metric} rows={rows} />
        ))}
      </div>

      <section className="card">
        <h2>Valores por cenário</h2>
        <p className="muted">Cada célula mostra a média; abaixo dela, em cinza, o p95 e o máximo.</p>
        <div className="scroll">
          <table className="list">
            <thead>
              <tr>
                <th>Cenário</th>
                <th>Coleta</th>
                <th className="num">Chamadas</th>
                {METRICS.map((m) => (
                  <th className="num" key={m.key}>
                    {m.short} <small>{m.unit}</small>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.scenario}>
                  <td>
                    <strong>{scenarioName(r.scenario)}</strong>
                    <small className="sub">
                      {day(r.startedAt)}
                      {day(r.endedAt) !== day(r.startedAt) && ` a ${day(r.endedAt)}`}
                    </small>
                  </td>
                  <td>
                    <span className="badge">{r.collection}</span>
                  </td>
                  <td className="num">{format(r.count, 0)}</td>
                  {METRICS.map((m) => (
                    <td className="num" key={m.key}>
                      <Cell stats={r[m.key]} digits={m.digits} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  )
}

function Cell({ stats, digits }: { stats: Stats | null; digits: number }) {
  if (!stats) return <>—</>
  return (
    <>
      <strong>{format(stats.average, digits)}</strong>
      <small className="sub">
        p95 {format(stats.p95, digits)} · máx {format(stats.max, digits)}
      </small>
    </>
  )
}

const summary = (s: Stats | null, digits: number) =>
  s ? [s.average, s.p95, s.max].map((v) => format(v, digits)).join(' / ') : '—'

/** Uma medida por gráfico: cada um tem a própria escala, começando em zero. */
function MetricChart({ metric, rows }: { metric: Metric; rows: ScenarioResources[] }) {
  const top = Math.max(...rows.map((r) => r[metric.key]?.average ?? 0))

  return (
    <section className="card">
      <h2>{metric.title}</h2>
      <p className="muted note">
        Média por cenário, em {metric.unit}. {metric.note}
      </p>
      {rows.map((r) => {
        const stats = r[metric.key]
        const isTop = stats !== null && stats.average === top && top > 0
        return (
          <div
            className={`metric-row${isTop ? ' top' : ''}`}
            key={r.scenario}
            title={stats ? `${scenarioName(r.scenario)}: média / p95 / máximo = ${summary(stats, metric.digits)}` : undefined}
          >
            <span>{scenarioName(r.scenario)}</span>
            <div className="track">
              <div className="bar single" style={{ width: stats && top ? `${(100 * stats.average) / top}%` : 0 }} />
            </div>
            <span className="value">
              {stats ? format(stats.average, metric.digits) : '—'}
              <small>{stats ? metric.unit : ''}</small>
            </span>
          </div>
        )
      })}
    </section>
  )
}
