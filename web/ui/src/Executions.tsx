import { Fragment, useState } from 'react'
import { scenarioName, useApi, type Execution, type ExecutionPage, type Filters } from './api.ts'

const number = (value: number | null, digits = 2) =>
  value === null ? '—' : value.toLocaleString('pt-BR', { maximumFractionDigits: digits })

export default function Executions() {
  const [filter, setFilter] = useState({ scenario: '', predicted: '', outcome: '' })
  const [page, setPage] = useState(1)
  const [open, setOpen] = useState<string>()

  const filters = useApi<Filters>('/api/executions/filters')
  const query = new URLSearchParams({ ...filter, page: String(page) })
  const { data, error, loading } = useApi<ExecutionPage>(`/api/executions?${query}`)

  const change = (key: keyof typeof filter, value: string) => {
    setFilter({ ...filter, [key]: value })
    setPage(1)
  }

  const select = (key: keyof typeof filter, label: string, options: [string, string][]) => (
    <label>
      {label}{' '}
      <select value={filter[key]} onChange={(e) => change(key, e.target.value)}>
        <option value="">Todos</option>
        {options.map(([value, text]) => (
          <option key={value} value={value}>
            {text}
          </option>
        ))}
      </select>
    </label>
  )

  const pages = data ? Math.max(1, Math.ceil(data.total / data.pageSize)) : 1

  return (
    <>
      <div className="filters">
        {select('scenario', 'Cenário', (filters.data?.scenarios ?? [])
          // "Avulso" (chamadas fora de um experimento) vai para o fim da lista.
          .toSorted((a, b) => Number(a === 'avulso') - Number(b === 'avulso'))
          .map((s) => [s, scenarioName(s)]))}
        {select('predicted', 'Classe predita', (filters.data?.predicted ?? []).map((s) => [s, s]))}
        {select('outcome', 'Resultado', [
          ['correct', 'Acerto'],
          ['flagged', 'Zero-day sinalizado'],
          ['wrong', 'Erro de classificação'],
          ['error', 'Falha na chamada'],
        ])}
      </div>

      {error && <p className="error">Não foi possível carregar as execuções: {error}</p>}
      {!data && !error && <p>Carregando…</p>}

      {data && (
        <div aria-busy={loading} className={loading ? 'loading' : undefined}>
          <div className="tiles">
            {[
              ['Execuções', number(data.total, 0)],
              ['Latência média', `${number(data.averageLatency)} s`],
              ['Latência p95', `${number(data.p95Latency)} s`],
              ['Falhas', number(data.errors, 0)],
            ].map(([label, value]) => (
              <div className="card tile" key={label}>
                <span className="muted">{label}</span>
                <strong>{value}</strong>
              </div>
            ))}
          </div>

          <div className="card scroll">
            <table className="list">
              <thead>
                <tr>
                  <th>Data e hora</th>
                  <th>Cenário</th>
                  <th>Real</th>
                  <th>Predito</th>
                  <th>Resultado</th>
                  <th className="num">Latência (s)</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((e) => (
                  <Fragment key={e.id}>
                    <tr>
                      <td>
                        <button
                          type="button"
                          className="link"
                          aria-expanded={open === e.id}
                          onClick={() => setOpen(open === e.id ? undefined : e.id)}
                        >
                          {new Date(e.at).toLocaleString('pt-BR')}
                        </button>
                      </td>
                      <td>{scenarioName(e.scenario)}</td>
                      <td>{e.trueLabel ?? '—'}</td>
                      <td>{e.predicted ?? '—'}</td>
                      <td>
                        <Outcome execution={e} />
                      </td>
                      <td className="num">{number(e.latencySeconds, 3)}</td>
                    </tr>
                    {open === e.id && (
                      <tr className="details">
                        <td colSpan={6}>
                          <Details execution={e} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
            {data.items.length === 0 && <p className="muted">Nenhuma execução com esses filtros.</p>}
          </div>

          <div className="pager">
            <button type="button" disabled={page <= 1} onClick={() => setPage(page - 1)}>
              Anterior
            </button>
            <span>
              Página {page} de {pages}
            </span>
            <button type="button" disabled={page >= pages} onClick={() => setPage(page + 1)}>
              Próxima
            </button>
          </div>
        </div>
      )}
    </>
  )
}

const TRAINED = ['BENIGN', 'Syn', 'UDP', 'UDPLag']

function Outcome({ execution: e }: { execution: Execution }) {
  if (e.error) return <span className="status bad">⚠ Falha</span>
  if (!e.trueLabel) return <span className="muted">Sem rótulo</span>
  if (e.trueLabel === e.predicted) return <span className="status good">✓ Acerto</span>
  if (!TRAINED.includes(e.trueLabel)) {
    return e.predicted === 'BENIGN' ? (
      <span className="status bad">✕ Zero-day passou como BENIGN</span>
    ) : (
      <span className="status good">✓ Zero-day sinalizado</span>
    )
  }
  return <span className="status bad">✕ Erro</span>
}

function Details({ execution: e }: { execution: Execution }) {
  const groups: [string, [string, string][]][] = [
    [
      'Features',
      [
        ['Min Packet Length', number(e.minPacketLength)],
        ['Avg Fwd Segment Size', number(e.avgFwdSegmentSize)],
        ['Flow Bytes/s', number(e.flowBytesPerSecond)],
        ['URG Flag Count', number(e.urgFlagCount)],
        ['Fwd Packets/s', number(e.fwdPacketsPerSecond)],
      ],
    ],
    [
      'Recursos',
      [
        ['CPU do Ollama (pico / média)', `${number(e.cpuPeakPercent)}% / ${number(e.cpuAvgPercent)}%`],
        ['GPU', `${number(e.gpuUtilPercent)}%`],
        ['VRAM', `${number(e.vramUsedMb)} MB`],
        ['RAM do Ollama', `${number(e.ollamaRssMb)} MB`],
      ],
    ],
  ]

  return (
    <div className="detail-grid">
      {groups.map(([title, rows]) => (
        <div key={title}>
          <h3>{title}</h3>
          <dl>
            {rows.map(([term, value]) => (
              <Fragment key={term}>
                <dt>{term}</dt>
                <dd>{value}</dd>
              </Fragment>
            ))}
          </dl>
        </div>
      ))}
      <div>
        <h3>{e.error ? 'Falha' : 'Texto gerado pelo modelo'}</h3>
        <p>{e.error ?? e.justification ?? '—'}</p>
        {!e.error && <p className="muted">Não é uma explicação verificada da decisão.</p>}
        <p className="muted">
          {e.collectorVersion >= 2
            ? 'Recursos medidos durante a inferência.'
            : 'Coleta antiga: um só processo do Ollama, e GPU lida depois da inferência.'}
        </p>
      </div>
      <details>
        <summary>Entrada enviada</summary>
        <pre>{e.input}</pre>
      </details>
    </div>
  )
}
