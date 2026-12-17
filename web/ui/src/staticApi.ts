import type { Execution, ExecutionPage, Filters, Stats } from './api.ts'
import type { Run } from './training.ts'

/** Versão publicada no GitHub Pages: sem servidor, lê os dados salvos por `npm run export-data`. */
export const STATIC = import.meta.env.MODE === 'pages'

const TRAINED = ['BENIGN', 'Syn', 'UDP', 'UDPLag']
const files = new Map<string, Promise<unknown>>()

export function snapshot<T>(name: string): Promise<T> {
  if (!files.has(name)) {
    files.set(
      name,
      fetch(`${import.meta.env.BASE_URL}data/${name}`).then((r) => {
        if (!r.ok) throw new Error(`Não foi possível carregar ${name} (${r.status})`)
        return r.json()
      }),
    )
  }
  return files.get(name) as Promise<T>
}

/** Mesma regra de Outcomes.cs: ataque fora do treino é "sinalizado" se virar qualquer classe diferente de BENIGN. */
function matchesOutcome(e: Execution, outcome: string) {
  if (outcome === 'error') return e.error !== null
  if (e.trueLabel === null || e.predicted === null) return false
  const trained = TRAINED.includes(e.trueLabel)
  if (outcome === 'correct') return e.trueLabel === e.predicted
  if (outcome === 'flagged') return !trained && e.predicted !== 'BENIGN'
  if (outcome === 'wrong') return e.trueLabel !== e.predicted && (trained || e.predicted === 'BENIGN')
  return true
}

/** Percentil por posição (nearest rank), como em Resources.cs. */
function stats(values: number[]): Stats | null {
  if (values.length === 0) return null
  const sorted = values.toSorted((a, b) => a - b)
  const at = (fraction: number) => sorted[Math.ceil(sorted.length * fraction) - 1]
  return { count: sorted.length, average: sorted.reduce((a, b) => a + b, 0) / sorted.length, median: at(0.5), p95: at(0.95), max: sorted.at(-1)! }
}

async function executionPage(query: URLSearchParams): Promise<ExecutionPage> {
  const scenario = query.get('scenario')
  const predicted = query.get('predicted')
  const outcome = query.get('outcome')
  const pageSize = 25
  const all = await snapshot<Execution[]>('executions.json')

  const rows = all
    .filter((e) => (!scenario || e.scenario === scenario) && (!predicted || e.predicted === predicted))
    .filter((e) => !outcome || matchesOutcome(e, outcome))
  const latency = stats(rows.flatMap((e) => (e.latencySeconds === null ? [] : [e.latencySeconds])))
  const page = Math.max(Number(query.get('page')) || 1, 1)
  const ordered = rows.toSorted((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : a.id < b.id ? -1 : 1))

  return {
    total: rows.length,
    page,
    pageSize,
    errors: rows.filter((e) => e.error !== null).length,
    averageLatency: latency?.average ?? null,
    p95Latency: latency?.p95 ?? null,
    items: ordered.slice((page - 1) * pageSize, page * pageSize),
  }
}

/** Responde às mesmas rotas da API a partir dos arquivos salvos. */
export async function staticGet(url: string): Promise<unknown> {
  const [path, query = ''] = url.split('?')
  switch (path) {
    case '/api/experiments':
      return snapshot('experiments.json')
    case '/api/meta':
      return snapshot('meta.json')
    case '/api/resources':
      return snapshot('resources.json')
    case '/api/executions':
      return executionPage(new URLSearchParams(query))
    case '/api/executions/filters': {
      const all = await snapshot<Execution[]>('executions.json')
      const distinct = (values: (string | null)[]) => [...new Set(values.filter((v): v is string => v !== null))].sort()
      return { scenarios: distinct(all.map((e) => e.scenario)), predicted: distinct(all.map((e) => e.predicted)) } satisfies Filters
    }
    case '/api/training/base-classes':
      return snapshot('training-base-classes.json')
    case '/api/training/runs':
      return snapshot('training-runs.json')
  }
  const run = path.match(/^\/api\/training\/runs\/([^/]+)$/)
  if (run) {
    const found = (await snapshot<Run[]>('training-runs.json')).find((r) => r.id === run[1])
    if (found) return found
  }
  throw new Error('Esta função só existe na versão local.')
}
