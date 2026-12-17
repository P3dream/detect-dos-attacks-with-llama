import { useEffect, useState } from 'react'
import { STATIC, staticGet } from './staticApi.ts'

export type Leak = {
  label: string
  total: number
  toBenign: number
  flaggedAsAttack: number
  flaggedPercent: number
}
export type ModelResult = {
  model: ModelId
  matrix: number[][]
  total: number
  accuracy: number
  zeroDay: Leak | null
}
export type ModelId = 'llama' | 'random_forest' | 'xgboost'
export type Experiment = {
  scenario: string
  labels: string[]
  zeroDayLabel: string | null
  reusedPredictions: number
  models: ModelResult[]
}
export type Execution = {
  id: string
  scenario: string
  at: string
  input: string
  minPacketLength: number | null
  avgFwdSegmentSize: number | null
  flowBytesPerSecond: number | null
  urgFlagCount: number | null
  fwdPacketsPerSecond: number | null
  predicted: string | null
  justification: string | null
  trueLabel: string | null
  error: string | null
  latencySeconds: number | null
  cpuPeakPercent: number | null
  cpuAvgPercent: number | null
  gpuUtilPercent: number | null
  vramUsedMb: number | null
  ollamaRssMb: number | null
  collectorVersion: number
}
export type ExecutionPage = {
  total: number
  page: number
  pageSize: number
  errors: number
  averageLatency: number | null
  p95Latency: number | null
  items: Execution[]
}
export type Stats = { count: number; average: number; median: number; p95: number; max: number }
export type ScenarioResources = {
  scenario: string
  count: number
  startedAt: string
  endedAt: string
  collection: 'antiga' | 'nova' | 'mista'
  latency: Stats | null
  cpuAvg: Stats | null
  cpuPeak: Stats | null
  gpu: Stats | null
  vram: Stats | null
  ram: Stats | null
}
export type Filters = { scenarios: string[]; predicted: string[] }

export const MODEL_NAMES: Record<ModelId, string> = {
  llama: 'LLaMA 3.2 1B',
  random_forest: 'Random Forest',
  xgboost: 'XGBoost',
}

export const scenarioName = (id: string) =>
  ({ multiclass: 'Multiclasses', syn: 'SYN Flood', udplag: 'UDPLag', hping: 'hping3', avulso: 'Avulso' })[id] ??
  id.toUpperCase()

export function useApi<T>(url: string) {
  const [result, setResult] = useState<{ url: string; data?: T; error?: string }>({ url })

  useEffect(() => {
    const controller = new AbortController()
    const request = STATIC
      ? (staticGet(url) as Promise<T>)
      : fetch(url, { signal: controller.signal }).then((r) => {
          if (!r.ok) throw new Error(`A API respondeu ${r.status}`)
          return r.json() as Promise<T>
        })
    request
      .then((data) => setResult({ url, data }))
      .catch((e: Error) => {
        if (!controller.signal.aborted) setResult({ url, error: e.message })
      })
    return () => controller.abort()
  }, [url])

  // Mantém os dados anteriores na tela enquanto a próxima página carrega.
  return { data: result.data, error: result.url === url ? result.error : undefined, loading: result.url !== url }
}
