import { STATIC, staticGet } from './staticApi.ts'

export type ClassCount = { label: string; rows: number }
export type Summary = {
  totalRows: number
  invalidRows: number
  duplicateRows: number
  unlabeledRows: number
  validRows: number
  columns: { feature: string; column: string }[]
  extraColumns: string[]
  classes: ClassCount[]
}
export type Dataset = { id: string; fileName: string; summary: Summary }
export type Run = {
  id: string
  modelName: string
  createdAt: string
  status: 'running' | 'completed' | 'cancelled'
  stages: { name: string; status: 'pending' | 'running' | 'done' | 'cancelled'; percent: number }[]
  config: { startFromName: string | null; replayPercent: number; quantization: string; testPercent: number; seed: number; features: string[]; balance: boolean; classes: ClassCount[]; newClasses: string[] }
  result: null | {
    labels: string[]
    matrix: number[][]
    classes: {
      label: string
      isNew: boolean
      previousRecall: number | null
      newRecall: number
      randomForestRecall: number
      xgboostRecall: number
    }[]
  }
}

export async function call<T>(url: string, init: RequestInit = {}): Promise<T> {
  if (STATIC) return staticGet(url) as Promise<T>
  // A API exige este cabeçalho nas escritas.
  const headers = { 'X-GenGuardian': '1', ...init.headers }
  const response = await fetch(url, { ...init, headers })
  if (!response.ok) {
    const body = await response.json().catch(() => null)
    throw new Error(body?.error ?? (response.status === 413 ? 'Arquivo acima de 100 MB.' : `A API respondeu ${response.status}`))
  }
  return response.json() as Promise<T>
}
