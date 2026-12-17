// Salva as respostas da API em web/snapshot, para a versão estática (GitHub Pages) funcionar sem servidor.
// Uso: com a API no ar (dotnet run --project web/api), rode `npm run export-data` dentro de web/ui e faça o commit dos arquivos.
import { mkdir, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'

const api = process.env.API_URL ?? 'http://localhost:5080'
const out = fileURLToPath(new URL('../snapshot/', import.meta.url))

async function get(path) {
  const response = await fetch(api + path)
  if (!response.ok) throw new Error(`${path} respondeu ${response.status}`)
  return response.json()
}

async function save(name, data) {
  await writeFile(out + name, JSON.stringify(data))
  console.log(`${name}: ${(JSON.stringify(data).length / 1024).toFixed(0)} KB`)
}

await mkdir(out, { recursive: true })

const executions = []
for (let page = 1; ; page++) {
  const { items, total } = await get(`/api/executions?pageSize=200&page=${page}`)
  executions.push(...items)
  if (executions.length >= total || items.length === 0) break
}

const runs = (await get('/api/training/runs')).filter((run) => run.status === 'completed')

await save('experiments.json', await get('/api/experiments'))
await save('resources.json', await get('/api/resources'))
await save('executions.json', executions)
await save('training-base-classes.json', await get('/api/training/base-classes'))
await save('training-runs.json', runs)
await save('meta.json', { generatedAt: new Date().toISOString() })
