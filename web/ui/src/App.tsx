import { useEffect, useState } from 'react'
import Executions from './Executions.tsx'
import Experiments from './Experiments.tsx'
import Resources from './Resources.tsx'

const PAGES = [
  { hash: '#experimentos', title: 'Experimentos', view: <Experiments /> },
  { hash: '#execucoes', title: 'Execuções', view: <Executions /> },
  { hash: '#recursos', title: 'Recursos', view: <Resources /> },
]

export default function App() {
  const [hash, setHash] = useState(location.hash)

  useEffect(() => {
    const onChange = () => setHash(location.hash)
    addEventListener('hashchange', onChange)
    return () => removeEventListener('hashchange', onChange)
  }, [])

  const current = PAGES.find((p) => p.hash === hash) ?? PAGES[0]

  return (
    <>
      <header>
        <h1>GenGuardian</h1>
        <nav>
          {PAGES.map((p) => (
            <a key={p.hash} href={p.hash} aria-current={p === current ? 'page' : undefined}>
              {p.title}
            </a>
          ))}
        </nav>
      </header>
      <main>{current.view}</main>
    </>
  )
}
