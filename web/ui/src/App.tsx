import { useEffect, useState } from 'react'
import Executions from './Executions.tsx'
import Experiments from './Experiments.tsx'
import Home from './Home.tsx'
import Logo from './Logo.tsx'
import Resources from './Resources.tsx'
import Training from './Training.tsx'

const PAGES = [
  { hash: '#inicio', title: 'Início', view: <Home /> },
  { hash: '#treino', title: 'Treino', view: <Training /> },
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
        <a className="brand" href="#inicio">
          <Logo />
          <h1>GenGuardian</h1>
        </a>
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
