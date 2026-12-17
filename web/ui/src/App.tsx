import { Fragment } from 'react'
import Executions from './Executions.tsx'
import Experiments from './Experiments.tsx'
import Home from './Home.tsx'
import Logo from './Logo.tsx'
import Resources from './Resources.tsx'
import { Link } from './Link.tsx'
import { usePath } from './router.ts'
import Training from './Training.tsx'

// A primeira parte do endereço escolhe a tela; o resto (por exemplo /treino/<id>) vai para ela como `param`.
const PAGES = [
  { path: '/', title: 'Início', view: () => <Home /> },
  { path: '/treino', title: 'Treino', view: (param?: string) => <Training runId={param} /> },
  { path: '/experimentos', title: 'Experimentos', view: (param?: string) => <Experiments scenario={param} /> },
  { path: '/execucoes', title: 'Execuções', view: () => <Executions /> },
  { path: '/recursos', title: 'Recursos', view: () => <Resources /> },
]

export default function App() {
  const [, section = '', param] = usePath().split('/')
  const current = PAGES.find((p) => p.path === `/${section}`) ?? PAGES[0]

  return (
    <>
      <header>
        <Link className="brand" href="/">
          <Logo />
          <h1>GenGuardian</h1>
        </Link>
        <nav>
          {PAGES.map((p) => (
            <Link key={p.path} href={p.path} aria-current={p === current ? 'page' : undefined}>
              {p.title}
            </Link>
          ))}
        </nav>
      </header>
      <main>
        <Fragment key={current.path}>{current.view(param ? decodeURIComponent(param) : undefined)}</Fragment>
      </main>
    </>
  )
}
