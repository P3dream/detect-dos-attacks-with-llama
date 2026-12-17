import { useEffect, useState } from 'react'

const CHANGE = 'navigate'

// No GitHub Pages o site fica em /<repositório>/; o resto do código usa caminhos sem esse prefixo.
export const BASE = import.meta.env.BASE_URL.replace(/\/$/, '')
const withoutBase = (path: string) => (path.startsWith(BASE) ? path.slice(BASE.length) || '/' : path)

/** Caminho atual da página, atualizado ao navegar ou ao usar voltar/avançar. */
export function usePath() {
  const [path, setPath] = useState(withoutBase(location.pathname))

  useEffect(() => {
    const update = () => setPath(withoutBase(location.pathname))
    addEventListener('popstate', update)
    addEventListener(CHANGE, update)
    return () => {
      removeEventListener('popstate', update)
      removeEventListener(CHANGE, update)
    }
  }, [])

  return path
}

export function navigate(to: string) {
  if (BASE + to === location.pathname) return
  history.pushState(null, '', BASE + to)
  dispatchEvent(new Event(CHANGE))
}
