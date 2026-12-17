import { useEffect, useState } from 'react'

const CHANGE = 'navigate'

/** Caminho atual da página, atualizado ao navegar ou ao usar voltar/avançar. */
export function usePath() {
  const [path, setPath] = useState(location.pathname)

  useEffect(() => {
    const update = () => setPath(location.pathname)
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
  if (to === location.pathname) return
  history.pushState(null, '', to)
  dispatchEvent(new Event(CHANGE))
}
