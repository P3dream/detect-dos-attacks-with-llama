import type { AnchorHTMLAttributes, MouseEvent } from 'react'
import { BASE, navigate } from './router.ts'

/** Link interno: navega sem recarregar, mas continua um <a> normal (abrir em nova aba, copiar endereço). */
export function Link({ href, onClick, ...rest }: AnchorHTMLAttributes<HTMLAnchorElement> & { href: string }) {
  const go = (e: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(e)
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return
    e.preventDefault()
    navigate(href)
  }
  return <a href={BASE + href} onClick={go} {...rest} />
}
