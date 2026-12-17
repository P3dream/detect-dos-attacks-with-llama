type Props = { title: string; subtitle: string; badge?: string; labels: string[]; matrix: number[][] }

/** A cor mostra a fração da linha (classe real); o número é a contagem. */
export default function ConfusionMatrix({ title, subtitle, badge, labels, matrix }: Props) {
  return (
    <figure className={badge ? 'best' : undefined}>
      <figcaption>
        <strong>
          {title}
          {badge && <span className="badge">★ {badge}</span>}
        </strong>
        <span className="muted">{subtitle}</span>
      </figcaption>
      <div className="scroll">
        <table className="matrix">
          <thead>
            <tr>
              <th scope="col">Real ↓ Predito →</th>
              {labels.map((l) => (
                <th scope="col" key={l}>
                  {l}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {matrix.map((row, i) => {
              const total = row.reduce((a, b) => a + b, 0)
              return (
                <tr key={labels[i]}>
                  <th scope="row">{labels[i]}</th>
                  {row.map((count, j) => {
                    const share = total ? count / total : 0
                    // Contagens pequenas, mas não nulas, ainda aparecem no degrau mais claro.
                    const step = count === 0 ? 0 : Math.max(1, Math.ceil(share * 5))
                    return (
                      <td
                        key={labels[j]}
                        className={`heat-${step}`}
                        title={`Real ${labels[i]}, predito ${labels[j]}: ${count} (${Math.round(share * 100)}%)`}
                      >
                        {count}
                      </td>
                    )
                  })}
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </figure>
  )
}
