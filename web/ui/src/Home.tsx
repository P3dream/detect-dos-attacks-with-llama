import { Link } from './Link.tsx'

const icon = (path: string) => (
  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d={path} />
  </svg>
)

const FACTS = [
  { value: 'LLaMA 3.2 1B', label: 'modelo base, ajustado com QLoRA' },
  { value: '4 bits', label: 'quantização para rodar localmente' },
  { value: '5 features', label: 'medidas por fluxo de rede' },
  { value: '4 classes', label: 'BENIGN, Syn, UDP e UDPLag' },
]

const STEPS = [
  { title: 'Captura', text: 'O tráfego vira fluxos pelo CICFlowMeter.' },
  { title: 'Features', text: 'Tamanho de pacote, taxa de bytes, taxa de pacotes e flags URG.' },
  { title: 'Classificação', text: 'O LLaMA lê as medidas e aponta a classe do fluxo.' },
  { title: 'Mitigação', text: 'Em caso de ataque, o IP de origem pode ser bloqueado com iptables.' },
]

const SECTIONS = [
  { path: '/treino', title: 'Treino', text: 'Envie um CSV e veja como seria ensinar classes novas ao modelo (simulado).', icon: icon('M12 16V4m0 0L7 9m5-5 5 5M4 20h16') },
  { path: '/experimentos', title: 'Experimentos', text: 'LLaMA, Random Forest e XGBoost diante de ataques fora do treino.', icon: icon('M5 20V11m7 9V4m7 16v-6') },
  { path: '/execucoes', title: 'Execuções', text: 'Cada chamada ao modelo, com entrada, resposta e latência.', icon: icon('M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01') },
  { path: '/recursos', title: 'Recursos', text: 'Uso de CPU, GPU e memória em cada cenário.', icon: icon('M7 7h10v10H7zM10 3v4m4-4v4m-4 10v4m4-4v4M3 10h4m-4 4h4m10-4h4m-4 4h4') },
]

const EXAMPLE = [
  ['Min Packet Length', '377'],
  ['Avg Fwd Segment Size', '377'],
  ['Flow Bytes/s', '250.000.000'],
  ['URG Flag Count', '0'],
  ['Fwd Packets/s', '666.667'],
]

const MODELS = [
  { name: 'SYN Flood', url: 'https://huggingface.co/P3dream/genguardian-syn-flood-detector' },
  { name: 'UDPLag', url: 'https://huggingface.co/P3dream/genguardian-udp-lag-detector' },
  { name: 'Multiclasses', url: 'https://huggingface.co/P3dream/genguardian-multiclass-detector' },
]

const external = { target: '_blank', rel: 'noreferrer' }

export default function Home() {
  return (
    <div className="home">
      <section className="hero">
        <div>
          <span className="eyebrow">Detecção e prevenção de intrusão</span>
          <h2>Ataques DDoS identificados por um modelo de linguagem</h2>
          <p>
            O GenGuardian usa um LLaMA ajustado com o dataset CICDDoS2019 para dizer se um fluxo de rede é tráfego
            normal ou ataque, rodando na própria máquina pelo Ollama.
          </p>
          <div className="actions">
            <Link className="button primary" href="/treino">
              Treinar um modelo
            </Link>
            <Link className="button" href="/experimentos">
              Ver experimentos
            </Link>
          </div>
        </div>

        <figure className="example">
          <figcaption>Exemplo de fluxo</figcaption>
          <dl>
            {EXAMPLE.map(([term, value]) => (
              <div key={term}>
                <dt>{term}</dt>
                <dd>{value}</dd>
              </div>
            ))}
          </dl>
          <div className="verdict">
            <span>Classificação</span>
            <strong>⚠ UDPLag</strong>
          </div>
        </figure>
      </section>

      <ul className="facts">
        {FACTS.map((f) => (
          <li key={f.value}>
            <strong>{f.value}</strong>
            <span>{f.label}</span>
          </li>
        ))}
      </ul>

      <section>
        <h2 className="section-title">Como funciona</h2>
        <ol className="pipeline">
          {STEPS.map((step, i) => (
            <li key={step.title}>
              <span className="step">{i + 1}</span>
              <h3>{step.title}</h3>
              <p>{step.text}</p>
            </li>
          ))}
        </ol>
      </section>

      <section>
        <h2 className="section-title">Explore o painel</h2>
        <div className="modules">
          {SECTIONS.map((s) => (
            <Link key={s.path} href={s.path}>
              <span className="module-icon">{s.icon}</span>
              <strong>{s.title}</strong>
              <span>{s.text}</span>
              <em>Abrir →</em>
            </Link>
          ))}
        </div>
      </section>

      <footer>
        <p>
          Trabalho de conclusão de Engenharia de Computação no CEFET/RJ (2026), de Pedro Carneiro Pizzi, com orientação
          do Prof. Dalbert Matos Mascarenhas.
        </p>
        <p>
          <a href="https://github.com/P3dream/detect-dos-attacks-with-llama" {...external}>
            Código no GitHub
          </a>
          {MODELS.map((m) => (
            <a key={m.url} href={m.url} {...external}>
              Modelo {m.name}
            </a>
          ))}
        </p>
      </footer>
    </div>
  )
}
