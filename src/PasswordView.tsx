import React from "react";
import "./PasswordInput.css";
import { usePasswordController } from "./PasswordController";
import { SEGNAPOSTO, lunghezzaUnicode, type PatternMatch, type PatternType, type ModificationSuggestion } from "./strengthModel";

const ETICHETTE_PATTERN: Record<PatternType, string> = {
  REPETITION: "Ripetizione",
  BLOCK: "Blocco ripetuto",
  SEQUENCE: "Sequenza",
  KEYBOARD: "Tastiera",
  DATE: "Data",
};

const maschera = (s: string) => "•".repeat(lunghezzaUnicode(s));
const vedi = (s: string, reveal: boolean) => (reveal ? s : maschera(s));
const riempi = (testo: string, segmento: string, reveal: boolean) =>
    testo.split(SEGNAPOSTO).join(vedi(segmento, reveal));

function PatternTagList({ patterns, reveal }: { patterns: PatternMatch[]; reveal: boolean }) {
  if (patterns.length === 0) return null;

  return (
      <ul className="patternTagList" aria-label="Pattern rilevati">
        {patterns.map((p) => (
            <li key={`${p.type}-${p.start}`} className={`patternTag patternTag-${p.type}`}>
              {ETICHETTE_PATTERN[p.type]}: {vedi(p.segment, reveal)}
            </li>
        ))}
      </ul>
  );
}

function SuggestionBox({ modification, reveal }: { modification: ModificationSuggestion; reveal: boolean }) {
  const { original, modified, weakStart, weakEnd, weakSegment, explanation } = modification;
  // Fine del token nella password modificata: il token può avere meno unità UTF-16 del segmento
  const tokenEnd = weakEnd + modified.length - original.length;

  return (
      <div className="suggestionBox" aria-label="Modifica proposta">
        <p className="suggestionExplanation">{riempi(explanation, weakSegment, reveal)}</p>
        <div className="suggestionRow">
          <code className="suggestionPwd" aria-hidden={!reveal}>
            {vedi(original.slice(0, weakStart), reveal)}
            <mark className="segmentHighlight">{vedi(original.slice(weakStart, weakEnd), reveal)}</mark>
            {vedi(original.slice(weakEnd), reveal)}
          </code>
          <span className="suggestionArrow" aria-hidden="true">→</span>
          <code className="suggestionPwd" aria-hidden={!reveal}>
            {vedi(modified.slice(0, weakStart), reveal)}
            <mark className="segmentNew">{vedi(modified.slice(weakStart, tokenEnd), reveal)}</mark>
            {vedi(modified.slice(tokenEnd), reveal)}
          </code>
        </div>
        {!reveal && (
            <p className="suggestionHint">Premi <strong>Mostra</strong> per vedere la modifica proposta.</p>
        )}
      </div>
  );
}

export default function PasswordView() {
  // Riceve stato e azioni dal Controller
  const {
    password,
    showPassword,
    strength,
    isChecking,
    validationError,
    richiestaAnalisiPassword,
    onToggleVisibility,
  } = usePasswordController();

  const shield = new URL("./favicon.svg", import.meta.url).toString();
  return (
    <main className="page">
      <section className="card">
        <header className="header">
          <img className="icon" src={shield} width="48" height="48" alt="" />
          <h1 className="title">Password Strength Meter</h1>
          <p className="subtitle">Verifica la sicurezza della tua password</p>
        </header>

        <div className="inputRow">
          <input
            className="input"
            type={showPassword ? "text" : "password"}
            value={password}
            onChange={(e) => richiestaAnalisiPassword(e.target.value)}
            placeholder="Inserisci password..."
            autoComplete="new-password"
            aria-label="Campo password"
          />
          <button
            className="toggle"
            type="button"
            onClick={onToggleVisibility}
            aria-label={showPassword ? "Nascondi password" : "Mostra password"}
          >
            {showPassword ? "Nascondi" : "Mostra"}
          </button>
        </div>

        {validationError && (
          <p style={{ color: '#ff3b3b', fontSize: '14px', marginTop: '8px' }}>
            Sono ammessi tutti i caratteri tranne quelli di controllo (es. tab)
          </p>
         )}
         
        <div className="barBg" aria-hidden="true">
          <div
            className="barFill"
            style={{
              width: `${strength.score}%`,
              background: strength.color,
              opacity: isChecking ? 0.5 : 1,
            }}
          />
        </div>

        <p className="status" role="status" aria-live="polite">
          {isChecking ? "Controllo database..." : strength.label}
        </p>

        {!isChecking && <PatternTagList patterns={strength.patterns} reveal={showPassword} />}

        {!isChecking && strength.suggestions?.length > 0 && (
          <ul
            style={{
              marginTop: "16px",
              paddingLeft: "20px",
              fontSize: "15px",
              opacity: 0.85,
              textAlign: "left",
              lineHeight: "1.6",
            }}
            aria-label="Suggerimenti per migliorare la password"
          >
            {strength.suggestions.map((s, idx) => (
                <li key={idx}>
                  {s.segmento ? riempi(s.testo, s.segmento, showPassword) : s.testo}
                </li>
            ))}
          </ul>
        )}

        {!isChecking && strength.modification && (
            <SuggestionBox modification={strength.modification} reveal={showPassword} />
        )}
      </section>
    </main>
  );
}

