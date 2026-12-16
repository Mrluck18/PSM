import React from "react";
import "./PasswordInput.css";
import { usePasswordController } from "./PasswordController";
import type { PatternMatch, PatternType, ModificationSuggestion } from "./strengthModel";

const ETICHETTE_PATTERN: Record<PatternType, string> = {
  REPETITION: "Ripetizione",
  BLOCK: "Blocco ripetuto",
  SEQUENCE: "Sequenza",
  KEYBOARD: "Tastiera",
  DATE: "Data",
};

function PatternTagList({ patterns }: { patterns: PatternMatch[] }) {
  if (patterns.length === 0) return null;

  return (
      <ul className="patternTagList" aria-label="Pattern rilevati">
        {patterns.map((p) => (
            <li key={`${p.type}-${p.start}`} className={`patternTag patternTag-${p.type}`}>
              {ETICHETTE_PATTERN[p.type]}: {p.segment}
            </li>
        ))}
      </ul>
  );
}

function SuggestionBox({ modification }: { modification: ModificationSuggestion }) {
  const { original, modified, weakStart, weakEnd, explanation } = modification;
  // Fine del token nella password modificata: il token può avere meno unità UTF-16 del segmento
  const tokenEnd = weakEnd + modified.length - original.length;

  return (
      <div className="suggestionBox" aria-label="Modifica proposta">
        <p className="suggestionExplanation">{explanation}</p>
        <div className="suggestionRow">
          <code className="suggestionPwd">
            {original.slice(0, weakStart)}
            <mark className="segmentHighlight">{original.slice(weakStart, weakEnd)}</mark>
            {original.slice(weakEnd)}
          </code>
          <span className="suggestionArrow" aria-hidden="true">→</span>
          <code className="suggestionPwd">
            {modified.slice(0, weakStart)}
            <mark className="segmentNew">{modified.slice(weakStart, tokenEnd)}</mark>
            {modified.slice(tokenEnd)}
          </code>
        </div>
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

        {!isChecking && <PatternTagList patterns={strength.patterns} />}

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
            {strength.suggestions.map((msg, idx) => (
              <li key={idx}>{msg}</li>
            ))}
          </ul>
        )}

        {!isChecking && strength.modification && (
            <SuggestionBox modification={strength.modification} />
        )}
      </section>
    </main>
  );
}

