import { sha1 } from "./cryptoUtils";
import { isInBlacklist } from "./blacklist";

export type Suggestion = {
  testo: string;
  segmento?: string;
};

export type Strength = {
  baseScore: number;
  score: number;
  label: string;
  color: string;
  suggestions: Suggestion[];
  patterns: PatternMatch[];
  modification?: ModificationSuggestion;
};

export type ModificationSuggestion = {
  original: string;
  modified: string;
  weakSegment: string;
  weakStart: number; // incluso, indice nella password originale
  weakEnd: number;   // escluso
  explanation: string;
};

export type PatternType = "REPETITION" | "BLOCK" | "SEQUENCE" | "KEYBOARD" | "DATE";

export type PatternMatch = {
  type: PatternType;
  segment: string;
  start: number; // incluso, indice nella password originale
  end: number;   // escluso
  penalty: number;
};

async function richiediRange(prefissoHash: string): Promise<string> {
  const response = await fetch(`https://api.pwnedpasswords.com/range/${prefissoHash}`);
  if (!response.ok) throw new Error("Network error");
  return await response.text(); // listaSuffissi 
}

function cercaSuffisso(listaSuffissi: string, suffisso: string): boolean {
  const regex = new RegExp(`^${suffisso}:`, "m");
  return regex.test(listaSuffissi);
}  
  
async function checkPwned(password: string): Promise<boolean> {
  if (!password) return false;
  // 1. Calcola Hash SHA-1
  const hash = await sha1(password);
  
  // 2. Prendi i primi 5 caratteri (prefix) e il resto (suffix)
  const prefix = hash.substring(0, 5);
  const suffix = hash.substring(5);

  try {
    const listaSuffissi = await richiediRange(prefix);
    return cercaSuffisso(listaSuffissi, suffix);
  } catch (err) {
    console.warn("Impossibile verificare HIBP, ignoro check online.", err);
    return false; // Fallback sicuro: assumiamo non compromessa se offline
  }
}

export function lunghezzaUnicode(pwd: string): number {
  return [...pwd].length;
}

function calcolaScoreNIST(pwd: string): number {
  const L = lunghezzaUnicode(pwd);
  if (L < 8) return 0;
  let base = 0;
  if (L >= 8)  base += 20;  // 20 → Debole
  if (L >= 12) base += 17;  // 37 → Media
  if (L >= 15) base += 30;  // 67 → Forte
  if (L >= 20) base += 33;  // 100 → massimo
  return base;
}

function computeLabelAndColor( score: number, L: number, isCompromised: boolean): { label: string; color: string } {
  if (isCompromised) {
    return {
      label:
          "Questa password è apparsa in database pubblici di violazioni di dati. " +
          "Sostituiscila con una frase lunga o una sequenza casuale di parole.",
      color: "#ff0000",
    };
  }

  // "Forte" richiede esplicitamente almeno 15 caratteri
  if (score >= 67 && L >= 15) return { label: "Forte", color: "#00d084" };
  if (score >= 34 && L >= 8)  return { label: "Media", color: "#ffd000" };
  return { label: "Debole", color: "#ff3b3b" };
}

function penalitaPerLunghezza(base: number, len: number, minLen: number): number {
  return Math.min(25, base + 3 * (len - minLen));
}

export function detectRepeatedChars(pwd: string): PatternMatch[] {
  const matches: PatternMatch[] = [];
  const regex = /(.)\1{2,}/giu; // 3 o più caratteri uguali di seguito
  let m: RegExpExecArray | null;

  while ((m = regex.exec(pwd)) !== null) {
    matches.push({
      type: "REPETITION",
      segment: m[0],
      start: m.index,
      end: m.index + m[0].length,
      penalty: penalitaPerLunghezza(10, lunghezzaUnicode(m[0]), 3),
    });
  }
  return matches;
}

export function detectRepeatedBlocks(pwd: string): PatternMatch[] {
  const matches: PatternMatch[] = [];
  const regex = /(.{2,})\1+/giu;
  let m: RegExpExecArray | null;

  while ((m = regex.exec(pwd)) !== null) {
    const lunghezza = lunghezzaUnicode(m[0]);
    if (lunghezza < 6 || new Set([...m[1].toLowerCase()]).size < 2) {
      regex.lastIndex = m.index + 1;
      continue;
    }
    matches.push({
      type: "BLOCK",
      segment: m[0],
      start: m.index,
      end: m.index + m[0].length,
      penalty: penalitaPerLunghezza(10, lunghezza, 6),
    });
  }
  return matches;
}

function codiceNormalizzato(pwd: string, i: number): number {
  const code = pwd.charCodeAt(i);
  return code >= 65 && code <= 90 ? code + 32 : code; // A-Z → a-z
}

function tipoCarattere(code: number): "cifra" | "lettera" | null {
  if (code >= 48 && code <= 57) return "cifra";
  if (code >= 97 && code <= 122) return "lettera";
  return null;
}

export function detectSequences(pwd: string): PatternMatch[] {
  const matches: PatternMatch[] = [];
  let start = 0;

  while (start < pwd.length - 1) {
    const c0 = codiceNormalizzato(pwd, start);
    const c1 = codiceNormalizzato(pwd, start + 1);
    const tipo = tipoCarattere(c0);
    const passo = c1 - c0;

    if (tipo === null || tipoCarattere(c1) !== tipo || (passo !== 1 && passo !== -1)) {
      start++;
      continue;
    }

    let end = start + 2;
    while (
        end < pwd.length &&
        tipoCarattere(codiceNormalizzato(pwd, end)) === tipo &&
        codiceNormalizzato(pwd, end) - codiceNormalizzato(pwd, end - 1) === passo
        ) {
      end++;
    }

    if (end - start >= 4) {
      matches.push({
        type: "SEQUENCE",
        segment: pwd.slice(start, end),
        start,
        end,
        penalty: penalitaPerLunghezza(12, end - start, 4),
      });
    }
    start = end - 1;
  }
  return matches;
}

const RIGHE_TASTIERA = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"];
const RIGHE_BIDIREZIONALI = RIGHE_TASTIERA.flatMap((r) => [
  r,
  [...r].reverse().join(""),
]);

// Griglia a indici: ogni tasto è (riga, colonna). Verticale = stessa colonna, diagonale = riga e colonna cambiano di 1
const GRIGLIA_TASTIERA = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"];
const POSIZIONE_TASTO = new Map<string, [number, number]>();
GRIGLIA_TASTIERA.forEach((riga, r) =>
  [...riga].forEach((ch, c) => POSIZIONE_TASTO.set(ch, [r, c]))
);
const DIREZIONI_GRIGLIA: [number, number][] = [[1, 0], [-1, 0], [1, 1], [-1, -1], [1, -1], [-1, 1]];

function lunghezzaPercorsoGriglia(pwd: string, i: number): number {
  const p0 = POSIZIONE_TASTO.get(pwd[i].toLowerCase());
  if (!p0) return 0;
  let migliore = 1;

  for (const [dr, dc] of DIREZIONI_GRIGLIA) {
    let k = 1;
    while (i + k < pwd.length) {
      const p = POSIZIONE_TASTO.get(pwd[i + k].toLowerCase());
      if (!p || p[0] !== p0[0] + dr * k || p[1] !== p0[1] + dc * k) break;
      k++;
    }
    if (k > migliore) migliore = k;
  }
  return migliore;
}

export function detectKeyboardPatterns(pwd: string): PatternMatch[] {
  const matches: PatternMatch[] = [];
  let i = 0;

  while (i < pwd.length) {
    let migliore = 0;

    for (const riga of RIGHE_BIDIREZIONALI) {
      const idx = riga.indexOf(pwd[i].toLowerCase());
      if (idx === -1) continue;

      let k = 1;
      while (
          i + k < pwd.length &&
          idx + k < riga.length &&
          riga[idx + k] === pwd[i + k].toLowerCase()
          ) {
        k++;
      }
      if (k > migliore) migliore = k;
    }

    migliore = Math.max(migliore, lunghezzaPercorsoGriglia(pwd, i));
    if (migliore >= 4) {
      matches.push({
        type: "KEYBOARD",
        segment: pwd.slice(i, i + migliore),
        start: i,
        end: i + migliore,
        penalty: penalitaPerLunghezza(15, migliore, 4),
      });
      i += migliore;
    } else {
      i++;
    }
  }
  return matches;
}

function isDataValida(g: number, m: number, a: number): boolean {
  if (a < 1900 || a > 2099 || m < 1 || m > 12 || g < 1) return false;
  return g <= new Date(a, m, 0).getDate(); // giorni del mese, anni bisestili inclusi
}

export function detectDates(pwd: string): PatternMatch[] {
  const matches: PatternMatch[] = [];
  const regex = /\d+/g; // gruppi di cifre consecutive
  let m: RegExpExecArray | null;

  while ((m = regex.exec(pwd)) !== null) {
    const cifre = m[0];
    const start = m.index;
    const end = start + cifre.length;
    const n = (da: number, a: number) => Number(cifre.slice(da, a));

    if (cifre.length === 8) {
      // GGMMAAAA oppure AAAAMMGG
      if (isDataValida(n(0, 2), n(2, 4), n(4, 8)) || isDataValida(n(6, 8), n(4, 6), n(0, 4))) {
        matches.push({ type: "DATE", segment: cifre, start, end, penalty: 20 });
      }
    } else if (cifre.length === 6) {
      // GGMMAA: l'anno a due cifre può essere 19AA o 20AA
      const g = n(0, 2), mese = n(2, 4), aa = n(4, 6);
      if (isDataValida(g, mese, 1900 + aa) || isDataValida(g, mese, 2000 + aa)) {
        matches.push({ type: "DATE", segment: cifre, start, end, penalty: 15 });
      }
    } else if (cifre.length === 4 && /^(19|20)/.test(cifre)) {
      matches.push({ type: "DATE", segment: cifre, start, end, penalty: 15 });
    }
  }
  return matches;
}

const PENALITA_MASSIMA = 40;

function removeOverlaps(matches: PatternMatch[]): PatternMatch[] {
  // Prima i match più gravi, poi i più lunghi: in caso di sovrapposizione vince il primo
  const ordinati = [...matches].sort(
      (a, b) => b.penalty - a.penalty || (b.end - b.start) - (a.end - a.start)
  );
  const tenuti: PatternMatch[] = [];

  for (const m of ordinati) {
    if (!tenuti.some((k) => m.start < k.end && k.start < m.end)) {
      tenuti.push(m);
    }
  }
  return tenuti.sort((a, b) => a.start - b.start);
}

function detectPatterns(pwd: string): PatternMatch[] {
  return removeOverlaps([
    ...detectRepeatedChars(pwd),
    ...detectRepeatedBlocks(pwd),
    ...detectSequences(pwd),
    ...detectKeyboardPatterns(pwd),
    ...detectDates(pwd),
  ]);
}

function calcolaPenalitaPattern(matches: PatternMatch[], base: number, L: number): number {
  const totale = matches.reduce((somma, m) => somma + m.penalty, 0);
  const penalitaBase = Math.min(totale, PENALITA_MASSIMA);
  const coperti = matches.reduce((somma, m) => somma + lunghezzaUnicode(m.segment), 0);
  if (L > 0 && coperti / L >= 0.5) {
    return Math.max(penalitaBase, Math.round(base * (coperti / L)));
  }
  return penalitaBase;
}

export const SEGNAPOSTO = "{seg}";

const MESSAGGI_PATTERN: Record<PatternType, string> = {
  REPETITION: `${SEGNAPOSTO} ripete lo stesso carattere: è uno dei primi schemi che un attaccante prova.`,
  BLOCK: `${SEGNAPOSTO} è un gruppo di caratteri ripetuto: ripeterlo aggiunge pochissima sicurezza.`,
  SEQUENCE: `${SEGNAPOSTO} è una sequenza ordinata di lettere o cifre, facile da indovinare.`,
  KEYBOARD: `${SEGNAPOSTO} segue l'ordine dei tasti sulla tastiera, uno schema molto frequente nelle password violate.`,
  DATE: `${SEGNAPOSTO} è riconoscibile come anno o data: gli attaccanti provano per prime le date più comuni.`,
};

export function buildPatternMessage(match: PatternMatch): Suggestion {
  return { testo: MESSAGGI_PATTERN[match.type], segmento: match.segment };
}

const MAX_MESSAGGI = 2;

function getSuggestions(pwd: string, matches: PatternMatch[], isCompromised: boolean): Suggestion[] {
  if (isCompromised) {
    return [];
  }

  const suggestions: Suggestion[] = [];

  if (lunghezzaUnicode(pwd) < 8) {
    suggestions.push({ testo: "Usa almeno 8 caratteri." });
  }

  // Prima i problemi più gravi: l'utente vede sempre i due più importanti
  const perGravita = [...matches].sort((a, b) => b.penalty - a.penalty);
  for (const m of perGravita) {
    suggestions.push(buildPatternMessage(m));
  }

  if (suggestions.length === 0 && lunghezzaUnicode(pwd) < 12) {
    suggestions.push({ testo: "Allunga la password con più parole o caratteri casuali." });
  }

  return suggestions.slice(0, MAX_MESSAGGI);
}

// Alfabeto del token sostitutivo: 19 consonanti e le cifre 2, 3, 5, 7 (23 simboli).
const TOKEN_CHARSET = "bcdfghjkmnpqrstvwxz2357";
const MAX_TENTATIVI_TOKEN = 20;

const DESCRIZIONE_PATTERN: Record<PatternType, string> = {
  REPETITION: "una ripetizione dello stesso carattere",
  BLOCK: "un gruppo di caratteri ripetuto",
  SEQUENCE: "una sequenza ordinata",
  KEYBOARD: "una sequenza di tasti vicini",
  DATE: "un anno o una data",
};

function indiceCasuale(max: number): number {
  const buffer = new Uint32Array(1);
  crypto.getRandomValues(buffer);
  return buffer[0] % max;
}

function generaToken(lunghezza: number): string {
  let token = "";
  for (let i = 0; i < lunghezza; i++) {
    token += TOKEN_CHARSET[indiceCasuale(TOKEN_CHARSET.length)];
  }
  return token;
}

export function substituteWeakSegment(
    pwd: string,
    matches: PatternMatch[]
): ModificationSuggestion | null {
  if (matches.length === 0) return null;

  // Il pattern più grave; a parità di penalità vince il primo
  const peggiore = matches.reduce((a, b) => (b.penalty > a.penalty ? b : a));

  for (let tentativo = 0; tentativo < MAX_TENTATIVI_TOKEN; tentativo++) {
    const token = generaToken(lunghezzaUnicode(peggiore.segment));
    const modified = pwd.slice(0, peggiore.start) + token + pwd.slice(peggiore.end);

    // Accetta solo se il token non crea nuovi pattern: i pattern devono diminuire
    if (detectPatterns(modified).length < matches.length) {
      return {
        original: pwd,
        modified,
        weakSegment: peggiore.segment,
        weakStart: peggiore.start,
        weakEnd: peggiore.end,
        explanation:
            `Il segmento ${SEGNAPOSTO} è ${DESCRIZIONE_PATTERN[peggiore.type]}. ` +
            `Sostituiscilo con caratteri casuali della stessa lunghezza.`,
      };
    }
  }
  return null;
}

function suggerisciModifica(
    pwd: string,
    matches: PatternMatch[],
    isCompromised: boolean
): ModificationSuggestion | undefined {
  // Mai proporre una variante di una password già compromessa
  if (isCompromised) return undefined;

  const modifica = substituteWeakSegment(pwd, matches);
  if (!modifica) return undefined;

  if (lunghezzaUnicode(pwd) < 15) {
    return {
      ...modifica,
      explanation:
          modifica.explanation +
          " Per una password forte servono almeno 15 caratteri: allungala con altre parole.",
    };
  }
  return modifica;
}

export async function calcoloRobustezza(pwd: string): Promise<Strength> {
  pwd = pwd.normalize("NFC");
  if (!pwd) {
    return { baseScore: 0, score: 0, label: "Inizia a digitare…", color: "#2d7dff", suggestions: [], patterns: [] };
  }

  const base = calcolaScoreNIST(pwd);
  const patterns = detectPatterns(pwd);

  // Controllo locale primario: nessuna richiesta di rete per le password più comuni
  const isBlacklisted = await isInBlacklist(pwd);

  // HIBP solo come fallback, se la blacklist locale non ha trovato la password
  const isPwned = isBlacklisted ? false : await checkPwned(pwd);

  const isCompromised = isBlacklisted || isPwned;

  const score = isCompromised ? 0 : Math.max(0, base - calcolaPenalitaPattern(patterns, base, lunghezzaUnicode(pwd)));

  const { label, color } = computeLabelAndColor(score, lunghezzaUnicode(pwd), isCompromised);

  const suggestions = getSuggestions(pwd, patterns, isCompromised);

  const modification = suggerisciModifica(pwd, patterns, isCompromised);

  return { baseScore: base, score, label, color, suggestions, patterns, modification };
}
