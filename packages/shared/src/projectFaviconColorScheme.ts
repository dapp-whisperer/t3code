import * as Base64 from "effect/encoding/Base64";
import * as Result from "effect/Result";

const SVG_DATA_URL_PREFIX = "data:image/svg+xml;base64,";
const CSS_COMMENT_RE = /\/\*[\s\S]*?\*\//g;
const COLOR_SCHEME_MEDIA_RE = /@media\s*\(\s*prefers-color-scheme\s*:\s*(light|dark)\s*\)\s*\{/gi;
const AT_RULE_BLOCK_RE = /@[^{};]*\{/g;
const RULE_RE = /([^{}]*)\{([^{}]*)\}/g;
const IMPORTANT_RE = /!\s*important$/i;
const PLAIN_COLOR_RE = /^(?:#[\da-f]{3,8}|[a-z]+|(?:rgba?|hsla?)\([\d\s.,%/]+\))$/i;
const COMMENT_OR_SVG_TAG_RE = /<!--|<svg\b[^<>]*>/gi;
const COLOR_ATTRIBUTE_RE = /(?<!\s)\s+color\s*=\s*(?:"[^"]*"|'[^']*')/i;
const MEDIA_ATTRIBUTE_RE = /(?<!\s)\s+media\s*=\s*(?:"([^"]*)"|'([^']*)')/i;
const COLOR_SCHEME_CONDITION_RE = /^\(\s*prefers-color-scheme\s*:\s*(light|dark)\s*\)$/i;

export type FaviconColorScheme = "light" | "dark";

// CoreSVG ignores root stylesheet colors and misreads @media; resolve both before decoding.
export function resolveProjectFaviconColorScheme(url: string, scheme: FaviconColorScheme) {
  if (!url.startsWith(SVG_DATA_URL_PREFIX)) return url;
  const decoded = Base64.decodeString(url.slice(SVG_DATA_URL_PREFIX.length));
  if (Result.isFailure(decoded)) return url;
  const svg = decoded.success;
  const resolved = resolveSvgColorScheme(svg, scheme);
  return resolved === svg ? url : `${SVG_DATA_URL_PREFIX}${Base64.encode(resolved)}`;
}

/** {@link resolveProjectFaviconColorScheme} for SVG source text. */
export function resolveSvgColorScheme(svg: string, scheme: FaviconColorScheme) {
  let stylesheet = "";
  const opening = /<!--|<style\b[^<>]*>/gi;
  const closing = /<\/style>/gi;
  let styled = "";
  let start = 0;
  for (let match = opening.exec(svg); match; match = opening.exec(svg)) {
    let open = match[0];
    if (open === "<!--") {
      const end = svg.indexOf("-->", opening.lastIndex);
      if (end === -1) break;
      opening.lastIndex = end + 3;
      continue;
    }
    const cssStart = opening.lastIndex;
    closing.lastIndex = cssStart;
    const close = closing.exec(svg);
    if (!close) break;
    opening.lastIndex = closing.lastIndex;
    const mediaAttribute = open.match(MEDIA_ATTRIBUTE_RE);
    const media = (mediaAttribute?.[1] ?? mediaAttribute?.[2])?.trim();
    const condition = media?.match(COLOR_SCHEME_CONDITION_RE);
    if (media && !condition) continue;
    styled += svg.slice(start, match.index);
    start = opening.lastIndex;
    if (condition) {
      if (condition[1]?.toLowerCase() !== scheme) continue;
      open = open.replace(MEDIA_ATTRIBUTE_RE, "");
    }
    // CSS comments can hold braces or a commented-out media query.
    const css = svg.slice(cssStart, close.index).replace(CSS_COMMENT_RE, "");
    const resolved = replaceBlocks(css, COLOR_SCHEME_MEDIA_RE, (rule, body) =>
      rule[1]?.toLowerCase() === scheme ? body : "",
    );
    stylesheet += resolved + "\n";
    styled += open + resolved + close[0];
  }
  styled += svg.slice(start);
  const rootColor = lastRootColor(stylesheet);
  return rootColor === undefined ? styled : withRootColor(styled, rootColor);
}

function withRootColor(svg: string, color: string) {
  const opening = COMMENT_OR_SVG_TAG_RE;
  opening.lastIndex = 0;
  for (let match = opening.exec(svg); match; match = opening.exec(svg)) {
    if (match[0] === "<!--") {
      const end = svg.indexOf("-->", opening.lastIndex);
      if (end === -1) break;
      opening.lastIndex = end + 3;
      continue;
    }
    const attributes = match[0].slice(4).replace(COLOR_ATTRIBUTE_RE, "");
    return `${svg.slice(0, match.index + 4)} color="${color}"${attributes}${svg.slice(opening.lastIndex)}`;
  }
  return svg;
}

function replaceBlocks(
  css: string,
  opening: RegExp,
  replace: (match: RegExpExecArray, body: string) => string,
) {
  let result = "";
  let cursor = 0;
  for (const match of css.matchAll(opening)) {
    if (match.index < cursor) continue;
    const bodyStart = match.index + match[0].length;
    const bodyEnd = matchingBrace(css, bodyStart);
    if (bodyEnd === -1) break;
    result += css.slice(cursor, match.index) + replace(match, css.slice(bodyStart, bodyEnd));
    cursor = bodyEnd + 1;
  }
  return result + css.slice(cursor);
}

function matchingBrace(css: string, from: number) {
  let depth = 1;
  for (let index = from; index < css.length; index++) {
    if (css[index] === "{") depth++;
    else if (css[index] === "}" && --depth === 0) return index;
  }
  return -1;
}

function lastRootColor(css: string) {
  let color: string | undefined;
  let priority = -1;
  const topLevel = replaceBlocks(css, AT_RULE_BLOCK_RE, () => "");
  for (const [, selectors = "", declarations = ""] of topLevel.matchAll(RULE_RE)) {
    const rootSelectors = selectors
      .replace(/<!\[CDATA\[|\]\]>/g, "")
      .split(",")
      .map((selector) => selector.trim().toLowerCase());
    const specificity = rootSelectors.includes(":root")
      ? 1
      : rootSelectors.includes("svg")
        ? 0
        : -1;
    if (specificity === -1) continue;
    for (const declaration of declarations.split(";")) {
      const separator = declaration.indexOf(":");
      if (separator === -1 || declaration.slice(0, separator).trim().toLowerCase() !== "color") {
        continue;
      }
      let value = declaration.slice(separator + 1).trim();
      const important = IMPORTANT_RE.test(value);
      if (important) value = value.slice(0, value.lastIndexOf("!")).trim();
      const nextPriority = specificity + (important ? 2 : 0);
      if (nextPriority < priority) continue;
      color = PLAIN_COLOR_RE.test(value) ? value : undefined;
      priority = nextPriority;
    }
  }
  return color;
}
