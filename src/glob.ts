/**
 * Minimal glob matcher (no dependencies). Supports *, **, ?, and {a,b}
 * alternation at a basic level, matched against /-separated relative paths.
 */

function escapeRe(s: string): string {
  return s.replace(/[.+^${}()|[\]\\]/g, "\\$&");
}

export function globToRegExp(pattern: string): RegExp {
  // Normalize to forward slashes and strip a leading .
  let p = pattern.replace(/\\/g, "/").replace(/^\.\//, "");
  let out = "";
  let i = 0;
  while (i < p.length) {
    const c = p[i];
    if (c === "*") {
      if (p[i + 1] === "*") {
        // "**/" matches zero or more directories; bare ** matches anything.
        if (p[i + 2] === "/") {
          out += "(?:[^/]+/)*";
          i += 3;
          continue;
        }
        out += ".*";
        i += 2;
        continue;
      }
      out += "[^/]*";
      i++;
      continue;
    }
    if (c === "?") {
      out += "[^/]";
      i++;
      continue;
    }
    if (c === "{") {
      const close = p.indexOf("}", i);
      if (close !== -1) {
        const alts = p.slice(i + 1, close).split(",");
        out += `(?:${alts.map((a) => escapeRe(a)).join("|")})`;
        i = close + 1;
        continue;
      }
    }
    out += escapeRe(c);
    i++;
  }
  return new RegExp(`^${out}$`);
}

export interface GlobMatcher {
  /** True if the repo-relative posix path matches any pattern. */
  matches(relPath: string): boolean;
  /**
   * True if a directory (posix, relative) could contain a match — used to
   * prune walks without ever reading irrelevant subtrees.
   */
  mayContain(relDir: string): boolean;
  patterns: string[];
}

export function compileGlobs(patterns: string[]): GlobMatcher {
  const normalized = patterns.map((s) => s.replace(/\\/g, "/").replace(/^\.\//, ""));
  const res = normalized.map((s) => globToRegExp(s));
  const dirRes = normalized.map((s, idx) => {
    // A pattern can match inside this dir if the pattern prefix up to the
    // dir depth is compatible. Approximate: try "<dir>/**" against it.
    const re = globToRegExp(`${s}/**`).source;
    void idx;
    return new RegExp(re.replace(/\.\*$/, ""));
  });
  return {
    patterns: normalized,
    matches(relPath: string): boolean {
      for (const re of res) if (re.test(relPath)) return true;
      // basename match for patterns without slash (e.g. "*.env")
      for (let k = 0; k < normalized.length; k++) {
        if (!normalized[k].includes("/")) {
          const base = relPath.slice(relPath.lastIndexOf("/") + 1);
          if (res[k].test(base)) return true;
        }
      }
      return false;
    },
    mayContain(relDir: string): boolean {
      if (normalized.length === 0) return true; // no ignores: walk everything
      const prefix = `${relDir}/`;
      for (let k = 0; k < normalized.length; k++) {
        const pat = normalized[k];
        if (pat.startsWith(prefix)) return true; // exact deeper pattern
        if (dirRes[k].test(prefix)) return true;
        if (!pat.includes("/") && /[*?{]/.test(pat)) return true; // could match any basename
      }
      return false;
    },
  };
}
