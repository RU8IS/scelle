// Each rule describes unusual behavior in a build script.
// No rule looks at the file name or the project name.
export const RULES = [
  { id: 'pipe-to-shell', points: 35, pattern: /\|\s*(?:\$\{?(?:CONFIG_)?SHELL\}?|(?:\/usr)?(?:\/bin\/)?(?:ba|da|z)?sh)(?=\s|$|[;)\]"'`&])/,
    reason: 'pipes computed text straight into a shell' },
  { id: 'self-search', points: 25, pattern: /\bgrep\s+(?:-\w+\s+)*-(?=\w*[rR])\w+/,
    reason: 'searches every project file to find one by its content' },
  { id: 'hidden-command', points: 20, pattern: /\|\s*(?:eval\s+)?\$\{?[A-Za-z_][\w\[\]$]*\}?\s+-d\b|\|\s*eval\s+\$/,
    reason: 'runs a command whose name is hidden in a variable' },
  { id: 'decoding', points: 20, pattern: /\bbase64\s+(?:-d|-D|--decode)\b|\bxxd\s+-r|\bopenssl\s+enc\b|\|\s*(?:xz|gzip|bzip2)\s+-\w*d/,
    reason: 'decodes or decompresses data during the build' },
  { id: 'substitution', points: 15, pattern: /\btr\s+(["'])(?=[^"']*\\t)(?=[^"']*[-_])[^"']+\1\s+(["'])(?=[^"']*\\t)[^"']+\2/,
    reason: 'swaps characters, which can repair a deliberately damaged file' },
  { id: 'network', points: 25, pattern: /(?:^|[|;&`(]\s*)(?:curl|wget)\s+[^=]*https?:/,
    reason: 'downloads something during the build' },
];
export const UNKNOWN_FILE = 10; // the file was in neither the source nor the previous release
export const ALERT_THRESHOLD = 70;
export const REVIEW_THRESHOLD = 35;
