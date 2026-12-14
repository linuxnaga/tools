#!/usr/bin/env bash
# Rebuilds nginx-viewer.html from src/ and inlines a purged Tailwind CSS build,
# so the output is one self-contained file with no CDN dependency.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
cat src/01-head.html src/02-presets.js src/03-core.js src/04-sim.js src/05-lint.js src/06-ui.js src/99-tail.html > "$tmp/raw.html"
printf "module.exports = { content: ['%s/raw.html'], theme: { extend: {} }, plugins: [] }\n" "$tmp" > "$tmp/tw.config.js"
printf '@tailwind base;\n@tailwind components;\n@tailwind utilities;\n' > "$tmp/in.css"
npx --yes tailwindcss@3 -c "$tmp/tw.config.js" -i "$tmp/in.css" -o "$tmp/tw.css" --minify
python3 - "$tmp" <<'P'
import sys
t = sys.argv[1]
raw = open(f'{t}/raw.html').read(); css = open(f'{t}/tw.css').read()
open('nginx-viewer.html', 'w').write(raw.replace('/*__TAILWIND__*/', css, 1))
P
rm -rf "$tmp"
echo "Built nginx-viewer.html"
