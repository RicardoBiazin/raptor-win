"""Dependência npm que nenhum arquivo do projeto usa.

Cada pacote em `dependencies` é código de terceiros que você instala, atualiza e
confia — e um elo a mais na cadeia de suprimentos. Pacote que sobrou de uma
tentativa antiga não traz nada, só superfície de ataque e aviso de CVE a
acompanhar. Verificação local e conservadora: só acusa o nome que NÃO aparece em
lugar nenhum do projeto (código, configuração, `scripts`, CSS, HTML).

Não tenta provar uso: um achado diz "ninguém cita este nome", e os usos
implícitos conhecidos (sharp no Next, typescript pelo tsconfig, sass pelo
`.scss`...) ficam de fora. Só `dependencies` — `devDependencies` carregam
ferramentas que se invocam por binário e dariam falso positivo demais.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro",
        ".css", ".scss", ".sass", ".less", ".styl", ".html", ".htm", ".json", ".yml", ".yaml",
        ".toml", ".cfg", ".mdx", ".ejs", ".hbs", ".pug"}
_DOTFILES = {".babelrc", ".eslintrc", ".postcssrc", ".prettierrc", ".stylelintrc", ".npmrc",
             ".browserslistrc", ".swcrc"}
_NAO_LER = {"package-lock.json", "npm-shrinkwrap.json", "composer.lock", "tsconfig.tsbuildinfo"}
# Código e configuração são lidos primeiro e com teto próprio; dado (JSON grande) vem depois e
# curto, porque o uso nunca está num dump. Sem essa ordem, uma pasta `data/` de dezenas de MB
# esgotava o teto antes de o `scripts/` ser lido e o pacote parecia sem uso.
_MAX_CODIGO = 300_000
_MAX_JSON = 100_000
_TETO_CODIGO = 40_000_000
_TETO_JSON = 4_000_000
# Pacotes que funcionam sem ninguém citá-los (carregados pela ferramenta, por outro pacote
# ou pelo tipo de arquivo): ausência do nome no código não prova que sobraram.
_IMPLICITOS = {
    "sharp", "typescript", "tslib", "core-js", "regenerator-runtime", "prisma", "@prisma/client",
    "ts-node", "tsx", "esbuild", "sass", "sass-embedded", "less", "stylus", "pg", "mysql2",
    "bufferutil", "utf-8-validate", "encoding", "canvas", "better-sqlite3", "sqlite3",
    "react-dom", "react-native", "expo", "next", "nuxt", "astro", "svelte", "vue", "@angular/core",
    "@angular/common", "@angular/platform-browser", "zone.js", "rxjs", "electron", "@electron/remote",
    "pino-pretty", "cross-env", "dotenv-cli", "source-map-support", "reflect-metadata",
    "@astrojs/check", "@tiptap/pm", "@sveltejs/kit", "@remix-run/node", "@nestjs/platform-express",
}


def _sem_dependencias(dados: dict, texto: str) -> str:
    """package.json sem os blocos de dependência: `scripts`, `browserslist`, `babel`... ainda contam."""
    d = {k: v for k, v in dados.items()
         if k not in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies",
                      "overrides", "resolutions", "name", "version")}
    return json.dumps(d)


def _texto_do_projeto(raiz: Path, skip_dirs: set[str], pkg_json: Path) -> str:
    codigo: list[Path] = []
    dados: list[Path] = []
    for arq in sorted(raiz.rglob("*")):
        if not arq.is_file() or any(x in skip_dirs for x in arq.parts):
            continue
        if arq.name in _NAO_LER or arq == pkg_json:
            continue
        ext = arq.suffix.lower()
        if ext not in _EXT and arq.name not in _DOTFILES:
            continue
        (dados if ext == ".json" and arq.name != "package.json" else codigo).append(arq)
    # Fonte primeiro: um site gerado (milhares de .html em `public/`) não pode esgotar o teto
    # antes de `scripts/` e `src/` serem lidos.
    prioridade = {".mjs": 0, ".js": 0, ".cjs": 0, ".ts": 0, ".tsx": 0, ".jsx": 0, ".mts": 0,
                  ".cts": 0, ".vue": 0, ".svelte": 0, ".astro": 0, ".yml": 1, ".yaml": 1,
                  ".toml": 1, ".cfg": 1, ".json": 1}
    codigo.sort(key=lambda a: (prioridade.get(a.suffix.lower(), 2), str(a)))
    partes: list[str] = []
    for lista, limite, teto in ((codigo, _MAX_CODIGO, _TETO_CODIGO), (dados, _MAX_JSON, _TETO_JSON)):
        total = 0
        for arq in lista:
            try:
                if arq.stat().st_size > limite:
                    continue
                t = arq.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if arq.name == "package.json":
                # package.json de outro pacote do monorepo: o bloco de dependências dele não é "uso".
                try:
                    t = _sem_dependencias(json.loads(t), t)
                except ValueError:
                    continue
            total += len(t)
            if total > teto:
                break
            partes.append(t)
    return "\n".join(partes)


def _citado(nome: str, texto: str) -> bool:
    return re.search(r"(?<![\w@.\-])" + re.escape(nome) + r"(?![\w\-])", texto) is not None


def escanear(alvos: list[Path], skip_dirs: set[str]) -> list[dict]:
    achados: list[dict] = []
    for alvo in alvos:
        raiz = alvo if alvo.is_dir() else alvo.parent
        if not raiz.is_dir():
            continue
        for pkg in sorted(raiz.rglob("package.json")):
            if any(x in skip_dirs for x in pkg.parts):
                continue
            try:
                bruto = pkg.read_text(encoding="utf-8")
                dados = json.loads(bruto)
            except (OSError, ValueError):
                continue
            deps = dados.get("dependencies") if isinstance(dados, dict) else None
            if not isinstance(deps, dict) or not deps:
                continue
            outros = _sem_dependencias(dados, bruto)
            texto = _texto_do_projeto(pkg.parent, skip_dirs, pkg) + "\n" + outros
            try:
                rel = str(pkg.relative_to(Path.cwd())).replace("\\", "/")
            except ValueError:
                rel = str(pkg).replace("\\", "/")
            linhas = bruto.splitlines()
            # Pacote do próprio workspace (`workspace:*`, `file:`, `link:`) não é do registro.
            for nome, ver in deps.items():
                if (nome in _IMPLICITOS or nome.startswith(("@types/", "@babel/", "babel-", "@swc/"))
                        or str(ver).startswith(("workspace:", "file:", "link:", "portal:"))):
                    continue
                if _citado(nome, texto):
                    continue
                linha = next((i + 1 for i, l in enumerate(linhas) if f'"{nome}"' in l), 1)
                achados.append({
                    "rule": "supply.dependencia-sem-uso", "severity": "LOW", "context": "",
                    "path": rel, "line": linha, "cwe": ["CWE-1104"],
                    "message": (
                        f"`{nome}` está em `dependencies`, mas nenhum arquivo de código, configuração "
                        f"ou `scripts` do projeto o cita. Pacote sem uso é código de terceiros a "
                        f"instalar, atualizar e vigiar (e mais um elo da cadeia de suprimentos) sem "
                        f"benefício. Confirme e rode `npm uninstall {nome}`. Se ele é carregado por "
                        f"outro pacote ou por nome montado em tempo de execução, aceite no baseline.")})
    return achados
