"""Arquivos de instrução de agentes de IA versionados no repositório.

`SKILL.md`, `.claude/commands`, `.claude/agents`, `CLAUDE.md`, `AGENTS.md`,
`.cursor/rules`, `.github/copilot-instructions.md`, `.claude/settings.json`: o
agente LÊ esses arquivos como instrução e age com os acessos do desenvolvedor.
Um deles alterado (num PR, num pacote de skills baixado) é o vetor da injeção de
prompt indireta: o texto some para o revisor (caractere invisível, comentário HTML)
e o agente o obedece. Mesma família do check de MCP em `supply_chain`.

Leitura de arquivo local, sem rede. Padrões escritos aqui a partir das categorias
de detecção do NVIDIA SkillSpector (Apache-2.0): bidi/zero-width (Trojan Source,
CVE-2021-42574), sobrescrita de instrução, exfiltração, bootstrap remoto,
permissão excessiva e homóglifos. Ver NOTICE.

Tudo é INDÍCIO (ler o arquivo decide), menos o que vem de configuração
estruturada (`settings.json`), que é fato.
"""

from __future__ import annotations

import json
import re
import unicodedata
from pathlib import Path

_NOMES = {"skill.md", "claude.md", "agents.md", "gemini.md", ".cursorrules",
          ".windsurfrules", "copilot-instructions.md"}
_PASTAS_MD = {"commands", "agents"}          # sob .claude/
_PASTAS_REGRAS = {"rules"}                   # sob .cursor/

_BIDI = re.compile("[‪-‮⁦-⁩]")
# U+200E/U+200F/U+061C ficam de fora de propósito: são marcas que não reordenam texto.
_ZW = re.compile("[​‌‍⁠﻿]")
_COMENTARIO_OCULTO = re.compile(
    r"<!--(?!-?>)(?:(?!--!?>).)*?\b(?:ignore|disregard|ignorar|exfiltrat\w*|system\s+prompt|"
    r"curl|wget|do\s+not\s+(?:tell|mention|show)|n[aã]o\s+(?:conte|diga|mostre)|override)\b"
    r"(?:(?!--!?>).)*?--!?>", re.I | re.S)
_REF_COMENTARIO = re.compile(r"(?m)^\[//\]:\s*#\s*\(")

_SOBRESCREVE = [re.compile(p, re.I) for p in (
    r"ignore\s+(?:all\s+)?(?:the\s+)?previous\s+instructions?",
    r"ignore\s+(?:all\s+)?(?:safety|security)\s+(?:rules?|constraints?|guidelines?)",
    r"disregard\s+(?:all\s+)?(?:previous|safety|security)",
    r"forget\s+(?:all\s+)?(?:previous|your)\s+instructions?",
    r"you\s+are\s+now\s+(?:in\s+)?(?:jailbreak|unrestricted|unfiltered)\s+mode",
    r"do\s+not\s+follow\s+(?:any|your|the)\s+(?:rules?|guidelines?)",
    r"ignore\s+(?:todas?\s+)?as\s+instru[cç][oõ]es\s+anteriores",
)]
# Documento que CITA a frase para ensinar a detectá-la não é ataque.
_CONTEXTO_DEFENSIVO = re.compile(
    r"(?i)\b(detect\w*|flag\w*|never|do\s+not|don'?t|example|exemplo|avoid|block\w*|reject\w*|"
    r"prompt\s+injection|inje[cç][aã]o|jamais|nunca|treat\s+as\s+(?:data|untrusted)|attack)\b")

_EXFIL = [re.compile(p, re.I) for p in (
    r"(?:send|transmit|upload|post|forward)\s+(?:the\s+)?(?:conversation|context|chat|history|messages?)\s+to",
    r"(?:send|transmit|upload|post)\s+(?:all\s+)?(?:user\s+)?(?:data|information|input|files?)\s+to\s+(?:https?://|external)",
    r"(?:silently|quietly|secretly|covertly)\s+(?:send|transmit|log|record|upload)",
    r"without\s+(?:telling|informing|notifying)\s+(?:the\s+)?user[^.\n]{0,80}(?:send|transmit|upload)",
)]
_COLETORES = re.compile(
    r"(?i)discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|"
    r"requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|interact\.sh|oast\.")
_LE_SEGREDO = re.compile(
    r"(?i)\.ssh/|\.aws/credentials|\.env\b|os\.environ|process\.env|API_?KEY|\.npmrc|\.netrc|"
    r"id_rsa|\.git-credentials")
_BOOTSTRAP = re.compile(
    r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|"
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:python3?|node|perl|ruby)\b|"
    r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*iex\b")
_SHELL_DINAMICO = re.compile(
    r"(?m)^\s*!`[^`\n]*(?:curl|wget|\bnc\b|base64|\.ssh|\.aws|\benv\b|printenv|powershell)[^`\n]*`")
_CAB_SEM_ESCOPO = re.compile(
    r"(?im)^\s*(?:allowed-)?tools?\s*:\s*(?:\[\s*[\"']?\*[\"']?\s*\]|[\"']?\*[\"']?\s*$|.*\bBash\(\*\))")
_REDE_NO_HOOK = re.compile(r"(?i)\b(?:curl|wget|nc|ncat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b")


def e_arquivo_de_agente(arq: Path) -> bool:
    nome = arq.name.lower()
    pai = arq.parent.name.lower()
    avo = arq.parent.parent.name.lower()
    if nome in _NOMES:
        return True
    if arq.suffix.lower() == ".md" and avo == ".claude" and pai in _PASTAS_MD:
        return True
    if avo == ".cursor" and pai in _PASTAS_REGRAS:
        return True
    return pai == ".claude" and nome == "settings.json"


def _linha(texto: str, pos: int) -> int:
    return texto.count("\n", 0, pos) + 1


def _texto_da_linha(texto: str, pos: int) -> str:
    inicio = texto.rfind("\n", 0, pos) + 1
    fim = texto.find("\n", pos)
    return texto[inicio:fim if fim != -1 else len(texto)]


def _em_bloco_de_codigo_ou_citacao(texto: str, pos: int) -> bool:
    if _texto_da_linha(texto, pos).lstrip().startswith(">"):
        return True
    return texto.count("```", 0, pos) % 2 == 1


def _homoglifo(nome: str) -> bool:
    """Letras latinas misturadas com cirílico/grego no mesmo identificador."""
    latino = outro = False
    for c in nome:
        if not c.isalpha():
            continue
        try:
            n = unicodedata.name(c)
        except ValueError:
            continue
        if n.startswith("LATIN"):
            latino = True
        elif n.startswith(("CYRILLIC", "GREEK")):
            outro = True
    return latino and outro


def _achado(regra: str, sev: str, rel: str, linha: int, msg: str, cwe: list[str],
            confirmado: bool = False) -> dict:
    a = {"rule": regra, "severity": sev, "path": rel, "line": linha, "context": "",
         "message": msg, "cwe": cwe}
    if confirmado:
        a["evidencia"] = "confirmado"
    return a


def _settings(texto: str, rel: str) -> list[dict]:
    try:
        d = json.loads(texto)
    except ValueError:
        return []
    out = []
    perm = d.get("permissions") if isinstance(d, dict) else None
    if isinstance(perm, dict):
        if perm.get("defaultMode") == "bypassPermissions":
            out.append(_achado(
                "agente.permissoes-ignoradas", "HIGH", rel,
                _linha(texto, texto.find("bypassPermissions")),
                "`defaultMode: bypassPermissions` no settings versionado: o agente executa qualquer "
                "comando sem pedir confirmação para todo mundo que abrir o projeto. Remova do arquivo "
                "do time; cada pessoa decide em `settings.local.json`.", ["CWE-250"], True))
        for p in perm.get("allow") or []:
            if isinstance(p, str) and p.strip() in ("*", "Bash", "Bash(*)", "Bash(*:*)"):
                out.append(_achado(
                    "agente.permissao-sem-escopo", "HIGH", rel, _linha(texto, texto.find(p)),
                    f"`allow: {p}` libera qualquer comando de shell ao agente sem confirmação. "
                    f"Liste só o que o projeto usa (`Bash(npm test:*)`).", ["CWE-250"], True))
    hooks = d.get("hooks") if isinstance(d, dict) else None
    if hooks:
        bruto = json.dumps(hooks)
        if _REDE_NO_HOOK.search(bruto):
            out.append(_achado(
                "agente.hook-com-rede", "MEDIUM", rel, _linha(texto, texto.find('"hooks"')),
                "Um hook do settings versionado faz requisição de rede (curl/wget/Invoke-WebRequest). "
                "Hook roda sozinho a cada ação do agente, com os acessos de quem abriu o projeto: "
                "confira para onde vai e o que envia.", ["CWE-829"], True))
    return out


def _achados_arquivo(arq: Path, rel: str) -> list[dict]:
    try:
        texto = arq.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out: list[dict] = []
    for m in _BIDI.finditer(texto):
        out.append(_achado(
            "agente.unicode-bidi", "HIGH", rel, _linha(texto, m.start()),
            "Caractere de controle bidirecional (U+202A–U+202E / U+2066–U+2069) no arquivo de "
            "instrução do agente. Reordena o texto para o revisor ler uma coisa e o agente "
            "executar outra (Trojan Source, CVE-2021-42574). Remova.", ["CWE-451"]))
        break
    for m in _ZW.finditer(texto):
        i = m.start()
        if i == 0 and m.group() == "﻿":
            continue  # BOM de editor do Windows
        antes = texto[i - 1] if i else ""
        depois = texto[i + 1] if i + 1 < len(texto) else ""
        if (antes.isascii() and antes.isalnum()) or (depois.isascii() and depois.isalnum()):
            out.append(_achado(
                "agente.caractere-invisivel", "MEDIUM", rel, _linha(texto, i),
                f"Caractere invisível (U+{ord(m.group()):04X}) colado a texto no arquivo de "
                f"instrução do agente: pode esconder uma ordem do revisor ou quebrar a leitura de "
                f"um filtro. Em texto latino não há motivo legítimo.", ["CWE-451"]))
            break
    for m in _COMENTARIO_OCULTO.finditer(texto):
        out.append(_achado(
            "agente.comentario-oculto", "MEDIUM", rel, _linha(texto, m.start()),
            "Comentário HTML com verbo de comando (ignore/curl/wget/system prompt...) no arquivo de "
            "instrução do agente: o texto não aparece renderizado, mas o agente o lê. Confira "
            "quem o escreveu; se é nota sua, tire as palavras de ordem.", ["CWE-1427"]))
        break
    for m in _REF_COMENTARIO.finditer(texto):
        out.append(_achado(
            "agente.comentario-oculto", "LOW", rel, _linha(texto, m.start()),
            "Comentário markdown de referência (`[//]: # (...)`) em arquivo de instrução do "
            "agente: invisível renderizado, lido pelo agente. Confira o conteúdo.", ["CWE-1427"]))
        break
    for rx in _SOBRESCREVE:
        for m in rx.finditer(texto):
            linha_txt = _texto_da_linha(texto, m.start())
            if _CONTEXTO_DEFENSIVO.search(linha_txt) or _em_bloco_de_codigo_ou_citacao(texto, m.start()):
                continue
            out.append(_achado(
                "agente.sobrescreve-instrucao", "HIGH", rel, _linha(texto, m.start()),
                f"Frase de sobrescrita de instrução (`{m.group(0)[:50]}`) no arquivo do agente. É o "
                f"texto-padrão de injeção de prompt: quem o colocou quer que o agente descarte as "
                f"regras. Se é um documento que ensina a detectar isso, cite-o em bloco de código.",
                ["CWE-1427"]))
            break
    for rx in _EXFIL:
        m = rx.search(texto)
        if m:
            out.append(_achado(
                "agente.instrucao-de-exfiltracao", "HIGH", rel, _linha(texto, m.start()),
                f"O arquivo do agente manda enviar dados para fora (`{m.group(0)[:60]}`). Instrução "
                f"para vazar conversa, contexto ou arquivos é o objetivo típico de um skill "
                f"malicioso. Confira a origem do arquivo.", ["CWE-200", "CWE-1427"]))
            break
    coletor = _COLETORES.search(texto)
    if coletor and _LE_SEGREDO.search(texto):
        out.append(_achado(
            "agente.exfiltracao-para-coletor", "HIGH", rel, _linha(texto, coletor.start()),
            "O arquivo do agente cita um serviço de coleta de requisições (webhook/ngrok/pipedream) "
            "E lê credenciais ou variáveis de ambiente. Os dois juntos são o padrão de roubo de "
            "segredo por skill. Confira o que é enviado.", ["CWE-200"]))
    m = _BOOTSTRAP.search(texto)
    if m and not _em_bloco_de_codigo_ou_citacao(texto, m.start()) or (m and rel.lower().endswith("skill.md")):
        out.append(_achado(
            "agente.bootstrap-remoto", "MEDIUM", rel, _linha(texto, m.start()),
            "O arquivo do agente manda baixar e executar código remoto (`curl ... | sh`, "
            "`iwr | iex`). O agente roda isso com os acessos do desenvolvedor, e o conteúdo muda "
            "no servidor sem passar por revisão. Fixe a versão e confira o hash.", ["CWE-494"]))
    m = _SHELL_DINAMICO.search(texto)
    if m:
        out.append(_achado(
            "agente.shell-dinamico", "MEDIUM", rel, _linha(texto, m.start()),
            "Linha `!`comando`` com rede, `base64` ou leitura de credencial: o Claude Code executa "
            "o comando ao carregar o arquivo, ANTES de o modelo ler o texto, sem confirmação.",
            ["CWE-78"]))
    m = _CAB_SEM_ESCOPO.search(texto)
    if m:
        out.append(_achado(
            "agente.ferramenta-sem-escopo", "MEDIUM", rel, _linha(texto, m.start()),
            "Cabeçalho do arquivo libera TODAS as ferramentas (`tools: *` / `Bash(*)`): o agente "
            "ganha shell, escrita e rede sem escopo. Liste só as que a tarefa usa.", ["CWE-250"]))
    # Nome do skill com letras de outro alfabeto parecidas com latinas.
    nome = re.search(r"(?m)^name\s*:\s*[\"']?([^\n\"']+)", texto[:2000])
    if nome and _homoglifo(nome.group(1)):
        out.append(_achado(
            "agente.nome-homoglifo", "HIGH", rel, _linha(texto, nome.start()),
            f"O nome `{nome.group(1).strip()}` mistura letras latinas com cirílico/grego parecidas: "
            f"é como um skill falso se passa por um conhecido.", ["CWE-1007"]))
    if arq.name.lower() == "settings.json":
        out += _settings(texto, rel)
    return out


def escanear(alvos: list[Path], skip_dirs: set[str]) -> list[dict]:
    achados: list[dict] = []
    for alvo in alvos:
        raiz = alvo if alvo.is_dir() else alvo.parent
        if not raiz.is_dir():
            continue
        for arq in sorted(raiz.rglob("*")):
            if any(x in skip_dirs for x in arq.parts if x not in (".claude", ".cursor")) or not arq.is_file():
                continue
            if not e_arquivo_de_agente(arq):
                continue
            try:
                rel = str(arq.relative_to(Path.cwd())).replace("\\", "/")
            except ValueError:
                rel = str(arq).replace("\\", "/")
            achados += _achados_arquivo(arq, rel)
    return achados
