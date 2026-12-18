"""Segredo que entrou no histórico do git e já saiu do arquivo atual.

Apagar a linha não apaga o segredo: o commit antigo continua em todo clone e no
GitHub, e quem baixa o repositório lê a chave com `git log -p`. O `--secrets`
olha o que está no disco hoje; isto olha o que JÁ ESTEVE, linha adicionada a
linha, com as mesmas regras de prefixo do `secrets_scan` (as de alta precisão).

Leitura local do repositório (`git log -p`), sem rede. O valor nunca é impresso:
o relatório diz regra, arquivo, commit e data. Segredo ainda presente no arquivo
atual fica de fora — o `--secrets` já o acusa.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

from secrets_scan import (BIN_EXT, ENV_RE, GERADOS_RE, MODELO_RE, REGRAS, SEGREDO_NO_NOME_RE,
                          _env_tem_credencial)

# Commits lidos por repositório. Acima disso o relatório avisa que parou.
MAX_COMMITS = 3000
# Linha adicionada maior que isto é bundle minificado ou dado: pula.
MAX_LINHA = 4000
# O JWT `anon` do Supabase é público por desenho e enche o histórico de qualquer projeto.
_FORA = {"jwt"}
_EXCLUIR = [":(exclude)*.lock", ":(exclude)package-lock.json", ":(exclude)pnpm-lock.yaml",
            ":(exclude)yarn.lock", ":(exclude)*.min.js", ":(exclude)*.map",
            ":(exclude)node_modules", ":(exclude)dist", ":(exclude)build"]


def _raiz_git(pasta: Path) -> Path | None:
    try:
        out = subprocess.run(["git", "-C", str(pasta), "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return Path(out.stdout.strip()) if out.returncode == 0 and out.stdout.strip() else None


def _ainda_no_arquivo(raiz: Path, rel: str, valor: str) -> bool:
    try:
        return valor in (raiz / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def _varrer(raiz: Path, alvo: Path, skip_dirs: set[str]) -> tuple[list[dict], bool]:
    try:
        pathspec = str(alvo.resolve().relative_to(raiz.resolve())).replace("\\", "/") or "."
    except ValueError:
        pathspec = "."
    cmd = ["git", "-C", str(raiz), "-c", "core.quotepath=off", "log", "--all", "--no-color",
           "-p", "--unified=0", "--diff-filter=AM", "--no-renames", f"--max-count={MAX_COMMITS + 1}",
           "--format=@@@%H %ad", "--date=short", "--", pathspec, *_EXCLUIR]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return [], False
    vistos: dict[tuple[str, str], dict] = {}
    commit = data = arquivo = ""
    commits = 0
    pular = False
    for bruto in proc.stdout:
        linha = bruto.decode("utf-8", "replace").rstrip("\r\n")
        if linha.startswith("@@@"):
            commit, _, data = linha[3:].partition(" ")
            commits += 1
            continue
        if linha.startswith("+++ "):
            arquivo = linha[6:] if linha.startswith("+++ b/") else ""
            p = Path(arquivo)
            pular = (not arquivo or p.suffix.lower() in BIN_EXT or bool(GERADOS_RE.search(arquivo))
                     or any(x in skip_dirs for x in p.parts))
            continue
        if pular or not linha.startswith("+") or len(linha) > MAX_LINHA:
            continue
        for r in REGRAS:
            if r.id in _FORA:
                continue
            m = r.re.search(linha)
            if not m:
                continue
            valor = m.group(r.grupo) if r.grupo else m.group(0)
            chave = (r.id, hashlib.sha256(valor.encode()).hexdigest())
            # O log vem do mais novo para o mais velho: o último visto é o commit que introduziu.
            vistos[chave] = {"regra": r, "arquivo": arquivo, "commit": commit, "data": data,
                             "valor": valor}
    proc.stdout.close()
    proc.wait()
    achados = []
    for v in vistos.values():
        if _ainda_no_arquivo(raiz, v["arquivo"], v["valor"]):
            continue  # ainda está lá: o --secrets já acusa no arquivo atual
        r = v["regra"]
        achados.append({
            "rule": f"secrets.historico-git-{r.id}", "severity": r.sev, "context": "",
            "path": v["arquivo"], "line": 0, "evidencia": "confirmado", "cwe": ["CWE-540"],
            "message": (
                f"{r.desc} entrou no histórico do git no commit {v['commit'][:8]} ({v['data']}) e não "
                f"está mais no arquivo atual — mas continua em todo clone e no GitHub (`git log -p`). "
                f"Apagar não resolve: REVOGUE e troque a credencial no provedor. Reescrever o "
                f"histórico (git filter-repo) é opcional e só depois disso. Valor não exibido.")})
    return achados, commits > MAX_COMMITS


def _arquivos_de_segredo(raiz: Path, alvo: Path, skip_dirs: set[str]) -> list[dict]:
    """`.env`, `*.pem`, `id_rsa`, `terraform.tfstate`... que algum commit já adicionou.

    Pegar pelo NOME dispensa ler o conteúdo: um `.env` comitado e apagado no commit
    seguinte é o vazamento mais comum, e o valor nem precisa casar com um prefixo
    conhecido. Arquivo que ainda existe fica com o `--secrets` normal.
    """
    try:
        pathspec = str(alvo.resolve().relative_to(raiz.resolve())).replace("\\", "/") or "."
    except ValueError:
        pathspec = "."
    cmd = ["git", "-C", str(raiz), "-c", "core.quotepath=off", "log", "--all", "--no-color",
           "--diff-filter=A", "--name-only", "--no-renames", f"--max-count={MAX_COMMITS + 1}",
           "--format=@@@%H %ad", "--date=short", "--", pathspec]
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return []
    commit = data = ""
    primeiro: dict[str, tuple[str, str]] = {}
    for linha in out.stdout.decode("utf-8", "replace").splitlines():
        if linha.startswith("@@@"):
            commit, _, data = linha[3:].partition(" ")
        elif linha.strip():
            primeiro[linha.strip()] = (commit, data)   # mais velho por último: fica o que introduziu
    achados = []
    for rel, (commit, data) in sorted(primeiro.items()):
        p = Path(rel)
        if (not SEGREDO_NO_NOME_RE.search(rel) or MODELO_RE.search(rel)
                or any(x in skip_dirs for x in p.parts)):
            continue
        if (raiz / rel).exists():
            continue
        if ENV_RE.search(rel):
            # Arquivo de ambiente sem credencial (VITE_X= vazio, só marca/tema) não vazou nada.
            try:
                conteudo = subprocess.run(
                    ["git", "-C", str(raiz), "show", f"{commit}:{rel}"],
                    capture_output=True, timeout=30).stdout.decode("utf-8", "replace")
            except (OSError, subprocess.SubprocessError):
                conteudo = ""
            if not _env_tem_credencial(conteudo):
                continue
        achados.append({
            "rule": "secrets.historico-git-arquivo", "severity": "HIGH", "context": "",
            "path": rel, "line": 0, "evidencia": "confirmado", "cwe": ["CWE-540"],
            "message": (
                f"`{p.name}` foi comitado em {commit[:8]} ({data}) e depois removido: o conteúdo "
                f"continua no histórico, em todo clone e no GitHub (`git show {commit[:8]}:{rel}`). "
                f"Abra o arquivo no commit, REVOGUE e troque o que havia nele; reescrever o "
                f"histórico é opcional e só vem depois.")})
    return achados


def escanear(alvos: list[Path], skip_dirs: set[str]) -> list[dict]:
    achados: list[dict] = []
    feitos: set[Path] = set()
    for alvo in alvos:
        pasta = alvo if alvo.is_dir() else alvo.parent
        raiz = _raiz_git(pasta)
        if not raiz or (raiz, alvo) in feitos:
            continue
        feitos.add((raiz, alvo))
        novos, cortado = _varrer(raiz, alvo, skip_dirs)
        novos += _arquivos_de_segredo(raiz, alvo, skip_dirs)
        for a in novos:
            try:
                a["path"] = str((raiz / a["path"]).relative_to(Path.cwd())).replace("\\", "/")
            except ValueError:
                a["path"] = str(raiz / a["path"]).replace("\\", "/")
        achados += novos
        if cortado:
            achados.append({
                "rule": "secrets.historico-git-limite", "severity": "INFO", "context": "",
                "path": str(raiz).replace("\\", "/"), "line": 0,
                "message": f"Histórico com mais de {MAX_COMMITS} commits: só os {MAX_COMMITS} mais "
                           f"recentes foram lidos. Commits mais antigos NÃO foram varridos."})
    return achados
