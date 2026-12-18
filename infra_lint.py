"""Manifestos Kubernetes e Dockerfile: configuração que entrega o host ao contêiner.

Leitura de arquivo local, sem rede e sem biblioteca de YAML (Semgrep é a única
dependência do raptor-win). Os manifestos são lidos por DOCUMENTO (`---`) e por
linha: só o que dá para decidir assim, para não acusar por engano. Ausência de
um campo (`runAsNonRoot`, `readOnlyRootFilesystem`) é checada no documento
inteiro e, na dúvida, não acusa.

Critérios escritos a partir dos checks de Kubernetes e de Dockerfile do
aquasecurity/trivy-checks (MIT; ids KSV-xxxx e DS-xxxx citados nas regras).
O que o `rules/raptorwin/infra/container.yaml` já cobre (privileged,
hostNetwork/PID/IPC, docker.sock, ARG com segredo, ADD remoto, curl|sh) não é
repetido aqui.
"""

from __future__ import annotations

import re
from pathlib import Path

_WORKLOADS = ("Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob",
              "ReplicaSet", "ReplicationController")
_RE_KIND = re.compile(r"(?m)^kind:\s*[\"']?(\w+)")
_RE_API = re.compile(r"(?m)^apiVersion:\s*\S+")
_RE_SEGREDO_NOME = re.compile(
    r"(?i)(password|passwd|senha|secret|token|api[_-]?key|private[_-]?key|credential)")
_RE_PLACEHOLDER = re.compile(
    r"(?i)^(?:|changeme|change-me|xxx+|\*+|<.*>|\$\{?\w+\}?|\{\{.*\}\}|null|none|todo|example|"
    r"exemplo|dummy|placeholder|your[-_ ].*|\.{3})$")
_PERIGOSAS = {"SYS_ADMIN", "NET_RAW", "ALL", "SYS_PTRACE", "NET_ADMIN", "SYS_MODULE", "DAC_READ_SEARCH"}


def _linha(texto: str, pos: int) -> int:
    return texto.count("\n", 0, pos) + 1


def _doc(regra: str, sev: str, rel: str, linha: int, msg: str, cwe: list[str]) -> dict:
    return {"rule": regra, "severity": sev, "path": rel, "line": linha, "context": "",
            "message": msg, "cwe": cwe, "evidencia": "confirmado"}


def _imagem_sem_tag_fixa(ref: str) -> bool:
    """`nginx`, `nginx:latest`: o conteúdo muda sem o repositório mudar. Digest e ARG são fixos."""
    if not ref or "@sha256:" in ref or "$" in ref or "{{" in ref or ref == "scratch":
        return False
    nome = ref.rsplit("/", 1)[-1]
    return ":" not in nome or nome.endswith(":latest")


# ---------------------------------------------------------------------------
# Kubernetes
# ---------------------------------------------------------------------------

def _achados_k8s_doc(doc: str, base: int, rel: str, kind: str) -> list[dict]:
    out: list[dict] = []

    def ao(regra, sev, pos, msg, cwe):
        out.append(_doc(regra, sev, rel, base + _linha(doc, pos) - 1, msg, cwe))

    for m in re.finditer(r"(?m)^\s*hostPath:", doc):
        ao("infra.k8s-hostpath", "MEDIUM", m.start(),
           "Volume `hostPath`: o contêiner monta uma pasta do NÓ. Quem controla o pod lê (e, "
           "sem `readOnly`, escreve) arquivos do host e escapa do isolamento (KSV-0023). Use "
           "PersistentVolume, ou `emptyDir` para dado temporário.", ["CWE-668"])
    for m in re.finditer(r"(?m)^\s*hostPort:\s*\d+", doc):
        ao("infra.k8s-hostport", "HIGH", m.start(),
           "`hostPort` abre a porta direto no nó, fora do Service e da NetworkPolicy, e "
           "limita onde o pod pode rodar (KSV-0024). Use um Service.", ["CWE-668"])
    for m in re.finditer(r"(?m)^\s*externalIPs:", doc):
        ao("infra.k8s-externalips", "HIGH", m.start(),
           "Service com `externalIPs`: permite sequestrar o tráfego de um IP interno do cluster "
           "(CVE-2020-8554, KSV-0108). Use `type: LoadBalancer` ou Ingress.", ["CWE-441"])
    for m in re.finditer(r"(?m)^\s*allowPrivilegeEscalation:\s*true", doc):
        ao("infra.k8s-escalada-de-privilegio", "HIGH", m.start(),
           "`allowPrivilegeEscalation: true` deixa um processo ganhar mais privilégio que o pai "
           "(setuid). Troque por `false` (KSV-0001).", ["CWE-250"])
    for m in re.finditer(r"(?m)^\s*runAsUser:\s*0\b", doc):
        ao("infra.k8s-roda-como-root", "HIGH", m.start(),
           "`runAsUser: 0`: o processo roda como root dentro do contêiner; uma falha na "
           "aplicação vira root no contêiner e facilita a fuga para o nó (KSV-0020). Use um UID "
           "acima de 10000.", ["CWE-250"])
    for m in re.finditer(r"(?m)^\s*type:\s*Unconfined", doc):
        ao("infra.k8s-seccomp-desligado", "MEDIUM", m.start(),
           "`seccompProfile: Unconfined` desliga o filtro de chamadas de sistema (KSV-0104). "
           "Use `RuntimeDefault`.", ["CWE-693"])
    for m in re.finditer(r"add:\s*(\[[^\]\n]*\]|(?:\n\s*-\s*\S+)+)", doc):
        caps = {c.strip(" '\"") for c in re.split(r"[\[\],\n\-]", m.group(1)) if c.strip(" '\"")}
        ruins = sorted(caps & _PERIGOSAS)
        if ruins:
            ao("infra.k8s-capability-perigosa", "HIGH", m.start(),
               f"O contêiner ganha capabilities de kernel ({', '.join(ruins)}). SYS_ADMIN e ALL "
               f"equivalem a quase root no nó; NET_RAW permite falsificar pacotes (KSV-0005/0119). "
               f"Adicione só a capability mínima e use `drop: [ALL]`.", ["CWE-250"])
    for m in re.finditer(r"(?m)^\s*-?\s*image:\s*[\"']?([^\s\"'#]+)", doc):
        if _imagem_sem_tag_fixa(m.group(1)):
            ao("infra.k8s-imagem-sem-tag-fixa", "MEDIUM", m.start(),
               f"A imagem `{m.group(1)}` não tem tag fixa (ou usa `:latest`): cada reinício pode "
               f"baixar um conteúdo diferente do que foi testado (KSV-0013). Fixe a versão ou o "
               f"digest `@sha256:`.", ["CWE-829"])
    # env literal com nome de segredo
    for m in re.finditer(r"(?m)^(\s*)-\s*name:\s*[\"']?(\w+)[\"']?\s*\n\1\s+value:\s*[\"']?([^\n\"']*)", doc):
        if _RE_SEGREDO_NOME.search(m.group(2)) and not _RE_PLACEHOLDER.match(m.group(3).strip()):
            ao("infra.k8s-segredo-em-env", "HIGH", m.start(),
               f"A variável `{m.group(2)}` recebe um valor literal no manifesto (valor não exibido). "
               f"O YAML vai para o git e aparece em `kubectl describe`. Use `valueFrom.secretKeyRef` "
               f"com um Secret criado fora do repositório.", ["CWE-798"])
    if kind in _WORKLOADS:
        tem_nao_root = (re.search(r"(?m)^\s*runAsNonRoot:\s*true", doc)
                        or re.search(r"(?m)^\s*runAsUser:\s*[1-9]\d*", doc))
        if not tem_nao_root and not re.search(r"(?m)^\s*runAsUser:\s*0\b", doc):
            ao("infra.k8s-sem-nao-root", "MEDIUM", re.search(r"(?m)^kind:", doc).start(),
               f"O {kind} não define `runAsNonRoot: true` nem `runAsUser`: se a imagem não tem "
               f"`USER`, o processo roda como root (KSV-0012). Defina no securityContext.",
               ["CWE-250"])
        if not re.search(r"(?m)^\s*readOnlyRootFilesystem:\s*true", doc):
            ao("infra.k8s-filesystem-gravavel", "LOW", re.search(r"(?m)^kind:", doc).start(),
               f"O {kind} não define `readOnlyRootFilesystem: true`: quem executa código no "
               f"contêiner grava onde quiser (KSV-0014). Monte `emptyDir` só onde precisa escrever.",
               ["CWE-732"])
    if kind in ("Role", "ClusterRole"):
        if re.search(r"verbs:\s*\[\s*[\"']?\*[\"']?\s*\]", doc) and \
                re.search(r"resources:\s*\[\s*[\"']?\*[\"']?\s*\]", doc):
            ao("infra.k8s-rbac-curinga", "CRITICAL", re.search(r"(?m)^kind:", doc).start(),
               f"{kind} com `verbs: [\"*\"]` sobre `resources: [\"*\"]`: administrador total. "
               f"Liste só os recursos e verbos que o serviço usa (KSV-0044).", ["CWE-269"])
    if kind in ("RoleBinding", "ClusterRoleBinding"):
        m = re.search(r"system:(?:anonymous|unauthenticated)", doc)
        if m:
            ao("infra.k8s-rbac-anonimo", "CRITICAL", m.start(),
               f"{kind} concede permissões a `{m.group(0)}`: qualquer pessoa na rede, sem login, "
               f"usa essas permissões na API do cluster (KSV-0122).", ["CWE-306"])
    if kind == "ConfigMap":
        for m in re.finditer(r"(?m)^\s+(\w*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)\w*)"
                             r"\s*:\s*[\"']?([^\n\"']+)", doc, re.I):
            if not _RE_PLACEHOLDER.match(m.group(2).strip()):
                ao("infra.k8s-configmap-com-segredo", "MEDIUM", m.start(),
                   f"O ConfigMap guarda `{m.group(1)}` com valor (não exibido). ConfigMap não é "
                   f"cifrado nem tem controle de acesso próprio; use Secret (e um cofre) "
                   f"(KSV-01010).", ["CWE-312"])
    if kind == "Ingress":
        m = re.search(r"nginx\.ingress\.kubernetes\.io/(?:configuration|server)-snippet", doc)
        if m:
            ao("infra.k8s-ingress-snippet", "HIGH", m.start(),
               "Anotação `*-snippet` do ingress-nginx injeta configuração crua do nginx: quem "
               "cria um Ingress lê Secrets do cluster (CVE-2021-25742, KCV-0093). Desative os "
               "snippets no controlador.", ["CWE-94"])
    return out


def _achados_k8s(arq: Path, rel: str) -> list[dict]:
    try:
        texto = arq.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    if "{{" in texto or not _RE_API.search(texto):   # template Helm/Jinja não é YAML ainda
        return []
    out = []
    base = 1
    for doc in re.split(r"(?m)^---[ \t]*$", texto):
        mk = _RE_KIND.search(doc)
        if mk and _RE_API.search(doc):
            out += _achados_k8s_doc(doc, base, rel, mk.group(1))
        # O `---` fica na linha 1 do documento seguinte (a quebra depois dele sobra no começo).
        base += doc.count("\n")
    return out


# ---------------------------------------------------------------------------
# Dockerfile
# ---------------------------------------------------------------------------

_RE_ENV_SEGREDO = re.compile(
    r"(?im)^\s*ENV\s+(\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY)\w*)\s*[= ]\s*[\"']?([^\s\"'$]{8,})")
_RE_COPIA_SEGREDO = re.compile(
    r"(?im)^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*(\S*(?:id_rsa|id_ed25519|\.pem|\.key|\.pfx|\.p12|"
    r"\.npmrc|\.netrc|\.git-credentials|\.aws[/\\]?\S*|credentials(?:\.json)?|(?<![\w.])\.env(?!\.example|\.sample|\.template))\S*)\s")


def e_dockerfile(arq: Path) -> bool:
    n = arq.name.lower()
    return n in ("dockerfile", "containerfile") or n.startswith(("dockerfile.", "containerfile.")) \
        or n.endswith((".dockerfile", ".containerfile"))


def _achados_dockerfile(arq: Path, rel: str) -> list[dict]:
    try:
        texto = arq.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out: list[dict] = []
    estagios: set[str] = set()
    ultimo_user = None
    for m in re.finditer(r"(?im)^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", texto):
        ref, nome = m.group(1), m.group(2)
        if ref.lower() not in estagios and _imagem_sem_tag_fixa(ref):
            out.append(_doc(
                "infra.docker-imagem-sem-tag-fixa", "MEDIUM", rel, _linha(texto, m.start()),
                f"`FROM {ref}` sem tag fixa (ou `:latest`): o build de amanhã pode trazer outra base "
                f"e outras vulnerabilidades (DS-0001). Fixe `{ref.split(':')[0]}:X.Y` ou o digest.",
                ["CWE-829"]))
        if nome:
            estagios.add(nome.lower())
    for m in re.finditer(r"(?im)^\s*USER\s+(\S+)", texto):
        ultimo_user = (m.group(1), m.start())
    if ultimo_user and ultimo_user[0].lower().split(":")[0] in ("root", "0"):
        out.append(_doc(
            "infra.docker-usuario-root", "HIGH", rel, _linha(texto, ultimo_user[1]),
            "O último `USER` é root: o processo da aplicação roda como root no contêiner; uma "
            "falha vira root dentro dele (DS-0002). Crie e use um usuário sem privilégio.",
            ["CWE-250"]))
    for m in _RE_ENV_SEGREDO.finditer(texto):
        out.append(_doc(
            "infra.docker-segredo-em-env", "HIGH", rel, _linha(texto, m.start()),
            f"`ENV {m.group(1)}` com valor literal (não exibido): fica gravado na imagem e em "
            f"`docker history`, legível por quem puxar a imagem (DS-0031). Passe em tempo de "
            f"execução (`-e`, secret do orquestrador).", ["CWE-798"]))
    for m in _RE_COPIA_SEGREDO.finditer(texto):
        out.append(_doc(
            "infra.docker-copia-segredo", "HIGH", rel, _linha(texto, m.start()),
            f"O Dockerfile copia `{m.group(1)[:60]}` para a imagem: chave, credencial ou .env "
            f"ficam em uma camada para sempre, mesmo se apagados depois (DS-0031). Use "
            f"`--mount=type=secret` no build.", ["CWE-522"]))
    for m in re.finditer(r"(?im)^\s*RUN\b[^\n]*\bsudo\b", texto):
        out.append(_doc(
            "infra.docker-sudo", "MEDIUM", rel, _linha(texto, m.start()),
            "`sudo` num RUN: durante o build já se é root; usar sudo indica que a imagem "
            "troca de usuário sem necessidade (DS-0010).", ["CWE-250"]))
    for m in re.finditer(r"(?im)^\s*EXPOSE\b[^\n]*(?<![\d.])22(?![\d.])(?:/(?:tcp|udp))?\b", texto):
        out.append(_doc(
            "infra.docker-porta-ssh", "MEDIUM", rel, _linha(texto, m.start()),
            "`EXPOSE 22`: SSH dentro do contêiner é porta de entrada e senha a manter (DS-0004). "
            "Use `docker exec`/`kubectl exec`.", ["CWE-284"]))
    return out


_RE_ENV_DEBUG = re.compile(
    r"(?im)^\s*(?:export\s+)?(?:(?:FLASK_|DJANGO_|APP_|LARAVEL_)?DEBUG\s*=\s*[\"']?(?:true|1|yes|on)\b"
    r"|NODE_ENV\s*=\s*[\"']?(?:development|dev)\b|APP_ENV\s*=\s*[\"']?(?:local|development|dev)\b)")
_RE_ENV_PRODUCAO = re.compile(r"^\.env\.(?:production|prod)(?:\.local)?$", re.I)


def _achados_debug_em_producao(arq: Path, rel: str, dockerfile: bool) -> list[dict]:
    """Modo debug/desenvolvimento ligado onde o nome diz "produção": o framework mostra a
    pilha de erro, variáveis de ambiente e (Django, Flask/Werkzeug) executa código remoto."""
    try:
        texto = arq.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out = []
    pat = (re.compile(r"(?im)^\s*ENV\s+(?:(?:FLASK_|DJANGO_|APP_)?DEBUG[= ]\s*[\"']?(?:true|1|yes|on)\b|"
                      r"NODE_ENV[= ]\s*[\"']?(?:development|dev)\b)") if dockerfile else _RE_ENV_DEBUG)
    for m in pat.finditer(texto):
        out.append(_doc(
            "infra.debug-em-producao", "MEDIUM", rel, _linha(texto, m.start()),
            f"`{m.group(0).strip()[:50]}` ligado em arquivo de produção. Com o debug ligado o "
            f"sistema devolve pilha de erro com caminhos e variáveis, e em Django/Flask o console "
            f"interativo permite executar código. Desligue (`DEBUG=false`, `NODE_ENV=production`).",
            ["CWE-489"]))
    return out


def escanear(alvos: list[Path], skip_dirs: set[str]) -> list[dict]:
    achados: list[dict] = []
    for alvo in alvos:
        raiz = alvo if alvo.is_dir() else alvo.parent
        if not raiz.is_dir():
            continue
        for arq in sorted(raiz.rglob("*")):
            if any(x in skip_dirs for x in arq.parts) or not arq.is_file():
                continue
            suf = arq.suffix.lower()
            if _RE_ENV_PRODUCAO.match(arq.name):
                try:
                    achados += _achados_debug_em_producao(
                        arq, str(arq.relative_to(Path.cwd())).replace("\\", "/"), False)
                except ValueError:
                    achados += _achados_debug_em_producao(arq, str(arq).replace("\\", "/"), False)
                continue
            if suf not in (".yaml", ".yml") and not e_dockerfile(arq):
                continue
            try:
                rel = str(arq.relative_to(Path.cwd())).replace("\\", "/")
            except ValueError:
                rel = str(arq).replace("\\", "/")
            if e_dockerfile(arq):
                achados += _achados_dockerfile(arq, rel) + _achados_debug_em_producao(arq, rel, True)
            else:
                achados += _achados_k8s(arq, rel)
    return achados
