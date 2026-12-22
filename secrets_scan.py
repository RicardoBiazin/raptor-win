"""
Varredura de credenciais — a terceira perna do raptor-win.

O SAST acha padrões perigosos no código; o SCA acha dependências com CVE.
Nenhum dos dois acha uma **senha escrita no repositório**, que é o
acidente mais comum e o de reversão mais cara: uma vez comitado, o
segredo fica no histórico para sempre, e a única correção de verdade é
rotacionar a credencial.

DUAS COISAS SÃO PROCURADAS, e a segunda é a que quase ninguém faz:

  1. Padrões de credencial no conteúdo dos arquivos.

  2. ARQUIVOS QUE GUARDAM SEGREDO E NÃO ESTÃO IGNORADOS PELO GIT.
     Um `.env` fora do `.gitignore` ainda não vazou — mas vai vazar no
     próximo `git add -A`, e aí é tarde. Esta verificação é determinística
     (pergunta ao próprio git), então não gera falso-positivo, e pega o
     caso antes de virar incidente.

Sobre precisão: a alternativa preguiçosa é medir entropia e acusar toda
cadeia aleatória. Isso enche o relatório de ruído — hash de lockfile,
id de build, chave pública — e um relatório ruidoso é um relatório que
ninguém lê. Aqui são padrões nomeados, com prefixo conhecido, mais uma
regra estreita para atribuição de literal longo a variável de nome
sugestivo.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

# Extensões que nunca contêm segredo escrito à mão e enchem o relatório.
BIN_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
    ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".ogg", ".m4a", ".wav",
    ".exe", ".dll", ".so", ".dylib", ".pyc", ".map",
}

# Arquivos gerados: um "segredo" aqui é hash de integridade, não credencial.
GERADOS_RE = re.compile(
    r"(^|[\\/])(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|"
    r"Pipfile\.lock|Cargo\.lock|composer\.lock|.*\.min\.(js|css))$", re.I)

# Arquivos cujo NOME anuncia que guardam credencial.
SEGREDO_NO_NOME_RE = re.compile(
    r"(^|[\\/])(\.env(\..+)?|.*\.pem|.*\.key|.*\.pfx|.*\.p12|"
    r"id_rsa|id_ed25519|.*\.keystore|credentials(\.json)?|"
    r"service[-_]?account.*\.json|"
    # Credenciais de ferramenta que NUNCA deveriam ir para o git (lista do shhgit,
    # MIT): git/netrc/pgpass/pypi/s3cmd/htpasswd, estado do Terraform, login do
    # Docker, configs de SFTP de editor, cofres e VPN. `.npmrc` fica de fora: o
    # sem token é versionado de propósito (só o registro); o token cai no regex.
    r"\.git-credentials|_?\.?netrc|\.pgpass|\.pypirc|\.s3cfg|\.htpasswd|"
    r".*\.tfvars|.*\.tfstate(\.backup)?|\.dockercfg|\.docker[\\/]config\.json|"
    r"sftp-config\.json|\.vscode[\\/]sftp\.json|.*\.jks|.*\.kdbx|.*\.ovpn)$", re.I)

# Exemplos e modelos são feitos para ser versionados.
MODELO_RE = re.compile(r"(\.example$|\.sample$|\.template$|\.dist$)", re.I)

# Arquivo de ambiente, qualquer sufixo: .env, .env.demo, .env.local, .env.ci…
ENV_RE = re.compile(r"(^|[\\/])\.env(\..+)?$", re.I)

# Valores que parecem credencial mas são espaço reservado.
PLACEHOLDER_RE = re.compile(
    r"^(x{3,}|\.{3,}|senha|sua[-_]?senha|your[-_].*|my[-_].*|change[-_]?me|"
    r"placeholder|example|exemplo|dummy|test|teste|foo|bar|todo|tbd|"
    r"<.*>|\[.*\]|\{\{.*\}\}|\$\{.*\}|%.*%|null|none|undefined)$", re.I)


class Regra:
    def __init__(self, id_: str, sev: str, desc: str, padrao: str, grupo: int = 0):
        self.id, self.sev, self.desc = id_, sev, desc
        self.re = re.compile(padrao)
        self.grupo = grupo


# Prefixos publicados pelos próprios provedores. Precisão alta porque o
# formato é deles, não uma heurística nossa.
REGRAS = [
    Regra("chave-privada", "CRITICAL",
          "Chave privada (PEM) escrita no repositório",
          r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    Regra("aws-access-key", "CRITICAL",
          "Chave de acesso da AWS",
          r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    Regra("github-token", "CRITICAL",
          "Token do GitHub",
          r"\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"),
    Regra("supabase-secret", "CRITICAL",
          "Chave SECRETA do Supabase (service_role)",
          r"\bsb_secret_[A-Za-z0-9_\-]{15,}"),
    # Escopo de CONTA, não de projeto: cria e apaga projetos e lê segredos em
    # toda a organização. Sem esta linha ele escapa duas vezes — não há prefixo
    # que o pegue, e o heurístico de entropia do `.env` exige uma maiúscula,
    # que um token de hex minúsculo não tem.
    Regra("supabase-pat", "CRITICAL",
          "Token pessoal do Supabase (acesso à CONTA inteira, não a um projeto)",
          r"\bsbp_[A-Za-z0-9]{36,}"),
    # Formatos atuais têm hífen depois do prefixo (sk-proj-, sk-svcacct-, sk-admin-):
    # o `sk-[A-Za-z0-9]{32,}` antigo parava no hífen e deixava todos passar.
    Regra("openai-key", "CRITICAL", "Chave da OpenAI",
          r"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|[A-Za-z0-9]{32,})"),
    Regra("anthropic-key", "CRITICAL", "Chave da Anthropic",
          r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{40,}"),
    Regra("groq-key", "CRITICAL", "Chave da Groq", r"\bgsk_[A-Za-z0-9]{40,}"),
    Regra("nvidia-key", "CRITICAL", "Chave da NVIDIA", r"\bnvapi-[A-Za-z0-9_\-]{40,}"),
    Regra("slack-token", "CRITICAL", "Token do Slack", r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"),
    Regra("google-api-key", "HIGH", "Chave de API do Google", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    Regra("stripe-key", "CRITICAL", "Chave secreta do Stripe", r"\b(sk|rk)_live_[A-Za-z0-9]{20,}"),
    # Prefixos fixos publicados pelos provedores (formatos conferidos nas regras
    # do gitleaks, MIT). Só os de prefixo: os que dependem de palavra-chave por
    # perto são ruidosos e ficam com a ATRIBUICAO_RE.
    Regra("npm-token", "CRITICAL", "Token do npm", r"\bnpm_[A-Za-z0-9]{36}\b"),
    Regra("pypi-token", "CRITICAL", "Token do PyPI", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}"),
    Regra("gitlab-token", "CRITICAL", "Token do GitLab", r"\bglpat-[A-Za-z0-9_\-]{20,}"),
    Regra("huggingface-token", "CRITICAL", "Token do Hugging Face", r"\bhf_[A-Za-z]{34,40}\b"),
    Regra("sendgrid-key", "CRITICAL", "Chave do SendGrid",
          r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
    Regra("digitalocean-token", "CRITICAL", "Token da DigitalOcean",
          r"\bdo[por]_v1_[a-f0-9]{64}\b"),
    Regra("shopify-token", "CRITICAL", "Token do Shopify", r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
    Regra("linear-key", "CRITICAL", "Chave da API do Linear", r"\blin_api_[A-Za-z0-9]{40}\b"),
    Regra("resend-key", "CRITICAL", "Chave do Resend", r"\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}\b"),
    Regra("slack-webhook", "HIGH", "Webhook do Slack (qualquer um posta no canal)",
          r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}"),
    Regra("teams-webhook", "HIGH", "Webhook do Microsoft Teams (qualquer um posta no canal)",
          r"https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9\-]+@[a-z0-9\-]+/"
          r"IncomingWebhook/[a-z0-9]{32}/[a-z0-9\-]{36}"),
    Regra("google-chat-webhook", "HIGH", "Webhook do Google Chat (qualquer um posta no espaço)",
          r"https://chat\.googleapis\.com/v1/spaces/[A-Za-z0-9_\-]+/messages\?key=[A-Za-z0-9_\-]{20,}"
          r"&token=[A-Za-z0-9_\-%]{20,}"),

    # Senha DENTRO de string de conexão. O grupo 1 evita reportar a URL
    # inteira no console — o host não é segredo, a senha é.
    Regra("conexao-com-senha", "CRITICAL",
          "String de conexão com senha embutida",
          r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://"
          r"[^:/\s]+:([^@/\s]{4,})@", 1),

    # JWT. Chave `anon` do Supabase também casa aqui — e é PÚBLICA por
    # projeto, daí MEDIUM: vale olhar, não vale acordar ninguém.
    Regra("jwt", "MEDIUM",
          "JWT no código (confira se não é uma chave de serviço)",
          r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
]

# Atribuição de literal longo a variável de nome sugestivo. É a regra que
# pega o segredo de um provedor que ninguém previu — e a que mais precisa
# de freio, por isso exige nome sugestivo E valor longo E não-placeholder.
ATRIBUICAO_RE = re.compile(
    r"""(?ix)
    # Prefixo com sublinhado (OPENAI_API_KEY, STRIPE_SECRET): `\b` sozinho não
    # casa antes de `api`, porque `_` é caractere de palavra.
    \b(?:[A-Za-z0-9]+[_\-])*(
        (?:api|secret|private|auth|access|refresh|session|encryption|signing)
        [_\-]?(?:key|token|secret)
      | password | passwd | senha | client[_\-]?secret
      | token | secret | credential
    )
    \s* [:=] \s* ['"]([^'"\s]{16,})['"]
    """)


def _linha_de(texto: str, pos: int) -> int:
    return texto.count("\n", 0, pos) + 1


def _ler(arquivo: Path) -> str | None:
    try:
        return arquivo.read_text(encoding="utf-8", errors="strict")
    except (UnicodeDecodeError, OSError):
        return None


_NOME_DE_SEGREDO_RE = re.compile(
    r"(^|_)(PASS|PASSWORD|PASSWD|SENHA|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|"
    r"ACCESS_?KEY|CLIENT_SECRET|CREDENTIALS?)(_|$)")
_VALORES_VAZIOS = {"null", "none", "nil", "false", "true", "0", "''", '""'}


def _env_tem_credencial(texto: str) -> bool:
    """Algum valor deste arquivo de ambiente parece credencial?

    Existe para calibrar a severidade do aviso de `.env` versionado, sem
    desligá-lo. A convenção de nome de modelo não é uma só: além de
    `.env.example`, projetos usam `.env.demo`, `.env.local`, `.env.ci` — e
    julgar pelo nome erra nos dois sentidos, deixando passar um `.env.prod`
    cheio de chave real e acusando um `.env.demo` que só tem `MARCA=PDV Demo`.

    O aviso preventivo continua, porque a razão dele é o FUTURO ("vai vazar no
    próximo `git add -A`"). Mas um arquivo que hoje não tem segredo nenhum não
    pode competir em severidade com uma chave de verdade exposta.
    """
    for linha in texto.splitlines():
        linha = linha.strip()
        if not linha or linha.startswith("#") or "=" not in linha:
            continue
        nome, valor = linha.split("=", 1)
        valor = valor.strip().strip("\"'")
        if not valor or PLACEHOLDER_RE.match(valor):
            continue
        if any(r.re.search(valor) for r in REGRAS):
            return True
        # O NOME diz que e' senha: `DB_PASS=Casa2024` e' credencial com 8
        # caracteres, e a regra de entropia abaixo (20+) deixava passar a senha
        # de banco curta, que e' a mais comum. Medido num caso real: duas
        # senhas de 9 caracteres saiam como "sem credencial no conteudo".
        if _NOME_DE_SEGREDO_RE.search(nome.strip().removeprefix("export ").upper()) \
                and valor.lower() not in _VALORES_VAZIOS:
            return True
        # Sem prefixo conhecido: entropia é o que separa credencial de
        # configuração. "PDV Demo", "logo-pdv.svg", "1" não são segredo;
        # cadeia longa misturando maiúscula e dígito, provavelmente sim.
        if len(valor) >= 20 and any(c.isdigit() for c in valor) \
                and any(c.isupper() for c in valor) and " " not in valor:
            return True
    return False


def _ignorado_pelo_git(raiz: Path, arquivo: Path) -> bool | None:
    """O git ignora este arquivo? None quando não há git para perguntar.

    Pergunta a partir da PASTA DO ARQUIVO, e não da raiz: arquivo dentro de um
    submodule pertence ao repositório do submodule, e é o .gitignore de lá que
    vale. Perguntado da raiz, o git responde "is in submodule" (código 128) --
    que antes virava "não ignorado" e acusava um .env que o submodule ignora.
    Só 0 (ignorado) e 1 (não ignorado) são resposta; o resto é "não sei".
    """
    try:
        p = subprocess.run(
            ["git", "-C", str(arquivo.parent), "check-ignore", "-q", arquivo.name],
            capture_output=True, timeout=10)
    except Exception:
        return None
    if p.returncode == 0:
        return True
    if p.returncode == 1:
        return False
    return None


# Pasta que o servidor web (ou o build do front) entrega como está: Laravel e
# Vite/Next usam `public/`; hospedagem compartilhada, `public_html`/`htdocs`;
# IIS, `wwwroot`; SvelteKit/Hugo, `static`. Arquivo de segredo aqui dentro não
# precisa de commit nenhum para vazar: basta alguém pedir a URL.
PASTAS_PUBLICAS = {"public", "public_html", "htdocs", "wwwroot", "static"}


def _na_pasta_publica(raiz: Path, rel_norm: str) -> bool:
    pastas = [p.lower() for p in rel_norm.split("/")[:-1]]
    if raiz.name.lower() in PASTAS_PUBLICAS:
        pastas.append(raiz.name.lower())
    return any(p in PASTAS_PUBLICAS for p in pastas)


def _e_repo_git(raiz: Path) -> bool:
    try:
        p = subprocess.run(["git", "-C", str(raiz), "rev-parse", "--git-dir"],
                           capture_output=True, timeout=10)
        return p.returncode == 0
    except Exception:
        return False


def _arquivos(alvos: list[Path], skip_dirs: set[str]) -> list[Path]:
    out: list[Path] = []
    for alvo in alvos:
        if alvo.is_file():
            out.append(alvo)
            continue
        for p in alvo.rglob("*"):
            if not p.is_file():
                continue
            if any(parte in skip_dirs for parte in p.parts):
                continue
            if p.suffix.lower() in BIN_EXT:
                continue
            try:
                if p.stat().st_size > 2_000_000:   # 2 MB: não é arquivo escrito à mão
                    continue
            except OSError:
                continue
            out.append(p)
    return out


# ---------------------------------------------------------------------------
# Segredo atras de um prefixo que o bundler PUBLICA
# ---------------------------------------------------------------------------

# Vite e Next.js decidem o que vai para o navegador pelo PREFIXO do nome. Tudo
# que comeca com estes vai para dentro do bundle, em texto puro, servido a
# qualquer visitante. Nao ha' erro, nao ha' aviso: o prefixo E' a permissao.
PREFIXOS_PUBLICOS = ("VITE_", "NEXT_PUBLIC_", "REACT_APP_", "PUBLIC_",
                     "NUXT_PUBLIC_", "GATSBY_", "EXPO_PUBLIC_")

# Palavras que, no nome da variavel, dizem que aquilo NAO devia ser publicado.
# Casar pelo nome e' de proposito: o valor pode estar num painel, num secret do
# CI ou vazio no repositorio -- o erro ja' esta' no nome, porque o nome e' o
# que manda o bundler embutir.
_PALAVRAS_SECRETAS = ("SERVICE_ROLE", "SERVICE_KEY", "SECRET", "PRIVATE",
                      "PASSWORD", "SENHA", "CREDENTIAL", "ACCESS_TOKEN",
                      "REFRESH_TOKEN", "CLIENT_SECRET", "API_SECRET",
                      "WEBHOOK_SECRET", "SIGNING")

_PREFIXO_RE = re.compile(
    r"^\s*(?:export\s+)?((?:%s)[A-Z0-9_]*)\s*=" % "|".join(PREFIXOS_PUBLICOS),
    re.M)


# Arquivo de demonstração (seed, mock, fixture): costuma nascer com dado de gente
# de verdade copiado de um cliente, e o aviso de "credencial" nunca o pega. Incidente
# real: o seed de demonstração de um front publicado tinha telefones com DDD real e
# e-mails de provedor de consumo; nada disso é segredo, e o scanner não reclamava.
_NOME_DEMO_RE = re.compile(r"(seed|demo|mock|fixture|exemplo|sample)", re.IGNORECASE)
_EMAIL_CONSUMO_RE = re.compile(
    r"[\w.+-]+@(gmail|hotmail|outlook|yahoo|icloud|live|bol|uol)\.com(\.br)?\b", re.IGNORECASE)
_CELULAR_BR_RE = re.compile(r"\(\d{2}\)\s?9\d{4}-\d{4}")


def _achados_dado_em_demo(texto: str, rel: str) -> list[dict]:
    if not _NOME_DEMO_RE.search(Path(rel).name):
        return []
    achados: list[dict] = []
    for nome, rx, exemplo in (
        ("e-mail de provedor de consumo", _EMAIL_CONSUMO_RE, "example.com"),
        ("celular com DDD", _CELULAR_BR_RE, "(11) 5550-xxxx"),
    ):
        m = rx.search(texto)
        if not m:
            continue
        achados.append({
            "rule": "secrets.dado-pessoal-em-demo",
            "severity": "MEDIUM",
            "context": "",
            "path": rel,
            "line": _linha_de(texto, m.start()),
            "message": (
                f"Arquivo de demonstração com {nome} (`{m.group(0)[:40]}`). Se for de "
                f"uma pessoa real, é dado pessoal publicado (LGPD). Troque por "
                f"{exemplo} e confirme que nenhum registro veio de cliente."),
        })
    return achados


def _achados_prefixo_publico(texto: str, rel: str) -> list[dict]:
    """Variavel de prefixo publico cujo NOME anuncia um segredo.

    A `service_role` do Supabase e' o caso extremo e o mais facil de cometer:
    ela ignora RLS por definicao -- e' a chave de administrador do banco. Sob um
    prefixo publico, ela nao vaza por descuido de alguem: ela e' COMPILADA no
    JavaScript que todo visitante baixa. Quem abrir o DevTools tem leitura e
    escrita em todas as tabelas.

    Note a assimetria com o resto deste modulo: aqui nao importa se ha' valor.
    Um `VITE_SUPABASE_SERVICE_ROLE_KEY=` vazio no repositorio ainda esta'
    errado, porque o painel da Netlify preenche esse nome no build e o prefixo
    manda embutir.
    """
    achados = []
    for m in _PREFIXO_RE.finditer(texto):
        nome = m.group(1)
        if not any(p in nome for p in _PALAVRAS_SECRETAS):
            continue
        achados.append({
            "rule": "secrets.prefixo-publico-com-segredo",
            "severity": "CRITICAL",
            "path": rel,
            "line": _linha_de(texto, m.start()),
            "context": "",
            "message": (
                f"`{nome}` usa prefixo que o bundler PUBLICA, e o nome anuncia "
                f"um segredo. Vite e Next decidem pelo prefixo o que entra no "
                f"bundle: esta variavel vai em texto puro para o navegador de "
                f"todo visitante. Se for a `service_role` do Supabase, ela "
                f"ignora RLS por definicao -- quem abrir o DevTools passa a ter "
                f"leitura e escrita em todas as tabelas. Tire o prefixo e "
                f"consuma a chave dentro de uma Netlify Function, via "
                f"`process.env`."),
        })
    return achados


def escanear(alvos: list[Path], skip_dirs: set[str]) -> list[dict]:
    """Devolve achados no mesmo formato de `collect()`, para fluírem pelo
    console, Markdown, SARIF e --fail-on sem tratamento especial."""
    achados: list[dict] = []
    raiz = alvos[0] if alvos[0].is_dir() else alvos[0].parent
    tem_git = _e_repo_git(raiz)

    for arq in _arquivos(alvos, skip_dirs):
        try:
            rel = str(arq.relative_to(raiz))
        except ValueError:
            rel = str(arq)
        rel_norm = rel.replace("\\", "/")

        modelo = bool(MODELO_RE.search(rel_norm))

        # Prefixo publico com nome de segredo. Vale ate' em arquivo MODELO: um
        # `.env.example` com `VITE_..._SERVICE_ROLE_KEY=` nao vazou chave
        # nenhuma, mas ensina o nome errado -- e' o molde que alguem vai
        # preencher no painel da Netlify.
        texto_pref = _ler(arq)
        if texto_pref is not None:
            achados += _achados_prefixo_publico(texto_pref, rel_norm)
            achados += _achados_dado_em_demo(texto_pref, rel_norm)

        # Arquivo de ambiente versionado, mas sem nenhum valor que pareça
        # credencial: o aviso continua (preventivo), com severidade honesta.
        # Ver _env_tem_credencial().
        env_sem_segredo = False
        if not modelo and ENV_RE.search(rel_norm):
            texto_env = _ler(arq)
            if texto_env is not None and not _env_tem_credencial(texto_env):
                env_sem_segredo = True

        # --- 1. arquivo de segredo desprotegido -------------------------
        if SEGREDO_NO_NOME_RE.search(rel_norm) and not modelo:
            if tem_git and _ignorado_pelo_git(raiz, arq) is False:
                achados.append({
                    "rule": "secrets.arquivo-nao-ignorado",
                    "severity": "INFO" if env_sem_segredo else "HIGH",
                    "path": rel_norm,
                    "line": 0,
                    "context": "",
                    "message": (
                        "Arquivo de ambiente versionado. Hoje não há credencial "
                        "nele, então não houve vazamento — mas se um segredo for "
                        "escrito aqui, entra no histórico no próximo commit. "
                        "Se é modelo, o nome `.env.example` deixa isso explícito."
                        if env_sem_segredo else
                        "Arquivo de credenciais NÃO está no .gitignore. Ainda não "
                        "vazou, mas vai no próximo `git add -A` — e o que entra no "
                        "histórico só se corrige rotacionando a credencial."),
                    "context": "sem credencial no conteúdo" if env_sem_segredo else "",
                })

        # --- 1b. arquivo de segredo dentro da pasta que o site entrega ----
        # Independe do git: um .env ignorado e nunca commitado, mas em
        # `public/`, sai inteiro para quem pedir a URL. Caso real: os .env dos
        # dashboards Python (usuário e senha do banco, segredo do proxy) num
        # submodule dentro do `public/` de um Laravel; o Apache serve arquivo
        # que existe sem passar pelo index.php, e o .htaccess padrão não
        # bloqueia arquivo que começa com ponto.
        if SEGREDO_NO_NOME_RE.search(rel_norm) and not modelo and \
                _na_pasta_publica(raiz, rel_norm):
            achados.append({
                "rule": "secrets.segredo-na-pasta-publica",
                "severity": "LOW" if env_sem_segredo else "CRITICAL",
                "path": rel_norm,
                "line": 0,
                "context": "sem credencial no conteúdo" if env_sem_segredo else "",
                "message": (
                    "Arquivo de credenciais dentro da pasta que o servidor web "
                    "(ou o build do front) entrega como está: quem pedir a URL "
                    "recebe o arquivo, mesmo sem commit nenhum. Confira com "
                    "`curl -I https://<site>/<caminho a partir da pasta "
                    "pública>` (200 = exposto). Corrija tirando o arquivo da "
                    "pasta pública; enquanto isso, bloqueie arquivo oculto no "
                    "servidor (Apache: `RewriteRule (^|/)\\.(?!well-known/) - "
                    "[F,L]` no .htaccess; nginx: `location ~ /\\.(?!well-known)"
                    " { deny all; }`). Se respondeu 200 algum dia, rotacione "
                    "as credenciais."),
            })

        # Conteúdo de arquivo de segredo já ignorado não é achado: ele
        # existe para guardar credencial, e o git não vai levá-lo.
        if SEGREDO_NO_NOME_RE.search(rel_norm) and tem_git and \
                _ignorado_pelo_git(raiz, arq) is True:
            continue

        if GERADOS_RE.search(rel_norm):
            continue

        try:
            texto = arq.read_text(encoding="utf-8", errors="strict")
        except (UnicodeDecodeError, OSError):
            continue   # binário disfarçado ou ilegível

        # --- 2. padrões de credencial -----------------------------------
        vistos: set[tuple] = set()
        for regra in REGRAS:
            for m in regra.re.finditer(texto):
                valor = m.group(regra.grupo) if regra.grupo else m.group(0)
                if PLACEHOLDER_RE.match(valor.strip()):
                    continue
                linha = _linha_de(texto, m.start())
                chave = (regra.id, linha)
                if chave in vistos:
                    continue
                vistos.add(chave)
                achados.append({
                    "rule": f"secrets.{regra.id}",
                    "severity": "INFO" if modelo else regra.sev,
                    "path": rel_norm,
                    "line": linha,
                    "message": regra.desc + (" (arquivo de exemplo)" if modelo else ""),
                    "context": "arquivo de exemplo" if modelo else "",
                })

        for m in ATRIBUICAO_RE.finditer(texto):
            valor = m.group(2)
            if PLACEHOLDER_RE.match(valor.strip()):
                continue
            # Nome de variável, caminho ou URL não são credencial.
            if valor.startswith(("http://", "https://", "/", "./", "../")) or " " in valor:
                continue
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", valor):
                continue
            # PALAVRAS EM MINÚSCULA NÃO SÃO CREDENCIAL. `service-role-key`,
            # `fake-api-key`, `my-test-token` — texto descritivo em teste.
            # Foi o único falso-positivo desta regra em dois repositórios
            # reais. Credencial de verdade tem entropia: mistura maiúscula
            # com dígito. Abaixo de 32 caracteres exijo os dois; acima
            # disso o comprimento já basta, porque hex longo é minúsculo e
            # é credencial de verdade.
            if len(valor) < 32 and not (any(c.isdigit() for c in valor)
                                        and any(c.isupper() for c in valor)):
                continue
            linha = _linha_de(texto, m.start())
            if any(a["line"] == linha and a["path"] == rel_norm for a in achados):
                continue   # já reportado por uma regra de prefixo, que é mais específica
            achados.append({
                "rule": "secrets.literal-suspeito",
                "severity": "INFO" if modelo else "HIGH",
                "path": rel_norm,
                "line": linha,
                "message": (f"Literal longo atribuído a `{m.group(1)}` — "
                            f"confira se não é uma credencial de verdade"
                            + (" (arquivo de exemplo)" if modelo else "")),
                "context": "arquivo de exemplo" if modelo else "",
            })

    achados.sort(key=lambda a: (a["path"], a["line"]))
    return achados
