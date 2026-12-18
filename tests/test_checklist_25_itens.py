"""Checklist dos 25 itens (v1.25): histórico do git, dependência sem uso, HTTPS e conteúdo misto,
Supabase, debug em produção e regras de admin/upload/pagamento/Django.
Sem rede (respostas dubladas); Semgrep de verdade só nas regras YAML."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import bundle_scan  # noqa: E402
import deps_sem_uso  # noqa: E402
import historico_git  # noqa: E402
import infra_lint  # noqa: E402
import raptor_win  # noqa: E402
import relatorio  # noqa: E402
import supabase_config  # noqa: E402

RAIZ = Path(__file__).resolve().parent.parent
PAG = "https://site.exemplo.com.br/"
CSP_OK = {"content-security-policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
          "strict-transport-security": "max-age=31536000; includeSubDomains"}


def regras(achados):
    return {a["rule"] for a in achados}


class _Repo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _w(self, nome, conteudo):
        p = self.d / nome
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(conteudo, encoding="utf-8")
        return p

    def _git(self, *args):
        subprocess.run(["git", "-C", str(self.d), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                       check=True, capture_output=True)


class HistoricoGitTests(_Repo):
    # Montados por concatenação: o auto-scan do CI não pode acusar o próprio teste.
    CHAVE = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

    def setUp(self):
        super().setUp()
        subprocess.run(["git", "init", "-q", str(self.d)], check=True)

    def test_segredo_que_saiu_do_arquivo_e_acusado_sem_o_valor(self):
        self._w("src/config.ts", f'export const t = "{self.CHAVE}";\n')
        self._git("add", "-A"), self._git("commit", "-qm", "chave por engano")
        self._w("src/config.ts", "export const t = process.env.TOKEN;\n")
        self._git("add", "-A"), self._git("commit", "-qm", "tira a chave")
        achados = historico_git.escanear([self.d], set())
        a = [x for x in achados if x["rule"] == "secrets.historico-git-github-token"]
        self.assertEqual(len(a), 1)
        self.assertEqual(a[0]["severity"], "CRITICAL")
        self.assertIn("REVOGUE", a[0]["message"])
        self.assertNotIn(self.CHAVE, json.dumps(achados))

    def test_segredo_ainda_no_arquivo_fica_para_o_secrets(self):
        self._w("a.ts", f'const t = "{self.CHAVE}";\n')
        self._git("add", "-A"), self._git("commit", "-qm", "x")
        self.assertEqual(historico_git.escanear([self.d], set()), [])

    def test_env_comitado_e_apagado_so_acusa_com_credencial(self):
        self._w(".env", "DATABASE_URL=post" + "gres://u:SenhaForte99@db.exemplo.com/app\nAPI_KEY=abcd1234efgh5678ijkl\n")
        self._w(".env.arena", "VITE_MARCA_NOME=Arena\nVITE_SUPABASE_ANON_KEY=\n")
        self._git("add", "-A"), self._git("commit", "-qm", "envs")
        self._git("rm", "-q", ".env", ".env.arena"), self._git("commit", "-qm", "remove")
        r = [x["path"] for x in historico_git.escanear([self.d], set()) if x["rule"].endswith("arquivo")]
        self.assertEqual([Path(p).name for p in r], [".env"])

    def test_pasta_sem_git_nao_acusa(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(historico_git.escanear([Path(d)], set()), [])


class DepsSemUsoTests(_Repo):
    def test_so_acusa_o_que_ninguem_cita(self):
        self._w("package.json", json.dumps({
            "scripts": {"build": "vite build", "gen": "node scripts/gerar.mjs"},
            "dependencies": {"react": "18.0.0", "lodash": "4.0.0", "chart.js": "4.0.0",
                             "papaparse": "5.0.0", "sharp": "0.33.0", "autoprefixer": "10.0.0",
                             "@tiptap/pm": "2.0.0", "@tiptap/extension-link": "2.0.0",
                             "meu-pacote": "workspace:*"}}))
        self._w("src/app.tsx", "import React from 'react';\nimport { debounce } from \"lodash/debounce\";\n")
        self._w("scripts/gerar.mjs", "copyFileSync('node_modules/chart.js/dist/chart.umd.js', 'x')\n")
        self._w("postcss.config.js", "module.exports = { plugins: { autoprefixer: {} } }\n")
        achados = deps_sem_uso.escanear([self.d], set())
        nomes = sorted(a["message"].split("`")[1] for a in achados)
        self.assertEqual(nomes, ["@tiptap/extension-link", "papaparse"])
        self.assertEqual({a["rule"] for a in achados}, {"supply.dependencia-sem-uso"})
        self.assertEqual(achados[0]["severity"], "LOW")

    def test_dado_gigante_nao_esgota_o_teto_antes_do_codigo(self):
        self._w("package.json", json.dumps({"dependencies": {"hyparquet": "1.0.0"}}))
        self._w("data/grande.json", "[" + ",".join(['"x"'] * 10) + "]")
        self._w("zz/scripts/fonte.mjs", "import { x } from 'hyparquet';\n")
        with mock.patch.object(deps_sem_uso, "_TETO_JSON", 10):
            self.assertEqual(deps_sem_uso.escanear([self.d], set()), [])

    def test_so_dependencies_e_so_package_json_valido(self):
        self._w("package.json", json.dumps({"devDependencies": {"eslint": "9.0.0"}}))
        self._w("sub/package.json", "{ quebrado")
        self.assertEqual(deps_sem_uso.escanear([self.d], set()), [])


class HttpsEMistoTests(unittest.TestCase):
    def _varrer(self, http_resp, html="<html></html>"):
        def falso(url, headers=None):
            if url == PAG:
                return bundle_scan.Resp(200, dict(CSP_OK), html.encode(), url)
            if url == "http://site.exemplo.com.br/":
                return http_resp
            return bundle_scan.Resp(404, {}, b"", url)
        with mock.patch.object(bundle_scan.exploracao, "anotar", lambda *a, **k: {}):
            return bundle_scan.escanear_urls([PAG], buscar_fn=falso)

    def test_http_que_responde_200_e_acusado(self):
        achados = self._varrer(bundle_scan.Resp(200, {}, b"<html>oi</html>", "http://site.exemplo.com.br/"))
        self.assertIn("bundle.http-sem-redirect", regras(achados))

    def test_redirect_301_para_https_nao_acusa(self):
        for r in (bundle_scan.Resp(301, {"location": "https://site.exemplo.com.br/"}, b"", "u"),
                  bundle_scan.Resp(308, {"location": "/"}, b"", "u"),
                  None, bundle_scan.Resp(404, {}, b"", "u")):
            self.assertFalse({"bundle.http-sem-redirect", "bundle.http-redireciona-para-http"} & regras(self._varrer(r)))

    def test_redirect_para_outro_http(self):
        achados = self._varrer(bundle_scan.Resp(302, {"location": "http://outro.exemplo.com/"}, b"", "u"))
        self.assertIn("bundle.http-redireciona-para-http", regras(achados))

    def test_o_cabecalho_interno_nao_vai_para_a_rede(self):
        enviado = {}

        class Falso:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            status = 200
            headers = {}
            def read(self, n): return b""
            def geturl(self): return "http://x/"

        def abrir(req, timeout=0):
            enviado.update(req.headers)
            return Falso()
        with mock.patch("urllib.request.build_opener") as bo:
            bo.return_value.open = abrir
            bundle_scan.buscar("http://x/", headers={bundle_scan.SEM_REDIRECT: "1"})
        self.assertNotIn("X-raptor-sem-redirect", enviado)
        self.assertNotIn(bundle_scan.SEM_REDIRECT, {k.lower() for k in enviado})

    def test_conteudo_misto(self):
        html = ('<script src="http://cdn.exemplo.net/a.js"></script><img src="http://cdn.exemplo.net/i.png">'
                '<script src="http://localhost:3000/dev.js"></script><a href="http://outro.com">link</a>'
                '<link rel="canonical" href="http://site.exemplo.com.br/">')
        achados = self._varrer(bundle_scan.Resp(404, {}, b"", "u"), html=html)
        sev = {a["rule"]: a["severity"] for a in achados}
        self.assertEqual(sev["bundle.conteudo-misto-ativo"], "MEDIUM")
        self.assertEqual(sev["bundle.conteudo-misto-passivo"], "LOW")
        msg = [a["message"] for a in achados if a["rule"] == "bundle.conteudo-misto-ativo"][0]
        self.assertIn("1 script", msg)


class SupabasePoliticaTests(_Repo):
    def test_senha_curta_link_longo_e_jwt_longo(self):
        self._w("supabase/config.toml", "[auth]\nminimum_password_length = 6\njwt_expiry = 86400\n"
                                        "[auth.email]\notp_expiry = 86400\n")
        r = regras(supabase_config.escanear([self.d], set()))
        self.assertEqual(r, {"supabase.auth-senha-curta", "supabase.auth-link-demora-a-expirar",
                             "supabase.auth-jwt-longo"})

    def test_valores_bons_e_chaves_ausentes_nao_acusam(self):
        self._w("supabase/config.toml", "[auth]\nminimum_password_length = 10\njwt_expiry = 3600\n"
                                        "[auth.email]\notp_expiry = 3600\n")
        self.assertEqual(supabase_config.escanear([self.d], set()), [])
        self._w("supabase/config.toml", "[auth]\nsite_url = \"https://app.exemplo.com.br\"\n")
        self.assertEqual(supabase_config.escanear([self.d], set()), [])


class DebugEmProducaoTests(_Repo):
    def test_env_production_e_dockerfile(self):
        self._w(".env.production", "NODE_ENV=development\nFLASK_DEBUG=1\nPORT=3000\n")
        self._w("Dockerfile", "FROM node:20.11-alpine\nENV NODE_ENV=development\nENV PORT=3000\nUSER node\n")
        self._w(".env.development", "DEBUG=true\n")
        achados = [a for a in infra_lint.escanear([self.d], set()) if a["rule"] == "infra.debug-em-producao"]
        self.assertEqual(sorted(Path(a["path"]).name for a in achados),
                         [".env.production", ".env.production", "Dockerfile"])

    def test_env_production_correto_nao_acusa(self):
        self._w(".env.production", "NODE_ENV=production\nDEBUG=false\n")
        self.assertEqual([a for a in infra_lint.escanear([self.d], set()) if "debug" in a["rule"]], [])


class RelatorioTestesAMaoTests(unittest.TestCase):
    def test_novos_passos_manuais(self):
        texto = " ".join(t for _, t, _ in relatorio.TESTES_A_MAO)
        for trecho in ("curl", "redefinição de senha", "preço ou a quantidade", "5 vezes"):
            self.assertIn(trecho, texto)


class RegrasYamlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.semgrep = raptor_win.find_semgrep()
        if not cls.semgrep:
            raise unittest.SkipTest("semgrep não encontrado")

    def _rodar(self, regra: str, arquivos: dict) -> set:
        d = Path(tempfile.mkdtemp())
        for nome, conteudo in arquivos.items():
            (d / nome).parent.mkdir(parents=True, exist_ok=True)
            (d / nome).write_text(conteudo, encoding="utf-8")
        env = os.environ.copy()
        env["PATH"] = str(Path(self.semgrep).parent) + os.pathsep + env.get("PATH", "")
        out = subprocess.run(
            [self.semgrep, "--config", str(RAIZ / "rules" / "raptorwin" / regra), "--json",
             "--metrics=off", "--quiet", str(d)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=180)
        dados = json.loads(out.stdout)
        self.assertEqual(dados.get("errors"), [], "regra não compila")
        return {(r["check_id"].rsplit(".", 1)[-1], Path(r["path"]).name, r["start"]["line"])
                for r in dados["results"]}

    def test_rota_admin_sem_middleware(self):
        r = self._rodar("autenticacao/rota-admin-sem-middleware.yaml", {
            "a/s.ts": ('app.get("/admin/users", (req, res) => res.json([]));\n'
                       'app.post("/api/admin/x", requireAuth, requireAdmin, (req, res) => res.json({}));\n'
                       'app.get("/publico", (req, res) => res.json([]));\n'),
            "b/s.ts": 'app.use("/admin", requireAdmin);\napp.get("/admin/ok", (req, res) => res.json([]));\n'})
        self.assertEqual(r, {("rota-admin-sem-middleware", "s.ts", 1)})

    def test_multer_sem_limites(self):
        r = self._rodar("upload", {"s.ts": ('const a = multer({ dest: "u/" });\n'
                                            'const b = multer({ dest: "u/", limits: { fileSize: 1000 } });\n'
                                            'const c = multer();\n')})
        self.assertEqual({n for _, _, n in r}, {1, 3})

    def test_valor_de_cobranca_vindo_do_cliente(self):
        r = self._rodar("pagamento/valor-vindo-do-cliente.yaml", {
            "c.ts": ('export async function POST(req: Request) {\n'
                     '  const { amount, produtoId } = await req.json();\n'
                     '  await stripe.paymentIntents.create({ amount, currency: "brl" });\n'
                     '  const p = await db.from("produtos").select("preco").eq("id", produtoId).single();\n'
                     '  await stripe.paymentIntents.create({ amount: p.data.preco * 100 });\n'
                     '  await stripe.paymentIntents.create({ amount: PRECOS[produtoId] });\n'
                     '}\n'),
            "p.py": ('import stripe\nfrom flask import request\n'
                     'stripe.PaymentIntent.create(amount=request.json["amount"])\n'
                     'stripe.PaymentIntent.create(amount=PRECOS[request.json["id"]])\n')})
        self.assertEqual(r, {("valor-vindo-do-cliente", "c.ts", 3), ("valor-vindo-do-cliente-py", "p.py", 3)})

    def test_django_debug(self):
        r = self._rodar("infra/django-debug.yaml", {
            "a/settings.py": "DEBUG = True\n",
            "b/settings/dev.py": "DEBUG = True\n",
            "c/settings.py": 'import os\nDEBUG = os.environ.get("DEBUG") == "1"\n'})
        self.assertEqual(r, {("django-debug-ligado", "settings.py", 1)})


if __name__ == "__main__":
    unittest.main()
