"""SCA lê composer.lock (Packagist); --exclude de pasta vale para os varredores locais.

Caso real: varredura de um Laravel baixado do servidor de produção. A SCA só
olhava o package-lock.json do front (framework, Guzzle e Symfony ficavam fora,
sem aviso), e o scanner de segredos percorria o storage/ inteiro (70 mil
arquivos de anexo e log) mesmo com --exclude storage.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import raptor_win  # noqa: E402
import secrets_scan  # noqa: E402

LOCK = {
    "packages": [
        {"name": "laravel/framework", "version": "v10.48.4"},
        {"name": "guzzlehttp/guzzle", "version": "7.8.1"},
        {"name": "empresa/pacote-interno", "version": "dev-main"},
        {"name": "outra/lib", "version": "1.x-dev"},
        {"version": "1.0.0"},
        "lixo",
    ],
    "packages-dev": [
        {"name": "phpunit/phpunit", "version": "10.5.10"},
    ],
}


class ComposerLock(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.raiz = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_le_pacotes_e_dev(self):
        arq = self.raiz / "composer.lock"
        arq.write_text(json.dumps(LOCK), encoding="utf-8")
        deps = raptor_win.parse_composer_lock(arq)
        self.assertIn(("Packagist", "laravel/framework", "v10.48.4"), deps)
        self.assertIn(("Packagist", "guzzlehttp/guzzle", "7.8.1"), deps)
        self.assertIn(("Packagist", "phpunit/phpunit", "10.5.10"), deps)

    def test_branch_entra_sem_versao(self):
        """dev-main não é versão publicada: conta como sem pin, não como verificada."""
        arq = self.raiz / "composer.lock"
        arq.write_text(json.dumps(LOCK), encoding="utf-8")
        deps = dict(((n, v) for _e, n, v in raptor_win.parse_composer_lock(arq)))
        self.assertEqual(deps["empresa/pacote-interno"], "")
        self.assertEqual(deps["outra/lib"], "")
        self.assertEqual(len(deps), 5, "entrada sem nome e lixo ficam de fora")

    def test_lock_invalido_nao_derruba(self):
        arq = self.raiz / "composer.lock"
        arq.write_text("{ quebrado", encoding="utf-8")
        self.assertEqual(raptor_win.parse_composer_lock(arq), [])

    def test_e_manifesto_e_vendor_fica_de_fora(self):
        (self.raiz / "composer.lock").write_text(json.dumps(LOCK), encoding="utf-8")
        dentro = self.raiz / "vendor" / "algum" / "pacote"
        dentro.mkdir(parents=True)
        (dentro / "composer.lock").write_text(json.dumps(LOCK), encoding="utf-8")
        achados = raptor_win.find_manifests([self.raiz])
        self.assertEqual([p.name for p in achados], ["composer.lock"])
        self.assertEqual(achados[0].parent, self.raiz)


class ExcludeNosVarredoresLocais(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.raiz = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_so_nome_simples_vira_pasta_pulada(self):
        pular = raptor_win.pastas_puladas(
            ["storage", "public/tinymce", "*.log", "uploads/", "", "  "])
        self.assertIn("storage", pular)
        self.assertIn("uploads", pular, "barra no fim é a mesma pasta")
        self.assertNotIn("public/tinymce", pular, "caminho com / fica só no Semgrep")
        self.assertNotIn("*.log", pular)
        self.assertNotIn("", pular)
        self.assertTrue(raptor_win.SKIP_DIRS <= pular, "o padrão continua valendo")

    def test_sem_exclude_e_o_padrao(self):
        self.assertEqual(raptor_win.pastas_puladas([]), raptor_win.SKIP_DIRS)

    def test_segredo_em_pasta_excluida_nao_e_lido(self):
        chave = "AKIA" + "Q3EGRZ7XKTB2WMNA"      # montada: o gate do CI acusa o literal
        for pasta in ("storage/logs", "app"):
            d = self.raiz / pasta
            d.mkdir(parents=True)
            (d / "config.txt").write_text(f"aws_access_key_id = {chave}\n",
                                          encoding="utf-8")
        todos = {a["path"].replace("\\", "/")
                 for a in secrets_scan.escanear([self.raiz], raptor_win.SKIP_DIRS)}
        self.assertTrue(any(p.startswith("storage/") for p in todos),
                        "sem --exclude a pasta é lida (prova que o teste acusa)")
        pulando = {a["path"].replace("\\", "/")
                   for a in secrets_scan.escanear(
                       [self.raiz], raptor_win.pastas_puladas(["storage"]))}
        self.assertFalse(any(p.startswith("storage/") for p in pulando))
        self.assertTrue(any(p.startswith("app/") for p in pulando),
                        "o resto continua sendo lido")

    def test_sca_respeita_exclude(self):
        d = self.raiz / "storage" / "copia"
        d.mkdir(parents=True)
        (d / "composer.lock").write_text(json.dumps(LOCK), encoding="utf-8")
        self.assertEqual(len(raptor_win.find_manifests([self.raiz])), 1)
        self.assertEqual(
            raptor_win.find_manifests([self.raiz], raptor_win.pastas_puladas(["storage"])),
            [])


def _git(pasta: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
                    "-c", "protocol.file.allow=always", "-c", "init.defaultBranch=main",
                    *args], cwd=pasta, check=True, capture_output=True)


class SegredoNaPastaPublica(unittest.TestCase):
    """Caso real: submodule com dashboards Python dentro do public/ de um Laravel.
    O .env de cada app (senha do banco) era ignorado pelo submodule, nunca foi
    commitado -- e ficava na pasta que o Apache entrega a quem pedir a URL."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        sub = self.base / "dashboards"
        sub.mkdir()
        _git(sub, "init")
        (sub / ".gitignore").write_text(".env\n", encoding="utf-8")
        (sub / "app.py").write_text("print('oi')\n", encoding="utf-8")
        _git(sub, "add", ".")
        _git(sub, "commit", "-m", "inicio")
        self.raiz = self.base / "intranet"
        self.raiz.mkdir()
        _git(self.raiz, "init")
        (self.raiz / ".gitignore").write_text(".env\n", encoding="utf-8")
        (self.raiz / "index.php").write_text("<?php\n", encoding="utf-8")
        _git(self.raiz, "add", ".")
        _git(self.raiz, "commit", "-m", "inicio")
        _git(self.raiz, "submodule", "add", str(sub), "public/dashboards")
        senha = "Sx9" + "kP2vQ7mZ"          # montada: o gate do CI acusa o literal
        conteudo = f"DB_USER=dash\nDB_PASS={senha}\n"
        (self.raiz / "public" / "dashboards" / ".env").write_text(conteudo, encoding="utf-8")
        (self.raiz / ".env").write_text(conteudo, encoding="utf-8")
        (self.raiz / "public" / ".env.example").write_text("DB_PASS=\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _achados(self):
        return secrets_scan.escanear([self.raiz], raptor_win.SKIP_DIRS)

    def test_env_ignorado_pelo_submodule_nao_vira_nao_ignorado(self):
        regras = {(a["rule"], a["path"]) for a in self._achados()}
        self.assertNotIn(("secrets.arquivo-nao-ignorado", "public/dashboards/.env"), regras)
        self.assertTrue(secrets_scan._ignorado_pelo_git(
            self.raiz, self.raiz / "public" / "dashboards" / ".env"))

    def test_env_na_pasta_publica_e_critico(self):
        achados = [a for a in self._achados()
                   if a["rule"] == "secrets.segredo-na-pasta-publica"]
        self.assertEqual([a["path"] for a in achados], ["public/dashboards/.env"],
                         ".env da raiz (fora do public) e .env.example não entram")
        self.assertEqual(achados[0]["severity"], "CRITICAL")
        self.assertIn("curl -I", achados[0]["message"])

    def test_senha_curta_pelo_nome_da_variavel(self):
        self.assertTrue(secrets_scan._env_tem_credencial("DB_PASS=" + "Casa2024\n"))
        self.assertTrue(secrets_scan._env_tem_credencial("export SMTP_PASSWORD=" + "abc12345\n"))
        self.assertFalse(secrets_scan._env_tem_credencial("MAIL_PASSWORD=null\nDB_PASS=\n"))
        self.assertFalse(secrets_scan._env_tem_credencial("MARCA=PDV Demo\nPASSO=3\n"),
                         "PASSO não é PASS: o nome é comparado por segmento")

    def test_fora_de_repositorio_e_nao_sei(self):
        solto = self.base / "solto"
        solto.mkdir()
        (solto / ".env").write_text("A=1\n", encoding="utf-8")
        self.assertIsNone(secrets_scan._ignorado_pelo_git(solto, solto / ".env"))


class NomeCurtoDaRegra(unittest.TestCase):
    """As do RAPTOR terminam na linguagem: 34 injeções de SQL e 10 hashes fracos
    saíam todos como `php` na tabela."""

    def test_regra_do_raptor_que_termina_na_linguagem(self):
        self.assertEqual(
            raptor_win.short_rule(
                "rules.raptor.injection.raptor.injection.sql.concatenation.php"),
            "sql.concatenation.php")
        self.assertEqual(
            raptor_win.short_rule("rules.raptor.crypto.raptor.crypto.weak-hash.php"),
            "crypto.weak-hash.php")
        self.assertEqual(
            raptor_win.short_rule(
                "rules.raptor.injection.raptor.injection.command.taint.javascript"),
            "command.taint.javascript")

    def test_demais_regras_continuam_iguais(self):
        self.assertEqual(
            raptor_win.short_rule("rules.raptorwin.xss.raptorwin.xss.dom-html-sink"),
            "dom-html-sink")
        self.assertEqual(raptor_win.short_rule(
            "generic.secrets.security.detected-bcrypt-hash.detected-bcrypt-hash"),
            "detected-bcrypt-hash")
        self.assertEqual(raptor_win.short_rule("GHSA-ghv9-86vm-4v8m"), "GHSA-ghv9-86vm-4v8m")
        self.assertEqual(raptor_win.short_rule("x.php"), "php", "curto demais: como antes")


if __name__ == "__main__":
    unittest.main()
