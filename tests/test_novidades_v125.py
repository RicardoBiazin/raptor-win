"""v1.25: saída local ignorada pelo git, função de event trigger e log do semgrep por execução."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import db_audit  # noqa: E402
import headers_lint  # noqa: E402
import raptor_win  # noqa: E402

HEADERS = """/*
  Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'
  Strict-Transport-Security: max-age=63072000; includeSubDomains
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
"""


def _git(d: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(d), *args], capture_output=True, check=True)


class TestHeadersIgnoradoPeloGit(unittest.TestCase):
    """Saída de teste ou preview (ex.: `.teste/site/_headers`) está no .gitignore:
    não é versionada nem vai ao deploy, então não é "configurado que some"."""

    def _projeto(self, ignorar: bool) -> Path:
        d = Path(tempfile.mkdtemp())
        (d / "index.html").write_text("<html></html>", encoding="utf-8")
        (d / "public").mkdir()
        (d / "public" / "_headers").write_text(HEADERS, encoding="utf-8")
        (d / "saida-teste").mkdir()
        (d / "saida-teste" / "_headers").write_text(HEADERS, encoding="utf-8")
        _git(d, "init", "-q")
        if ignorar:
            (d / ".gitignore").write_text("saida-teste/\n", encoding="utf-8")
        return d

    def _fora(self, d: Path) -> list[str]:
        return [a["path"] for a in headers_lint.escanear([d], raptor_win.SKIP_DIRS)
                if a["rule"] == "headers.arquivo-fora-do-publish"]

    def test_ignorado_nao_e_acusado(self):
        self.assertEqual(self._fora(self._projeto(ignorar=True)), [])

    def test_mesmo_arquivo_sem_ignore_continua_acusado(self):
        self.assertTrue(any(p.endswith("saida-teste/_headers") for p in self._fora(self._projeto(ignorar=False))))


class TestFuncaoDeEventTrigger(unittest.TestCase):
    def test_consulta_deixa_trigger_e_event_trigger_de_fora(self):
        """O PostgREST não chama função que devolve trigger ou event_trigger: o
        EXECUTE de anon nela não é RPC pública (caso real: a função de RLS
        automático do Supabase, SECURITY DEFINER e dona superusuário)."""
        self.assertIn("'pg_catalog.event_trigger'::regtype", db_audit._Q_FUNCOES)
        self.assertIn("'pg_catalog.trigger'::regtype", db_audit._Q_FUNCOES)


class TestLogDoSemgrepPorExecucao(unittest.TestCase):
    def _rodar(self, env_extra: dict) -> dict:
        visto = {}

        def falso_run(cmd, **kw):
            visto.update(kw.get("env") or {})
            return subprocess.CompletedProcess(cmd, 0, stdout='{"results": [], "errors": []}', stderr="")

        with mock.patch.dict(os.environ, env_extra), \
                mock.patch.object(raptor_win, "versao_semgrep", lambda *a, **k: (1, 188, 0)), \
                mock.patch.object(raptor_win.subprocess, "run", falso_run):
            raptor_win.run_semgrep("semgrep", ["p/x"], [Path(".")], [])
        return visto

    def test_cada_execucao_ganha_o_proprio_log(self):
        """Duas varreduras ao mesmo tempo brigavam por ~/.semgrep/semgrep.log e a
        segunda morria com PermissionError antes de escanear."""
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SEMGREP_LOG_FILE", None)
            env = self._rodar({})
        self.assertIn(f"raptor-win-semgrep-{os.getpid()}.log", env["SEMGREP_LOG_FILE"])

    def test_log_escolhido_pelo_usuario_e_respeitado(self):
        env = self._rodar({"SEMGREP_LOG_FILE": "C:/meu/semgrep.log"})
        self.assertEqual(env["SEMGREP_LOG_FILE"], "C:/meu/semgrep.log")

    def test_dica_certa_para_log_travado(self):
        erro = "PermissionError: [Errno 13] Permission denied: 'C:\\\\Users\\\\x\\\\.semgrep\\\\semgrep.log'\n  File pysemgrep.exe"

        def falso_run(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=erro)

        saida = []
        with mock.patch.object(raptor_win, "versao_semgrep", lambda *a, **k: (1, 188, 0)), \
                mock.patch.object(raptor_win.subprocess, "run", falso_run), \
                mock.patch.object(raptor_win.sys.stderr, "write", lambda s: saida.append(s)):
            with self.assertRaises(SystemExit):
                raptor_win.run_semgrep("semgrep", ["p/x"], [Path(".")], [])
        texto = "".join(saida)
        self.assertIn("SEMGREP_LOG_FILE", texto)
        self.assertNotIn("pysemgrep não", texto)


if __name__ == "__main__":
    unittest.main()
