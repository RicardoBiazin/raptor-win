"""v1.24.7: comparação (booleano) não leva texto do ambiente a cabeçalho de resposta."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import raptor_win  # noqa: E402

REGRA = "raptor.injection.header-injection.taint.javascript-raptorwin"

# Caso real: CSP com nonce montada no proxy do Next, com um trecho só de
# desenvolvimento escolhido por `process.env.NODE_ENV !== "production"`.
AMOSTRA = r'''
function montarCsp(nonce: string, dev: boolean): string {
  return `script-src 'nonce-${nonce}'${dev ? " 'unsafe-eval'" : ""}`;
}
export function proxy(resposta: any, nonce: string) {
  const csp = montarCsp(nonce, process.env.NODE_ENV !== "production");
  resposta.headers.set("Content-Security-Policy", csp);                              // LIMPO
  const dev = process.env.NODE_ENV === "development";
  resposta.headers.set("X-A", dev ? "a" : "b");                                       // LIMPO
  resposta.headers.set("X-B", `${process.env.EXTRA == null}`);                        // LIMPO
  resposta.headers.set("X-C", process.env.EXTRA);                                     // ACUSA
  resposta.headers.set("X-D", process.env.EXTRA !== "" ? process.env.EXTRA : "x");    // ACUSA
  resposta.headers.set("X-E", montarCsp(process.env.EXTRA, false));                   // ACUSA
}
'''


class ComparacaoNaoEhTaintTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.semgrep = raptor_win.find_semgrep()
        if not cls.semgrep:
            raise unittest.SkipTest("semgrep não encontrado")
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        (d / "proxy.ts").write_text(AMOSTRA, encoding="utf-8")
        env = os.environ.copy()
        env["PATH"] = str(Path(cls.semgrep).parent) + os.pathsep + env.get("PATH", "")
        out = subprocess.run(
            [cls.semgrep, "--json", "--metrics=off", "--quiet",
             "--config", str(raptor_win.AJUSTES_RAPTOR), str(d)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=300)
        dados = json.loads(out.stdout)
        cls.erros = dados.get("errors", [])
        cls.linhas = {r["start"]["line"] for r in dados.get("results", []) if r["check_id"].endswith(REGRA)}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_regras_compilam(self):
        self.assertEqual(self.erros, [])

    def test_comparacao_limpa_e_valor_do_ambiente_acusado(self):
        for n, texto in enumerate(AMOSTRA.splitlines(), 1):
            if "ACUSA" in texto:
                self.assertIn(n, self.linhas, f"linha {n} devia acusar: {texto.strip()}")
            elif "LIMPO" in texto:
                self.assertNotIn(n, self.linhas, f"linha {n} não devia acusar: {texto.strip()}")


if __name__ == "__main__":
    unittest.main()
