# raptor-win

**Project page:** https://biazin.com.br/en/ferramentas/raptor-win/

**A Windows-friendly SAST runner** — Semgrep + [RAPTOR](https://github.com/gadievron/raptor)'s
open-source rule set + Semgrep Registry packs, with language auto-detection, de-duplication,
severity triage and a readable report. Works on **Windows, macOS and Linux** with just Python.

> Not affiliated with the RAPTOR project. `raptor-win` packages the **static-analysis** slice
> of that ecosystem so you can run it from a plain shell — no Docker, no WSL, nothing to compile.

## Why

RAPTOR is a great autonomous security-research framework, but its *dynamic* half (Landlock/seccomp
sandbox, the `rr` debugger, AFL++ fuzzing) is **Linux-only**. Its *static* half — Semgrep plus a
curated, adversarially-tested rule set — is fully portable. `raptor-win` runs exactly that static
half, so you can scan a codebase on Windows in one command.

For the **full** RAPTOR (fuzzing, crash replay, exploit/patch generation, the autonomous loop), use
**WSL2** or the official **Docker devcontainer** — those need a real Linux kernel.

## What it does / doesn't do

| Does | Doesn't |
|------|---------|
| Static analysis (Semgrep) | Run/execute any target code |
| RAPTOR rules + Registry packs (auto by language) | Fuzzing, binary analysis, `rr` |
| **Dependency scanning (SCA) via OSV.dev** (`--sca`) | Generate exploits or patches |
| npm lockfiles: `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`; PHP: `composer.lock` (Packagist) | — |
| **Typosquat detection** on dependency names (`--sca`) | — |
| **GitHub Actions** in `.github/workflows` scanned as dependencies (`--sca`) | — |
| **Secret scanning (`--secrets`)**, incl. secret files not in `.gitignore` | — |
| **Live Postgres/Supabase catalog audit (`--db-audit`), read-only** | Write to your database (four layers stop it) |
| **Security headers** of the static host (`netlify.toml`, `_headers`, `vercel.json`) | Fetch your live site to check them (use `--url` for that) |
| **Published site, read-only (`--url`)**: secrets in the JS a visitor downloads, JWT `service_role`, source maps with code, sensitive paths, anon reads of Supabase tables | Write, authenticate, or print row values |
| **DOM XSS sinks in JS/TS** + DOMPurify misconfiguration | — |
| **Supabase**: table never put under RLS, Edge Function running as `service_role` without reading the request, secret behind a bundler-public prefix | — |
| **Supply chain** from the lockfile: install scripts, non-registry `resolved`, missing `integrity`, extra pip index | Download or execute the package |
| **Personal data reaching a log** (LGPD: CPF, CNPJ, RG, PIS, CNS) | Cross-file taint (Semgrep OSS is intra-file) |
| **Raw caught error returned to the client** | — |
| **CI & containers**: GitHub Actions script injection, `pull_request_target` with PR checkout, Dockerfile & compose hardening | — |
| **PHP / Ruby**: `unserialize` and `include` from the request, `YAML.load`, dynamic `send` | — |
| De-dup, severity triage, tooling/test heuristic | Need a sandbox (it never executes code) |
| Console + Markdown + **SARIF** + raw JSON report | — |
| Diff mode (`--changed`) + CI exit codes (`--fail-on`) | — |

## Install

```bash
python -m pip install semgrep      # the only dependency
git clone https://github.com/RicardoBiazin/raptor-win.git
```

On Windows, make sure the Python **Scripts** folder (where pip puts `semgrep.exe`) is on your PATH,
or just use the launcher `raptor-win.ps1`, which finds it for you.

## Usage

```bash
# scan a project
python raptor_win.py path/to/your/project

# write a Markdown report and the raw JSON
python raptor_win.py path/to/project --md report.md --json-out findings.json

# CI gate: exit 1 if there is a real (non-tooling) finding at HIGH or above
python raptor_win.py path/to/project --fail-on HIGH

# only the RAPTOR rules, no Registry packs
python raptor_win.py path/to/project --no-registry
```

Windows launcher (puts `semgrep` on PATH automatically):

```powershell
.\raptor-win.ps1 path\to\your\project --md report.md
```

### Options

- `--md FILE` — write a Markdown report.
- `--sarif FILE` — write a SARIF 2.1.0 report you can upload to **GitHub Code Scanning**
  (`github/codeql-action/upload-sarif`), so findings show up in the repo's Security tab.
- **SARIF for GitHub and Faraday:** every rule carries `fullDescription`, `help` (masked) and
  `properties.security-severity` (GitHub ranks alerts by it; CRITICAL 9.5, HIGH 8.0, MEDIUM 5.5,
  LOW 2.0) plus the `security` tag. Faraday's SARIF importer reads `fullDescription` without
  checking it exists, so before this an import failed outright. Name the file `*.sarif` — Faraday
  picks the importer by extension. Dependency CVEs carry the CWE from the GitHub advisory and count
  as OWASP **A06** in `--executivo`.
- **Executive report that says what it cannot see.** With `--executivo`/`--html`, OWASP rows a static
  scan cannot reach (A01 object-level access, A04 rate limiting, A07 login on every route/CSRF, A09
  logging) read `0 (não prova ausência)` instead of a bare `0`, followed by a short "Teste à mão" table
  with PASS/FAIL steps (an unauthenticated replay → 401; user A asks for B's ID → 403; the public key alone
  reads a table → `[]`). Each **correction prompt** now ends with a *verification goal* for its rule
  family — something you can check from outside, like `curl -sI` showing the headers, or an anon request
  returning `[]` — instead of only "add a test".
- `--historico` (with `--secrets`) — also scan the **git history**: every line ever added (`git log -p`, up
  to 3000 commits, local and read-only) is checked with the high-precision provider formats, and a
  secret that is **no longer in the current file** is reported with the commit and date (the value is
  never printed). Also reports `.env`, keys and credential files that a commit added and a later commit
  deleted (an `.env` with no credential in it is ignored). Deleting a line does not delete the secret:
  it stays in every clone, so the message says to revoke it first. Without the flag nothing changes.
- **Unused npm packages** (always on): a `dependencies` entry that no source, config, stylesheet,
  `scripts` entry or HTML file mentions is `LOW` (`supply.dependencia-sem-uso`) — less third-party code to
  trust. Usages that never appear by name (sharp for Next, typescript via tsconfig, sass via `.scss`,
  `@types/*`, `@babel/*`, workspace links) are skipped; only `dependencies`, not `devDependencies`.
- **Supabase login policy** (`supabase/config.toml`): `minimum_password_length` below 8, `otp_expiry` above
  one hour (the reset/invite/confirmation link stays valid for hours) and `jwt_expiry` above one hour.
- **Debug in production**: `DEBUG`/`FLASK_DEBUG`/`NODE_ENV=development` in `.env.production` and in
  Dockerfile `ENV`, and a literal `DEBUG = True` in Django `settings.py` (`rules/raptorwin/infra/`).
- **Admin routes** (`rules/raptorwin/autenticacao/rota-admin-sem-middleware.yaml`): Express
  `app.get("/admin/…", handler)` with no middleware and no earlier `app.use("/admin", …)`; **upload limits**
  (`upload/multer-sem-limites.yaml`): `multer(...)` without `limits`; **charge amount from the client**
  (`pagamento/valor-vindo-do-cliente.yaml`): `amount`/`unit_amount`/`transaction_amount` tainted by the request
  body, query or `req.json()` (a value read from the database or a `PRECOS[...]` catalog cuts the flow).
- **Evidence column:** every finding is `confirmado` (observed on the real target: exact version
  matched in OSV, `--db-audit` catalog facts, `--url` responses — exposed path content, anon read that
  returned rows, decoded `service_role` JWT, missing headers) or `indício` (a code pattern to verify:
  Semgrep, regex secrets, static config lint, typosquat). Shown in the Markdown table, on the console
  and in SARIF `properties.evidencia`.
- **Provenance:** the Markdown report has a line, and the SARIF `runs[0].properties.proveniencia`, with
  what the report was made with: raptor-win version (`git describe`), last commit of `rules/raptor` and
  of `rules/raptorwin`, Semgrep version, and the git commit of each target (`-dirty` when it has
  uncommitted changes). The RAPTOR rules change weekly; this tells whether a finding disappeared because
  the code was fixed or because the rule changed. A copy without `.git` shows `?`, never a guess.
- `--json-out FILE` — write Semgrep's raw JSON (it still carries the results of the RAPTOR rules that
  `rules/raptorwin/ajustes-raptor/` replaces; the console, Markdown and SARIF reports drop them).
- `--executivo` — adds an **executive summary**: a 0–100 security score on the console and at the top of
  the `--md` report, the 5 main findings, a checklist of indications by OWASP Top 10 (2021) and LGPD,
  and a **correction prompt** for each finding (in Portuguese, ready to paste into an AI assistant).
  Without this flag the output is unchanged.
  - **Score:** starts at 100. Each *problem line* subtracts the weight of its most severe finding
    (CRITICAL 25, HIGH/ERROR 10, MEDIUM/WARNING 3, INFO/LOW 0.5). Two rules on the same line count once.
    Rounded down, floor 0. Formula in `relatorio.calcular_nota`.
  - **Checklist is a set of indications** found by this scan, not a compliance assessment.
- `--html FILE` — writes a self-contained HTML report with the same content (no external resources).
- `--logo FILE` — logo for the HTML (PNG, JPG, WEBP or SVG, up to 2 MB, embedded). Needs `--html`.
  White-label: the HTML shows your logo and a neutral footer, with no raptor-win branding.
- Secret values are never written into prompts, HTML or the Markdown code excerpt: a line that looks
  like a credential is left out, and findings from the secrets rules show only the rule and the location.
  Correction prompts also mask identifiers that are not secrets but should not leave the machine:
  e-mails become `{email}`, IPv4 addresses `{ip}` (except `127.0.0.1`/`0.0.0.0`), and the Supabase
  project ref `{projeto}`; the rest of the line stays, so the prompt is still useful.
- `--changed REF` — scan **only files changed since a git ref** (e.g. `origin/main`). Perfect for
  pull-request / CI gating: fast, and it fails only on *new* problems.
- `--secrets` — also run **secret scanning**. Two things, and the second is the one
  content scanners don't do:

  1. **Credential patterns** in file contents — private keys, AWS/GitHub/Slack/Stripe/Google
     tokens, Supabase `sb_secret_` (project scope) and `sbp_` (personal access token — scoped to
     the whole **account**: creates and deletes projects, reads secrets), OpenAI (`sk-`,
     `sk-proj-`, `sk-svcacct-`, `sk-admin-`), Anthropic `sk-ant-`, Groq `gsk_`, NVIDIA `nvapi-`,
     npm `npm_`, PyPI, GitLab `glpat-`, Hugging Face `hf_`, SendGrid, DigitalOcean, Shopify,
     Linear, Resend, Slack/Teams/Google Chat webhooks (formats checked against gitleaks, MIT —
     prefix rules only), JWTs, passwords embedded in connection strings, plus long literals
     assigned to secret-looking names (also with a prefix: `OPENAI_API_KEY = "…"`).
  2. **Secret-bearing files that git isn't ignoring.** A `.env` outside `.gitignore` hasn't
     leaked *yet* — it leaks on the next `git add -A`, and by then the only real fix is rotating
     the credential. This check asks git directly, from the file's own folder, so a `.env`
     ignored by a **submodule**'s `.gitignore` is not reported.
  3. **Secret-bearing files inside the folder the web server serves** (`public/`,
     `public_html/`, `htdocs/`, `wwwroot/`, `static/`): `secrets.segredo-na-pasta-publica`,
     CRITICAL. No commit is needed for this one to leak: Apache and nginx send any existing
     file, and the stock Laravel `.htaccess` does not block dotfiles. Found in a real Laravel
     app with a dashboards submodule under `public/`.

  A `.env` counts as holding a credential when a value matches a token pattern, looks
  high-entropy, **or sits under a secret-looking name** (`DB_PASS=…`, `SMTP_PASSWORD=…`): short
  database passwords used to come out as "no credential in the content".

  Runs without Semgrep (`--secrets --no-raptor --no-registry`). Findings join the normal list, so
  they flow through the console, Markdown, SARIF and `--fail-on` with no special handling.

  Precision over recall, deliberately: named provider prefixes instead of entropy scoring. An
  entropy scanner flags every lockfile hash and build id, and a noisy report is a report nobody
  reads. Measured on three real repositories: **0 false positives**.

- `--sca` — also run **dependency scanning (SCA)**: parses `requirements.txt`, `package-lock.json`,
  `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `Pipfile.lock`, `composer.lock`
  (packages installed from a branch, like `dev-main`, count as unpinned instead of checked),
  **and enumerates packages actually installed in a project's `.venv`**
  (so unpinned `requirements.txt` still gets checked), then queries **OSV.dev** (free, no key) and
  reports known CVEs per package, with the fixed version and a link. SCA findings join SAST and
  secrets in Markdown, SARIF, accepted-risk baselines and `--fail-on`. Runs standalone too
  (`--sca --no-registry --no-raptor` = SCA only, no Semgrep needed).

  **Which of those CVEs are being exploited.** Each CVE (the OSV id or its `aliases`) is checked
  against the **CISA KEV** catalog (exploitation confirmed in real attacks) and **EPSS** from FIRST.org
  (estimated chance of exploitation in the next 30 days). A KEV hit is raised to at least `HIGH`
  (the original OSV severity is kept as `severidade_osv`), marked `★` on the console and in
  SARIF `properties.kev`; EPSS is only annotated (`properties.epss`), never changes severity. The KEV
  catalog is cached for 24 h; offline, a stale cache is used and the report says from when. With no
  network and no cache the report says the check was **not** done — no marks never means "none
  exploited". Cache folder: `%LOCALAPPDATA%
aptor-win` (override with `RAPTOR_WIN_CACHE`).

  pnpm and yarn lockfiles are read **without a YAML parser**. Semgrep is raptor-win's only
  dependency and that is worth keeping: pulling in PyYAML for two parsers is a poor trade, and
  it would not even cover both — yarn classic v1 is *not* valid YAML. All five shapes
  (pnpm v5/v6/v9, yarn v1/Berry) put the resolved name and version in map keys or in a
  `version` line, so a line-wise read gets them. A lockfile that is found but yields nothing
  is **named in the report** rather than dropped: silence there is indistinguishable from
  "no dependencies", which is the failure this whole check exists to prevent.

  SCA also reads `.github/workflows/*.yml` and treats every `uses: owner/repo@ref` as a
  dependency — third-party code that runs with your repository token, and exactly how the
  compromised `tj-actions/changed-files` reached OSV in March 2025. Actions take a **separate
  query path**: OSV accepts the `GitHub Actions` ecosystem but cannot order its versions, so a
  name+version query returns an empty result for *every* action — a check that can only ever say
  "all clear". `raptor-win` therefore queries by **name**, then compares the ref locally. A ref it
  cannot order (a SHA pin, a branch) or a floating major tag whose fix lands inside the same major
  is reported as **needs review**, never as clean.

  SCA also reads **Deno remote imports** in Supabase Edge Functions (`supabase/functions/**`) and in
  `deno.json` / `import_map.json`: `https://esm.sh/pkg@x.y.z`, `npm:pkg@x.y.z`, jsDelivr, unpkg and
  Skypack. An Edge Function has no `package.json` — the dependency is written in the import line,
  so `npm audit` and Dependabot never see it. Measured on a real project: `supabase-js` sat 70
  versions behind in three functions, invisible to every tool the project ran. These are queried
  as `npm` packages; an import without an exact version counts as unpinned. Independently of
  `--sca` (no network), `supply.deno-import-sem-versao-exata` (**MEDIUM**) flags such an import
  when there is no `deno.lock`: every deploy resolves whatever version matches, so production code
  changes without the repository changing.
- **CI and containers** — the RAPTOR rule set has *no* infrastructure rules at all
  (checked: zero files declaring `yaml`, `dockerfile`, `terraform` or `hcl`), and this tool sent
  no Registry pack for `.yml`/`.yaml` either. That was a blind spot covering the whole CI surface.

  The new rules target what costs most: `${{ github.event.* }}` interpolated into a `run:` block
  (the runner substitutes **text into the script** before a shell exists — no quoting protects
  you, and under `pull_request_target` or `issue_comment` that script holds a write-scoped token);
  `pull_request_target` checking out the PR's own code; `permissions: write-all`; `ADD` from a
  remote URL; secrets passed as `ARG` (they stay in `docker history` forever); `curl | sh` during
  a build; the Docker socket mounted into a container; privileged containers; shared host
  namespaces.

  Related fix: `Dockerfile` — the canonical name, with **no extension** — never selected
  `p/dockerfile`, because the pack map keyed off the extension `.dockerfile`. Container scanning
  was effectively dead and nothing said so. Packs are now also selected by file name.

- **Languages beyond this tool's own stack** — PHP and Ruby get 3 and 2 rules from RAPTOR, against
  52 for Python. Added: `unserialize()` and `include` on request data (PHP *interprets* an included
  file, so any file an attacker can write `<?php` into becomes code), `YAML.load`, and `send` with
  a user-chosen method name.

- **Security headers** — always on, no flag, like the SQL lint. `helmet` solves this in one
  line for Express, but a Vite/React app on Netlify or Vercel *has no Express*: there is no
  middleware to hang a header on. The headers live in `netlify.toml`, `_headers` or
  `vercel.json` — configuration nobody reviews, because it is not code and a wrong or missing
  value never breaks the build. raptor-win reads all three, unions what they declare for the
  catch-all route, and compares against what helmet applies by default.

  Two classes of finding: the header is **absent**, or it is **present and does not protect** —
  the second matters more, because `Content-Security-Policy: default-src *` passes any review
  that only checks presence. And a third that is quieter than both: an `_headers` file outside
  the publish directory. It is committed, reviewed, correct — and Vite never copies it to
  `dist/`, so the site ships bare with no error anywhere. Build output (`dist/`, `dist-demo/`)
  is excluded from the read entirely, so a stale artifact can neither mask a gap in the source
  nor attract the fix.

- `--db-audit` — audit a **live** Postgres/Supabase catalog, **read-only**. Additive to the static
  scan; credentials come **only** from environment variables (never argv — that is visible to other
  processes via `ps`/Task Manager details and lands in shell history).

  **Why this exists.** A repo of migrations is not the database. Measured on a real project: the
  migrations were coherent and the live catalog still had **21 functions executable by `anon`**,
  **18 with a hijackable `search_path`**, and an extension the docs tell you to relocate that
  **cannot be relocated**. None of that is derivable from the `.sql` files — what decides is
  `pg_proc.proacl`, `pg_proc.proconfig` and `pg_extension.extrelocatable`.

  ```bash
  # API backend (no database password, no driver to install)
  export SUPABASE_ACCESS_TOKEN=...        # personal access token
  export SUPABASE_PROJECT_REF=abcdefgh…   # not a secret; it is in the public URL
  python raptor_win.py . --db-audit

  # psql backend (server-enforced read-only; recommended for CI)
  export PGPASSWORD=...                 # a senha fica FORA da URL
  export RAPTOR_DB_URL='postgresql://raptor_ro@host:5432/postgres'
  python raptor_win.py . --db-audit --db-backend psql
  ```

  Also: `--db-backend {auto,api,psql}`, `--db-project-ref REF`, `--db-schema NAME` (repeatable),
  `--db-timeout SEC`.

  **Read-only, in four layers.** (1) Every query is a module constant in `db_audit.CONSULTAS` — no
  SQL is built from user input, only the schema list, validated identifier by identifier.
  (2) `_exigir_somente_leitura` runs on every query in every backend: `select`/`with` only, no
  mid-statement `;`, and a verb denylist applied to the SQL **with string literals blanked** (so
  `has_table_privilege(…, 'insert, update, delete')` is read as data, not a command). A unit test
  asserts every constant passes and that an `update` is refused, so a careless edit breaks the build
  rather than someone's production. (3) The `psql` backend sets `default_transaction_read_only=on`
  in the child environment, which makes the guarantee the **server's**, not our regex's — and the
  preflight reads `transaction_read_only` back so the guarantee is *shown*. (4) With the API backend
  the guarantee is client-side (layers 1–2) plus the fact that the SQL is compiled in; the
  Management API token is **account**-scoped, so for CI prefer `psql` with a least-privilege role:

  ```sql
  create role raptor_ro login password '…';   -- no GRANTs at all
  alter role raptor_ro set default_transaction_read_only = on;
  ```

  Every catalog object these checks read (`pg_proc`, `pg_class`, `pg_policy`, `pg_policies`,
  `pg_extension`, `pg_roles`) is world-readable, and `has_*_privilege()` works for any caller — so a
  role with **zero** grants is enough. Note `pg_roles`, not `pg_authid`: the latter holds password
  hashes and is superuser-only.

  **Credentials never leave the process.** Findings carry only `schema.object`. `_sanitizar` scrubs
  secrets from every backend exception, because `psql` writes host and user to stderr and `urllib`
  puts the URL into `HTTPError`. Nothing from the preflight (`current_user`, `current_database()`) is
  collected — it was removed from the query, not collected-and-filtered. Catalog rows are never
  serialised to disk; `--json-out` stays Semgrep's raw JSON.

  **A failed audit exits 2**, it does not warn-and-continue like `--sca`. An SCA outage leaves the
  SAST results valid; a database-only run that prints "Nenhum achado ✅" after failing to connect is
  a lie under a CI gate.

  **Checks** (severity is raised in schemas PostgREST publishes — `public`, `graphql_public`):

  - `db.function-executable-by-anon` / `-by-public` — reachable as `POST /rest/v1/rpc/<name>`
    without a login. `proacl IS NULL` does **not** mean "no grants": it means *default* privileges,
    and the default for a function **is** `EXECUTE TO PUBLIC` — hence
    `aclexplode(coalesce(proacl, acldefault('f', proowner)))` in the query.
  - `db.function-search-path-missing` — authoritative counterpart of the static
    `raptor.supabase.function-search-path-mutable`.
  - `db.function-search-path-hijackable` — `search_path` set but `pg_temp` missing or not last.
    **The Supabase linter does not report this**: it only checks that a `search_path` exists.
  - `db.security-definer-owned-by-superuser` — DEFINER owned by a superuser/BYPASSRLS role **and**
    reachable by a client role. Both halves are required: on hosted Supabase `postgres` owns almost
    every function and has `rolbypassrls = true`, so without the reachability gate this fired on 85
    of 90 findings against a real database — a property of the platform, not of the audited code.
  - `db.table-without-rls-exposed` — CRITICAL when `anon` can write.
  - `db.rls-enabled-no-policy` — **not a leak, a silent outage**: every query returns zero rows for
    non-owner roles. The message says so explicitly, so nobody "fixes" it by disabling RLS.
  - `db.policy-always-true-write`, `db.multiple-permissive-policies`.
  - `db.policy-funcao-por-linha` (INFO, performance) — a zero-argument function called bare in a
    policy (`using (pode_ver_comandas())`) runs **once per row**, even when STABLE; wrapped as
    `(select f())` it becomes an initplan and runs once per query. The Supabase linter only checks
    `auth.uid()`/`auth.jwt()`; this covers your own role-check functions too. Measured on a real
    project: 1000 rows went from 85–158 ms to 1.2 ms. Functions taking a column argument depend on
    the row and are not reported.
  - `db.extension-in-public` — reports `extrelocatable` **and branches on it**. A non-relocatable
    extension cannot be moved: `alter extension … set schema` fails with `0A000 … does not support
    SET SCHEMA`, so for those the finding says the migration *will fail* and that accepting it is a
    legitimate outcome. Recommending the impossible migration is worse than staying quiet.
  - `db.extension-network-exec-por-anon` — `anon` holds EXECUTE on the functions of a
    network-capable extension (`pg_net`, `http`, `dblink`, …), **measured in the catalog**. HIGH only
    when those functions live in a published schema, because holding EXECUTE is not the same as
    being callable through the API.
  - `db.storage-bucket-publico-sem-tipo` / `-tipo-ativo` (**MEDIUM**) and `-sem-teto` (**LOW**) — a
    **public** Storage bucket with no `allowed_mime_types` (or one that allows `text/html`,
    `image/svg+xml`, `*/*`…) or no `file_size_limit`. Anyone with upload rights — one compromised
    account is enough — can host a script-bearing page under the Storage domain. Bucket limits are
    usually set in the dashboard, so no migration shows them; only runs when the preflight finds
    `storage.buckets` with those columns, so a plain Postgres is not queried for a table it lacks.

  **Noise is the whole game here.** Objects owned by an extension (`pg_depend.deptype = 'e'`), by a
  platform role (`supabase_admin` and friends), trigger functions, `pg_*` schemas, and `search_path`
  on non-DEFINER functions with no anonymous reach are all excluded. Those filters are not
  optimisations — without them the report drowns and trains you to ignore reports.

  **`--db-audit` with `--sarif` is not a documented combination yet.** The SARIF is valid and the
  `db:` pseudo-path survives `os.path.relpath`, but GitHub Code Scanning may refuse a result whose
  `artifactLocation.uri` is not a file in the repo, and that has not been verified against a real
  upload. Until it is, console and Markdown are the supported surfaces for catalog findings.

  `requirements.txt` is **unchanged**: the API backend is pure-stdlib `urllib`, and the fallback
  shells out to `psql` the same way the tool already shells out to `git` and `semgrep`. The query
  layer is a callable, so a `psycopg` backend would be ~20 lines and touch no check.
- `--no-raptor` / `--no-registry` — drop one of the rule sources.
- `--raptor-rules DIR` — point at a different RAPTOR rules folder (e.g. your own RAPTOR checkout).
- `--exclude PATTERN` — extra exclusion (repeatable). `node_modules`, `.git`, `dist`, `venv`,
  `site-packages`, `.tox`, build/cache dirs, etc. are excluded by default. A plain folder name
  (`--exclude storage`) is also skipped by the secret, SCA and other local scanners, not only by
  Semgrep: useful for runtime data such as Laravel's `storage/` (uploads and logs). Patterns with
  `/` or wildcards apply to Semgrep only.

  **The scanned project does not decide the scope.** With Semgrep ≥ 1.95 the scan runs with
  `--x-ignore-semgrepignore-files`: a `.semgrepignore` inside the target is ignored. Without it,
  one line there made a file vanish from the report — and when the target had no such file,
  Semgrep's built-in default skipped `test/` and `tests/`, so code behind a folder anyone can
  create was never scanned (measured on 1.173: the same `innerHTML` sink found in `src/` was
  silent in `tests/` and in an ignored file). The useful part of that default comes back as
  explicit excludes (minified assets, lockfiles); `tests/` is scanned and labelled
  `tooling/test` by the triage. Older Semgrep prints a warning. Same change as RAPTOR upstream.
- `--baseline [FILE]` — **accepted risks**, checked instead of just documented. Reads
  `.raptor-baseline.toml` (or the file you name) and drops those findings from the `--fail-on`
  count. What makes it different from a plain ignore-list:

  - **`motivo` is required.** No justification means it isn't an accepted risk, it's a hidden one.
    The scan exits 2 if an entry has no real reason.
  - **`ate` is an expiry date.** When it passes, the finding counts again and the tool says the
    deadline lapsed. "Deferred until the next toolchain bump" stops meaning "forever".
  - **Orphan entries are reported** — the finding was fixed and the waiver was left behind.
  - Accepted findings **stay in the report**, marked. Hiding them would be the same blindness the
    file exists to prevent; it changes what *fails*, not what you *see*.

  ```toml
  [[aceito]]
  regra  = "GHSA-qwww-vcr4-c8h2"
  caminho = "package-lock.json"
  motivo = "RSC Mode CSRF: this is a HashRouter SPA, no RSC and no route actions."
  ate    = 2026-11-01
  por    = "ricardo"
  ```

- `--sugerir-baseline` — prints a TOML template for findings not yet waived, for you to paste and
  fill in. Deliberately *not* written straight to the file: a command that accepts everything at
  once is a rubber stamp, and then the baseline stops meaning "someone looked".

- `--url URL [URL ...]` — **read-only check of a site you publish**, from the point of view of a visitor.
  It downloads the page and the scripts it references — plus the JS chunks a bundler loads on demand
  (`<link rel="modulepreload">`, `import("./Route-ab12.js")`, the `__vitePreload` dependency list),
  same origin only, because in a code-split SPA most of the screen code lives there —, looks for secrets in them (same patterns as
  `--secrets`), decodes any JWT to read its `role` (only `service_role` is flagged; the public `anon`
  key is expected), follows a `sourceMappingURL` and flags it when it carries `sourcesContent`, and
  probes a few sensitive paths (`.env`, `.git/config`, `source.zip`, …). A SPA answers `200` with the
  HTML shell for *any* path, so a path only counts when its *content* matches (a `.env` must have
  `KEY=value` lines, not HTML). If the bundle carries a Supabase project URL and a public key, it reads
  each table the bundle queries **with that public key**, in every schema the bundle declares
  (`db: { schema: … }`), and reports only the row count and column names — never the values.
  Only `GET` requests. Use it on your own sites: it makes real requests, and the target is explicit
  (no discovery). Without a local target you can run it alone: `raptor_win.py --url https://…`.
  Limits are per page (200 requests, 80 lazy chunks, 40 tables) and a hit on a limit is reported, never
  silent. Chunk names built at runtime (webpack's `"static/js/"+id+".chunk.js"`) are not reached.
  Also, on what the site actually serves (all `confirmado`):
  - **header values**, with the same checks `headers_lint` runs on `netlify.toml`/`_headers`
    (`unsafe-eval`, CSP `*`, short HSTS, `ACAO: *`, …) — the file says what you meant, this says
    what is live;
  - **version disclosure**: `Server`/`X-Powered-By`/`X-AspNet-Version`/`X-Generator` and
    `<meta name="generator">`, only when they carry a version number;
  - **vulnerable JS libraries** (jQuery, AngularJS, lodash, Bootstrap, DOMPurify, …) detected by
    URL, file name or banner, with the [Retire.js](https://github.com/RetireJS/retire.js) database
    (Apache-2.0), CVEs marked with CISA KEV/EPSS like `--sca`. Catches the stale deploy a fixed
    lockfile doesn't prove, and works on sites with no repo;
  - **scripts from known-compromised hosts** (polyfill.io, bootcdn, staticfile, …), from the same
    database, without fetching them;
  - source maps announced by the `SourceMap`/`X-SourceMap` header, and more content-checked paths:
    `.env.local`, `.env.production`, `.git-credentials`, `.svn/wc.db`, `.npmrc` with a token, editor
    SFTP configs, and an exposed Vite dev server (`@vite/client`);
  - **database dumps and backups left on the site**: `backup.sql`, `dump.sql`, `database.sql`
    (by content: a `pg_dump`/`mysqldump` header, or `CREATE TABLE` + `INSERT INTO`), `.env.bak`,
    `.env.old`, `.env.save` and `.htpasswd` (a hash line);
  - **Firebase Realtime Database open to anyone**: when the bundle carries a `databaseURL`
    (`*.firebaseio.com`, `*.firebasedatabase.app`), one `GET <db>/.json?shallow=true` — which returns
    only the names of the top-level nodes, never values — and the count is reported. `401` (the good
    answer) and an empty database are not findings;
  - **HTTP → HTTPS**: one `GET http://<host>/` that does **not** follow redirects; `200` with content, or a
    redirect to another `http://`, is reported (a `301` to `https://` is the good answer). **Mixed content**:
    scripts, styles and iframes loaded by `http://` on an HTTPS page (the browser blocks them, so features
    vanish silently), and images/media by `http://`;
  - **cookie attributes** (`Secure`, `HttpOnly`, `SameSite`) on the page's own `Set-Cookie`; the
    `sb-*-auth-token` cookies of `@supabase/ssr` are exempt from `HttpOnly` (it is by design);
  - **server-side state** (`__NEXT_DATA__`, `window.__NUXT__`): secret patterns inside it, and fields
    like `password_hash`, `token` or `cpf` that the server serialized to every visitor;
  - **missing Subresource Integrity**: a `<script src>` or `<link rel="stylesheet">` from another
    domain without `integrity=`. If that CDN is taken over or sold, the file changes and runs on your
    site (polyfill.io, 2024). Hosts that change on purpose (tag managers, captcha, payment widgets,
    Google Fonts) are skipped;
  - **credentials and infrastructure files left on the site**, still by content: `terraform.tfstate`
    (+`.backup`), `.aws/credentials`, `.docker/config.json`, `.dockercfg`, `.netrc`, `.pypirc`,
    `.pgpass`, `service-account-credentials.json`, `id_rsa`/`.ssh/id_rsa`/`server.key`,
    `docker-compose.yml`, `.mcp.json`, `.claude/settings.json`, `.env.dev`/`.env.prod`/`.env.staging`/
    `.env.backup` (probe list adapted from nuclei-templates, MIT).
- **Committed binaries** (always on, needs git): tracked executables identified by **bytes**, not
  extension — PE, ELF, Mach-O, WebAssembly, `.pyc`, MSI, `.jar`/`.apk`/`.whl` — HIGH when packed
  (UPX, MPRESS…) or an installer (Inno Setup, NSIS, 7-Zip SFX), MEDIUM otherwise; archives LOW;
  `gradle-wrapper.jar` INFO. A binary is not reviewable in a diff (OpenSSF Scorecard
  "Binary-Artifacts"). Files ignored by git are not reported.
- **Database dumps in git** (same scan): a tracked `pg_dump`/`mysqldump` file **with data** (`COPY …
  FROM stdin`, `INSERT INTO`) or a `pg_dump -Fc` binary is HIGH and counts as an LGPD indication.
  A schema-only dump (a migration baseline) and `seed.sql` are not reported.
- **MCP servers / agent tools committed to the repo** (`.mcp.json`, `.cursor/mcp.json`,
  `.vscode/mcp.json`, `claude_desktop_config.json`, `.gemini/settings.json`): `npx -y pkg`,
  `bunx`, `uvx`, `pipx run`, `pnpm dlx` with no pinned version or `@latest` (every time someone opens the
  project the editor downloads and **runs** the newest publication with the developer's access), `http://`
  URLs outside localhost, and the package name goes through the typosquat check.
- **Agent instruction files** (`agent_files.py`; always on, local, no network): `SKILL.md`,
  `.claude/commands|agents/*.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursor/rules`, `.cursorrules`,
  `.github/copilot-instructions.md` and `.claude/settings.json`. The agent **reads** these as instructions
  and acts with the developer's access, so a changed one is the vector of indirect prompt injection.
  Reported (`agente.*`): bidirectional controls (Trojan Source, CVE-2021-42574); zero-width characters glued to
  text (a leading BOM and emoji ZWJ are ignored); a hidden HTML/markdown comment carrying command verbs;
  "ignore previous instructions"-style overrides (not when quoted in a code block, a blockquote or a line that
  teaches to detect them); instructions to send the conversation or files out; a request collector
  (webhook.site, ngrok, pipedream…) **together with** reading credentials; `curl … | sh`; a `!`cmd`` line with
  network or credential access (run before the model reads the file); `tools: *`/`Bash(*)`; a skill name mixing
  Latin with Cyrillic/Greek lookalikes; and, in `settings.json`, `bypassPermissions`, `allow: Bash(*)` and hooks
  that call the network. Findings in `.claude/` are **not** labelled "tooling": that folder is exactly the target.
  Detection categories from NVIDIA SkillSpector (Apache-2.0), patterns written for raptor-win.
- **Kubernetes manifests and Dockerfiles** (`infra_lint.py`; no YAML library, reads per document and per
  line): `hostPath`, `hostPort`, `externalIPs`, `allowPrivilegeEscalation: true`, `runAsUser: 0` or no
  `runAsNonRoot`, `Unconfined` seccomp, dangerous capabilities (`SYS_ADMIN`, `NET_RAW`, `ALL`…), image without a
  fixed tag, literal secrets in `env` and ConfigMaps, `readOnlyRootFilesystem` missing, RBAC `*`/`*`, bindings to
  `system:anonymous`, ingress-nginx `*-snippet`; in a Dockerfile, a base without a fixed tag, a final `USER root`,
  `ENV` secrets, `COPY` of keys/`.env`/credentials, `sudo`, `EXPOSE 22`. Helm templates (`{{ }}`) are skipped,
  values are never printed. Criteria from aquasecurity/trivy-checks (MIT; the rule messages cite KSV-/DS- ids).
- **Firebase rules** (`rules/raptorwin/firebase/`): `firestore.rules`/`storage.rules` with
  `allow write: if true`, "test mode" (`request.time < timestamp.date(...)`), `allow read: if true`
  and `match /{document=**}` open to any logged-in user; `database.rules.json` with `".read": true`.
- **Stripe webhook without signature check** (`rules/raptorwin/pagamento/`): a file that handles
  `checkout.session.completed` / `payment_intent.succeeded` / `invoice.paid` and never calls
  `constructEvent`/`constructEventAsync`/`construct_event` (or a manual HMAC compare). Anyone can POST a fake
  "payment approved". The Semgrep Registry has no rule for it (checked). If the check lives in a middleware,
  accept it in the baseline.
- **Supabase Auth redirect list** (`supabase/config.toml`): `site_url`/`additional_redirect_urls`
  with `**`, a wildcard over a shared host (`*.netlify.app`, `*.vercel.app`, `*.pages.dev`, …) or
  `http://` outside localhost. With those, a magic-link/OAuth token can be sent to a site anyone
  can create. The file is the local config; the report reminds you to check the dashboard list.
- **JWT rules** (`rules/raptorwin/autenticacao/jwt-sem-verificar.yaml`): payload decoded by hand
  (`JSON.parse(atob(t.split(".")[1]))`, Python `urlsafe_b64decode`) in server code, and
  `jwt.verify(..., { ignoreExpiration: true })`.
- `--fail-on {CRITICAL,ERROR,HIGH,WARNING,MEDIUM,INFO,LOW}` — non-zero exit if a real finding at/above
  that severity exists.

### In CI (pull-request gate)

```bash
# scan only what changed in the PR, emit SARIF, fail on HIGH+
python raptor_win.py . --changed origin/main --sarif results.sarif --fail-on HIGH
# then, in GitHub Actions:  uses: github/codeql-action/upload-sarif  with: sarif_file: results.sarif
```

## Scan many projects at once (`scan-all.ps1`)

To scan **every project under a folder** (each subdirectory = one project) and get a combined
report — ideal for a scheduled/recurring security sweep on Windows:

```powershell
.\scan-all.ps1 -Base C:\DEV
```

It runs SAST + SCA per project, writes `*.sast.md` and `*.log.txt` per project plus a combined
`RESUMO.md` under `C:\DEV\_raptor-reports\<timestamp>\`. It **only verifies and reports** — it never
changes code or pushes (that stays a human decision after reviewing the report). Schedule it, e.g.,
weekly, with Windows Task Scheduler:

```powershell
schtasks /create /tn "raptor-win weekly" /sc weekly /d MON /st 09:00 /f `
  /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\DEV\raptor-win\scan-all.ps1 -Base C:\DEV"
```

### The 25-point web-app security checklist: what raptor-win checks

A popular checklist for apps built with AI assistants, item by item. "Static" = found by reading
the repository; "--url" = found on the published site; "manual" = a scan cannot prove it, and the
executive report lists the test to run by hand (`--executivo` / `--html`, "Teste à mão").

| # | Item | Where it is covered |
|---|------|---------------------|
| 1 | Real authentication | static: Edge Functions without auth, captcha fail-open, JWT decoded by hand / `ignoreExpiration`, Supabase redirect allowlist; manual: login on every route |
| 2 | API keys hidden | static `--secrets` (30+ provider formats), `--url` (secrets in JS incl. lazy chunks, source maps) |
| 3 | Database protected | static SQL/RLS lint, `--db-audit` (live catalog), `--url` anon table reads, Firebase rules + open Realtime DB |
| 4 | HTTPS enforced | `--url`: `http://` that does not redirect, redirect to another `http://`, HSTS, **mixed content** |
| 5 | Password hashing | static: RAPTOR/Registry rules for weak/unsalted hashes (md5, sha1, plain) |
| 6 | Server-side form validation | manual (test: send the form with `curl`, no front end) |
| 7 | XSS protection | static: RAPTOR/Registry XSS rules, `dom-sinks`, `href-scheme`; `--url`: CSP |
| 8 | Suspicious-activity monitoring | manual (test: 5 wrong logins, look for the log) |
| 9 | Admin routes locked | static: Express `/admin` routes with no middleware, Edge Functions with service_role and no authorization |
| 10 | Parameterized queries | static: RAPTOR SQL/NoSQL/command taint rules |
| 11 | Environment variables checked | static: public-prefix secrets (`VITE_`/`NEXT_PUBLIC_`), `.env` tracked, `.env.example` hygiene |
| 12 | Rate limiting | manual (test: 30 requests to login) |
| 13 | CORS restricted | static: reflection, `*`, `null`; `--url`: live `Access-Control-Allow-Origin` |
| 14 | Security headers | static (`netlify.toml`, `_headers`, `vercel.json`) and `--url` (live values) |
| 15 | Session cookies protected | `--url`: `Secure`/`HttpOnly`/`SameSite`; static: Express cookie/session rules |
| 16 | CSRF | partial: `SameSite` on `--url`, Registry Django/Flask/Pyramid CSRF rules; manual otherwise |
| 17 | Password-reset link expires | static: Supabase `otp_expiry` > 1 h in `config.toml`; manual (test: reuse the link) |
| 18 | Upload limited by type and size | static: `multer` without `limits`; `--db-audit`: storage buckets without size/type limit |
| 19 | Prices and payments verified | static: charge `amount` taken from the request (Stripe/Mercado Pago), Stripe webhook without signature check; manual (tamper with the price) |
| 20 | Debug off in production | static: Django `DEBUG = True`, Flask `debug=True`, `DEBUG`/`NODE_ENV=development` in `.env.production` and Dockerfiles, source maps |
| 21 | Vulnerable dependencies updated | `--sca` (OSV + CISA KEV + EPSS), `--url` (Retire.js libraries) |
| 22 | Unused packages removed | static: npm `dependencies` that no file cites (`supply.dependencia-sem-uso`) |
| 23 | Exposed files search | `--url`: 45+ content-checked paths (.env*, .git, dumps, keys, tfstate…) and committed binaries/dumps in git |
| 24 | Git history scanned for leaked secrets | `--secrets --historico`: `git log -p`, plus `.env`/key files committed and later deleted |
| 25 | Compromised keys revoked and rotated | not verifiable (needs the provider); every secret finding says to **revoke**, never just delete |

### Weekly refresh of rules and data

The RAPTOR rules in `rules/raptor/` and the Retire.js data in `data/terceiros/` are third-party
and change often. The maintainer refreshes them weekly (mirror, full test suite, patch release);
a release is only published when the tests pass.

## Triage built in

The console prints `total: N · exigem atenção: M` — *M* is what needs a human decision. Three
classes are separated:

| Class | Counts toward "exigem atenção"? | Why |
|---|---|---|
| Taint (SSRF / path-traversal / injection) inside **tests, scripts, tooling** | No | Those paths reach *your own* known endpoints, not attacker input |
| Any finding inside a **deliberately-vulnerable fixture** (`sample_vuln/`, `vuln_samples/`, …) | No | The flaw is the file's expected content — a scanner ships these to prove it detects |
| Anything else in test/tooling code (weak hash, `shell=True`, …) | **Yes** | Test code runs for real, on dev machines and in CI |

Nothing is hidden: every finding stays in the report with its severity and its label. Only the
counter changes.

Test paths are recognised in **English and Portuguese** — `tests/`, `testes/`, `test_foo.py`,
`teste_foo.py`, `foo_test.py`, `foo_teste.py`, `foo.spec.ts`. A verb like `testar_conexao.py`
("to test") is *not* treated as a test file.

For secret files, severity follows the **content**, not the filename: a versioned `.env.demo`
holding only `MARCA=PDV Demo` is reported at `INFO` (the warning still fires — a secret written
there tomorrow lands in history), while the same file holding a real key is `HIGH`. Naming
conventions for templates vary (`.env.demo`, `.env.local`, `.env.ci`), and judging by name is
wrong in both directions.

Static analysis reports *possibilities*; you still validate exploitability.

## Contributors

- [Ricardo Biazin](https://github.com/RicardoBiazin) — creator and maintainer.
- **OpenAI Codex** — AI-assisted code review, implementation and testing.

## Credits & licence

- `raptor-win` (this wrapper): **MIT** — see `LICENSE`.
- Bundled rules under `rules/raptor/` are from the **RAPTOR** project by Gadi Evron, Daniel Cuthbert,
  Thomas Dullien (Halvar Flake), Michael Bargury and John Cartwright — redistributed under their
  **MIT** licence. See `THIRD_PARTY/RAPTOR-LICENSE.txt` and `NOTICE`. Some RAPTOR rules reference
  CodeQL, which has its own non-commercial licence; `raptor-win` itself does not run CodeQL.
- Rules under `rules/raptorwin/` are authored for `raptor-win` (MIT, same as the wrapper), kept
  separate so the RAPTOR credit above stays unambiguous. The exception is
  `ajustes-raptor/javascript.yaml`: **modified copies** of three RAPTOR JS/TS rules, with ids ending in
  `-raptorwin`. `rules/raptor/` is a mirror that the weekly refresh overwrites, so the change lives here,
  each copy names the original in `metadata.raptorwin_substitui`, and the scanner drops the original's
  findings when the copy is loaded (a baseline written with the old id still matches: it is a substring).
  What changes:
  - `raptor.web.ssrf.taint.javascript-raptorwin` — the sink is the URL argument, not the whole call (an
    API key from `process.env` in the `Authorization` header of a fetch to a literal URL was reported as
    SSRF). A `process.env` value inside a URL whose scheme, host **and the `/` that opens the path** are
    literal (`` `https://api.example.com/hooks/${id}` ``, `"https://api.example.com/" + v`) is not reported:
    the deploy operator sets it and it cannot change the host. Request input is still reported there (it
    still picks the path), and so is `` `https://host${v}` `` (no slash: `v` can be `.evil.com/`).
  - `raptor.injection.log-injection.taint.javascript-raptorwin` — two more sanitisers: a **negated** class
    that does not list CR/LF, with the `g` flag (`.replace(/[^\w-]/g, "")`; `\s`, `\W`, letter escapes and
    `\x`/`\u` keep it reported), and any class listing both `\r` and `\n`, or `\s` (`/[\r\n]+/g`,
    `/\s+/g`). The return of `fetch`/`axios`/`got` is the remote server's answer, so an API key in the
    request no longer taints `response.status`.
  - `raptor.injection.header-injection.taint.javascript-raptorwin` — `.set`/`.append` only on a receiver
    that looks like a response or a `Headers` (`res`, `response`, `reply`, `ctx`, `*.headers`, …): a `Map`
    named `c` was reported, because `c.get(...)` also matches the Koa source `ctx.get`. Adds
    `res.writeHead(status, headers)` and the `headers` of `new Response`, `Response.json` and
    `NextResponse.*`.
  Current set of authored rules:
  - `xss/react-dangerously-set-inner-html` — `dangerouslySetInnerHTML` with a dynamic value and no
    `sanitize(...)`. Not reported: a string literal, a constant of the same file (Semgrep folds it), and an
    `UPPER_SNAKE_CASE` name brought in by a named import (`import { THEME_SCRIPT } from "./theme"`), which is
    evaluated once at module load and cannot carry request data. A camelCase import, a local `UPPER_CASE`
    built from props and `ns.NAME` are still reported.
  - `supabase/rls-anon-select` — Postgres/Supabase Row Level Security `SELECT` policy granted to the
    `anon` role. RLS filters rows, not columns, so every column of the matching rows is world-readable
    (stock, cost, internal codes, PII). Flags the pattern for review; the fix is a column-limited view.
  - `supabase/security-definer-view` — view created `WITH (security_invoker = false)` (SECURITY
    DEFINER): runs as the owner and bypasses the querying user's RLS. Prefer `security_invoker = true`.
  - `supabase/function-search-path-mutable` — `SECURITY DEFINER` function with no `SET search_path`,
    open to search-path hijacking. Fix: pin `SET search_path = '' ` (or an explicit schema list).
    The *other half* is `sql.search-path-missing-pg-temp` in `sql_lint.py`: this rule only requires
    that a `SET search_path` **exist**, so `= public` passes here and is still hijackable.
  - `supabase/grant-execute-anon-public` — `EXECUTE` on a function granted to `anon`/`PUBLIC`, making
    it callable unauthenticated via the REST RPC API; risky when the function is `SECURITY DEFINER`.
  - `supabase/admin-define-senha-de-outro` (**WARNING**, taint) — a password that comes from the
    request body reaches the Auth admin API (`auth.admin.createUser` / `updateUserById`, or `fetch`
    to `/auth/v1/admin/users`): an administrator chooses someone else's password. Nothing leaks at
    that moment; what breaks is **non-repudiation** — a password two people know no longer proves
    who did what, and audit trails (who voided an item, who closed the till) rely on it. Taint by
    *origin* rather than value matching, because the correct pattern (`const senha =
    gerarSenhaAleatoria()`) also goes through a variable. Fix: random password + invite/recovery
    code. The URL is matched with `metavariable-pattern` in generic mode — `metavariable-regex` does
    not match inside a template literal, which is the common shape (`${URL}/auth/v1/admin/users`).
  - `cors/origem-refletida-com-credenciais` (**ERROR**), `cors/origem-refletida` (**WARNING**),
    `cors/curinga-em-funcao-administrativa` (**INFO**). Calibrated on a real reasoning error: an
    admin Edge Function answering `Access-Control-Allow-Origin: *` looked like "any site can call
    it with the admin's token". It cannot — a Bearer token lives in the app origin's localStorage,
    and a third-party site neither reads it nor gets it attached by the browser. What leaks is a
    credential the browser attaches **by itself** (a session cookie) combined with an open origin:
    so the reflected `Origin` + `Allow-Credentials: true` pair is ERROR, a reflected origin without
    an allowlist is WARNING (it becomes the ERROR the day someone switches to cookies), and `*` is
    reported only in files that administer Auth accounts, as hardening. `*` +
    `Allow-Credentials` is **not** reported: browsers reject that combination, so it is a
    functional bug, not a leak.
  - `supabase/rls-init-auth-uid` — performance: RLS policy calls `auth.uid()`/`auth.role()`/`auth.jwt()`
    directly (re-evaluated per row); wrap as `(select auth.uid())` so the planner caches it.
- `sql_lint.py` — cross-statement SQL checks that Semgrep (one match per snippet) can't correlate,
  run automatically over `*.sql` and merged into the same report:
  - `sql.duplicate-index` — two `create index` on the same table with identical columns/uniqueness.
  - `sql.multiple-permissive-policies` — more than one PERMISSIVE policy for the same table+action+role
    (Postgres ORs them per row); consolidate into one. `RESTRICTIVE` policies are excluded.
  - `sql.supabase.revoke-incompleto` (**HIGH**) — `REVOKE EXECUTE ON FUNCTION` that closes
    `public`/`anon` but omits `authenticated`, with no deliberate `GRANT ... TO authenticated`
    anywhere. Supabase runs `ALTER DEFAULT PRIVILEGES ... GRANT EXECUTE ON FUNCTIONS TO anon,
    authenticated`, so every function is born with its **own** grant to `authenticated` that
    `REVOKE ... FROM public` does not undo — the function stays callable by any signed-in user.
    Correlates `REVOKE`/`GRANT` **across files** (they usually live in different migrations) and
    unions the roles of every `REVOKE` for a function, so a later migration that adds the missing
    role clears the finding. Dynamic targets (`format('revoke ... %s ...')` inside a `DO` block)
    are skipped — the identity isn't knowable by regex.
    This is the first `sql_lint` check above `INFO`: `--fail-on HIGH` can now fail on SQL.
  - `sql.supabase.revoke-sem-public` (**HIGH**) — the mirror image: `REVOKE EXECUTE ON FUNCTION`
    that closes `anon`/`authenticated` but omits `public`. Postgres grants `EXECUTE` to `PUBLIC`
    on every new function, and `anon`/`authenticated` inherit from it — so the function remains
    callable at `/rest/v1/rpc/<fn>` with the site's public key. Measured on a real project: after
    `REVOKE ... FROM anon, authenticated`, an anonymous RPC call to a `SECURITY DEFINER` function
    that changed stock still returned **204**; adding `public` turned it into **401**. Same
    cross-file union and dynamic-target skip as the rule above, so the common correct patterns —
    `public` revoked on a separate line, in another migration, or in a `DO` loop — stay silent.
    The fix is `REVOKE ALL ON FUNCTION f(...) FROM public, anon, authenticated` plus an explicit
    `GRANT` only to the role that needs it.
  - `sql.search-path-missing-pg-temp` — `SECURITY DEFINER` function whose `SET search_path`
    **omits `pg_temp`**. This satisfies the Semgrep rule above and is still hijackable: when
    `pg_temp` is not named in the list, Postgres searches it **first** for RELATION names, so a
    planted `pg_temp.<table>` shadows the real table inside the DEFINER body and is read with the
    owner's privileges. Fix: `SET search_path = <list>, pg_temp` (pg_temp **last**), or `= ''` with
    a fully-qualified body. `= ''` and `= pg_catalog` are legitimate and never flagged. A separate
    `INFO` variant fires when `pg_temp` is present but not last — order *is* name resolution.
  - `sql.security-definer-tenant-param` (**ERROR**) — `SECURITY DEFINER` function that takes the
    tenant as a **parameter** (`p_org uuid`, `tenant_id`, `company_id`, …) while its body derives
    nothing from the session. The caller picks the parameter, so anyone holding another tenant's id
    reads that tenant's data with the owner's privileges, and RLS does not intervene because the
    function is DEFINER. Requires all three — DEFINER, a tenant-shaped parameter, and **no** session
    marker (`auth.uid()`, `current_setting('request.jwt…')`, a `my_org()`/`is_admin()` helper) — so
    the correct pattern (take `p_org`, validate it against the session) is not flagged.
  - `sql.security-definer-guard-null-uid` — guard gated on `auth.uid() is not null`: the path with
    **no** session (service_role, cron, an anonymous call) never reaches the check, so the exception
    is never raised. If a system caller is meant to pass, test for it explicitly instead of treating
    "no uid" as trusted.
  - `sql.update-propria-linha-escala-privilegio` (**ERROR**) — a table where `authenticated` has
    `UPDATE` on the **whole table** (`grant update on t to authenticated`, no column list) and an
    UPDATE policy keyed on the owner (`id = auth.uid()`), while a **power column** (`is_*admin*`,
    `is_master`, `role`, `papel`, `org_id`, `tenant_id`) is writable by that user. Any logged-in user
    then runs `update t set <power column> = … where id = auth.uid()`. A column is considered covered
    if a trigger references it (`new.<col>` / `old.<col>`) or the UPDATE policy mentions it (the RLS
    then constrains the new row). GRANT and REVOKE are applied in file order, so a later
    `revoke update` and a column-level `grant update (…)` close it.
  - `sql.org-comparacao-null-passa` (WARNING) — `if x <> my_org() then raise …` (or
    `not visivel_para_mim(…)`) in a function body. A user with **no** organisation makes `my_org()`
    NULL, the comparison becomes NULL, the `if` is not taken and the `raise` never happens. Fix with
    `my_org() is null or …`, or make the helper return `false` instead of NULL. `is null` /
    `coalesce(` in the same condition are accepted as explicit NULL handling.
  - `sql.security-definer-param-sem-conferencia` (WARNING) — `SECURITY DEFINER` function that checks
    the session (so it is not caught by `tenant-param`) but uses a tenant-shaped parameter without
    comparing it to `my_org()` / `auth.jwt()`, e.g. `org := coalesce(p_org, my_org())`: the caller
    picks the organisation whenever the parameter is filled. Functions that gate on a **platform**
    super-admin (`is_platform_admin()`, `sou_platform_admin()`) are exempt: cross-organisation is
    their job. A variable assigned from the parameter (`v := coalesce(p, …)`) counts as the parameter.
  - `sql.supabase.execute-nunca-fechado` — `SECURITY DEFINER` function that **no** `GRANT`/`REVOKE
    EXECUTE` mentions in any file: on Supabase it is born callable by `anon`, because the platform
    runs `ALTER DEFAULT PRIVILEGES … GRANT EXECUTE ON FUNCTIONS TO anon, authenticated`. Closing
    once in bulk does not hold — `REVOKE … ON ALL FUNCTIONS IN SCHEMA` only reaches what already
    exists, so the next migration is born open again; only `ALTER DEFAULT PRIVILEGES … REVOKE`
    reaches the future, and the check models that asymmetry by file order. Trigger functions are
    excluded (not directly callable). Functions called from inside a policy expression are reported
    at `INFO` with a **different** message: policies are evaluated with the *querying* role's
    privileges, so revoking from `authenticated` breaks every query on the table with "permission
    denied for function" — the message is the mitigation, not the heuristic.
  - `supabase/edge-envio-sem-autenticacao` (**ERROR**, Semgrep) — Edge Function that receives the request
    and calls a paid provider by a fixed host (Resend, Twilio, WhatsApp Graph, OpenAI, Anthropic,
    DeepSeek, NVIDIA, Gemini) with **no** authorisation signal in the handler: no `getUser(…)`, no
    header read (`req.headers.get(…)`, which covers session and worker secrets), no
    `if (req.headers.get(…) !== …)`, and no call to a helper named `autorizarCron`/`authorize`/
    `requireAuth`/… . The gateway accepts the public anon key, so without a check anyone with it can
    send mail or SMS from your domain and spend your AI quota. An outbound `Authorization` header to
    the provider does not count. Helper detection is by name on purpose: a generic `f(req)` would
    also match `corsFor(req)`.
  - `sql.ip-xff-primeiro-item` (**HIGH**, SQL) — function that reads `x-forwarded-for` and keeps the
    **first** item (`split_part(…, ',', 1)`, `string_to_array(…)[1]`, `'^([^,]*)'`). That item is written
    by the caller, so an IP rate limit keyed on it gives each request a fresh bucket. The last item, which
    the edge appends, is the one to use.
  - `autenticacao/xff-primeiro-item` (**HIGH**, Semgrep) — the same mistake in JS/TS:
    `x-forwarded-for … .split(',')[0]`.
  - `autenticacao/captcha-falha-aberta` (**ERROR**, Semgrep) — captcha or secret check that **returns success**
    when the secret is missing (`if (!secret) return true`, `if not secret: return True`). If the variable
    disappears from production the protection goes away without an error. Fail closed; if a local mode is
    needed, use an explicit flag.
  - `infra/sourcemap-producao` (WARNING, Semgrep) — build config that emits source maps (`sourcemap: true`,
    `productionBrowserSourceMaps: true`). The `.map` carries `sourcesContent`, the original code. Preventive:
    the `--url` scan checks the published file, this checks the setting.
  - `headers.csp-mais-de-um-projeto-supabase` (WARNING) — one CSP header naming two or more Supabase projects.
    Usually one is a test environment that reached production, and the header opens a host the site does not use.
  - `secrets.dado-pessoal-em-demo` (MEDIUM, `--secrets`) — a seed, mock, fixture or sample file with a
    consumer-provider e-mail (gmail, hotmail, outlook, …) or a Brazilian mobile number with a real DDD. Demo
    data copied from a real customer is personal data published with the code, and the credential scan does
    not look for it.
- `db_audit.py` — read-only live-catalog checks (`db.*`), authored for `raptor-win`. Reads only
  world-readable catalog relations; never writes. See `--db-audit` above.
- Semgrep and its Registry packs are © r2c/Semgrep, used per their terms.
