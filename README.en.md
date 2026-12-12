# SUAYA

**English** · [Español](README.md)

> **Protect what protects you.** From inventory to post-quantum migration.

Current release: **1.8.1**, which fixes vulnerabilities in earlier ones: please upgrade ([releases](https://github.com/Asociacion-Sinaloense-de-Ciberseguridad/SUAYA/releases), [changelog](CHANGELOG.md), in Spanish).

Suaya is a free, open-source cryptographic inventory tool. It scans systems, applications, certificates, keys, protocols and libraries, finds the cryptographic algorithms an organization actually uses, and produces a **CycloneDX 1.7 CBOM** (Cryptographic Bill of Materials) that shows which assets are vulnerable to quantum computers and in which order to migrate them to the NIST post-quantum standards (FIPS 203, 204 and 205).

The name comes from Yoremnokki, the language of the Yoreme Mayo people of Sinaloa, Mexico, and means "to care for, to protect". Its purpose is to help public and private institutions in Mexico and Latin America make the post-quantum transition with technological sovereignty, crypto-agility and without depending on proprietary solutions. Suaya is the contribution of the Asociación Sinaloense de Ciberseguridad to the Quantum Safe México Advisory Council of the AIMX. It was born Spanish-first and works fully in English.

## Highlights

- **Inventory**: certificates and keys, TLS/SSH/VPN and service configuration, operating system crypto policies, Windows registry exports, cloud and infrastructure as code, OpenPGP, Java keystores and PKCS#12, Secure Boot, LUKS, Active Directory, executables, Java and Android apps, source code and dependencies, Docker/OCI images, Kubernetes clusters and the macOS keychain.
- **Network probes** that observe what services really negotiate: TLS, STARTTLS, SSH, IKEv2, DNS (DNSSEC, DKIM, CAA, TLSA), OpenID Connect and SAML.
- **Risk classification** of every asset (broken today, quantum-vulnerable, Grover-weakened, hybrid, quantum-resistant), with a migration priority, ecosystem maturity and **remediation recipes** for common software (nginx, Apache, HAProxy, OpenSSH, strongSwan, OpenSSL...).
- **Policy profiles**: NIST IR 8547, CNSA 2.0, EU coordinated roadmap, UK NCSC, Canada CCCS and PCI DSS v4.0.1, or your own.
- **Organizational context**: systems, owners, criticality, exposure, Mosca's inequality and expiring risk exceptions.
- **Outputs**: CBOM (CycloneDX 1.7 JSON), executive report (HTML or Markdown), SARIF 2.1.0, CSV, JSON Lines, tickets, PCI DSS inventory, trends and Prometheus metrics. CBOMs can be signed with a hybrid ML-DSA-65 + Ed25519 signature.
- **Interfaces**: command line, local REST API with a web panel, and a native macOS app.
- **Integrations**: GitHub Action, GitLab CI template and pre-commit hooks.

See a sample [executive report in English](docs/example-report.html).

## Language

Suaya speaks Spanish, English and Portuguese. It picks the language in this order:

1. `--language en` (or `--idioma en`) on the command line;
2. the `SUAYA_IDIOMA` environment variable (`es`, `en` or `pt`);
3. the system locale (`LC_ALL`, `LC_MESSAGES`, `LANG`): an English, or any non-Spanish and non-Portuguese, locale selects English;
4. otherwise, Spanish.

Every command and option has an English name (`scan`, `--output`, `--profile`, `--fail-on`...). The Spanish names keep working, so scripts written with either set are equivalent. In English, help, messages, terminal summaries, reports, SARIF and CSV are in English.

Machine-readable identifiers inside the CBOM and the CSV keep their Spanish spelling, because they are part of Suaya's [stability contract](docs/estabilidad.md) (for example `suaya:riesgo` = `vulnerable-cuantico`). The most common ones:

| Identifier | Meaning |
| --- | --- |
| `suaya:riesgo` / `risk` | `roto-clasico` broken today · `obsoleto` deprecated · `vulnerable-cuantico` quantum-vulnerable (Shor) · `debilitado-grover` Grover-weakened · `hibrido-pq` hybrid PQC · `resistente-cuantico` quantum-resistant · `desconocido` unknown |
| `suaya:accion` / `action` | `corregir-ya` fix now · `reemplazar` replace · `migrar-ahora` migrate now · `planificar-piloto` plan a pilot · `revisar-parametros` review parameters · `monitorear` monitor · `verificar` verify · `conforme` compliant |
| `suaya:prioridad` / `priority` | `1` critical · `2` high · `3` medium · `4` low · `5` informational |
| `suaya:garantia` / `assurance` | `confidencialidad` confidentiality · `autenticacion` authentication · `integridad` integrity |
| `suaya:madurez-ecosistema` / `maturity` | `habilitado` general availability · `integracion` integration · `componentes-disponibles` components only · `no-aplica` not applicable |
| `suaya:cumplimiento` / `compliance` | `conforme` compliant · `transicion` in transition · `no-conforme` non-compliant · `sin-evaluar` not evaluated |

Profiles with Spanish identifiers also accept English aliases: `eu-roadmap` (`ue-hoja-de-ruta`), `uk-ncsc` (`ncsc-reino-unido`) and `template` (`plantilla`).

## Installation

Releases are tagged (`v1.8.1`, `v1.8.0`...); use the latest one.

**Binaries**: download the package for your platform from the [releases page](https://github.com/Asociacion-Sinaloense-de-Ciberseguridad/SUAYA/releases) and check it against `SHA256SUMS`. Each release also ships an installer that verifies the checksum before installing. Put the package, `SHA256SUMS` and the installer in the same folder:

- **Windows**: `suaya-<version>-x86_64-pc-windows-msvc.zip` and `instalar-windows.ps1` (right click, "Run with PowerShell"). It installs for the current user, without administrator rights, and adds the folder to the user `PATH`. Options: `-Destination`, `-NoPath`, `-Uninstall`.
- **macOS and Linux**: your `.tar.gz` and `instalar.sh` (`sh instalar.sh`; with `PREFIX="$HOME/.local"` it needs no `sudo`; `sh instalar.sh --uninstall` removes it). On Debian, Ubuntu, Fedora or RHEL you can also install the `.deb` or `.rpm` package.

From 1.8.0 on, every package carries an SLSA provenance attestation: `gh attestation verify <package> --repo Asociacion-Sinaloense-de-Ciberseguridad/SUAYA` ([details](docs/publicacion.md)). Releases 1.5.0 to 1.7.0 were built while the repository was private and have none; verify them with `SHA256SUMS` or rebuild them reproducibly.

**From source** (Rust 1.89 or later and, depending on the platform, a C compiler and CMake for AWS-LC):

```sh
git clone --branch v1.8.1 https://github.com/Asociacion-Sinaloense-de-Ciberseguridad/SUAYA.git
cd SUAYA
cargo build --release --locked -p suaya -p suaya-api
./target/release/suaya --version
```

## Quick start

```sh
# Inventory a folder; write the CBOM and an HTML executive report
suaya scan /path/you/are/authorized/to/scan --output cbom.json --report report.html

# Evaluate against a policy profile and fail a pipeline on critical findings
suaya scan . --profile cnsa-2.0 --fail-on 1 --sarif suaya.sarif --output cbom.json

# Add organizational context (systems, owners, Mosca's inequality, exceptions)
suaya scan /srv --organization docs/ejemplos/suaya-organizacion.toml --csv inventory.csv

# Probe what network services negotiate
suaya probe tls://www.example.com:443 ssh://bastion.example.com:22 --output services.json

# Diagnose connectivity, key exchange and certificates of a service
suaya diagnose www.example.com dns://example.com oidc://login.example.com --json diagnosis.json

# Follow a migration over time and compare two scans
suaya trends scans/*.cbom.json
suaya diff last-month.json today.json --fail-if-worse

# List the bundled policy profiles
suaya profiles
```

Run `suaya --help` and `suaya <command> --help` for every option. Exit codes: `0` success, `1` error, `2` the `--fail-on` or `--fail-if-worse` threshold was reached, `3` invalid signature, `4` incomplete inventory (with `--fail-if-incomplete`).

Scan only systems you administer or are expressly authorized to assess. Partial results carry `suaya:estado=partial` and their reports show a warning; resource limits can leave an inventory incomplete and should not be ignored.

## Local API and web panel

```sh
python3 scripts/configurar-api.py --directory /private/path/suaya-data \
  --target demo=/path/you/are/authorized/to/scan \
  --user admin:admin --user analyst:analyst
SUAYA_IDIOMA=en ./target/release/suaya-api \
  --config /private/path/suaya-data/config.json \
  --database /private/path/suaya-data/scans.db
```

Open `http://127.0.0.1:8787/panel` and paste a token from `tokens.json`. The panel follows the browser language; reports and diagnoses produced by the server follow `SUAYA_IDIOMA` or the server locale. Clients can only use the target aliases configured by the administrator, never hosts, URLs or paths. The API listens on loopback only; put a TLS proxy with its own access control in front of it for remote access. Routes are listed in the OpenAPI description at `/api/v1/openapi.json`.

## macOS app

Build it with `SUAYA_DMG=1 ./empaquetado/build-macos.sh` (macOS 13 or later) and open `build/SUAYA.app`. It inventories a file, a folder or the keychain, and diagnoses network services. **Its interface is in Spanish for now**; the reports it exports follow the selected language rules above.

## CI integrations

The [GitHub Action](action.yml), the [GitLab CI template](integraciones/gitlab/suaya.gitlab-ci.yml) and the [pre-commit hooks](.pre-commit-hooks.yaml) scan a repository, publish SARIF and apply a failure threshold. Their inputs currently have Spanish names:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@<commit>
  - uses: Asociacion-Sinaloense-de-Ciberseguridad/SUAYA@<commit>
    with:
      rutas: "infra src"      # paths to scan
      perfil: cnsa-2.0        # policy profile
      fallar-en: "1"          # fail on critical findings
```

## Documentation

The detailed documentation is in Spanish; English translations are in progress.

| Document | Contents |
| --- | --- |
| [docs/manual-1.8.md](docs/manual-1.8.md) | User manual |
| [docs/manual-cli.md](docs/manual-cli.md) | Command-line reference and every scanner |
| [docs/metodologia.md](docs/metodologia.md) | Classification methodology and sources |
| [docs/integraciones.md](docs/integraciones.md) | CI integrations |
| [docs/modelo-de-amenazas.md](docs/modelo-de-amenazas.md) | Threat model |
| [docs/estabilidad.md](docs/estabilidad.md) | Stability contract (commands, options, CBOM properties) |
| [docs/publicacion.md](docs/publicacion.md) | Release process and how to verify a release |
| [CHANGELOG.md](CHANGELOG.md) | Changes per version |

## Security, contributing and license

Report vulnerabilities as described in [SECURITY.md](SECURITY.md). Contributions are welcome in Spanish or English ([CONTRIBUTING.md](CONTRIBUTING.md), [code of conduct](CODE_OF_CONDUCT.md), [governance](GOBERNANZA.md)). Suaya is licensed under the [Apache License 2.0](LICENSE).
