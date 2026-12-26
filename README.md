# Noorlytics CLI – Quick Start Guide

**Noorlytics** is a local-first CLI for analyzing code quality, dependencies, security, compliance, and generating AI-powered refactoring plans with business-priority decisions.

---

## 🔧 Setup Requirements

| Requirement          | Version                          |
| -------------------- | -------------------------------- |
| Python               | 3.11+                            |
| Backend (choose one) | Ollama (local) OR OpenAI API key |
| Shell                | Bash or Zsh                      |

---

## Quick Start

```bash
# Clone the repo
git clone https://github.com/aishauk/noorlytics.git
cd noorlytics

# Create .venv, install the CLI and required Python packages, and create .env.
source setup_noorlytics.sh

# Confirm the CLI is available.
noor --help
```

## Setup Paths

### Ollama setup

Download ollama from https://ollama.com/ , and use a separate terminal to run the following.

```bash
ollama --version
ollama pull mistral:latest
ollama serve
```

If Ollama is already running as a service on your machine, you do not need to start `ollama serve` manually.

### OpenAI setup

```bash
source setup_noorlytics.sh --openai
export OPENAI_API_KEY="your-key"
```

---

## 📋 All noor CLI Commands

### Core Commands

| Command       | Purpose                                                                                                               | Usage                                                             |
| ------------- | --------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| **analyze**   | Scan code for technical debt, quality issues, performance problems (Phase 5: cache, parallel, incremental, benchmark) | `noor analyze file.py` or `noor analyze src/ --cache --benchmark` |
| **suggest**   | Generate specific refactoring suggestions with rationale                                                              | `noor suggest file.py`                                            |
| **refactor**  | Create and apply AI-assisted refactoring plans                                                                        | `noor refactor file.py --interactive`                             |
| **add-tests** | Generate unit test stubs for code coverage                                                                            | `noor add-tests file.py`                                          |

### Dependency & Security Scanning

| Command            | Purpose                                                       | Usage                                               |
| ------------------ | ------------------------------------------------------------- | --------------------------------------------------- |
| **analyze-deps**   | Check dependencies for vulnerabilities + auto-upgrade         | `noor analyze-deps requirements.txt --auto-upgrade` |
| **deps-graph**     | Interactive dependency map anyone can read (one HTML file)    | `noor deps-graph pyproject.toml --open`             |
| **sbom**           | Software Bill of Materials (CycloneDX 1.5 JSON)               | `noor sbom package.json --network`                  |
| **gdpr**           | Scan for GDPR/privacy violations + auto-remediate issues      | `noor gdpr src/ --auto-remediate`                   |
| **audit-security** | Audit code for security issues + auto-fix                     | `noor audit-security file.py --auto-fix`            |
| **scan-standards** | Check compliance with HIPAA, PCI-DSS, SOC2, ISO27001, FedRAMP | `noor scan-standards src/ --standard hipaa`         |
| **unified-scan**   | Merge security and compliance findings into one report        | `noor unified-scan .`                               |

### Decision Management

| Command       | Purpose                                                                         | Usage                                         |
| ------------- | ------------------------------------------------------------------------------- | --------------------------------------------- |
| **assess**    | Convert findings into business-priority decisions (P1=Critical, P4=Enhancement) | `noor assess requirements.txt --save-history` |
| **decisions** | Query stored decisions (list, show, export)                                     | `noor decisions list --priority P1`           |
| **history**   | Track and compare decision versions over time                                   | `noor history show requirements.txt`          |
| **metrics**   | View decision analytics dashboards and trends                                   | `noor metrics dashboard --period 30`          |

### Cache Management

| Command                | Purpose                                                   | Usage                                              |
| ---------------------- | --------------------------------------------------------- | -------------------------------------------------- |
| **cache stats**        | Show cache statistics (analysis + remediation)            | `noor cache stats`                                 |
| **cache clear**        | Clear all cached findings and remediation results         | `noor cache clear` or `noor cache clear --confirm` |
| **cache info**         | Display detailed cache location and metrics               | `noor cache info`                                  |
| **cache reset-hashes** | Reset file hash tracking (forces re-hashing of all files) | `noor cache reset-hashes --confirm`                |

---

## 🎯 Common Workflows

### Workflow 1: Quick Code Review

```bash
noor analyze myfile.py
noor suggest myfile.py
noor audit-security myfile.py
```

### Workflow 2: Dependency Security Audit

```bash
noor analyze-deps requirements.txt --network # Default local mode if --network is not indicated
noor analyze-deps pyproject.toml
noor gdpr src/
```

#### When to use `--offline` vs `--network`

Use the simplest option that fits your goal:

- Use `noor analyze-deps --offline requirements.txt` when:
  - you want privacy-first checks
  - you are on a locked-down or air-gapped machine
  - you want fast local-only checks without external calls
  - you want a conservative result that only uses installed metadata and local info

- Use `noor analyze-deps --network requirements.txt` when:
  - you want live package metadata, registry data, or OSV vulnerability lookups
  - you are working in a trusted environment and accept remote queries
  - you need the most complete public metadata for packages that are not fully visible locally

### Workflow 3: Compliance Check

```bash
noor scan-standards src/ --standard hipaa        # HIPAA only
noor scan-standards src/ --standard iso27001     # ISO 27001 only
noor scan-standards src/                         # All standards
```

### Workflow 4: Refactoring with Auto-Apply

```bash
noor refactor file.py --dry-run                  # Preview changes
noor refactor file.py --interactive              # Review each change
noor refactor file.py --apply                    # Apply
```

### Workflow 5: Full Assessment & Decision Making

```bash
noor analyze-deps requirements.txt --network             # Find issues
noor assess requirements.txt --save-history             # Create decisions
noor decisions list --priority P1                       # View critical items
noor history show requirements.txt                      # Track changes over time
noor metrics dashboard --period 30                      # View trends
```

### Workflow 6: Performance Optimization

```bash
# Default: all performance features enabled (cache, benchmark, incremental)
noor analyze src/

# Disable specific features if needed
noor analyze src/ --no-incremental           # Skip incremental analysis
noor analyze src/ --no-benchmark             # Skip performance metrics
noor analyze src/ --no-cache                 # Disable cache

# Customize performance
noor analyze src/ --parallel 8               # Use 8 threads
noor analyze src/ --no-cache --parallel 1   # Sequential, no cache

# Manage cache
noor cache stats      # Show cache statistics
noor cache clear      # Clear all cached findings
noor cache info       # Detailed cache information
```

### Workflow 7: Automated Remediation

````bash
# Security: Auto-fix encryption, auth, logging, secrets issues
noor audit-security src/ --remediate --auto-fix              # Auto-apply all fixes
noor audit-security src/ --remediate --auto-fix --interactive # Prompt for each fix

# Dependencies: Auto-upgrade vulnerable/unpinned packages
noor analyze-deps requirements.txt --auto-upgrade             # Auto-upgrade all
noor analyze-deps requirements.txt --auto-upgrade --interactive # Prompt for each

# Privacy: Auto-fix GDPR violations (PII logging, encryption)
noor gdpr src/ --auto-remediate                               # Auto-apply all fixes
noor gdpr src/ --auto-remediate --interactive                 # Prompt for each fix

# All remediation uses automatic caching for 90%+ speedup on unchanged files
# Cache stored in: .noor/cache/findings.db
# First run: 10-23s | Subsequent runs: 1-2s (unchanged files: 0.1s)

---

### Workflow 8: Rollback Remediation Changes

```bash
# Undo the last remediation changes from backup
noor audit-security src/ --undo                   # Restore previous security fixes
noor analyze-deps requirements.txt --undo         # Restore previous dependency upgrades
noor gdpr src/ --undo                             # Restore previous privacy fixes

# All backups are stored with timestamps for easy recovery
# Backup location: {path}/.noor_backups/
# Backup naming: {filename}.YYYYMMDD_HHMMSS.bak
# Example: app.py.20261008_143022.bak
```

---

## 📊 Command Options Reference

### Global Options

```bash
--mode ollama          # Use local Ollama (default)
--mode openai          # Use OpenAI API
--help                 # Show command help
--version              # Show CLI version
````

### Performance & Caching (Phase 5)

Add these flags to analyze, suggest, audit-security, gdpr, and scan-standards commands:

```bash
--cache/--no-cache         # Use cached results (default: enabled)
                          # Caches analysis findings in .noor/cache/
                          # 50x faster for repeated files (5ms vs 250ms)

--parallel N              # Number of worker threads (default: 4)
                          # 0 = auto-detect CPU cores
                          # 3-4x faster with parallel processing

--incremental/--no-incremental  # Only analyze changed files (default: enabled)
                                # 25-50x faster when only 1-2 files changed

--benchmark/--no-benchmark      # Measure and track performance metrics (default: enabled)
                                # Saves to reports/performance_benchmarks.json
                                # <5ms overhead
```

### Performance Impact

| Scenario                     | Without Phase 5 | With Phase 5   | Improvement    |
| ---------------------------- | --------------- | -------------- | -------------- |
| Cached results               | 250ms           | 5ms            | **50x** ⚡⚡⚡ |
| Parallel (4 threads)         | 1000ms          | 300ms          | **3-4x** ⚡    |
| Incremental (1 file changed) | 125s            | 2.5s           | **50x** ⚡⚡⚡ |
| First-time + cache build     | N/A             | +10ms overhead | **Negligible** |

### analyze

```bash
--cache/--no-cache                        # Use cached findings (default: enabled)
--parallel N                              # Number of worker threads (default: 4)
--incremental/--no-incremental            # Only changed files (default: enabled)
--benchmark/--no-benchmark                # Measure performance (default: enabled)
```

### refactor

```bash
--apply (-a)           # Auto-apply changes automatically (default: plan only)
--dry-run (-dr)        # Show changes without modifying files
--interactive (-i)     # Prompt for confirmation before each change
--undo (-u)            # Restore previous refactoring from backup
--git-commit (-gc)     # Auto-commit changes to git after applying
--cache/--no-cache     # Use cached findings (default: enabled)
```

### add-tests

```bash
--lang python          # Specify language (auto-detects from extension if omitted)
```

### analyze-deps

```bash
--offline              # Use only local data (no network lookup)
--network              # Allow live registry & security checks
--auto-upgrade (-u)    # Auto-upgrade vulnerable/unpinned dependencies
--interactive (-i)     # Prompt before upgrading each dependency
--undo                 # Restore from backup
```

`analyze-deps` follows dependencies recursively from the direct requirements in
the manifest, using the matching lockfile to determine resolved package versions
and dependency edges. It currently supports `package-lock.json` for Node.js and
`uv.lock`, `poetry.lock`, or `Pipfile.lock` for Python. Without a supported
lockfile next to the manifest, it can only analyze the dependencies declared
directly in that manifest.

Give `analyze-deps` a **folder** (`noor analyze-deps .`) and it analyzes every `package.json`,
`pyproject.toml`, `requirements*.txt` and `packages.config` under it (`node_modules`, virtualenvs and build
folders are skipped). Each file gets its own set of reports in `reports/<folder>.analysis/`, named after its
path (for example `web_package.json.deps.json`), and one broken file never stops the others.
`--auto-upgrade` runs file by file; `--undo` restores each file it finds one by one and never reverts the
whole folder.

### deps-graph

Draws every dependency, including the ones your dependencies bring in, as one
self-contained HTML file (no server, no internet needed to view it). Click a
package for a plain-language explanation: why it is there, what it brings in,
its licence, and any known security problems. Packages that look fine but rely
on something risky get a dashed outline.

```bash
noor deps-graph pyproject.toml                 # writes reports/pyproject.toml.graph.html
noor deps-graph package.json --network --open  # include live security look-ups, open in browser
noor deps-graph requirements.txt -o map.html --json   # custom path + graph data as JSON
noor deps-graph . --open                       # a whole folder: every dependency file under it
```

**Folders.** Give `deps-graph` a folder instead of a file and it finds every `package.json`,
`pyproject.toml`, `requirements*.txt` and `packages.config` inside it (any depth). `node_modules`,
virtualenvs, build folders and symlinks are skipped. You get, in `reports/<folder>.deps/` (or the
folder you pass with `-o`):

- **`all.graph.html`: everything together.** One map: your folder, then each dependency file, then the
  packages each one asks for and everything those bring in. A package used by several files is drawn once
  and linked to each of them, so you can see what is shared. Click a file to see what it asks for; the
  "What to do first" list names the file each decision came from.
- one map per file, and an `index.html` that lists them all (packages used, security, decisions).

```bash
noor deps-graph . --open                 # all of the above, opens the index
noor deps-graph . -o everything.html     # just the one combined map, as a single file
```

**Projects that depend on each other.** When a package in one file is really another project of the same
folder, the map follows it: `file:`/`link:`/`workspace:` dependencies and npm workspace members in
`package.json`, `path`/`workspace` sources in `pyproject.toml` (uv and Poetry), and `-e ../lib` lines in
`requirements*.txt`. The local project is drawn where it is used and brings in everything its own file needs,
so a risk inside it shows on every file that uses it. A name match alone is never enough (a public package
that happens to share a folder's name is not linked), and ambiguous matches are left unlinked. Local projects
are never sent to OSV or the registries, have no public licence to check, and never trigger "unknown licence"
or "unpinned" decisions. A local project that is not among the scanned files is marked as such and drawn
without its dependencies; on a single-file map the panel tells you to scan the whole folder.

Packages are told apart by ecosystem (an npm `requests` is not the PyPI `requests`). A file that cannot be
read is listed in the index and left out of the combined map; the rest still run. `--network`, `--json`,
`--context`, `--save-history` and `--open` apply to every file (decisions are saved per file). The combined
map has no SBOM download (an SBOM is per ecosystem); use `noor sbom <file>` or the per-file maps for that.

```bash
--offline / --network   # --network adds known security problems (default: offline)
--output (-o) PATH      # a file: the HTML (default: reports/<manifest>.graph.html); a folder scan: an output folder, or name.html for one combined file
--json                  # also write the graph data (schema_version 1) next to the HTML
--open / --no-open      # open the report in your browser (default: no)
```

Try it on the ready-made example in `examples/recursive_deps/` (open `npm-map.html` to see a result).

**Decisions in the map.** By default the map also shows what to do about the findings: a
"What to do first" list (P1 = urgent … P4 = nice to have, with who should do it, how long it
should take and the effort), a short decision section in each affected package's panel, and a
P1–P4 tag on the packages concerned. The priorities come from the same engine as `noor assess`,
weighted by a customer profile (`--context my_company.json`, default: the built-in template).

```bash
noor deps-graph package.json --context my_company.json   # weight the decisions for your company
noor deps-graph package.json --save-history              # also keep this run as a new version
noor deps-graph package.json --no-decisions              # the map only
```

The recursive part needs a lockfile next to the manifest (`package-lock.json`,
`uv.lock`, `poetry.lock` or `Pipfile.lock`); without one only the packages the
manifest lists are drawn, and the report says so. `analyze-deps` now also stores
the same graph under `dependency_graph` in `reports/<manifest>.deps.json`.

### sbom

Writes a Software Bill of Materials in the CycloneDX 1.5 JSON format, the one most
security tools and customer questionnaires accept. The `deps-graph` report also has a
**Download SBOM** button that gives you the same file.

```bash
noor sbom package.json                  # writes reports/package.json.cdx.json
noor sbom pyproject.toml --network -o sbom.cdx.json   # include known vulnerabilities
```

It contains every package (including the ones your dependencies bring in) with its
version, package URL (`pkg:npm/express@4.18.2`), licence, lockfile checksums, who depends
on whom, and, with `--network`, known high/critical vulnerabilities from OSV.

What it will not do is guess:
- A licence that could not be determined is left out, not filled in.
- A version that is only a range (`^4.17.0`, no lockfile) is not published as a version; the range
  is kept in a `noorlytics:declared-version` property.
- Without a lockfile (or with a Pipfile.lock / `packages.config`, which do not record who needs whom)
  only the project's direct list is given and the SBOM marks the relationships as `unknown`.
- Checksums come from `package-lock.json`, `uv.lock`, `poetry.lock` and `Pipfile.lock`. Python packages
  can have several (one per downloadable file); all are listed.
- An offline run records `noorlytics:vulnerability-check: offline`, so an empty vulnerability list is
  never mistaken for "clean".

### Where decisions are stored

`noor assess --save-history` and `noor deps-graph --save-history` save the decisions in a SQLite
database, one new **version** per run and manifest, so `noor history show <manifest>`,
`noor history diff <manifest>` and `noor assess <manifest> --compare-versions` can show what changed.
Each save also records an audit-log entry per decision and a snapshot of the customer profile, and
it is all-or-nothing: if saving fails you are told and nothing is stored.

- **Location:** `~/.noorlytics/decisions.db` (one per user), or the file named by the `NOOR_DECISIONS_DB`
  environment variable. Older versions kept it inside the installed package; if that file exists it is
  copied once to the new location and the original is left alone.
- **Manifests** are stored by absolute path, so two projects that both have a `requirements.txt` are
  kept apart. Rows saved by older versions under a relative path are still found.
- Without `--save-history` nothing is written to the database.

### audit-security

```bash
--check encryption           # Check only encryption issues
--check audit_logging        # Check only logging issues
--check authentication       # Check only auth issues
--check secrets              # Check only secrets/credentials
--check all                  # Check everything (default)
--remediate (-r)             # Generate LLM-powered remediation suggestions
--auto-fix (-f)              # Auto-apply fixes directly to source (requires --remediate)
--interactive (-i)           # Prompt before applying each fix
--undo                       # Restore from backup
--cache/--no-cache           # Use cached results (default: enabled, 90%+ speedup)
--parallel N                 # Number of worker threads (default: 4)
--benchmark                  # Measure performance metrics
```

### scan-standards

```bash
--standard hipaa             # HIPAA only
--standard pci-dss           # PCI-DSS only
--standard soc2              # SOC 2 only
--standard iso27001          # ISO 27001 only
--standard fedramp           # FedRAMP only
--standard all               # All standards (default)
--remediate (-r)             # Generate LLM-powered remediation guidance
--cache/--no-cache           # Use cached results (default: enabled)
--parallel N                 # Number of worker threads (default: 4)
--incremental                # Only analyze changed files
--benchmark                  # Measure performance metrics
```

### gdpr

```bash
--auto-remediate (-a)  # Auto-apply privacy fixes (remove PII, add encryption)
--interactive (-i)     # Prompt before applying each fix
--undo                 # Restore from backup
```

### assess

```bash
--context custom.json        # Use custom decision context
--save-history               # Store decisions in database for tracking
--compare-versions           # Show changes from last assessment
--create-report report.md    # Generate full report with metrics
--export-format json         # Export as JSON (or csv, markdown)
```

### decisions

```bash
noor decisions list                          # All decisions
noor decisions list --priority P1            # Only critical
noor decisions list --customer "Acme Corp"   # Customer-specific
noor decisions show DEC-ABC123               # Show one decision
noor decisions export --format json          # Export all
```

### history

```bash
noor history show requirements.txt           # Last 5 versions
noor history show requirements.txt --all-versions  # All versions
noor history diff requirements.txt           # Compare last two versions
```

### metrics

```bash
noor metrics dashboard                       # All-time overview
noor metrics dashboard --period 30           # Last 30 days
noor metrics customer --customer "Acme"      # Customer-specific
noor metrics by-category                     # Group by category
```

---

## 📁 Supported Input Files

### Code Analysis

- `.py` (Python)
- `.cs` (C#)
- _More languages can be configured_

### Dependency Manifests

- `requirements.txt` (Python pip)
- `pyproject.toml` (Modern Python)
- `package.json` (Node.js)
- `pom.xml` (Java Maven)
- `Gemfile` (Ruby)
- `go.mod` (Go)

---

## 📤 Outputs

All results are saved to `reports/` directory:

| Output                                | Description                               |
| ------------------------------------- | ----------------------------------------- |
| `{filename}.analyze.v1.md`            | Code analysis findings                    |
| `{filename}.suggest.v1.md`            | Refactoring suggestions                   |
| `{filename}.refactor.v1.md`           | Detailed refactor plan                    |
| `{filename}.v1.md`                    | Unit tests generated                      |
| `{filename}.deps.json`                | Dependency analysis (JSON)                |
| `{manifest}.graph.html`               | Interactive dependency map (`deps-graph`) |
| `{manifest}.cdx.json`                 | CycloneDX SBOM (`sbom`)                   |
| `gdpr_findings.json`                  | GDPR violations                           |
| `audit_security_findings.json`        | Security audit results                    |
| `audit_security_autofix_results.json` | Auto-fixed security issues (Phase C)      |
| `gdpr_remediation_results.json`       | Auto-fixed privacy issues (Phase C)       |
| `{manifest}.upgrade_results.json`     | Auto-upgraded dependencies (Phase C)      |
| `compliance_findings.json`            | Standards compliance issues               |
| `{filename}.assess.json`              | Business decisions (JSON)                 |
| `{filename}.assess.v1.md`             | Business decisions (Markdown)             |
| `decisions.db`                        | Decision history database                 |
| `.noor/cache/findings.db`             | Remediation & analysis cache (Phase C/5)  |
| `.noor_cache/file_hashes.json`        | File hash tracking for cache invalidation |

---

## 🔐 Privacy & Data Flow

- **Default:** Fully local (Ollama runs on your machine)
- **Network:** Only enabled with `--network` flag (dependency lookups, OSV checks)
- **OpenAI:** Only with `--mode openai` (requires explicit API key)
- **GDPR scan:** Analyzes code locally, no external transmission

---

## 🤔 Troubleshooting

**"noor command not found"**

```bash
# Reactivate virtual environment
source .venv/bin/activate
command -v noor
```

**"Model not available"**

```bash
# Ensure Ollama is running
ollama list
ollama serve
```

**"OpenAI API key error"**

```bash
# Set API key before running
export OPENAI_API_KEY="sk-..."
noor --mode=openai analyze file.py
```

**"No matching files found"**

- Check file extension is supported (`.py`, `.cs` by default)
- Path must exist and be readable

---

## 📚 Learn More

| Topic              | Resource                                 |
| ------------------ | ---------------------------------------- |
| Full documentation | See original README.md                   |
| Examples           | `examples/` folder                       |
| Configuration      | `.env` file (created by setup script)    |
| Database           | `~/.noorlytics/decisions.db` (auto-created; see below) |

---

## 💡 Quick Tips

1. **Start simple:** `noor analyze file.py` before trying complex options
2. **Use dry-run first:** `noor refactor file.py --dry-run` before applying
3. **Save decisions:** `noor assess requirements.txt --save-history` for tracking
4. **Track progress:** `noor history show requirements.txt` to see improvement over time
5. **Export results:** Use `--export-format json` to integrate with other tools
6. **Git integration:** Add `--git-commit` to auto-commit refactoring changes
7. **Auto-remediate:** Use `--auto-fix`, `--auto-upgrade`, `--auto-remediate` flags (Phase C)
8. **Check backups:** Remediation creates `.noor_backups/` for safe rollback
9. **Cache speedup:** Subsequent runs are 90%+ faster with automatic caching
10. **Interactive mode:** Use `-i` flag to review each fix before applying

---

## 🔄 Phase C: Automated Remediation (NEW!)

**Problem Solved:** Convert from "suggestions-only" to "automatic fixes" reducing fix-cycle from weeks to days.

### Quick Start

```bash
# Auto-fix security issues (creates backups, uses caching)
noor audit-security src/ --remediate --auto-fix

# Auto-upgrade dependencies with validation
noor analyze-deps requirements.txt --auto-upgrade

# Auto-remediate privacy violations
noor gdpr src/ --auto-remediate

# Interactive mode: review each fix before applying
noor audit-security src/ --remediate --auto-fix --interactive
noor analyze-deps requirements.txt --auto-upgrade --interactive
noor gdpr src/ --auto-remediate --interactive
```

### Results Saved

- `audit_security_autofix_results.json` - Security fixes applied with details
- `{manifest}.upgrade_results.json` - Dependencies upgraded with versions
- `gdpr_remediation_results.json` - Privacy fixes applied with status
- `.noor_backups/` - All backups with timestamps (YYYYMMDD_HHMMSS.bak)
- `.noor/cache/findings.db` - Cache of all remediation results
- `.noor/cache/file_hashes.json` - File hash tracking for cache invalidation

### Advanced Usage

```bash
# Disable caching if needed (rare)
noor audit-security src/ --remediate --auto-fix --no-cache

# Parallel processing with remediation
noor audit-security src/ --remediate --auto-fix --parallel 4

# Benchmark remediation performance
noor audit-security src/ --remediate --auto-fix --benchmark

# View remediation cache statistics
noor cache stats

# Clear remediation cache and re-run
noor cache clear --confirm
noor audit-security src/ --remediate --auto-fix
```

---

**Ready to analyze code? Start with:** `noor --help`
