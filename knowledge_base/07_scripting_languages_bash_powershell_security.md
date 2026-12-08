# Secure Scripting Languages Guide — Bash (Ubuntu/WSL) & PowerShell Security

**Course Alignment:** Scripting Languages & CENG472 Secure Coding  
**Topics / Konular:** Bash / Shell Güvenli Betik Yazımı (Ubuntu Linux & WSL), Strict Mode (`set -euo pipefail`), Variable Quoting, Command/Glob/Argument Injection, `eval` Avoidance, Secure Temp Files (`mktemp`), Secrets Hygiene, ShellCheck SAST, PowerShell Güvenli Betik Yazımı (`Invoke-Expression` risks, ExecutionPolicy, Constrained Language Mode, PSCredential/SecureString, Parameter Validation), Secure CI/CD & Docker/WSL Automation.

---

## 1. Secure Bash & Shell Scripting (Linux / Ubuntu WSL)

Shell scripts glue together operating system utilities, containers, and deployment pipelines. Small quoting or error-handling mistakes routinely lead to remote command execution, accidental `rm -rf /`, or credential leaks.

### 1.1 Mandatory Strict Mode & Safe IFS
Start every Bash script with strict error handling so silent failures do not cascade into dangerous states (Fail-Closed principle):

```bash
#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'
```

- `set -e` (`errexit`): exit immediately when a command returns a non-zero status.
- `set -u` (`nounset`): treat unset variables as an error (prevents `rm -rf "$UNSET_DIR/"` becoming `rm -rf /`!).
- `set -o pipefail`: ensure a pipeline fails if *any* stage fails, not just the rightmost command.
- `IFS=$'\n\t'`: prevents unexpected word splitting on spaces.

### 1.2 Always Double-Quote Variable Expansions (Değişken Tırnaklama) & Use `--`
Unquoted variables undergo **word splitting** (kelime bölünmesi) and **pathname glob expansion (`*`, `?`, `[...]`)** (joker karakter genişlemesi), allowing spaces or metacharacters to inject unintended arguments or paths. Bash betiklerinde değişkenleri her zaman çift tırnak (`"$var"`) içine almak ve seçeneklerden sonra `--` sonlandırıcısı kullanmak komut ve argüman enjeksiyonunu önlemek için zorunludur.

```bash
# VULNERABLE: word splitting & argument injection if $user_file is "-rf /" or "a b.txt"
rm $user_file
grep $pattern $file

# SECURE: double-quoted expansions + "--" end-of-options delimiter
rm -- "$user_file"
grep -F -- "$pattern" "$file"
```

### 1.3 Never Use `eval` or Unvalidated `curl | bash`
- **`eval` (CWE-78):** Executing dynamically constructed strings with `eval` lets metacharacters (`;`, `$(...)`, `` `...` ``, `|`) execute arbitrary shell commands. Use Bash arrays (`cmd=(curl -fsSL "$url"); "${cmd[@]}"`) instead of strings + `eval`.
- **Supply Chain Safety (`curl | bash`):** Piping remote scripts directly into `bash` bypasses inspection and integrity checks. Download the script, inspect it or verify its SHA-256 checksum (`sha256sum -c`), and then execute it.

### 1.4 Race-Free Temporary Files & Signal Traps (`mktemp` + `trap`)
Never hardcode predictable temporary paths like `/tmp/myapp.tmp` — local attackers can pre-create symlinks (**CWE-377 / Symlink Attack**).

```bash
TMP_DIR="$(mktemp -d)"
chmod 700 "$TMP_DIR"
cleanup() {
    rm -rf -- "$TMP_DIR"
}
trap cleanup EXIT INT TERM
```

### 1.5 Secrets Handling in Bash
- Never pass passwords or API tokens as command-line arguments (`curl -H "Authorization: Bearer $TOKEN"` or `mysql -pSECRET`), because command lines are visible to all local users via `ps aux` and `/proc/<pid>/cmdline`!
- Pass secrets via `stdin`, restricted `0600` files, or curl's `--config -` / `@-` mechanism, and never `set -x` (`xtrace`) while secrets are in variables.
- Run **ShellCheck** (`shellcheck script.sh`) in CI to automatically detect unquoted variables, word splitting, and unsafe idioms.

---

## 2. Secure PowerShell Scripting (Windows & Cross-Platform)

PowerShell is object-oriented rather than text-stream-based, which eliminates many POSIX word-splitting bugs — yet it introduces distinct security hazards when misused.

### 2.1 Avoid `Invoke-Expression` (`iex`) — CWE-78 / CWE-94
`Invoke-Expression` evaluates any string as executable PowerShell code, making it equivalent to `eval()` in Python or Bash.

```powershell
# VULNERABLE (CWE-94): attacker input "; Start-Process calc" executes arbitrary code
$userDir = Read-Host "Directory"
Invoke-Expression "Get-ChildItem $userDir"

# SECURE: invoke cmdlets directly with typed parameters (no string evaluation)
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9_.\-\\: ]+$')]
    [string]$TargetDir
)
Get-ChildItem -LiteralPath $TargetDir -ErrorAction Stop
```

- Notice `-LiteralPath` instead of `-Path`: `-LiteralPath` treats wildcard characters (`*`, `[`, `]`) literally, preventing glob injection!

### 2.2 Strict Error Handling, Parameter Validation & Safe Argument Passing
- Set `$ErrorActionPreference = 'Stop'` and `Set-StrictMode -Version Latest` at the top of scripts (PowerShell equivalent of `set -euo pipefail`).
- Use built-in parameter validation attributes: `[ValidateNotNullOrEmpty()]`, `[ValidateSet('bge-m3','nomic-embed-text')]`, `[ValidateRange(1, 20)]`, `[ValidatePattern(...)]`.
- Prefer **Splatting** (`@params`) or argument arrays when invoking native binaries (`& python @args`) instead of building command strings.

### 2.3 ExecutionPolicy, Constrained Language Mode & Script Signing
- **ExecutionPolicy** (`Restricted`, `AllSigned`, `RemoteSigned`, `Bypass`) is a **safety guardrail against accidental execution**, *not* a hard security boundary (a user can still invoke `powershell -ExecutionPolicy Bypass`).
- Real enforcement boundaries in enterprise Windows environments include **AppLocker / Windows Defender Application Control (WDAC)**, **Constrained Language Mode (CLM)** (restricts arbitrary .NET type creation and Win32 API calls), **AMSI** (Antimalware Scan Interface), and **Script Block Logging** (Event ID 4104).
- Sign production administrative scripts with Authenticode certificates (`Set-AuthenticodeSignature`).

### 2.4 Secrets & Credentials in PowerShell
- Never hardcode plaintext credentials (`ConvertTo-SecureString "MyPass123" -AsPlainText -Force`) in committed scripts.
- Use `Microsoft.PowerShell.SecretManagement` vault modules, environment variables injected at runtime by CI/CD secret stores, or `Get-Credential` / DPAPI-protected exports (`Export-Clixml` scoped to the current Windows user & machine).
- Run **PSScriptAnalyzer** (`Invoke-ScriptAnalyzer -Path .`) as a SAST tool for PowerShell scripts.

---

## 3. Secure WSL & Docker Scripting Practices

When bridging Windows, Ubuntu WSL, Docker containers, and local AI services (such as Ollama and Open WebUI):
- **Bind Services to Loopback (`127.0.0.1`):** Do not expose Ollama (`11434`) or local RAG APIs on `0.0.0.0` to untrusted public networks without authentication and TLS reverse proxying.
- **Line Endings (`LF` vs `CRLF`):** Ensure `.sh` scripts executed in Ubuntu WSL use Unix `LF` line endings (never Windows `CRLF`, which breaks `#!/usr/bin/env bash\r` shebangs).
- **Container Least Privilege:** Run Docker containers with non-root users where possible, avoid mounting `/var/run/docker.sock` into application containers, pin image tags/digests, and pass `WEBUI_SECRET_KEY` from environment variables rather than committing secrets into `docker-compose.yml`.
- **WSL File Boundary:** Keep sensitive keys inside Linux permissions (`chmod 600`) on the WSL ext4 filesystem (`/home/<user>/`) rather than world-readable NTFS `/mnt/c/` paths.
