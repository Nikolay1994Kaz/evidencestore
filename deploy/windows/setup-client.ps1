<#
.SYNOPSIS
  Sets up an employee's Windows machine for the evidencestore gateway: the
  machine trusts the gateway's certificate, and Claude Code and Codex send
  their requests through the gateway with the employee's personal token.

.DESCRIPTION
  Run it in PowerShell (Windows PowerShell 5.1 or PowerShell 7) as
  administrator on the employee's machine.

  -CaCert: the CA certificate (PEM or DER) that issued the gateway's
  certificate goes to the machine's trusted roots. Claude Code (the native
  installer, or npm with Node 22.15 or later), Codex, PowerShell and browsers
  read them. Leave it out when the machines trust that CA already.

  Claude Code: a managed settings file,
  C:\Program Files\ClaudeCode\managed-settings.d\evidencestore.json, which a
  developer cannot override: the gateway's /anthropic address, the token in
  the x-es-token header, the hint headers, and the gateway as the only
  provider Claude Code accepts (allowedProviders, Claude Code 2.1.285 or
  later). If your organization delivers Claude Code's policy from claude.ai
  or the HKLM registry, put the same keys there: this file is then not read.

  Codex: the model provider "esgate" in the config.toml of -UserHome (the
  profile of whoever runs the script, by default; a copy of the previous file
  stays as config.toml.bak), and the token in the machine's environment
  variable ES_TOKEN, which a new Codex reads at its start.

  -Mcp: the MCP servers of the office server (install-mcp.ps1) for this
  employee's agents, each as name:port, such as pg-shop:8444,1c-trade:8445;
  they are at the gateway's name, over TLS. Claude Code gets them in the same
  managed settings file (managedMcpServers, Claude Code 2.1.259 or later:
  next to the servers the person adds, with the token in the Authorization
  header), Codex as [mcp_servers.<name>] tables that take the token from
  ES_TOKEN. Named again, the list replaces the previous one; a run without
  -Mcp takes the servers out of Claude Code's file and leaves Codex's tables
  alone. A server installed with -Loopback is not for this parameter: Claude
  Code takes only https addresses here, so add it by hand (claude mcp add).

  The token is the machine's: whoever works on it sends as that person.
  -Remove takes all of it away.

.EXAMPLE
  .\setup-client.ps1 -Gateway https://gate.office.example:8443 -Token estk_... -CaCert office-ca.crt

.EXAMPLE
  .\setup-client.ps1 -Gateway https://gate.office.example:8443 -Token estk_... -CaCert office-ca.crt -Mcp pg-shop:8444,1c-trade:8445

.EXAMPLE
  .\setup-client.ps1 -Remove

.LINK
  https://github.com/Nikolay1994Kaz/evidencestore/blob/master/docs/llm-gateway.md#on-the-developers-machines
#>
[CmdletBinding()]
param(
    # The gateway's address without a path: https://gate.office.example:8443
    [string] $Gateway = "",
    # The employee's personal token (esgate users add prints it).
    [string] $Token = "",
    [string] $CaCert = "",
    # The MCP servers of the office server for the agents: name:port of each.
    [string[]] $Mcp = @(),
    # The Windows profile whose Codex gets the provider.
    [string] $UserHome = $env:USERPROFILE,
    # /chatgpt for a ChatGPT sign-in in Codex, /openai for an API key.
    [ValidateSet("chatgpt", "openai")] [string] $CodexRoute = "chatgpt",
    [switch] $NoClaudeCode,
    [switch] $NoCodex,
    [switch] $Remove
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3

function Say([string] $text) { Write-Host "== $text" }

# WriteText — UTF-8 без метки порядка байтов: Claude Code и Codex её не ждут.
# Читается тоже UTF-8 (ReadAllLines): Windows PowerShell 5.1 без -Encoding
# прочёл бы файл в кодировке ANSI и испортил бы при записи не-ASCII.
function WriteText([string] $path, [string] $text) {
    [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false))
}

$caName = "evidencestore gateway CA"
$ccFile = Join-Path $env:ProgramFiles "ClaudeCode\managed-settings.d\evidencestore.json"
$codexFile = Join-Path $UserHome ".codex\config.toml"
$provider = "esgate"

# WithoutOurs — строки config.toml без таблицы [model_providers.esgate] (с её
# подтаблицами) и без model_provider верхнего уровня (до первой таблицы):
# любого — $any, или только "esgate". Остальное — как было.
function WithoutOurs([string[]] $lines, [bool] $any) {
    $out = New-Object Collections.Generic.List[string]
    $top = if ($any) { '^\s*model_provider\s*=' } else { '^\s*model_provider\s*=\s*["'']' + $provider + '["'']\s*(#.*)?$' }
    $inTables = $false
    $skip = $false
    foreach ($l in $lines) {
        if ($l -match '^\s*\[\[?\s*([^\[\]]+?)\s*\]\]?\s*(#.*)?$') {
            $inTables = $true
            $name = ($matches[1] -replace '[\s"'']', '')
            $skip = ($name -eq "model_providers.$provider" -or $name.StartsWith("model_providers.$provider."))
            if ($skip) { continue }
        } elseif ($skip) {
            continue
        } elseif (-not $inTables -and $l -match $top) {
            continue
        }
        $out.Add($l)
    }
    return ,$out.ToArray()
}

# WithoutMcp — строки config.toml без таблиц [mcp_servers.<имя>], которые
# берут токен из ES_TOKEN: их пишет этот скрипт (и так же советует писать
# справка). Серверы человека с другим входом остаются.
function WithoutMcp([string[]] $lines) {
    $out = New-Object Collections.Generic.List[string]
    $block = New-Object Collections.Generic.List[string]
    $inMcp = $false
    $ours = $false
    # Последняя строка — заглушка-таблица: она закрывает предыдущую и сама в
    # вывод не идёт.
    foreach ($l in (@($lines) + "[end]")) {
        if ($l -match '^\s*\[\[?\s*([^\[\]]+?)\s*\]\]?\s*(#.*)?$') {
            $name = ($matches[1] -replace '[\s"'']', '')
            if (-not ($inMcp -and $ours)) { $out.AddRange($block) }
            $block.Clear()
            $inMcp = $name -match '^mcp_servers\.[^.]+$'
            $ours = $false
        } elseif ($inMcp -and $l -match '^\s*bearer_token_env_var\s*=\s*["'']ES_TOKEN["'']\s*(#.*)?$') {
            $ours = $true
        }
        $block.Add($l)
    }
    return ,$out.ToArray()
}

# Lines — текст из строк: без пустых строк в конце, с переводом строки.
function Lines([string[]] $lines) {
    $n = $lines.Count
    while ($n -gt 0 -and $lines[$n - 1].Trim() -eq "") { $n-- }
    if ($n -eq 0) { return "" }
    return (($lines[0..($n - 1)]) -join "`n") + "`n"
}

# Roots — доверенные корни машины.
function Roots([string] $mode) {
    $store = New-Object Security.Cryptography.X509Certificates.X509Store -ArgumentList "Root", "LocalMachine"
    $store.Open($mode)
    return $store
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal] $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "run this script in PowerShell as administrator"
}

if ($Remove) {
    if (Test-Path $ccFile) { Remove-Item -Force $ccFile; Say "removed $ccFile" }
    if ([Environment]::GetEnvironmentVariable("ES_TOKEN", "Machine")) {
        [Environment]::SetEnvironmentVariable("ES_TOKEN", $null, "Machine")
        Say "removed the environment variable ES_TOKEN"
    }
    if (Test-Path $codexFile) {
        $lines = @([IO.File]::ReadAllLines($codexFile, [Text.Encoding]::UTF8))
        # Серверы MCP с токеном из ES_TOKEN уходят с ним: без переменной
        # они не соединятся.
        $left = WithoutMcp (WithoutOurs $lines $false)
        if ($left.Count -ne $lines.Count) {
            WriteText $codexFile (Lines $left)
            Say "removed the provider $provider and the MCP servers of ES_TOKEN from $codexFile"
        }
    }
    # Только корни, которые положил этот скрипт: у них его имя.
    $store = Roots "ReadWrite"
    try {
        foreach ($c in @($store.Certificates | Where-Object { $_.FriendlyName -eq $caName })) {
            $store.Remove($c)
            Say "removed the CA $($c.Subject) from the trusted roots"
        }
    } finally { $store.Close() }
    return
}

$u = $null
if (-not $Gateway -or -not [Uri]::TryCreate($Gateway, [UriKind]::Absolute, [ref] $u) -or $u.Scheme -ne "https" -or $u.AbsolutePath -ne "/" -or $u.Query -or $u.UserInfo) {
    throw "-Gateway: the gateway's https address without a path, such as https://gate.office.example:8443"
}
$base = $u.GetLeftPart([UriPartial]::Authority)
# Токен идёт в заголовок: ничего, кроме знаков токена (перевод строки добавил
# бы заголовок).
if ($Token -cnotmatch '^estk_[A-Za-z0-9_-]{43}$') { throw "-Token: the person's token, estk_ and 43 letters, digits, '-' and '_' (esgate users add prints it)" }

# Серверы MCP: имя:порт; адрес — имя шлюза. Запуск через -File передаёт
# список одной строкой с запятыми.
$servers = [ordered]@{}
foreach ($m in @($Mcp | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
    if ($m -cnotmatch '^([a-z0-9][a-z0-9_-]{0,47}):(\d{1,5})$' -or [int] $matches[2] -lt 1 -or [int] $matches[2] -gt 65535) {
        throw "-Mcp ${m}: the server's name and port, as install-mcp.ps1 installed it, such as pg-shop:8444"
    }
    $servers[$matches[1]] = "https://$($u.Host):$($matches[2])/mcp"
}

if ($CaCert) {
    if (-not (Test-Path $CaCert -PathType Leaf)) { throw "no file $CaCert" }
    $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (Resolve-Path $CaCert).ProviderPath
    $store = Roots "ReadWrite"
    try {
        if (@($store.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }).Count -gt 0) {
            Say "the CA $($cert.Subject) is among the trusted roots already"
        } else {
            # Имя — чтобы -Remove убрал этот корень и никакой другой; корень,
            # который был и до скрипта, остаётся без него.
            $cert.FriendlyName = $caName
            $store.Add($cert)
            Say "the CA $($cert.Subject) is among the trusted roots now (thumbprint $($cert.Thumbprint))"
        }
    } finally { $store.Close() }
}

if (-not $NoClaudeCode) {
    $null = New-Item -ItemType Directory -Force (Split-Path $ccFile)
    $settings = [ordered]@{
        allowedProviders = @("customEndpoint")
        env              = [ordered]@{
            ANTHROPIC_BASE_URL               = "$base/anthropic"
            ANTHROPIC_CUSTOM_HEADERS         = "x-es-token: $Token"
            CLAUDE_CODE_GATEWAY_HINT_HEADERS = "1"
        }
    }
    if ($servers.Count -gt 0) {
        # Серверы организации рядом с теми, что человек добавил сам
        # (managedMcpServers, Claude Code 2.1.259 и новее): только https, и
        # значения — как есть, без переменных окружения.
        $managed = [ordered]@{}
        foreach ($n in $servers.Keys) {
            $managed[$n] = [ordered]@{ type = "http"; url = $servers[$n]; headers = [ordered]@{ Authorization = "Bearer $Token" } }
        }
        $settings["managedMcpServers"] = $managed
    }
    WriteText $ccFile (($settings | ConvertTo-Json -Depth 6) + "`n")
    Say "Claude Code: $ccFile"
    if ($servers.Count -gt 0) { Say "Claude Code: the MCP servers $(@($servers.Keys) -join ', ') (Claude Code 2.1.259 or later; /mcp lists them under Managed MCPs)" }
}

if (-not $NoCodex) {
    $dir = Split-Path $codexFile
    $null = New-Item -ItemType Directory -Force $dir
    $lines = @()
    if (Test-Path $codexFile) {
        Copy-Item -Force $codexFile "$codexFile.bak"
        $lines = @([IO.File]::ReadAllLines($codexFile, [Text.Encoding]::UTF8))
    }
    $left = WithoutOurs $lines $true
    $tables = ""
    if ($servers.Count -gt 0) {
        # Прежние серверы с токеном из ES_TOKEN заменяются названными.
        $left = WithoutMcp $left
        foreach ($n in $servers.Keys) {
            # Вызов сервера может ждать решения человека (DECISIONS, п. 128):
            # сколько — говорит серверу x-es-wait, а сам Codex ждёт дольше
            # (tool_timeout_sec; без него — минуту). То же пишет essetup.
            $tables += "`n" + (Lines @("[mcp_servers.$n]", "url = `"$($servers[$n])`"", "bearer_token_env_var = `"ES_TOKEN`"",
                "http_headers = { `"x-es-wait`" = `"600`" }", "tool_timeout_sec = 900"))
        }
    }
    # model_provider — ключ верхнего уровня: до первой таблицы.
    $table = Lines @(
        "[model_providers.$provider]",
        "name = `"$provider`"",
        "base_url = `"$base/$CodexRoute`"",
        "wire_api = `"responses`"",
        "requires_openai_auth = true",
        "env_http_headers = { `"x-es-token`" = `"ES_TOKEN`" }"
    )
    # Таблицы серверов — перед таблицей провайдера: запуск без -Mcp, который
    # их не трогает, пишет тогда тот же файл.
    WriteText $codexFile ("model_provider = `"$provider`"`n" + (Lines $left) + $tables + "`n" + $table)
    [Environment]::SetEnvironmentVariable("ES_TOKEN", $Token, "Machine")
    Say "Codex: $codexFile, and ES_TOKEN in the machine's environment (for programs started from now on)"
    if ($servers.Count -gt 0) { Say "Codex: the MCP servers $(@($servers.Keys) -join ', ')" }
}

# Проба: шлюз отвечает по TLS этой машине. Токен она не проверяет: его
# проверит первый запрос.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 "$base/healthz"
    Say "the gateway answers: $(([string]$r.Content).Trim())"
} catch {
    Write-Warning "the gateway did not answer over TLS at $base/healthz: $($_.Exception.Message). If the certificate is the reason, pass the CA that issued it with -CaCert."
}
# То же для серверов MCP: отвечает ли каждый этой машине по TLS.
foreach ($n in $servers.Keys) {
    $health = $servers[$n] -replace '/mcp$', '/healthz'
    try {
        $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 $health
        Say "the MCP server $n answers: $(([string]$r.Content).Trim())"
    } catch {
        Write-Warning "the MCP server $n did not answer over TLS at ${health}: $($_.Exception.Message). Its port may be closed in the server's firewall, or it listens on a loopback address (-Loopback)."
    }
}
