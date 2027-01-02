# Установщик сервера и скрипт машины сотрудника — на настоящей Windows, от
# начала до конца (CI: windows-2025, администратор; на своей машине — только
# на одноразовой: скрипт ставит службы, корень в доверенные и правит
# C:\Program Files\ClaudeCode):
#
#   pwsh scripts/windows-check.ps1 -Bin dist
#
# -Bin — папка с esgate.exe, esview.exe, esreceipt.exe, escollect.exe,
# esmcp.exe, esapprove.exe и essetup.exe.
# Нужен PowerShell 7 (PEM — средствами .NET 8); установщик идёт под
# Windows PowerShell 5.1 (так его запустит администратор офиса) и под 7.
#
# Что проверяется: службы под своими виртуальными учётками стартуют на
# правах, которые дал установщик (их проверки winacl при запуске проходят);
# запрос сотрудника через шлюз доходит до модели без его токена и виден
# руководителю на странице с ответом; журнал просмотров и показатели;
# повторный запуск сохраняет настройки и добавляет сборщик, который доходит
# до первого обращения к хранилищу (хранилища под Windows нет, оно и не
# отвечает); параметры локальной модели пишут маршруты и раздел private, и
# запрос со словом компании идёт к локальной модели с её ключом; настройки,
# с которыми шлюз не запустится, — отказ до запуска служб; install-mcp.ps1
# ставит сервер esmcp службой и вписывает его на вкладку действий страницы, а
# с -ApproveOver — и страницу одобрений (esapprove) своей службой;
# essetup.exe настраивает машину сотрудника по его файлу так же, как
# setup-client.ps1, и каждый из двоих убирает сделанное другим; общая папка
# групповой политики (gpo-share.ps1) и сценарий входа essetup-logon.cmd от
# имени человека без прав администратора; -Remove всех скриптов.
param([Parameter(Mandatory = $true)] [string] $Bin)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3

$root = Split-Path $PSScriptRoot
$install = Join-Path $root "deploy\windows\install-server.ps1"
$client = Join-Path $root "deploy\windows\setup-client.ps1"
$mcp = Join-Path $root "deploy\windows\install-mcp.ps1"
$Bin = (Resolve-Path $Bin).ProviderPath
$work = Join-Path ([IO.Path]::GetTempPath()) "es-windows-check"
$data = Join-Path $env:ProgramData "evidencestore"
$programs = Join-Path $env:ProgramFiles "evidencestore"
$ccFile = Join-Path $env:ProgramFiles "ClaudeCode\managed-settings.d\evidencestore.json"
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $work
$null = New-Item -ItemType Directory $work

function Check([bool] $ok, [string] $what) {
    if (-not $ok) { throw "FAILED: $what" }
    Write-Host "ok   $what"
}

# Script — скрипт в отдельном процессе: powershell.exe (5.1) или pwsh (7).
# Вывод — на экран и в ответ, с кодом выхода.
function Script([string] $shell, [string] $path, [string[]] $arguments) {
    Write-Host "---- $shell $(Split-Path -Leaf $path) $($arguments -join ' ')"
    # Windows PowerShell 5.1 — с путями модулей машины, как у администратора,
    # а не с путями PowerShell 7, от которого он запущен.
    $modules = $env:PSModulePath
    if ($shell -eq "powershell.exe") { $env:PSModulePath = [Environment]::GetEnvironmentVariable("PSModulePath", "Machine") }
    try {
        $out = & $shell -NoProfile -ExecutionPolicy Bypass -File $path @arguments 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally { $env:PSModulePath = $modules }
    $out | ForEach-Object { Write-Host "     $_" }
    return [pscustomobject]@{ Code = $code; Text = ($out -join "`n") }
}

# Exe — программа в отдельном процессе: вывод — на экран и в ответ, с кодом
# выхода. Её stderr — текст, а не ошибка скрипта. На вход ей — пустая строка:
# программа, которая вдруг ждёт клавишу, не остановит проверку.
function Exe([string] $path, [string[]] $arguments) {
    Write-Host "---- $(Split-Path -Leaf $path) $($arguments -join ' ')"
    $eap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = "" | & $path @arguments 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $eap }
    $out | ForEach-Object { Write-Host "     $_" }
    return [pscustomobject]@{ Code = $code; Text = ($out -join "`n") }
}

# Fetch — ответ по HTTPS (корень проверки уже в доверенных) как текст UTF-8.
function Fetch([string] $uri, [hashtable] $headers = @{}) {
    $r = Invoke-WebRequest -UseBasicParsing -Uri $uri -Headers $headers -SkipHttpErrorCheck
    return [pscustomobject]@{ Status = [int]$r.StatusCode; Text = [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) }
}

# Ids — процессы служб офиса: та же строка — никто не останавливался.
function Ids {
    $ours = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -eq "esgate" -or $_.Name -eq "esview" -or $_.Name -eq "esapprove" -or $_.Name -like "esmcp-*" })
    return (@($ours | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.ProcessId)" }) -join " ")
}

function Running([string] $name) {
    $s = Get-Service -Name $name -ErrorAction SilentlyContinue
    return ($null -ne $s -and $s.Status -eq "Running")
}

# Shared — текст файла, который служба держит открытым на запись: File.ReadAllText
# его не откроет (FileShare.Read).
function Shared([string] $path) {
    $f = [IO.FileStream]::new($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try { return [IO.StreamReader]::new($f, [Text.Encoding]::UTF8).ReadToEnd() } finally { $f.Dispose() }
}

function Dump {
    $logDirs = @((Join-Path $data "*"), (Join-Path $env:ProgramData "esmcp\*"))
    foreach ($f in @(Get-ChildItem -Recurse -File -Filter "*.log" $logDirs -ErrorAction SilentlyContinue)) {
        Write-Host "==== $($f.FullName)"
        Get-Content -Encoding UTF8 $f.FullName -Tail 40 | ForEach-Object { Write-Host "  $_" }
    }
    $up = Join-Path $work "upstream.log"
    if (Test-Path $up) { Write-Host "==== upstream"; Get-Content -Encoding UTF8 $up | ForEach-Object { Write-Host "  $_" } }
    if (Test-Path $modelErr) { Write-Host "==== the model's errors"; Get-Content $modelErr | ForEach-Object { Write-Host "  $_" } }
}

# Windows PowerShell 5.1 читает скрипт без метки порядка байтов как ANSI:
# буква вне ASCII в строке кода стала бы другими знаками, а иные из них —
# кавычками. Вне ASCII — только комментарии.
foreach ($s in @($install, $client, $mcp)) {
    $tokens = $null
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($s, [ref] $tokens, [ref] $errors)
    $odd = @($tokens | Where-Object { $_.Kind -ne "Comment" -and $_.Text -match '[^\x00-\x7f]' })
    foreach ($e in @($errors)) { Write-Host "     $($e.Extent.StartLineNumber): $($e.Message)" }
    foreach ($t in $odd) { Write-Host "     $($t.Extent.StartLineNumber): $($t.Text)" }
    Check (@($errors).Count -eq 0 -and $odd.Count -eq 0) "$(Split-Path -Leaf $s) parses, and has no letters outside ASCII but in comments"
}

# УЦ проверки, сертификат сервера (localhost, 127.0.0.1) и сборщика — ECDSA
# P-256, PEM.
$now = [DateTimeOffset]::UtcNow
# P-256 по OID: имя вложенного типа (ECCurve+NamedCurves) читается не всеми разборщиками.
function NewKey { [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromValue("1.2.840.10045.3.1.7")) }
$caKey = NewKey
$caReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=evidencestore windows-check CA", $caKey, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
$caReq.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
$usage = [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign -bor [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CrlSign
$caReq.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new($usage, $true))
$ca = $caReq.CreateSelfSigned($now.AddHours(-1), $now.AddDays(2))
[IO.File]::WriteAllText((Join-Path $work "ca.crt"), $ca.ExportCertificatePem() + "`n")

function Issue([string] $cn, [string] $eku, [string] $out, [bool] $server) {
    $k = NewKey
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$cn", $k, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    if ($server) {
        $san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $san.AddDnsName("localhost")
        $san.AddIpAddress([System.Net.IPAddress]::Loopback)
        $req.CertificateExtensions.Add($san.Build())
    }
    $oids = [System.Security.Cryptography.OidCollection]::new()
    $null = $oids.Add([System.Security.Cryptography.Oid]::new($eku))
    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false))
    $serial = [System.Security.Cryptography.RandomNumberGenerator]::GetBytes(16)
    $serial[0] = $serial[0] -band 0x7f
    $cert = $req.Create($ca, $now.AddHours(-1), $now.AddDays(1), $serial)
    [IO.File]::WriteAllText("$out.crt", $cert.ExportCertificatePem() + "`n")
    [IO.File]::WriteAllText("$out.key", $k.ExportPkcs8PrivateKeyPem() + "`n")
}
# Сертификат сервера — как его сделает офис без своего УЦ: esgate cert
# (P-694). Его центр — не тот, что у сборщика: клиентской машине отдают
# office-ca.crt, и шлюзу она должна поверить по нему одному.
$office = Join-Path $work "office"
& (Join-Path $Bin "esgate.exe") cert -name localhost -name 127.0.0.1 -dir $office | Out-Host
Check ($LASTEXITCODE -eq 0 -and (Test-Path (Join-Path $office "gate.key")) -and @(Get-ChildItem $office).Count -eq 3) "esgate cert makes the server's certificate and its CA, and keeps no CA key"
Copy-Item (Join-Path $office "gate.crt") (Join-Path $work "server.crt")
Copy-Item (Join-Path $office "gate.key") (Join-Path $work "server.key")
$officeCA = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $office "office-ca.crt"))

# Набор сборщика, как его выдаёт add-collector: каталог NAME в .tgz. Хранилище
# — порт 9 этой машины, где никто не слушает.
$bundle = Join-Path $work "bundle\llm-gate"
$null = New-Item -ItemType Directory $bundle
Copy-Item (Join-Path $work "ca.crt") $bundle
Issue "llm-gate" "1.3.6.1.5.5.7.3.2" (Join-Path $bundle "llm-gate") $false
$storeKey = [Convert]::ToBase64String([byte[]]::new(32))
[IO.File]::WriteAllText((Join-Path $bundle "collector.json"), (@{
            server = "https://127.0.0.1:9"; ca = "ca.crt"; cert = "llm-gate.crt"; key = "llm-gate.key"; store_key = $storeKey
            spool_dir = "/spool"; file = "/host/var/log/auth.log"; from_start = $true
        } | ConvertTo-Json))
& tar.exe -czf (Join-Path $work "llm-gate.tgz") -C (Join-Path $work "bundle") "llm-gate"
Check ($LASTEXITCODE -eq 0) "the collector bundle llm-gate.tgz"

# Модель — HttpListener на 127.0.0.1:18080 в своём процессе (его можно
# остановить сразу, а задание ждало бы, пока выйдет из GetContext): отвечает
# как Chat Completions и пишет, что к ней пришло.
$upstreamLog = Join-Path $work "upstream.log"
$modelScript = Join-Path $work "model.ps1"
[IO.File]::WriteAllText($modelScript, @'
param($log)
$l = [System.Net.HttpListener]::new()
$l.Prefixes.Add("http://127.0.0.1:18080/")
$l.Start()
while ($true) {
    $ctx = $l.GetContext()
    $req = $ctx.Request
    $body = [IO.StreamReader]::new($req.InputStream, [Text.Encoding]::UTF8).ReadToEnd()
    $lines = @("$($req.HttpMethod) $($req.Url.AbsolutePath)") + @($req.Headers.AllKeys | ForEach-Object { "${_}: $($req.Headers[$_])" }) + @($body, "")
    Add-Content -Path $log -Value $lines -Encoding utf8
    $answer = '{"id":"chatcmpl-check","object":"chat.completion","created":1,"model":"gpt-check","choices":[{"index":0,"message":{"role":"assistant","content":"hello from the check"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":7}}'
    $bytes = [Text.Encoding]::UTF8.GetBytes($answer)
    $ctx.Response.ContentType = "application/json"
    $ctx.Response.ContentLength64 = $bytes.Length
    $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $ctx.Response.Close()
}
'@)
$modelErr = Join-Path $work "model.err"
$model = Start-Process pwsh -ArgumentList @("-NoProfile", "-File", $modelScript, $upstreamLog) -PassThru -NoNewWindow -RedirectStandardError $modelErr

try {
    # 0. Папку данных заранее создал не администратор (P-653): установщик
    # отказывает, ничего в ней не трогая. Вместо рядового пользователя —
    # NETWORK SERVICE: заводить учётные записи проверка не будет. Ссылка на
    # месте папки — тоже отказ.
    $null = New-Item -ItemType Directory -Force $data
    $null = & icacls.exe $data /setowner "*S-1-5-20"
    $r = Script "powershell.exe" $install @("-TlsCert", (Join-Path $work "server.crt"), "-TlsKey", (Join-Path $work "server.key"), "-Bin", $Bin)
    $owner = (Get-Acl -LiteralPath $data).GetOwner([Security.Principal.SecurityIdentifier]).Value
    Check ($r.Code -ne 0 -and $r.Text -match "belongs to" -and $owner -eq "S-1-5-20" -and -not (Get-ChildItem -Force $data)) "a data folder another account owns is refused and left as it was"
    Remove-Item -Recurse -Force $data
    $elsewhere = Join-Path $work "elsewhere"
    $null = New-Item -ItemType Directory $elsewhere
    $null = New-Item -ItemType Junction -Path $data -Target $elsewhere
    $r = Script "powershell.exe" $install @("-TlsCert", (Join-Path $work "server.crt"), "-TlsKey", (Join-Path $work "server.key"), "-Bin", $Bin)
    Check ($r.Code -ne 0 -and $r.Text -match "is a link" -and -not (Get-ChildItem -Force $elsewhere)) "a link in place of the data folder is refused, nothing written where it leads"
    (Get-Item -LiteralPath $data -Force).Delete()
    Check (-not (Get-Service -Name "esgate" -ErrorAction SilentlyContinue)) "no service is left by the refused runs"

    # 1. Первая установка — под Windows PowerShell 5.1, без сборщика.
    $r = Script "powershell.exe" $install @("-TlsCert", (Join-Path $work "server.crt"), "-TlsKey", (Join-Path $work "server.key"), "-Bin", $Bin, "-Manager", "director")
    Check ($r.Code -eq 0) "install-server.ps1 under Windows PowerShell 5.1 exits with 0"
    Check ($r.Text -match 'Gateway:\s+https://localhost:8443\s' -and $r.Text -match '-Gateway https://localhost:8443 ' -and -not $r.Text.Contains("<this server")) "its last lines name the server as its certificate does (P-1011)"
    Check ($r.Text -match 'ok: the gateway starts with these settings') "the installer checks the gateway's settings before the services start"
    # Маршруты шлюза без "routes" — их и пишет -LocalModel (шаг 5c).
    # Без слов о том, что личное на маршруте помечается: у маршрута с локальной
    # моделью (ниже) на их месте — её адрес.
    $defaults = @(& (Join-Path $programs "esgate.exe") -config (Join-Path $data "esgate\gate.json") -check | Where-Object { $_ -like "route *" } | ForEach-Object { $_ -replace ", private data is marked.*$", "" })
    Check ($defaults.Count -eq 3) "esgate -check names the three routes of a gateway without routes"
    $director = ([regex]::Match($r.Text, 'estk_[A-Za-z0-9_-]{43}')).Value
    Check ($director -ne "") "the manager's token is printed"
    Check ((Running "esgate") -and (Running "esview")) "esgate and esview run"
    foreach ($name in @("esgate", "esview")) {
        $svc = Get-CimInstance Win32_Service -Filter "Name='$name'"
        Check ($svc.StartName -eq "NT SERVICE\$name" -and $svc.StartMode -eq "Auto") "$name runs as NT SERVICE\$name and starts at boot"
    }
    $acl = (& icacls.exe $data | Out-String)
    Check ($acl -notmatch 'Everyone|BUILTIN\\Users|Authenticated Users') "the data folder is closed to all users"

    # 2. Сотрудник и его машина: корень в доверенные, Claude Code, Codex.
    $esgate = Join-Path $programs "esgate.exe"
    $users = Join-Path $data "users.json"
    $ivanov = (& $esgate users add -file $users -name ivanov -access llm -department Sales | Select-Object -Last 1).Trim()
    Check ($LASTEXITCODE -eq 0 -and $ivanov -cmatch '^estk_[A-Za-z0-9_-]{43}$') "esgate users add prints the employee's token"
    $home2 = Join-Path $work "home"
    $null = New-Item -ItemType Directory (Join-Path $home2 ".codex")
    $codex = Join-Path $home2 ".codex\config.toml"
    [IO.File]::WriteAllText($codex, "# мой файл`nmodel = `"gpt-5`"`nmodel_provider = `"openai`"`n`n[profiles.fast]`nmodel_provider = `"openai`"`n`n[model_providers.esgate]`nbase_url = `"https://old.example`"`n", [Text.UTF8Encoding]::new($false))
    $r = Script "powershell.exe" $client @("-Gateway", "https://localhost:8443", "-Token", $ivanov, "-CaCert", (Join-Path $office "office-ca.crt"), "-UserHome", $home2)
    Check ($r.Code -eq 0) "setup-client.ps1 under Windows PowerShell 5.1 exits with 0"
    Check ($r.Text -match 'the gateway answers: ok') "the client machine reaches the gateway over TLS with the CA it was given"
    $root1 = @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Thumbprint -eq $officeCA.Thumbprint })
    Check ($root1.Count -eq 1 -and $root1[0].FriendlyName -eq "evidencestore gateway CA") "the CA is among the machine's trusted roots, under the script's name"
    $cc = [IO.File]::ReadAllText($ccFile) | ConvertFrom-Json
    Check ($cc.env.ANTHROPIC_BASE_URL -eq "https://localhost:8443/anthropic" -and $cc.env.ANTHROPIC_CUSTOM_HEADERS -eq "x-es-token: $ivanov" -and
        $cc.env.CLAUDE_CODE_GATEWAY_HINT_HEADERS -eq "1" -and (@($cc.allowedProviders) -join ",") -eq "customEndpoint") "Claude Code's managed settings name the gateway and the token"
    Check ([IO.File]::ReadAllBytes($ccFile)[0] -eq [byte][char]'{') "the managed settings file has no byte order mark"
    # Список, а не строка: строку Claude Code счёл бы пустым списком и не
    # пустил бы ни к кому (Windows PowerShell 5.1 разворачивает массив из
    # одного элемента не везде).
    Check ([IO.File]::ReadAllText($ccFile) -match '"allowedProviders":\s*\[\s*"customEndpoint"\s*\]') "allowedProviders is a list"
    $toml = [IO.File]::ReadAllText($codex)
    Check ($toml.StartsWith("model_provider = `"esgate`"`n")) "Codex: model_provider is the first line"
    Check (([regex]::Matches($toml, '(?m)^\s*model_provider\s*=')).Count -eq 2 -and $toml -match '(?s)\[profiles\.fast\]\s*model_provider = "openai"') "Codex: the top-level provider is replaced, the profile's is kept"
    Check (([regex]::Matches($toml, '\[model_providers\.esgate\]')).Count -eq 1 -and $toml -notmatch 'old\.example' -and $toml -match 'base_url = "https://localhost:8443/chatgpt"') "Codex: one provider table, with the gateway's address"
    Check ($toml.Contains("# мой файл") -and $toml.Contains('model = "gpt-5"')) "Codex: the rest of the file is kept, in UTF-8"
    Check ([Environment]::GetEnvironmentVariable("ES_TOKEN", "Machine") -eq $ivanov) "ES_TOKEN is in the machine's environment"
    $again = Script "powershell.exe" $client @("-Gateway", "https://localhost:8443", "-Token", $ivanov, "-UserHome", $home2)
    Check ($again.Code -eq 0 -and [IO.File]::ReadAllText($codex) -eq $toml) "setup-client.ps1 run again leaves config.toml as it was"

    # 2a. -Mcp: серверы MCP офисного сервера — Claude Code и Codex, без
    # claude mcp add руками. В config.toml уже есть сервер человека со своим
    # входом (остаётся) и прежний сервер с токеном из ES_TOKEN (заменяется).
    # Серверов на этих портах ещё нет: проба предупреждает, код выхода 0.
    [IO.File]::AppendAllText($codex, "`n[mcp_servers.own]`nurl = `"https://own.example/mcp`"`nbearer_token_env_var = `"OWN_TOKEN`"`n`n[mcp_servers.old]`nurl = `"https://old.example:8444/mcp`"`nbearer_token_env_var = `"ES_TOKEN`"`n", [Text.UTF8Encoding]::new($false))
    $r = Script "powershell.exe" $client @("-Gateway", "https://localhost:8443", "-Token", $ivanov, "-UserHome", $home2, "-Mcp", "pg-shop:8444,1c-trade:8445")
    Check ($r.Code -eq 0 -and $r.Text -match 'the MCP servers pg-shop, 1c-trade') "setup-client.ps1 -Mcp exits with 0 and names the servers"
    $ccText = [IO.File]::ReadAllText($ccFile)
    $cc = $ccText | ConvertFrom-Json
    $one = $cc.managedMcpServers.'pg-shop'
    $two = $cc.managedMcpServers.'1c-trade'
    Check ($one.type -eq "http" -and $one.url -eq "https://localhost:8444/mcp" -and $one.headers.Authorization -eq "Bearer $ivanov" -and
        $two.url -eq "https://localhost:8445/mcp" -and $two.headers.Authorization -eq "Bearer $ivanov") "Claude Code's managed settings provide both servers, with the token in the Authorization header"
    Check ($cc.env.ANTHROPIC_BASE_URL -eq "https://localhost:8443/anthropic" -and $ccText -match '"allowedProviders":\s*\[\s*"customEndpoint"\s*\]') "and keep the gateway and the list of providers"
    $toml2 = [IO.File]::ReadAllText($codex)
    Check ($toml2 -match '(?s)\[mcp_servers\.pg-shop\]\s*url = "https://localhost:8444/mcp"\s*bearer_token_env_var = "ES_TOKEN"' -and
        $toml2 -match '(?s)\[mcp_servers\.1c-trade\]\s*url = "https://localhost:8445/mcp"\s*bearer_token_env_var = "ES_TOKEN"') "Codex: a table for each server, with the token from ES_TOKEN"
    Check ($toml2 -match '(?s)\[mcp_servers\.own\]\s*url = "https://own.example/mcp"\s*bearer_token_env_var = "OWN_TOKEN"' -and $toml2 -notmatch 'old\.example' -and
        $toml2.Contains("# мой файл") -and ([regex]::Matches($toml2, '\[model_providers\.esgate\]')).Count -eq 1) "Codex: the person's own server stays, the previous server of ES_TOKEN is replaced"
    $again = Script "pwsh" $client @("-Gateway", "https://localhost:8443", "-Token", $ivanov, "-UserHome", $home2, "-Mcp", "pg-shop:8444,1c-trade:8445")
    # Отступы JSON у двух PowerShell разные: настройки Claude Code сравниваются по содержанию.
    $ccAgain = [IO.File]::ReadAllText($ccFile) | ConvertFrom-Json | ConvertTo-Json -Depth 6 -Compress
    Check ($again.Code -eq 0 -and [IO.File]::ReadAllText($codex) -eq $toml2 -and $ccAgain -eq ($cc | ConvertTo-Json -Depth 6 -Compress)) "setup-client.ps1 -Mcp run again under PowerShell 7 writes the same settings"
    $bad = Script "powershell.exe" $client @("-Gateway", "https://localhost:8443", "-Token", $ivanov, "-UserHome", $home2, "-Mcp", "pg-shop")
    Check ($bad.Code -ne 0 -and $bad.Text -match 'name and port' -and [IO.File]::ReadAllText($codex) -eq $toml2) "-Mcp without a port is refused, the files untouched"
    $plain = Script "powershell.exe" $client @("-Gateway", "https://localhost:8443", "-Token", $ivanov, "-UserHome", $home2)
    Check ($plain.Code -eq 0 -and [IO.File]::ReadAllText($codex) -eq $toml2 -and -not ([IO.File]::ReadAllText($ccFile) | ConvertFrom-Json).PSObject.Properties["managedMcpServers"]) "a run without -Mcp leaves Codex's servers and takes them out of Claude Code's file"

    # 3. Запрос сотрудника: маршрут /openai — к модели проверки.
    $gateConf = Join-Path $data "esgate\gate.json"
    $g = [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json
    $g | Add-Member -Force -NotePropertyName routes -NotePropertyValue @([ordered]@{ path = "/openai"; api = "openai"; upstream = "http://127.0.0.1:18080/v1" })
    [IO.File]::WriteAllText($gateConf, ($g | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
    Restart-Service esgate
    for ($i = 0; $i -lt 50 -and -not (Test-Path $upstreamLog); $i++) {
        try { $null = Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:18080/ping" } catch { Start-Sleep -Milliseconds 200 }
    }
    Check (Test-Path $upstreamLog) "the model of the check listens"
    $body = [Text.Encoding]::UTF8.GetBytes('{"model":"gpt-check","messages":[{"role":"user","content":"привет from ivanov"}]}')
    $answer = Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8443/openai/chat/completions" -ContentType "application/json" -Body $body `
        -Headers @{ "x-es-token" = $ivanov; "Authorization" = "Bearer sk-check" }
    Check ($answer.StatusCode -eq 200 -and [Text.Encoding]::UTF8.GetString($answer.RawContentStream.ToArray()).Contains("hello from the check")) "the employee's request goes through the gateway"
    $seen = Shared $upstreamLog
    Check ($seen.Contains("POST /v1/chat/completions") -and $seen.Contains("Bearer sk-check") -and -not $seen.Contains("estk_")) "the model gets the request and the client's key, not the personal token"
    $refused = Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8443/openai/chat/completions" -ContentType "application/json" -Body $body
    Check ($refused.StatusCode -eq 403) "a request without a token is refused"

    # 4. Руководитель видит запрос и ответ; ivanov страницу не открывает.
    $auth = @{ Authorization = "Bearer $director" }
    $list = $null
    for ($i = 0; $i -lt 30; $i++) {
        $list = Fetch "https://localhost:8096/api/requests" $auth
        if ($list.Status -eq 200 -and $list.Text.Contains("ivanov")) { break }
        Start-Sleep -Seconds 1
    }
    Check ($list.Status -eq 200 -and $list.Text.Contains('"user":"ivanov"')) "the manager sees the employee's request"
    Check ($list.Text.Contains("привет from ivanov") -and $list.Text.Contains("hello from the check") -and $list.Text.Contains('"intact":true')) "with the question, the answer, and the receipts' signatures checked"
    Check ((Fetch "https://localhost:8096/api/requests" @{ Authorization = "Bearer $ivanov" }).Status -eq 401) "the employee's token does not open the page"
    $views = Join-Path $data "esview\log\views.jsonl"
    Check ((Test-Path $views) -and (Shared $views).Contains('"viewer":"director"')) "the view log names the manager"
    # Запись о смене правил и людей (п. 165): шлюз видит, что список другой, и называет команду.
    # Правка руками — без имени. Записку рядом со списком служба читает и не пишет.
    # Смены — таблицами: поля, которого в ответе нет, у таблицы — пусто, а у объекта — ошибка.
    function Changes { $x = Fetch "https://localhost:8096/api/settings" $auth; if ($x.Status -eq 200) { $x.Text | ConvertFrom-Json -AsHashtable | ForEach-Object { $_ } } }
    function About($change, [string] $person) { return @($change["changes"] | Where-Object { $_ -and $_["person"] -eq $person }).Count -eq 1 }
    $added = $null
    for ($i = 0; $i -lt 40 -and -not $added; $i++) {
        $added = Changes | Where-Object { $_["what"] -eq "people" -and (About $_ "ivanov") -and -not $_["first"] } | Select-Object -First 1
        if (-not $added) { Start-Sleep -Seconds 1 }
    }
    Check ($added -and $added["intact"] -and -not $added["hand"] -and @($added["by"] | Where-Object { $_ -and $_["with"] -eq "esgate users add" -and $_["name"] }).Count -ge 1) "the gateway records who was added to the list, and that esgate users add did it"
    $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($ivanov))).ToLower()
    Check ([IO.File]::ReadAllText($users).Contains($hash) -and -not (Shared (Join-Path $data "esgate\receipts\gate.jsonl")).Contains($hash)) "and nothing of the token"
    $note = (& icacls.exe "$users.by" | Out-String)
    Check ($note -match 'NT SERVICE\\esgate:\(R\)' -and $note -notmatch 'NT SERVICE\\esgate:\([^)]*[MWF]' -and $note -notmatch 'Everyone|BUILTIN\\Users|Authenticated Users') "the gateway's service reads the note beside the list, and does not write it"
    $listWas = [IO.File]::ReadAllText($users)
    $byHand = $listWas | ConvertFrom-Json
    $byHand.users | Where-Object { $_.name -eq "ivanov" } | ForEach-Object { $_.department = "Warehouse" }
    [IO.File]::WriteAllText($users, (ConvertTo-Json $byHand -Depth 10))
    $hand = $null
    for ($i = 0; $i -lt 40 -and -not $hand; $i++) {
        $hand = Changes | Where-Object { $_["hand"] -and (About $_ "ivanov") } | Select-Object -First 1
        if (-not $hand) { Start-Sleep -Seconds 1 }
    }
    Check ($hand -and @($hand["by"] | Where-Object { $_ }).Count -eq 0 -and (ConvertTo-Json $hand -Depth 10).Contains("Warehouse")) "a change with an editor is recorded as one by hand, without a name"
    [IO.File]::WriteAllText($users, $listWas)
    $m = Fetch "http://127.0.0.1:9466/metrics"
    Check ($m.Text -match '(?m)^esgate_up 1' -and $m.Text -match 'esgate_requests_total\{[^}]*\} 1') "the gateway's metrics"
    Check ((Fetch "http://127.0.0.1:9467/metrics").Text -match '(?m)^esview_up 1') "the page's metrics"

    # 5. Ещё раз — со сборщиком из .tgz и без сертификата: gate.json с
    # маршрутами читается и пишется заново (под 5.1 — ConvertFrom-Json).
    $r = Script "powershell.exe" $install @("-Bin", $Bin, "-Collector", (Join-Path $work "llm-gate.tgz"))
    Check ($r.Code -ne 0 -and $r.Text -match 'nothing is sent yet: escollect-llm-gate\.' -and (Running "escollect-llm-gate")) "the second run names the collector: it runs, waits for the store, and has sent nothing"
    Check ((Running "esgate") -and (Running "esview")) "esgate and esview run after the second run"
    $svc = Get-CimInstance Win32_Service -Filter "Name='escollect-llm-gate'"
    Check ($null -ne $svc -and $svc.StartName -eq "NT SERVICE\escollect-llm-gate") "the collector's service runs as NT SERVICE\escollect-llm-gate"
    $clog = Join-Path $data "escollect\llm-gate\log\escollect.log"
    $ctext = if (Test-Path $clog) { Shared $clog } else { "" }
    Check ($ctext.Contains("127.0.0.1:9") -and $ctext -match 'waiting for the store' -and $ctext -notmatch 'open to other users|Access is denied|may not read') "the collector passes its checks and waits for the store, which does not answer"
    $g = [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json
    Check (@($g.routes).Count -eq 1 -and (@($g.collector_spools) -join ",") -eq "C:/ProgramData/evidencestore/escollect/llm-gate/spool") "gate.json keeps its routes and names the collector's spool"
    $coll = [IO.File]::ReadAllText((Join-Path $data "escollect\llm-gate\collector.json")) | ConvertFrom-Json
    Check ($coll.glob -eq "C:/ProgramData/evidencestore/esgate/receipts/gate.jsonl*" -and $coll.spool_dir -eq "spool" -and -not $coll.PSObject.Properties["file"]) "the collector reads the receipts files by mask"
    # Третий запуск — под PowerShell 7, без параметров: настройки те же.
    $before = [IO.File]::ReadAllText($gateConf)
    $r = Script "pwsh" $install @("-Bin", $Bin)
    Check ($r.Code -ne 0 -and $r.Text -match 'nothing is sent yet: escollect-llm-gate\.' -and [IO.File]::ReadAllText($gateConf) -eq $before) "a third run under PowerShell 7 keeps the settings"
    Check ((Running "esgate") -and (Running "esview")) "esgate and esview run after the third run"
    $list = $null
    for ($i = 0; $i -lt 30; $i++) {
        $list = Fetch "https://localhost:8096/api/requests" $auth
        if ($list.Status -eq 200 -and $list.Text.Contains('"user":"ivanov"')) { break }
        Start-Sleep -Seconds 1
    }
    Check ($list.Text.Contains('"user":"ivanov"')) "the page still shows the request after the restarts"

    # 5a. Настройки, с которыми шлюз не запустится (список сотрудников — не
    # JSON): работающий не остановлен (P-1053), а остановленный не
    # запускается; причина — на экране.
    $usersText = [IO.File]::ReadAllText($users)
    $ids = Ids
    [IO.File]::WriteAllText($users, "{", [Text.UTF8Encoding]::new($false))
    $r = Script "powershell.exe" $install @("-Bin", $Bin)
    Check ($r.Code -ne 0 -and $r.Text -match 'users\.json' -and ($r.Text -replace '\s+', '') -match 'nothingisstopped' -and (Ids) -eq $ids -and (Running "esgate")) "files the gateway would not start with again: the script says so, and the gateway works on"
    Stop-Service -Name "esgate", "esview"
    $r = Script "powershell.exe" $install @("-Bin", $Bin)
    Check ($r.Code -ne 0 -and $r.Text -match 'the gateway does not start with' -and $r.Text -match 'users\.json' -and -not (Running "esgate")) "settings the gateway would not start with are refused before the services start"
    [IO.File]::WriteAllText($users, $usersText, [Text.UTF8Encoding]::new($false))
    # Ключ локальной модели не в одну строку — отказ до всего.
    $badKey = Join-Path $work "bad.key"
    [IO.File]::WriteAllText($badKey, "one`ntwo`n")
    $before = [IO.File]::ReadAllText($gateConf)
    $r = Script "powershell.exe" $install @("-Bin", $Bin, "-LocalModel", "http://127.0.0.1:18080", "-LocalModelKey", $badKey)
    Check ($r.Code -ne 0 -and $r.Text -match 'one line with the local model' -and [IO.File]::ReadAllText($gateConf) -eq $before) "a local model's key of two lines is refused, the settings untouched"
    $r = Script "powershell.exe" $install @("-Bin", $Bin, "-LocalModel", "http://10.0.0.7:4000")
    Check ($r.Code -ne 0 -and $r.Text -match 'plain HTTP only to a loopback address' -and [IO.File]::ReadAllText($gateConf) -eq $before) "a local model over plain HTTP on another machine is refused"
    $r = Script "powershell.exe" $install @("-Bin", $Bin, "-Terms", "Romashka")
    Check ($r.Code -ne 0 -and $r.Text -match 'go with -LocalModel') "-Terms without -LocalModel is refused"
    $r = Script "powershell.exe" $install @("-Bin", $Bin, "-LocalWhenDown", "on")
    Check ($r.Code -ne 0 -and ($r.Text -replace '\s+', '') -match 'goeswithalocalmodel' -and [IO.File]::ReadAllText($gateConf) -eq $before) "-LocalWhenDown on without a local model is refused"
    $r = Script "powershell.exe" $install @("-Bin", $Bin, "-LocalRequests", "1")
    Check ($r.Code -ne 0 -and ($r.Text -replace '\s+', '') -match 'LocalRequestsgoeswithalocalmodel' -and [IO.File]::ReadAllText($gateConf) -eq $before) "-LocalRequests without a local model is refused"

    # 5b. Локальная модель — к прежним настройкам, под Windows PowerShell 5.1:
    # маршрут остаётся, у него появляется адрес локальной модели; ключ и
    # слово компании (кириллицей) — в разделе private. Модель проверки —
    # та же, что облачная: локальную выдаёт её ключ в запросе.
    $localKey = Join-Path $work "litellm.key"
    [IO.File]::WriteAllText($localKey, "sk-local-check`r`n")
    $term = "Ромашка Лтд"
    $r = Script "powershell.exe" $install @("-Bin", $Bin, "-LocalModel", "http://127.0.0.1:18080", "-LocalModelKey", $localKey, "-Terms", $term)
    Check ($r.Text -match 'private requests go to the local model at http://127\.0\.0\.1:18080' -and $r.Text -match 'route /openai -> http://127\.0\.0\.1:18080/v1, private requests -> http://127\.0\.0\.1:18080/v1') "-LocalModel on an installed server: the check names the route and its local model"
    Check ((Running "esgate") -and (Running "esview")) "esgate and esview run with the local model in the settings"
    $gateText = [IO.File]::ReadAllText($gateConf)
    $g = $gateText | ConvertFrom-Json
    Check (@($g.routes).Count -eq 1 -and $g.routes[0].upstream -eq "http://127.0.0.1:18080/v1" -and $g.routes[0].private -eq "http://127.0.0.1:18080/v1") "the route keeps its upstream and gets the local model's address"
    Check ($g.private.key -eq "keys/local-model.key" -and (@($g.private.terms) -join "|") -eq $term -and $gateText -match '"terms":\s*\[') "private names the key file and the company's word, as a list, in UTF-8"
    Check ((@($g.collector_spools) -join ",") -eq "C:/ProgramData/evidencestore/escollect/llm-gate/spool" -and $g.listen -eq "0.0.0.0:8443") "the rest of gate.json is kept"
    $body = [Text.Encoding]::UTF8.GetBytes('{"model":"gpt-check","messages":[{"role":"user","content":"договор с Ромашка Лтд, проверь"}]}')
    $answer = Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8443/openai/chat/completions" -ContentType "application/json" -Body $body `
        -Headers @{ "x-es-token" = $ivanov; "Authorization" = "Bearer sk-check" }
    Check ($answer.StatusCode -eq 200) "a request with the company's word is answered"
    $seen = Shared $upstreamLog
    $last = $seen.Substring($seen.LastIndexOf("POST /v1/chat/completions"))
    Check ($last.Contains("Bearer sk-local-check") -and -not $last.Contains("Bearer sk-check") -and $last.Contains("Ромашка Лтд")) "it went to the local model, with the local model's key and not the client's"
    $body = [Text.Encoding]::UTF8.GetBytes('{"model":"gpt-check","messages":[{"role":"user","content":"what is a mutex"}]}')
    $answer = Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8443/openai/chat/completions" -ContentType "application/json" -Body $body `
        -Headers @{ "x-es-token" = $ivanov; "Authorization" = "Bearer sk-check"; "x-claude-code-session-id" = "another-session" }
    $seen = Shared $upstreamLog
    $last = $seen.Substring($seen.LastIndexOf("POST /v1/chat/completions"))
    Check ($answer.StatusCode -eq 200 -and $last.Contains("Bearer sk-check") -and $last.Contains("what is a mutex")) "an ordinary request goes to the model API with the client's key"

    # 5b2. Облако не отвечает (-LocalWhenDown, п. 148): облаком маршрута назван
    # порт, который никто не слушает; отвечает локальная модель со своим ключом.
    # Следующий запуск параметр помнит, off его снимает. Хранилища у проверки нет,
    # и ничего не отправил из служб один сборщик — как и у запусков выше.
    $only = 'nothing is sent yet: escollect-llm-gate\.'
    $g = [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json
    $g.routes[0].upstream = "http://127.0.0.1:9/v1"
    [IO.File]::WriteAllText($gateConf, ($g | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    $r = Script "powershell.exe" $install @("-Bin", $Bin, "-LocalWhenDown", "on")
    $g = [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json
    Check ($r.Text -match $only -and $g.routes[0].when_down -eq "local" -and $r.Text -match 'and every request while 127\.0\.0\.1:9 does not answer') "-LocalWhenDown on: the route gets it, and the check of the settings names it"
    $body = [Text.Encoding]::UTF8.GetBytes('{"model":"gpt-check","messages":[{"role":"user","content":"what is a barrier"}]}')
    $answer = Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8443/openai/chat/completions" -ContentType "application/json" -Body $body `
        -Headers @{ "x-es-token" = $ivanov; "Authorization" = "Bearer sk-check" }
    $seen = Shared $upstreamLog
    $last = $seen.Substring($seen.LastIndexOf("POST /v1/chat/completions"))
    Check ($answer.StatusCode -eq 200 -and $last.Contains("Bearer sk-local-check") -and $last.Contains("what is a barrier")) "the model API does not answer: the local model does, with its own key and not the client's"
    $r = Script "pwsh" $install @("-Bin", $Bin, "-LocalModel", "http://127.0.0.1:18080")
    Check ($r.Text -match $only -and ([IO.File]::ReadAllText($gateConf) | ConvertFrom-Json).routes[0].when_down -eq "local") "the next run keeps it"
    $r = Script "powershell.exe" $install @("-Bin", $Bin, "-LocalWhenDown", "off")
    $g = [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json
    Check ($r.Text -match $only -and -not $g.routes[0].PSObject.Properties["when_down"]) "-LocalWhenDown off takes it off the route"
    $g.routes[0].upstream = "http://127.0.0.1:18080/v1"
    [IO.File]::WriteAllText($gateConf, ($g | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    Restart-Service -Name "esgate"

    # 5b3. Разговор, который вела модель офиса, остаётся у неё и после перезапуска
    # шлюза (п. 170): в следующем его вопросе слова компании уже нет. С
    # -LocalRequests модель получает не больше стольких запросов разом (п. 171);
    # порядок в очереди проверяют тесты программы.
    $talk = @{ "x-es-token" = $ivanov; "Authorization" = "Bearer sk-check"; "x-claude-code-session-id" = "kept-over-a-restart" }
    $body = [Text.Encoding]::UTF8.GetBytes('{"model":"gpt-check","messages":[{"role":"user","content":"договор с Ромашка Лтд, коротко"}]}')
    $answer = Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8443/openai/chat/completions" -ContentType "application/json" -Body $body -Headers $talk
    $talks = @(Get-ChildItem (Join-Path $data "esgate\keys") -Filter "*.talks")
    Check ($answer.StatusCode -eq 200 -and $talks.Count -eq 1 -and -not (Shared $talks[0].FullName).Contains("kept-over")) "the gateway has written down that a conversation with the company's word is with the local model, without its name"
    $r = Script "powershell.exe" $install @("-Bin", $Bin, "-LocalRequests", "1")
    $g = [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json
    Check ($r.Text -match $only -and $g.max_local_requests -eq 1 -and $r.Text -match "the office's own model gets 1 request at once; those who get a turn within 60 seconds wait for it") "-LocalRequests: the settings get the limit, and their check names the queue"
    $body = [Text.Encoding]::UTF8.GetBytes('{"model":"gpt-check","messages":[{"role":"user","content":"when does it end"}]}')
    $answer = Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8443/openai/chat/completions" -ContentType "application/json" -Body $body -Headers $talk
    $seen = Shared $upstreamLog
    $last = $seen.Substring($seen.LastIndexOf("POST /v1/chat/completions"))
    Check ($answer.StatusCode -eq 200 -and $last.Contains("Bearer sk-local-check") -and $last.Contains("when does it end")) "the gateway was started anew, and the next question of that conversation goes to the local model as before"
    $r = Script "pwsh" $install @("-Bin", $Bin, "-LocalModel", "http://127.0.0.1:18080")
    Check ($r.Text -match $only -and ([IO.File]::ReadAllText($gateConf) | ConvertFrom-Json).max_local_requests -eq 1) "the next run keeps the limit"
    $r = Script "powershell.exe" $install @("-Bin", $Bin, "-LocalRequests", "0")
    Check ($r.Text -match $only -and -not ([IO.File]::ReadAllText($gateConf) | ConvertFrom-Json).PSObject.Properties["max_local_requests"]) "-LocalRequests 0 takes it off"

    # 5c. install-mcp.ps1: сервер esmcp службой, одной командой, под Windows
    # PowerShell 5.1. Базы нет (порт 9): сервер слушает и без неё. Сотрудник
    # с именем сервера в access входит своим токеном шлюза.
    $petrov = (& $esgate users add -file $users -name petrov -access "llm,pg-shop" -department Sales | Select-Object -Last 1).Trim()
    Check ($LASTEXITCODE -eq 0 -and $petrov -cmatch '^estk_[A-Za-z0-9_-]{43}$') "an employee with the server in their access"
    $pgSettings = Join-Path $work "pg-shop.json"
    [IO.File]::WriteAllText($pgSettings, '{"dsn": "host=127.0.0.1 port=9 user=esmcp_bot dbname=shop sslmode=disable", "action_row_limit": 500, "listen": "127.0.0.1:1"}', [Text.UTF8Encoding]::new($false))
    $title = "Склад (PostgreSQL)"
    $r = Script "powershell.exe" $mcp @("-Name", "pg-shop", "-Settings", $pgSettings, "-Title", $title, "-Writers", "petrov", "-Bin", $Bin)
    Check ($r.Code -eq 0) "install-mcp.ps1 under Windows PowerShell 5.1 exits with 0"
    Check ($r.Text -match 'MCP server:\s+https://localhost:\d+/mcp' -and $r.Text -match 'pg-shop https://localhost:\d+/mcp' -and -not $r.Text.Contains("<this server")) "its last lines name the server as its certificate does (P-1011)"
    Check ($r.Text -match 'the script sets itself: listen' -and $r.Text -match 'database is unreachable') "it says what it set itself, and shows that the server did not reach the database"
    # Правила (п. 118): файла не было — он заведён с правилами pg-shop;
    # прежний предел из настроек — в правиле тех, кто меняет.
    $rulesPath = Join-Path $data "rules.json"
    $rf = [IO.File]::ReadAllText($rulesPath) | ConvertFrom-Json
    $own = @($rf.rules | Where-Object { $_.service -eq "pg-shop" })
    Check ($own.Count -eq 2 -and $own[0].who -eq "pg-shop-writers" -and $own[0].access -eq "write" -and $own[0].row_limit -eq 500 -and $own[0].window_rows -eq 1000 -and
        $own[0].window -eq "1h" -and $own[1].who -eq "*" -and $own[1].access -eq "read" -and @($rf.groups | Where-Object { $_.name -eq "pg-shop-writers" -and @($_.people) -contains "petrov" }).Count -eq 1 -and
        $r.Text -match 'action_row_limit 500\) go to the rules of pg-shop' -and $r.Text -match 'rule 1: group pg-shop-writers -> write: 500 rows an action') "the rules file gets the server's rules: petrov changes, everyone reads, the limit of the settings in the rule"
    $svc = Get-CimInstance Win32_Service -Filter "Name='esmcp-pg-shop'"
    Check ((Running "esmcp-pg-shop") -and $svc.StartName -eq "NT SERVICE\esmcp-pg-shop" -and $svc.StartMode -eq "Auto") "esmcp-pg-shop runs as its own account and starts at boot"
    $mcpConf = Join-Path $data "esmcp\pg-shop\mcp.json"
    $mc = [IO.File]::ReadAllText($mcpConf) | ConvertFrom-Json
    Check ($mc.listen -eq "0.0.0.0:8444" -and $mc.service -eq "pg-shop" -and $mc.users_file -eq "C:/ProgramData/evidencestore/users.json" -and
        $mc.tls_key -eq "C:/ProgramData/evidencestore/tls/tls.key" -and $mc.policy -eq "C:/ProgramData/evidencestore/rules.json" -and
        -not $mc.PSObject.Properties["action_row_limit"] -and $mc.dsn -like "host=127.0.0.1 port=9 *") "its settings: the office's part as given, the rest from the script, the limit gone to the rules"
    Check ((Fetch "https://localhost:8444/healthz").Text.Trim() -eq "ok") "the server answers over TLS with the server's certificate"
    # Машина сотрудника: тот же сервер — параметром setup-client.ps1; проба
    # достаёт до него по TLS.
    $r = Script "powershell.exe" $client @("-Gateway", "https://localhost:8443", "-Token", $petrov, "-UserHome", $home2, "-Mcp", "pg-shop:8444")
    Check ($r.Code -eq 0 -and $r.Text -match 'the MCP server pg-shop answers: ok') "setup-client.ps1 -Mcp reaches the installed server from the employee's machine"
    $init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}'
    $accept = "application/json, text/event-stream"
    $r1 = Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8444/mcp" -ContentType "application/json" -Body $init -Headers @{ Authorization = "Bearer $petrov"; Accept = $accept }
    Check ($r1.StatusCode -eq 200 -and ([string]$r1.Content).Contains('"serverInfo"')) "the employee's personal token opens an MCP session"
    $r2 = Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8444/mcp" -ContentType "application/json" -Body $init -Headers @{ Authorization = "Bearer $ivanov"; Accept = $accept }
    Check ($r2.StatusCode -eq 401) "an employee without the server in their access gets 401"
    Check (@(Get-NetFirewallRule -DisplayName "evidencestore esmcp-pg-shop" -ErrorAction SilentlyContinue).Count -eq 1) "the server's port is open in the firewall"
    $viewConf = Join-Path $data "esview\view.json"
    $viewText = [IO.File]::ReadAllText($viewConf)
    $v = $viewText | ConvertFrom-Json
    $pubMcp = (& (Join-Path $programs "esmcp.exe") -config $mcpConf -pubkey | Select-Object -Last 1).Trim()
    Check (@($v.actions).Count -eq 1 -and $v.actions[0].name -eq $title -and (@($v.actions[0].receipts) -join "|") -eq "C:/ProgramData/evidencestore/esmcp/pg-shop/receipts/receipts.jsonl*" -and
        $v.actions[0].gateway_key -eq $pubMcp -and $viewText -match '"actions":\s*\[' -and $viewText -match '"receipts":\s*\[') "the page's settings name the server, its receipts and its key"
    $me = $null
    for ($i = 0; $i -lt 30; $i++) {
        try { $me = Fetch "https://localhost:8096/api/me" $auth } catch { $me = $null }
        if ($me -and $me.Status -eq 200) { break }
        Start-Sleep -Seconds 1
    }
    Check ((Running "esview") -and $me.Text -match '"actions":\s*true') "the page runs and has the tab of actions"
    # Падение: служба, за которой ждут люди и агенты, поднимается сама почти
    # сразу, а не через минуту (P-1049); сборщик — по-прежнему через минуту.
    foreach ($s in @("esgate", "esmcp-pg-shop", "esview")) {
        $was = (Get-CimInstance Win32_Service -Filter "Name='$s'").ProcessId
        $clock = [Diagnostics.Stopwatch]::StartNew()
        Stop-Process -Id $was -Force
        do {
            Start-Sleep -Milliseconds 200
            $now = (Get-CimInstance Win32_Service -Filter "Name='$s'").ProcessId
        } while (($now -eq 0 -or $now -eq $was) -and $clock.Elapsed.TotalSeconds -lt 30)
        $took = $clock.Elapsed.TotalSeconds
        Check ($now -ne 0 -and $now -ne $was -and $took -lt 10) ("{0} is killed and runs again after {1:n1} s" -f $s, $took)
    }
    Check ((& sc.exe qfailure escollect-llm-gate | Out-String) -match '60000' -and (& sc.exe qfailure escollect-llm-gate | Out-String) -notmatch '2000 ') "the collector is started again after a minute, as before"
    for ($i = 0; $i -lt 30; $i++) {
        try { if ((Fetch "https://localhost:8444/healthz").Text.Trim() -eq "ok" -and (Fetch "https://localhost:8096/api/me" $auth).Status -eq 200) { break } } catch { }
        Start-Sleep -Seconds 1
    }
    Check ((Fetch "https://localhost:8444/healthz").Text.Trim() -eq "ok") "the server answers after it was killed"
    # Ещё раз, без -Settings, под PowerShell 7: настройки те же, страница не тронута.
    $rulesText = [IO.File]::ReadAllText($rulesPath)
    $r = Script "pwsh" $mcp @("-Name", "pg-shop", "-Bin", $Bin, "-Writers", "ivanov")
    Check ($r.Code -eq 0 -and [IO.File]::ReadAllText($viewConf) -eq $viewText -and ([IO.File]::ReadAllText($mcpConf) | ConvertFrom-Json).listen -eq "0.0.0.0:8444" -and (Running "esmcp-pg-shop")) "run again without -Settings, it keeps the settings and the page"
    Check ([IO.File]::ReadAllText($rulesPath) -eq $rulesText -and $r.Text -match 'the rules of pg-shop in .+ are kept') "and the rules of the server, -Writers or not"
    $r = Script "pwsh" $mcp @("-Name", "pg-shop", "-Bin", $Bin, "-Port", "8450")
    Check ($r.Code -ne 0 -and $r.Text -match 'together with the system') "-Port without the system is refused"
    # Второй сервер — 1С, на адресе петли: первый при этом работает.
    $onecSettings = Join-Path $work "1c-trade.json"
    [IO.File]::WriteAllText($onecSettings, '{"system": "1c", "1c": {"url": "http://127.0.0.1:9/trade/hs/es", "user": "esmcp", "password": "x"}}', [Text.UTF8Encoding]::new($false))
    $r = Script "powershell.exe" $mcp @("-Name", "1c-trade", "-Settings", $onecSettings, "-Port", "8445", "-Loopback", "-Bin", $Bin)
    Check ($r.Code -eq 0 -and (Running "esmcp-1c-trade") -and (Running "esmcp-pg-shop")) "a second server, for 1C, is installed next to the first"
    $rf = [IO.File]::ReadAllText($rulesPath) | ConvertFrom-Json
    Check (@($rf.rules).Count -eq 3 -and $rf.rules[2].service -eq "1c-trade" -and $rf.rules[2].access -eq "read" -and @($rf.rules | Where-Object { $_.service -eq "pg-shop" }).Count -eq 2) "its rules go after those of the first: everyone reads"
    Check ((Fetch "http://127.0.0.1:8445/healthz").Text.Trim() -eq "ok" -and @(Get-NetFirewallRule -DisplayName "evidencestore esmcp-1c-trade" -ErrorAction SilentlyContinue).Count -eq 0) "-Loopback: it listens on 127.0.0.1 without TLS, and no port is opened"
    $v = [IO.File]::ReadAllText($viewConf) | ConvertFrom-Json
    Check (@($v.actions).Count -eq 2 -and $v.actions[0].name -eq $title -and $v.actions[1].name -eq "1c-trade" -and (Running "esview")) "the page has both servers"
    $r = Script "powershell.exe" $mcp @("-Name", "pg-copy", "-Settings", $pgSettings, "-Port", "8446", "-Title", "1c-trade", "-Bin", $Bin)
    Check ($r.Code -ne 0 -and $r.Text -match 'already has a server called' -and -not (Get-Service -Name "esmcp-pg-copy" -ErrorAction SilentlyContinue) -and
        -not (Test-Path (Join-Path $data "esmcp\pg-copy"))) "a name the page already has is refused before anything is written"

    # Убрать правила базы — закрыть её (P-852): повторный запуск их не
    # возвращает. Файл правил с ключом дважды (P-858) — отказ, и настройки
    # сервера — как были, с прежним пределом (P-857); файл исправлен — предел
    # уходит в правила. Длинные сообщения об ошибке Windows PowerShell
    # переносит по ширине: они сверяются без пробелов и переводов строк.
    $rulesGood = [IO.File]::ReadAllText($rulesPath)
    $rf = $rulesGood | ConvertFrom-Json
    $rf.rules = @($rf.rules | Where-Object { $_.service -ne "pg-shop" })
    $closed = ($rf | ConvertTo-Json -Depth 8) + "`n"
    [IO.File]::WriteAllText($rulesPath, $closed, [Text.UTF8Encoding]::new($false))
    $r = Script "powershell.exe" $mcp @("-Name", "pg-shop", "-Bin", $Bin)
    Check ($r.Code -eq 0 -and $r.Text -match 'no rules of pg-shop in' -and [IO.File]::ReadAllText($rulesPath) -eq $closed -and (Running "esmcp-pg-shop")) "install-mcp.ps1 run again does not put back the rules taken out"
    $mcText = [IO.File]::ReadAllText($mcpConf)
    $oldStyle = $mcText | ConvertFrom-Json
    $oldStyle.PSObject.Properties.Remove("policy")
    $oldStyle.PSObject.Properties.Remove("service")
    $oldStyle | Add-Member -NotePropertyName "action_row_limit" -NotePropertyValue 700
    [IO.File]::WriteAllText($mcpConf, ($oldStyle | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    $twice = $closed.Replace('"access": "read"', '"access": "read", "access": "write"')
    [IO.File]::WriteAllText($rulesPath, $twice, [Text.UTF8Encoding]::new($false))
    # Прежний вид настроек нынешняя программа не берёт, а поставлена она: службу
    # останавливает проверка (P-1053).
    Stop-Service -Name "esmcp-pg-shop"
    $r = Script "powershell.exe" $mcp @("-Name", "pg-shop", "-Bin", $Bin)
    $mc = [IO.File]::ReadAllText($mcpConf) | ConvertFrom-Json
    Check ($r.Code -ne 0 -and ($r.Text -replace '\s+', '') -match 'thekeys"access"and"access"inoneobjectareonekey' -and [IO.File]::ReadAllText($rulesPath) -eq $twice -and
        $mc.PSObject.Properties["action_row_limit"] -and $mc.action_row_limit -eq 700 -and -not $mc.PSObject.Properties["policy"]) "a rules file with a key twice is refused, and the server's settings stay as they were, with their limit"
    [IO.File]::WriteAllText($rulesPath, $closed, [Text.UTF8Encoding]::new($false))
    $r = Script "powershell.exe" $mcp @("-Name", "pg-shop", "-Bin", $Bin, "-Writers", "petrov")
    $w = @(([IO.File]::ReadAllText($rulesPath) | ConvertFrom-Json).rules | Where-Object { $_.service -eq "pg-shop" })
    Check ($r.Code -eq 0 -and $w.Count -eq 2 -and $w[0].row_limit -eq 700 -and $w[0].window_rows -eq 1000 -and
        -not ([IO.File]::ReadAllText($mcpConf) | ConvertFrom-Json).PSObject.Properties["action_row_limit"] -and (Running "esmcp-pg-shop")) "with the file fixed, a run again puts the limit in the rule of those who change"
    [IO.File]::WriteAllText($rulesPath, $rulesGood, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($mcpConf, $mcText, [Text.UTF8Encoding]::new($false))

    # Программа сменилась, а у другого сервера настройки прежнего вида, без
    # файла правил (P-856): установщик одного сервера переводит в правила и
    # их, и оба после него работают. Другая программа — на месте
    # установленной; работающую Windows не даёт заменить, но даёт
    # переименовать.
    $onecConf = Join-Path $data "esmcp\1c-trade\mcp.json"
    $onecText = [IO.File]::ReadAllText($onecConf)
    $o = $onecText | ConvertFrom-Json
    $o.PSObject.Properties.Remove("policy")
    $o.PSObject.Properties.Remove("service")
    $o | Add-Member -NotePropertyName "action_row_limit" -NotePropertyValue 50
    [IO.File]::WriteAllText($onecConf, ($o | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    $rf = $rulesGood | ConvertFrom-Json
    $rf.rules = @($rf.rules | Where-Object { $_.service -ne "1c-trade" })
    [IO.File]::WriteAllText($rulesPath, ($rf | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    $esmcpExe = Join-Path $programs "esmcp.exe"
    Rename-Item -LiteralPath $esmcpExe "esmcp.old.exe"
    # escollect здесь — «программа до общих правил»: проверки настроек (-check)
    # у неё тоже нет.
    Copy-Item (Join-Path $Bin "escollect.exe") $esmcpExe
    $r = Script "pwsh" $mcp @("-Name", "pg-shop", "-Bin", $Bin)
    $o = [IO.File]::ReadAllText($onecConf) | ConvertFrom-Json
    $rf = [IO.File]::ReadAllText($rulesPath) | ConvertFrom-Json
    Check ($r.Code -eq 0 -and $r.Text -match 'the program to' -and ($r.Text -replace '\s+', '') -match 'esmcp-1c-trade:itssettingsnametherulesfile' -and
        $o.PSObject.Properties["policy"] -and $o.service -eq "1c-trade" -and -not $o.PSObject.Properties["action_row_limit"] -and
        @($rf.rules | Where-Object { $_.service -eq "1c-trade" -and $_.who -eq "*" -and $_.access -eq "read" }).Count -eq 1 -and
        (Running "esmcp-1c-trade") -and (Running "esmcp-pg-shop") -and (Get-FileHash $esmcpExe).Hash -eq (Get-FileHash (Join-Path $Bin "esmcp.exe")).Hash) "a new program: the other server's earlier settings move to the rules, and both servers run"
    Remove-Item -Force (Join-Path $programs "esmcp.old.exe")
    [IO.File]::WriteAllText($rulesPath, $rulesGood, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($onecConf, $onecText, [Text.UTF8Encoding]::new($false))

    # Опечатка в файле, который службы ещё не прочли заново: работать она не
    # мешает, а остановленная служба уже не поднялась бы. Установщики узнают о
    # ней до первой остановки (P-1053). Новая программа перезапускает все
    # серверы: спрошен каждый, не один названный.
    $ids = Ids
    foreach ($slip in @(
            @($gateConf, "esgate", $install, @("-Bin", $Bin)),
            @($mcpConf, "esmcp-pg-shop", $mcp, @("-Name", "pg-shop", "-Bin", $Bin)),
            @($onecConf, "esmcp-1c-trade", $mcp, @("-Name", "pg-shop", "-Bin", $Bin)))) {
        $was = [IO.File]::ReadAllText($slip[0])
        $o = $was | ConvertFrom-Json
        $o | Add-Member -NotePropertyName "no_such_setting" -NotePropertyValue 1
        [IO.File]::WriteAllText($slip[0], ($o | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($false))
        if ($slip[0] -eq $onecConf) {
            Rename-Item -LiteralPath $esmcpExe "esmcp.old.exe"
            Copy-Item (Join-Path $Bin "esmcp.exe") $esmcpExe
            [IO.File]::AppendAllText($esmcpExe, "x")
        }
        $r = Script "powershell.exe" $slip[2] $slip[3]
        $said = $r.Text -replace '\s+', ''
        Check ($r.Code -ne 0 -and $said.Contains('unknownfield"no_such_setting"') -and $said.Contains("$($slip[1])worksonwhatitreadearlier") -and (Ids) -eq $ids) "a slip in the settings of $($slip[1]) is found before anything is stopped"
        [IO.File]::WriteAllText($slip[0], $was, [Text.UTF8Encoding]::new($false))
    }
    $r = Script "powershell.exe" $mcp @("-Name", "pg-shop", "-Bin", $Bin)
    Check ($r.Code -eq 0 -and (Running "esmcp-1c-trade") -and (Running "esmcp-pg-shop") -and (Get-FileHash $esmcpExe).Hash -eq (Get-FileHash (Join-Path $Bin "esmcp.exe")).Hash) "with the files corrected, the new program is in place and both servers run"
    Remove-Item -Force (Join-Path $programs "esmcp.old.exe")

    # 5c2. Одобрение человеком (DECISIONS, п. 129): с -ApproveOver тот же
    # установщик ставит страницу одобрений службой под своей учётной записью и
    # даёт названным людям право решать. Базы здесь нет: вживую изменение
    # одобряют в проверке Linux. Отказы — до любой записи.
    $pageConf = Join-Path $data "esapprove\approve.json"
    function Texts { return (@($users, $rulesPath, $mcpConf | ForEach-Object { [IO.File]::ReadAllText($_) }) -join "|") }
    $before = Texts
    foreach ($bad in @(
            @(@("-ApprovePort", "8098"), "gowith-Approvers", "a port for a page that is not there"),
            @(@("-ApproveOver", "500"), "allowsupto500rowsanaction", "a number that is not less than the row_limit of the rule"))) {
        $r = Script "powershell.exe" $mcp (@("-Name", "pg-shop", "-Bin", $Bin) + $bad[0])
        Check ($r.Code -ne 0 -and ($r.Text -replace '\s+', '') -match $bad[1] -and (Texts) -eq $before -and -not (Test-Path $pageConf) -and
            -not (Get-Service -Name "esapprove" -ErrorAction SilentlyContinue) -and (Running "esmcp-pg-shop")) "$($bad[2]) is refused, nothing written"
    }
    $r = Script "powershell.exe" $mcp @("-Name", "pg-shop", "-Bin", $Bin, "-ApproveOver", "50", "-Approvers", "petrova,ivanov")
    $petrova = [regex]::Match($r.Text, 'estk_[A-Za-z0-9_-]{43}').Value
    Check ($r.Code -eq 0 -and $r.Text -match 'The token of petrova for the page of approvals' -and $petrova) "install-mcp.ps1 -ApproveOver sets up the page of approvals and prints the token of a new person"
    $people = @(([IO.File]::ReadAllText($users) | ConvertFrom-Json).users)
    $p1 = $people | Where-Object { $_.name -eq "petrova" }
    $p2 = $people | Where-Object { $_.name -eq "ivanov" }
    Check ((@($p1.access) -join ",") -eq "approve" -and (@($p1.sees) -join ",") -eq "*" -and @($p2.access) -contains "llm" -and @($p2.access) -contains "approve" -and
        $r.Text -match 'petrova decides about all agents' -and $r.Text -notmatch 'nobody can decide') "both may decide, on every agent there is, and ivanov keeps his access"
    $flat = $r.Text -replace '\s+', ''
    Check ($flat.Contains("ivanovmayusellm,approvenow") -and $flat.Contains("WARNING:thetokenofivanovisalsoforllm,") -and
        $flat.Contains("esgate.exeusersadd-nameivanov-agent-access`"llm`"-ownerivanov-setupivanov.essetup.") -and
        $flat.Contains("esgate.exeusersrenew-nameivanov") -and -not $flat.Contains("thetokenofpetrovaisalsofor")) "the script warns that the token on ivanov's machine decides now, and names both commands"
    $svc = Get-CimInstance Win32_Service -Filter "Name='esapprove'"
    Check ((Running "esapprove") -and $svc.StartName -eq "NT SERVICE\esapprove" -and $svc.StartMode -eq "Auto" -and (Running "esmcp-pg-shop") -and
        @(Get-NetFirewallRule -DisplayName "evidencestore esapprove" -ErrorAction SilentlyContinue).Count -eq 1) "esapprove runs as its own account, starts at boot, and its port is open in the firewall"
    $ac = [IO.File]::ReadAllText($pageConf) | ConvertFrom-Json
    $mc = [IO.File]::ReadAllText($mcpConf) | ConvertFrom-Json
    $w = @(([IO.File]::ReadAllText($rulesPath) | ConvertFrom-Json).rules | Where-Object { $_.service -eq "pg-shop" })
    $pagePub = (& (Join-Path $programs "esreceipt.exe") pubkey -key (Join-Path $data "esapprove\keys\esapprove.key") | Select-Object -Last 1).Trim()
    Check ($ac.listen -eq "0.0.0.0:8097" -and $ac.servers[0].name -eq $title -and $ac.servers[0].gateway_key -eq $pubMcp -and
        $mc.approvals.receipts -eq "C:/ProgramData/evidencestore/esapprove/receipts/decisions.jsonl" -and $mc.approvals.gateway_key -eq $pagePub -and
        $mc.approvals.url -eq "https://localhost:8097/" -and $w[0].approve_over -eq 50 -and $w[0].row_limit -eq 500) "the server and the page know each other's receipts and key, and the rule has approve_over"
    # Кнопка «Остановить агентов» (п. 164) — одна на всю машину: к странице
    # пришёл и сервер 1С, которого сейчас не называли.
    $oc = [IO.File]::ReadAllText($onecConf) | ConvertFrom-Json
    $pub1C = (& (Join-Path $programs "esreceipt.exe") pubkey -key (Join-Path $data "esmcp\1c-trade\keys\esmcp.key") | Select-Object -Last 1).Trim()
    Check (@($ac.servers).Count -eq 2 -and $ac.servers[1].name -eq "1c-trade" -and $ac.servers[1].gateway_key -eq $pub1C -and (Running "esmcp-1c-trade") -and
        ($oc.approvals | ConvertTo-Json -Compress) -eq ($mc.approvals | ConvertTo-Json -Compress) -and $flat.Contains("esmcp-1c-tradefollowsthepageofapprovalstoo") -and
        $flat -match 'onebuttontherestopsallagentsof:[^:]+,1c-trade') "the other server of this machine follows the page too"
    $a1 = $null
    for ($i = 0; $i -lt 30; $i++) {
        try { $a1 = Fetch "https://localhost:8097/api/requests" @{ Authorization = "Bearer $petrova" } } catch { $a1 = $null }
        if ($a1 -and $a1.Status -eq 200) { break }
        Start-Sleep -Seconds 1
    }
    $a2 = Fetch "https://localhost:8097/api/requests" @{ Authorization = "Bearer $petrov" }
    Check ($a1 -and $a1.Status -eq 200 -and @(401, 403) -contains $a2.Status) "the page lets in a person who decides, and not petrov, who does not"
    # petrova жмёт кнопку — сервер отказывает и чтению; базы здесь нет, и видно,
    # что до неё дело не дошло. Пустила — сервер идёт в базу снова.
    function Stop([string] $body) {
        return [int] (Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8097/api/stop" -ContentType "application/json" -Body $body -Headers @{ Authorization = "Bearer $petrova" }).StatusCode
    }
    function Asked {
        $call = '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"query","arguments":{"sql":"SELECT 1"}}}'
        return [string] (Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8444/mcp" -ContentType "application/json" -Body $call -Headers @{ Authorization = "Bearer $petrov"; Accept = $accept }).Content
    }
    $stop = Stop '{"stop": true, "comment": "wrong prices"}'
    $said = Asked
    $ErrorActionPreference = "Continue"
    $checked = @(& (Join-Path $programs "esmcp.exe") -config $onecConf -check 2>&1 | ForEach-Object { [string] $_ }) -join "`n"
    $ErrorActionPreference = "Stop"
    Check ($stop -eq 200 -and $said.Contains("petrova has stopped all agents (") -and $said.Contains("wrong prices") -and $checked.Contains("the agents are stopped: petrova has stopped them")) "petrova stops the agents with one button, at both servers: $said"
    $again = Stop '{"stop": true}'
    $go = Stop '{"stop": false}'
    $said = Asked
    Check ($again -eq 409 -and $go -eq 200 -and -not $said.Contains("stopped all agents")) "she lets them go on: $said"
    # Свой ключ у агента (п. 146): в файле для машины того, кто решает, — токен
    # его агента: сервер базы с ним пускает, страница одобрений — нет. Файл с
    # токеном самого человека команда не пишет.
    $listWas = [IO.File]::ReadAllText($users)
    $herFile = Join-Path $work "smirnova.essetup"
    $null = & $esgate users add -file $users -name smirnova -access "approve,view" -sees "*" -setup $herFile -gateway https://localhost:8443
    Check ($LASTEXITCODE -ne 0 -and [IO.File]::ReadAllText($users) -eq $listWas -and -not (Test-Path $herFile)) "a token that opens the pages for people does not go into the file for a machine"
    $hers = @(& $esgate users add -file $users -name smirnova -access "approve,view" -sees "*" -agent-access pg-shop -setup $herFile -gateway https://localhost:8443 -mcp pg-shop:8444)
    $code = $LASTEXITCODE
    $f = [IO.File]::ReadAllText($herFile) | ConvertFrom-Json
    Check ($code -eq 0 -and $hers.Count -eq 1 -and $hers[0] -cmatch '^estk_[A-Za-z0-9_-]{43}$' -and $f.name -eq "smirnova-agent" -and $f.token -cne $hers[0] -and
        (@($f.mcp) -join ",") -eq "pg-shop:8444") "one command puts a person and their agent on the list, and the file holds the agent's token"
    for ($i = 0; $i -lt 30; $i++) {
        $h1 = (Fetch "https://localhost:8097/api/requests" @{ Authorization = "Bearer $($hers[0])" }).Status
        $g1 = [int] (Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8444/mcp" -ContentType "application/json" -Body $init -Headers @{ Authorization = "Bearer $($f.token)"; Accept = $accept }).StatusCode
        if ($h1 -eq 200 -and $g1 -eq 200) { break }
        Start-Sleep -Seconds 1
    }
    $h2 = [int] (Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "https://localhost:8444/mcp" -ContentType "application/json" -Body $init -Headers @{ Authorization = "Bearer $($hers[0])"; Accept = $accept }).StatusCode
    $g2 = (Fetch "https://localhost:8097/api/requests" @{ Authorization = "Bearer $($f.token)" }).Status
    $g3 = (Fetch "https://localhost:8096/api/me" @{ Authorization = "Bearer $($f.token)" }).Status
    Check ($h1 -eq 200 -and $g1 -eq 200 -and $h2 -eq 401 -and $g2 -eq 401 -and $g3 -eq 401) "the token of the file opens the server of the database and no page for people; her own is the other way round ($h1 $g1 $h2 $g2 $g3)"
    foreach ($n in @("smirnova-agent", "smirnova")) { $null = & $esgate users revoke -file $users -name $n }
    Check ([IO.File]::ReadAllText($users) -eq $listWas) "smirnova is off the list again"
    # Ещё раз — без параметров, а потом с настройками, написанными заново:
    # одобрения остаются.
    $before = Texts
    $pageText = [IO.File]::ReadAllText($pageConf)
    $r = Script "powershell.exe" $mcp @("-Name", "pg-shop", "-Bin", $Bin)
    Check ($r.Code -eq 0 -and (Texts) -eq $before -and [IO.File]::ReadAllText($pageConf) -eq $pageText -and
        (Get-CimInstance Win32_Service -Filter "Name='esapprove'").ProcessId -eq $svc.ProcessId -and (Running "esmcp-pg-shop")) "run again without parameters, it keeps the approvals and does not restart the page"
    # Решать некому (п. 147): решает одна petrova, а агент — её. Скрипт говорит
    # это в конце, и сервер работает.
    $listWas = [IO.File]::ReadAllText($users)
    $rulesWas = [IO.File]::ReadAllText($rulesPath)
    $null = & $esgate users add -file $users -name petrova-agent -access pg-shop -owner petrova
    $null = & $esgate users access -file $users -name ivanov -access llm
    $rf = $rulesWas | ConvertFrom-Json
    $rf.groups | Where-Object { $_.name -eq "pg-shop-writers" } | ForEach-Object { $_.people = @($_.people) + "petrova-agent" }
    [IO.File]::WriteAllText($rulesPath, (ConvertTo-Json $rf -Depth 10))
    $r = Script "powershell.exe" $mcp @("-Name", "pg-shop", "-Bin", $Bin)
    $flat = $r.Text -replace '\s+', ''
    Check ($r.Code -eq 0 -and (Running "esmcp-pg-shop") -and ([regex]::Matches($flat, "nobodycandecideon")).Count -eq 2 -and
        $flat.Contains("WARNING:nobodycandecideonchangesofmorethan50rowsbypetrova-agent:petrovahasapprove,butitistheirownagent") -and
        $flat.Contains("WARNING:achangethatnobodycandecideonwaits24hoursandisclosed.")) "at the end the script names the agent on whose changes nobody can decide, and why; the server runs"
    [IO.File]::WriteAllText($users, $listWas)
    [IO.File]::WriteAllText($rulesPath, $rulesWas)
    $r = Script "pwsh" $mcp @("-Name", "pg-shop", "-Settings", $pgSettings, "-Title", $title, "-Bin", $Bin)
    $mc = [IO.File]::ReadAllText($mcpConf) | ConvertFrom-Json
    Check ($r.Code -eq 0 -and $mc.approvals.gateway_key -eq $pagePub -and $mc.approvals.url -eq "https://localhost:8097/" -and (Running "esmcp-pg-shop") -and (Running "esapprove")) "settings written anew from the office's file keep the approvals"

    # 5d. -Force с локальной моделью, под PowerShell 7: настройки заново, три
    # обычных маршрута с адресом локальной модели; серверы действий на
    # странице остаются.
    $r = Script "pwsh" $install @("-Bin", $Bin, "-Force", "-LocalModel", "http://localhost:18080/")
    $routes = @($r.Text -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -like "route *" })
    $want = @($defaults | ForEach-Object { if ($_ -like "route /anthropic *") { "$_, private requests -> http://localhost:18080" } else { "$_, private requests -> http://localhost:18080/v1" } })
    Check ($routes.Count -eq 3 -and ($routes -join "`n") -eq ($want -join "`n")) "-LocalModel on new settings: the three routes of the gateway, each with the local model"
    $g = [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json
    Check (-not $g.PSObject.Properties["private"]) "without a key and words there is no private section"
    $v = [IO.File]::ReadAllText($viewConf) | ConvertFrom-Json
    Check (@($v.actions).Count -eq 2 -and $v.actions[0].name -eq $title -and (Running "esgate") -and (Running "esview")) "-Force keeps the servers of install-mcp.ps1 on the page"

    # 5e. Удаление серверов.
    foreach ($n in @("pg-shop", "1c-trade")) {
        $r = Script "powershell.exe" $mcp @("-Name", $n, "-Remove")
        Check ($r.Code -eq 0) "install-mcp.ps1 -Name $n -Remove exits with 0"
    }
    for ($i = 0; $i -lt 30 -and @(Get-Service -Name "esmcp-*" -ErrorAction SilentlyContinue).Count -gt 0; $i++) { Start-Sleep -Seconds 1 }
    Check (@(Get-Service -Name "esmcp-*" -ErrorAction SilentlyContinue).Count -eq 0 -and @(Get-NetFirewallRule -DisplayName "evidencestore esmcp-*" -ErrorAction SilentlyContinue).Count -eq 0) "the servers' services and firewall rules are gone"
    Check ((Test-Path $mcpConf) -and -not (Test-Path (Join-Path $programs "esmcp.exe"))) "their data stays, the program is removed with the last of them"
    for ($i = 0; $i -lt 30 -and (Get-Service -Name "esapprove" -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Seconds 1 }
    Check (-not (Get-Service -Name "esapprove" -ErrorAction SilentlyContinue) -and -not (Test-Path (Join-Path $programs "esapprove.exe")) -and (Test-Path $pageConf) -and
        @(Get-NetFirewallRule -DisplayName "evidencestore esapprove" -ErrorAction SilentlyContinue).Count -eq 0) "the page of approvals goes with the last server, and its data stays"

    # 5f. essetup.exe — та же настройка машины сотрудника одной программой
    # (cmd/essetup): файл сотрудника пишет esgate users add -setup, программа
    # берёт его из своей папки. Проверка идёт от администратора: прав она не
    # просит и клавишу в конце не ждёт.
    $kimDir = Join-Path $work "kim"
    $home3 = Join-Path $work "home3"
    $null = New-Item -ItemType Directory $kimDir, (Join-Path $home3 ".codex")
    $codex3 = Join-Path $home3 ".codex\config.toml"
    $own3 = "# мой файл`nmodel_provider = `"openai`"`n`n[mcp_servers.own]`nurl = `"https://own.example/mcp`"`nbearer_token_env_var = `"OWN_TOKEN`"`n"
    [IO.File]::WriteAllText($codex3, $own3, [Text.UTF8Encoding]::new($false))
    Copy-Item (Join-Path $Bin "essetup.exe") $kimDir
    $essetup = Join-Path $kimDir "essetup.exe"
    $kimFile = Join-Path $kimDir "kim.essetup"
    $kim = (& $esgate users add -file $users -name kim -access llm -department Sales -setup $kimFile -gateway https://localhost:8443 -ca (Join-Path $office "office-ca.crt") | Select-Object -Last 1).Trim()
    Check ($LASTEXITCODE -eq 0 -and $kim -cmatch '^estk_[A-Za-z0-9_-]{43}$' -and (Test-Path $kimFile)) "esgate users add -setup prints the token and writes the employee's file"
    # Машина сейчас настроена скриптом (ivanov): программа убирает сделанное им.
    $r = Exe $essetup @("-remove", "-user-home", $home3)
    Check ($r.Code -eq 0 -and -not (Test-Path $ccFile) -and -not [Environment]::GetEnvironmentVariable("ES_TOKEN", "Machine")) "essetup.exe -remove takes away the settings and the token the script put"
    Check (@(Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Thumbprint -eq $officeCA.Thumbprint }).Count -eq 0 -and $r.Text -match 'removed the CA') "and the CA the script added"
    Check ([IO.File]::ReadAllText($codex3) -eq $own3) "a config.toml without the provider is left as it was"
    # Двойной щелчок: программа без параметров, файл сотрудника рядом.
    $r = Exe $essetup @()
    Check ($r.Code -eq 0 -and $r.Text -match 'as kim' -and -not $r.Text.Contains($kim)) "essetup.exe with the employee's file next to it exits with 0 and does not show the token"
    Check ($r.Text -match 'the gateway answers: ok') "it reaches the gateway over TLS with the CA from the file, which it added itself"
    Check ($r.Text -notmatch 'Press Enter') "started from a window that stays, it does not wait for a key"
    $root3 = @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Thumbprint -eq $officeCA.Thumbprint })
    Check ($root3.Count -eq 1 -and $root3[0].FriendlyName -eq "evidencestore gateway CA") "the CA is among the machine's trusted roots, under the same name the script gives"
    $cc3 = [IO.File]::ReadAllText($ccFile) | ConvertFrom-Json
    Check ($cc3.env.ANTHROPIC_BASE_URL -eq "https://localhost:8443/anthropic" -and $cc3.env.ANTHROPIC_CUSTOM_HEADERS -eq "x-es-token: $kim" -and
        $cc3.env.CLAUDE_CODE_GATEWAY_HINT_HEADERS -eq "1" -and (@($cc3.allowedProviders) -join ",") -eq "customEndpoint" -and
        -not $cc3.PSObject.Properties["managedMcpServers"]) "Claude Code's managed settings name the gateway and the token of the file"
    Check ([IO.File]::ReadAllBytes($ccFile)[0] -eq [byte][char]'{') "the managed settings file has no byte order mark"
    Check ([Environment]::GetEnvironmentVariable("ES_TOKEN", "Machine") -eq $kim) "ES_TOKEN is in the machine's environment"
    # Профиль — того, кто запустил: здесь это учётная запись проверки.
    $codexMine = Join-Path $env:USERPROFILE ".codex\config.toml"
    $tomlMine = [IO.File]::ReadAllText($codexMine)
    Check ($tomlMine.StartsWith("model_provider = `"esgate`"`n") -and $tomlMine -match 'base_url = "https://localhost:8443/chatgpt"') "Codex of whoever started the program gets the provider"
    # Тот же файл — в названный профиль, с серверами MCP параметрами.
    $r = Exe $essetup @("-gateway", "https://localhost:8443", "-token", $kim, "-ca-cert", (Join-Path $office "office-ca.crt"), "-user-home", $home3, "-mcp", "pg-shop:8444", "-codex-route", "openai", "-no-pause")
    $toml3 = [IO.File]::ReadAllText($codex3)
    Check ($r.Code -eq 0 -and $toml3.StartsWith("model_provider = `"esgate`"`n# мой файл`n") -and $toml3 -match 'base_url = "https://localhost:8443/openai"' -and
        $toml3 -match '(?s)\[mcp_servers\.pg-shop\]\s*url = "https://localhost:8444/mcp"\s*bearer_token_env_var = "ES_TOKEN"' -and
        $toml3 -match '(?s)\[mcp_servers\.own\]\s*url = "https://own.example/mcp"\s*bearer_token_env_var = "OWN_TOKEN"') "with parameters: the named profile, the route and the MCP server; the person's own server stays, in UTF-8"
    Check ($r.Text -match 'warning: the MCP server pg-shop did not answer') "a server that does not answer is a warning, not a refusal"
    Check ([IO.File]::ReadAllText("$codex3.bak") -eq $own3) "the previous config.toml stays next to it"
    $cc3 = [IO.File]::ReadAllText($ccFile) | ConvertFrom-Json
    Check ($cc3.managedMcpServers."pg-shop".url -eq "https://localhost:8444/mcp" -and $cc3.managedMcpServers."pg-shop".headers.Authorization -eq "Bearer $kim") "Claude Code gets the server with the token"
    $again = Exe $essetup @("-gateway", "https://localhost:8443", "-token", $kim, "-ca-cert", (Join-Path $office "office-ca.crt"), "-user-home", $home3, "-mcp", "pg-shop:8444", "-codex-route", "openai", "-no-pause")
    Check ($again.Code -eq 0 -and [IO.File]::ReadAllText($codex3) -eq $toml3 -and $again.Text -match 'among the trusted roots already') "essetup.exe run again leaves config.toml as it was"
    $r = Exe $essetup @("-remove", "-user-home", $home3)
    # Прежний model_provider человека — в config.toml.bak: настройка его заменила.
    Check ($r.Code -eq 0 -and [IO.File]::ReadAllText($codex3) -eq $own3.Replace("model_provider = `"openai`"`n", "")) "essetup.exe -remove leaves in config.toml what the person had"
    $r = Exe $essetup @("-remove")
    Check ($r.Code -eq 0 -and [IO.File]::ReadAllText($codexMine) -notmatch 'esgate') "and takes the provider out of the profile of whoever started it"
    # Дальше — удаление скриптом: оно убирает то, что положила программа.
    $r = Exe $essetup @("-user-home", $home3)
    Check ($r.Code -eq 0 -and (Test-Path $ccFile) -and [Environment]::GetEnvironmentVariable("ES_TOKEN", "Machine") -eq $kim) "the machine is set up by the program again"

    # 5g. Групповая политика: папка с файлами сотрудников (gpo-share.ps1) и
    # сценарий входа essetup-logon.cmd, который идёт от имени самого человека
    # и без прав администратора (essetup.exe -user). Человек — учётная запись
    # машины без прав администратора; его файл читает только он, чужой — нет.
    $gpoDir = Join-Path $env:SystemDrive "es-gpo-check"
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $gpoDir
    $null = New-Item -ItemType Directory $gpoDir
    Copy-Item (Join-Path $Bin "essetup.exe"), (Join-Path $root "deploy\windows\essetup-logon.cmd") $gpoDir
    $gpoUser = "esgpo"
    $gpoPass = ConvertTo-SecureString ("Es-" + [guid]::NewGuid().ToString("N") + "-a1") -AsPlainText -Force
    $null = New-LocalUser -Name $gpoUser -Password $gpoPass -AccountNeverExpires -PasswordNeverExpires
    Add-LocalGroupMember -SID "S-1-5-32-545" -Member $gpoUser
    $gpoSid = (Get-LocalUser $gpoUser).SID.Value
    $gpoToken = (& $esgate users add -file $users -name $gpoUser -access llm -setup (Join-Path $gpoDir "$gpoUser.essetup") -gateway https://localhost:8443 -observe | Select-Object -Last 1).Trim()
    Check ($LASTEXITCODE -eq 0 -and $gpoToken -cmatch '^estk_') "esgate users add -setup -observe writes the file of the person into the shared folder"
    $null = & $esgate users add -file $users -name nobodyhere -access llm -setup (Join-Path $gpoDir "nobodyhere.essetup") -gateway https://localhost:8443
    $r = Script "powershell.exe" (Join-Path $root "deploy\windows\gpo-share.ps1") @("-Folder", $gpoDir, "-Domain", $env:COMPUTERNAME, "-Share", 'escheck$')
    Check ($r.Code -eq 0 -and $r.Text -match "esgpo\.essetup: read by .*\\esgpo only" -and $r.Text -match 'nobodyhere\.essetup: .*nobodyhere is not an account' -and
        $r.Text -match '1 of 2 employees') "gpo-share.ps1 gives each file to its account and names the file without one"
    $sidsOf = { param($path) @((Get-Acl -LiteralPath $path).Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique) -join "," }
    Check ((& $sidsOf (Join-Path $gpoDir "esgpo.essetup")) -eq ((@("S-1-5-18", "S-1-5-32-544", $gpoSid) | Sort-Object) -join ",")) "the person's file: SYSTEM, administrators and the person only"
    Check ((& $sidsOf (Join-Path $gpoDir "nobodyhere.essetup")) -eq "S-1-5-18,S-1-5-32-544") "a file without an account: SYSTEM and administrators only"
    Check ((& $sidsOf (Join-Path $gpoDir "essetup.exe")) -eq "S-1-5-11,S-1-5-18,S-1-5-32-544") "essetup.exe: everyone who signs in reads it"
    $share = Get-SmbShare -Name 'escheck$'
    Check ($share.Path -eq $gpoDir -and "$($share.FolderEnumerationMode)" -eq "AccessBased") "the share, with access-based enumeration"
    # Сценарий входа — от имени человека, через общую папку, как его запустит
    # Windows при входе: заданием планировщика с его паролем (вход пакетным
    # заданием — право, которое ему даётся здесь же; прав администратора у
    # него нет). Планировщик загружает его профиль, как вход в Windows.
    $plain = [Net.NetworkCredential]::new("", $gpoPass).Password
    $rights = Join-Path $work "rights.inf"
    & secedit.exe /export /cfg $rights /areas USER_RIGHTS | Out-Null
    $inf = Get-Content -LiteralPath $rights
    if ($inf -match '^SeBatchLogonRight') {
        $inf = $inf -replace '^(SeBatchLogonRight\s*=.*)$', "`$1,*$gpoSid"
    } else {
        $inf = $inf -replace '^\[Privilege Rights\]$', "[Privilege Rights]`r`nSeBatchLogonRight = *$gpoSid"
    }
    Set-Content -LiteralPath $rights -Value $inf -Encoding Unicode
    $sec = & secedit.exe /configure /db (Join-Path $work "rights.sdb") /cfg $rights /areas USER_RIGHTS 2>&1
    if ($LASTEXITCODE -ne 0) { $sec | ForEach-Object { Write-Host "     $_" } }
    Check ($LASTEXITCODE -eq 0) "the person may log on as a batch job (secedit)"
    function AsPerson([string] $command) {
        $action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c $command" -WorkingDirectory $env:SystemRoot
        $null = Register-ScheduledTask -TaskName "es-gpo-check" -Action $action -User "$env:COMPUTERNAME\$gpoUser" -Password $plain -RunLevel Limited -Force
        Start-ScheduledTask -TaskName "es-gpo-check"
        $code = 267011
        for ($i = 0; $i -lt 240; $i++) {
            Start-Sleep -Milliseconds 500
            $info = Get-ScheduledTaskInfo -TaskName "es-gpo-check"
            $code = $info.LastTaskResult
            if ((Get-ScheduledTask -TaskName "es-gpo-check").State -ne "Running" -and $code -ne 267011 -and $code -ne 267009) { break }
        }
        Unregister-ScheduledTask -TaskName "es-gpo-check" -Confirm:$false
        Write-Host "     as $gpoUser`: cmd /c $command -> $code"
        return $code
    }
    $unc = "\\localhost\escheck$"
    $code = AsPerson "`"$unc\essetup-logon.cmd`""
    $gpoProfile = Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $gpoSid }
    $gpoHome = if ($gpoProfile) { $gpoProfile.LocalPath } else { Join-Path (Split-Path $env:USERPROFILE) $gpoUser }
    $gpoLog = Join-Path $gpoHome "AppData\Local\evidencestore\essetup.log"
    if (Test-Path $gpoLog) {
        Get-Content -Encoding UTF8 $gpoLog | ForEach-Object { Write-Host "     $_" }
    } else {
        # Что видит человек: для разбора отказа.
        $diag = Join-Path $env:SystemDrive "es-gpo-diag"
        $null = New-Item -ItemType Directory -Force $diag
        & icacls.exe $diag /grant "*S-1-5-11:(OI)(CI)M" | Out-Null
        $null = AsPerson "(whoami & echo %USERPROFILE% %LOCALAPPDATA% & dir $unc & if exist `"$unc\$gpoUser.essetup`" echo the file is there) > `"$diag\out.txt`" 2>&1"
        if (Test-Path "$diag\out.txt") { Get-Content "$diag\out.txt" | ForEach-Object { Write-Host "     diag: $_" } }
    }
    Check ($code -eq 0 -and (Test-Path $gpoLog)) "essetup-logon.cmd run as the person from the share exits with 0 and leaves its log"
    $gpoText = [IO.File]::ReadAllText($gpoLog)
    Check ($gpoText -match 'the gateway answers: ok' -and $gpoText -match 'go to their models themselves' -and -not $gpoText.Contains($gpoToken)) "the log: observation is set up, the gateway answers, no token on the screen"
    $ccUser = [IO.File]::ReadAllText((Join-Path $gpoHome ".claude\settings.json")) | ConvertFrom-Json
    Check ($ccUser.env.OTEL_EXPORTER_OTLP_HEADERS -eq "x-es-token=$gpoToken" -and $ccUser.env.OTEL_EXPORTER_OTLP_LOGS_ENDPOINT -eq "https://localhost:8443/otel/v1/logs" -and
        -not $ccUser.PSObject.Properties["allowedProviders"]) "the person's own Claude Code settings: observation with their token"
    $tomlUser = [IO.File]::ReadAllText((Join-Path $gpoHome ".codex\config.toml"))
    Check ($tomlUser.Contains("[otel]") -and $tomlUser.Contains("`"x-es-token`" = `"$gpoToken`"")) "the person's own config.toml: the [otel] table with their token"
    Check ([Environment]::GetEnvironmentVariable("ES_TOKEN", "Machine") -eq $kim) "nothing of the machine's changes: ES_TOKEN is as it was"
    # Чужой файл человек не читает и через общую папку.
    $code = AsPerson "type `"$unc\nobodyhere.essetup`" >nul 2>nul && exit 0 || exit 5"
    Check ($code -eq 5) "the person does not read someone else's file"
    Remove-SmbShare -Name 'escheck$' -Force

    # 5h. Расширение браузера (п. 123): шлюз с ключом расширения раздаёт его
    # (updates.xml и CRX); essetup -user называет host native messaging
    # браузерам в реестре человека (HKCU) и кладёт копию себя в его профиль;
    # копия отвечает расширению адресом шлюза и токеном так, как спрашивает
    # Chrome; -user -remove убирает всё. Сама установка расширения политикой —
    # в задаче browser (Linux): Chrome под Windows ставит расширение не из
    # магазина только на машине домена.
    $browserKey = Join-Path $data "esgate\keys\browser.pem"
    $r = Exe $esgate @("browser", "-key", $browserKey, "-new", "-gateway", "https://localhost:8443")
    $extId = ([regex]::Match($r.Text, 'extension ID: ([a-p]{32})')).Groups[1].Value
    Check ($r.Code -eq 0 -and $extId -ne "" -and $r.Text.Contains("$extId;https://localhost:8443/browser/updates.xml")) "esgate browser creates the extension's key and names the line of the group policy"
    $g = [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json
    $g | Add-Member -Force -NotePropertyName browser_key -NotePropertyValue $browserKey
    [IO.File]::WriteAllText($gateConf, ($g | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
    Restart-Service esgate
    $up = $null
    for ($i = 0; $i -lt 30; $i++) {
        $up = Fetch "https://localhost:8443/browser/updates.xml"
        if ($up.Status -eq 200) { break }
        Start-Sleep -Milliseconds 500
    }
    Check ($up.Status -eq 200 -and $up.Text.Contains("appid='$extId'") -and $up.Text.Contains("codebase='https://localhost:8443/browser/extension.crx'")) "the gateway serves updates.xml of its extension"
    $crx = Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck "https://localhost:8443/browser/extension.crx"
    Check ($crx.StatusCode -eq 200 -and [Text.Encoding]::ASCII.GetString($crx.RawContentStream.ToArray(), 0, 4) -eq "Cr24") "and the CRX"
    $brSetup = Join-Path $work "brivanov.essetup"
    $null = & $esgate users add -file $users -name brivanov -access llm -setup $brSetup -gateway https://localhost:8443
    $r = Exe $essetup @("-user", "-file", $brSetup, "-no-claude-code", "-no-codex", "-no-pause")
    $chromeKey = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\evidencestore.browser"
    $edgeKey = "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\evidencestore.browser"
    $hostManifest = if (Test-Path $chromeKey) { (Get-Item $chromeKey).GetValue("") } else { "" }
    Check ($r.Code -eq 0 -and $r.Text.Contains("the browser: the extension $extId") -and $hostManifest -ne "" -and (Test-Path $edgeKey) -and
        (Get-Item $edgeKey).GetValue("") -eq $hostManifest) "essetup -user names the host to Chrome and Edge in the person's registry"
    $hm = [IO.File]::ReadAllText($hostManifest) | ConvertFrom-Json
    Check ($hm.path -eq (Join-Path $env:LOCALAPPDATA "evidencestore\essetup.exe") -and (Test-Path $hm.path) -and @($hm.allowed_origins)[0] -eq "chrome-extension://$extId/") "the host is a copy of essetup in the person's profile, for this extension only"
    function AskHost([string] $origin) {
        $psi = [Diagnostics.ProcessStartInfo]::new($hm.path, "$origin --parent-window=0")
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.UseShellExecute = $false
        $p = [Diagnostics.Process]::Start($psi)
        $q = [Text.Encoding]::UTF8.GetBytes('{"get":"config"}')
        $p.StandardInput.BaseStream.Write([BitConverter]::GetBytes([uint32]$q.Length), 0, 4)
        $p.StandardInput.BaseStream.Write($q, 0, $q.Length)
        $p.StandardInput.Close()
        $ms = [IO.MemoryStream]::new()
        $p.StandardOutput.BaseStream.CopyTo($ms)
        $p.WaitForExit()
        $out = $ms.ToArray()
        if ($out.Length -lt 4 -or [BitConverter]::ToUInt32($out, 0) -ne $out.Length - 4) { return $null }
        return [Text.Encoding]::UTF8.GetString($out, 4, $out.Length - 4) | ConvertFrom-Json
    }
    $reply = AskHost "chrome-extension://$extId/"
    Check ($null -ne $reply -and $reply.gateway -eq "https://localhost:8443" -and $reply.token -cmatch '^estk_') "the host answers the extension with the gateway's address and the person's token"
    $reply = AskHost "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"
    Check ($null -ne $reply -and -not $reply.PSObject.Properties["token"] -and $reply.error) "and another extension with a refusal"
    $r = Exe $essetup @("-user", "-remove", "-no-pause")
    Check ($r.Code -eq 0 -and -not (Test-Path $chromeKey) -and -not (Test-Path $edgeKey) -and -not (Test-Path (Join-Path $env:LOCALAPPDATA "evidencestore\browser.json"))) "essetup -user -remove takes the host and the token away"

    # 6. Удаление.
    $r = Script "powershell.exe" $install @("-Remove")
    Check ($r.Code -eq 0) "install-server.ps1 -Remove exits with 0"
    # Удалённая служба уходит, когда закрыты все её описатели.
    for ($i = 0; $i -lt 30 -and @(Get-Service -Name "esgate", "esview", "escollect-llm-gate" -ErrorAction SilentlyContinue).Count -gt 0; $i++) { Start-Sleep -Seconds 1 }
    Check (@(Get-Service -Name "esgate", "esview", "escollect-llm-gate" -ErrorAction SilentlyContinue).Count -eq 0) "the services are deleted"
    Check (@(Get-NetFirewallRule -DisplayName "evidencestore *" -ErrorAction SilentlyContinue).Count -eq 0 -and -not (Test-Path $programs)) "the firewall rules and the programs are gone"
    Check ((Test-Path $users) -and (Test-Path (Join-Path $data "esgate\keys\gate.key"))) "the data stays"
    $r = Script "powershell.exe" $client @("-Remove", "-UserHome", $home2)
    Check ($r.Code -eq 0 -and -not (Test-Path $ccFile) -and -not [Environment]::GetEnvironmentVariable("ES_TOKEN", "Machine")) "setup-client.ps1 -Remove takes the settings and the token away"
    Check (@(Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Thumbprint -eq $officeCA.Thumbprint }).Count -eq 0) "and the CA it added"
    $toml = [IO.File]::ReadAllText($codex)
    Check ($toml -notmatch 'esgate' -and $toml.Contains("[profiles.fast]") -and $toml.Contains("# мой файл")) "config.toml keeps everything but the provider"
    Check ($toml -notmatch 'mcp_servers\.pg-shop' -and $toml -notmatch 'ES_TOKEN' -and $toml -match '(?s)\[mcp_servers\.own\]\s*url = "https://own.example/mcp"') "and but the MCP servers of ES_TOKEN; the person's own server stays"

    # 7. esmcp службой — командами docs/postgres.md («On Windows»). Базы нет:
    # сервер слушает и без неё (роль проверяется при соединении).
    $md = Join-Path $env:ProgramData "esmcp"
    $mp = Join-Path $env:ProgramFiles "esmcp"
    $null = New-Item -ItemType Directory -Force $mp, $md
    & icacls.exe $md /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    $null = New-Item -ItemType Directory -Force "$md\keys", "$md\receipts", "$md\log", "$md\tls"
    Copy-Item (Join-Path $Bin "esmcp.exe"), (Join-Path $Bin "esreceipt.exe") $mp
    & "$mp\esreceipt.exe" keygen -key "$md\keys\esmcp.key" | Out-Null
    $tok = (& "$mp\esmcp.exe" -new-token | Out-String)
    $botToken = ([regex]::Match($tok, 'estk_[A-Za-z0-9_-]{43}')).Value
    $botSum = ([regex]::Match($tok, '(?m)token_sha256[^:]*:\s*([0-9a-f]{64})')).Groups[1].Value
    Check ($botToken -ne "" -and $botSum -ne "") "esmcp -new-token prints a token and its hash"
    [IO.File]::WriteAllText("$md\mcp.json", (@{
                dsn = "host=127.0.0.1 port=9 user=esmcp_bot dbname=shop sslmode=disable"; listen = "127.0.0.1:8444"
                agents = @(@{ name = "nightly-report"; token_sha256 = $botSum })
                service = "pg-shop"; policy = "rules.json"
                receipts = "receipts/receipts.jsonl"; key = "keys/esmcp.key"; log = "log/esmcp.log"
            } | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText("$md\rules.json", '{"rules": [{"service": "pg-shop", "who": "*", "access": "read"}]}', [Text.UTF8Encoding]::new($false))
    $chk = (& "$mp\esmcp.exe" -config "$md\mcp.json" -check | Out-String)
    Check ($LASTEXITCODE -eq 0 -and $chk -match 'rule 1: everyone the server lets in -> read: reads of up to 200 rows') "esmcp -check prints the rules of the server"
    $null = New-Service esmcp -BinaryPathName "`"$mp\esmcp.exe`" -config `"$md\mcp.json`"" -StartupType Automatic
    & sc.exe config esmcp obj= "NT SERVICE\esmcp" | Out-Null
    & sc.exe failure esmcp reset= 3600 actions= restart/2000/restart/10000/restart/60000 | Out-Null
    & sc.exe failureflag esmcp 1 | Out-Null
    foreach ($g2 in @(@($md, "RX"), @("$md\mcp.json", "R"), @("$md\rules.json", "R"), @("$md\keys", "(OI)(CI)M"), @("$md\keys\esmcp.key", "R"),
            @("$md\receipts", "(OI)(CI)M"), @("$md\log", "(OI)(CI)M"), @("$md\tls", "(OI)(CI)RX"))) {
        & icacls.exe $g2[0] /grant "NT SERVICE\esmcp:$($g2[1])" | Out-Null
        Check ($LASTEXITCODE -eq 0) "icacls $($g2[0]) $($g2[1])"
    }
    try { Start-Service esmcp } catch { Write-Host "     $($_.Exception.Message)" }
    Start-Sleep -Seconds 3
    $mlog = "$md\log\esmcp.log"
    if (-not (Running "esmcp") -and (Test-Path $mlog)) { Get-Content -Encoding UTF8 $mlog | ForEach-Object { Write-Host "     $_" } }
    Check (Running "esmcp") "esmcp runs as a service"
    Check ((Get-CimInstance Win32_Service -Filter "Name='esmcp'").StartName -eq "NT SERVICE\esmcp") "esmcp runs as NT SERVICE\esmcp"
    Check ((Fetch "http://127.0.0.1:8444/healthz").Text.Trim() -eq "ok") "esmcp answers /healthz"
    $init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}'
    $r1 = Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "http://127.0.0.1:8444/mcp" -ContentType "application/json" -Body $init `
        -Headers @{ Authorization = "Bearer $botToken"; Accept = "application/json, text/event-stream" }
    Check ($r1.StatusCode -eq 200 -and ([string]$r1.Content).Contains('"serverInfo"')) "an agent's token opens an MCP session"
    $r2 = Invoke-WebRequest -UseBasicParsing -SkipHttpErrorCheck -Method Post -Uri "http://127.0.0.1:8444/mcp" -ContentType "application/json" -Body $init
    Check ($r2.StatusCode -eq 401) "without a token esmcp answers 401"
    Check ((Shared $mlog).Contains("esmcp is listening") -and (Shared $mlog).Contains("database is unreachable")) "esmcp logs to its file"
    Stop-Service esmcp
    Check ((Get-Service esmcp).Status -eq "Stopped" -and (Shared $mlog).Contains("esmcp is stopping")) "esmcp stops on the service manager's word"
    & sc.exe delete esmcp | Out-Null
} catch {
    Dump
    throw
} finally {
    Stop-Process -Id $model.Id -Force -ErrorAction SilentlyContinue
}
Write-Host "windows-check: all checks passed"
exit 0
