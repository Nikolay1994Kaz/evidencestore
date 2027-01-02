# Офис одной командой (deploy/windows/install.cmd и install.ps1) — на чистой
# Windows, от файла ответов до удаления (CI: windows-2025, администратор; на
# своей машине — только на одноразовой: скрипт ставит службы):
#
#   pwsh scripts/windows-office.ps1 -Bin dist
#
# -Bin — папка с программами (esgate.exe, esview.exe, esreceipt.exe,
# esmcp.exe, esapprove.exe, essetup.exe, escollect.exe). Нужен PowerShell 7,
# установщики идут под Windows PowerShell 5.1, как у администратора офиса.
#
# Что проверяется: образец ответов — чистым текстом и годится сам; неверный
# ответ — отказ до первой записи; шлюз, страница, система с HTTP API с
# одобрениями — одним запуском, токены повторены в конце; файл сотрудника сам
# называет серверы из его прав; личное уходит своей модели; -Status видит
# остановленную службу; повтор с теми же ответами не трогает ничего, с новыми —
# только новое; вписанное в настройки рукой остаётся, а кого звать, названо один
# раз, у шлюза; мастер по ответам человека добавляет базу (с PostgreSQL на
# машине — и роль в ней); install-store.ps1 пишет список для хранилища, берёт
# его набор и ставит сборщик; -Update и -Remove. Что умеют сами установщики —
# scripts/windows-check.ps1; то же на Linux — scripts/office-check.py.
param([Parameter(Mandatory = $true)] [string] $Bin)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3

$root = Split-Path $PSScriptRoot
$Bin = (Resolve-Path $Bin).ProviderPath
$work = Join-Path ([IO.Path]::GetTempPath()) "es-windows-office"
$data = Join-Path $env:ProgramData "evidencestore"
$programs = Join-Path $env:ProgramFiles "evidencestore"
if ((Test-Path $data) -or (Get-Service -Name "esgate" -ErrorAction SilentlyContinue)) { throw "evidencestore is here already ($data): this check is for a disposable machine" }
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $work
$null = New-Item -ItemType Directory $work

function Check([bool] $ok, [string] $what) {
    if (-not $ok) { throw "FAILED: $what" }
    Write-Host "ok   $what"
}

# Office — install.cmd с параметрами, как его запустит администратор из cmd;
# answers — что он наберёт в мастере, построчно.
function Office([string[]] $arguments, [string[]] $answers = @()) {
    Write-Host "---- install.cmd $($arguments -join ' ')"
    $modules = $env:PSModulePath
    $env:PSModulePath = [Environment]::GetEnvironmentVariable("PSModulePath", "Machine")
    $eap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = ($answers -join "`r`n") + "`r`n" | & cmd.exe /d /c (Join-Path $kit "install.cmd") @arguments 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally { $env:PSModulePath = $modules; $ErrorActionPreference = $eap }
    $out | ForEach-Object { Write-Host "     $_" }
    return [pscustomobject]@{ Code = $code; Text = ($out -join "`n") }
}

# Store — install-store.ps1 под Windows PowerShell 5.1.
function Store([string[]] $arguments) {
    Write-Host "---- install-store.ps1 $($arguments -join ' ')"
    $modules = $env:PSModulePath
    $env:PSModulePath = [Environment]::GetEnvironmentVariable("PSModulePath", "Machine")
    $eap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $kit "install-store.ps1") @arguments 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally { $env:PSModulePath = $modules; $ErrorActionPreference = $eap }
    $out | ForEach-Object { Write-Host "     $_" }
    return [pscustomobject]@{ Code = $code; Text = ($out -join " ") -replace '\s+', ' ' }
}

function Running([string[]] $names) { return @(Get-Service -Name $names -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Running" }).Count -eq $names.Count }
function Pids { $o = @{}; foreach ($s in @(Get-CimInstance Win32_Service | Where-Object { $_.PathName -like "*evidencestore*" })) { $o[$s.Name] = $s.ProcessId }; return $o }
# Moved — службы, чей процесс сменился; звать как @(Moved ...).
function Moved($before) { $now = Pids; return @($before.Keys | Where-Object { $now[$_] -ne $before[$_] } | Sort-Object) }
function Waits([scriptblock] $cond) { for ($i = 0; $i -lt 40; $i++) { if (& $cond) { return $true }; Start-Sleep -Seconds 1 }; return $false }
# ByHand — правка файла настроек, как её сделал бы человек в редакторе.
function ByHand([string] $name, [scriptblock] $change) {
    $f = Join-Path $data $name
    $v = [IO.File]::ReadAllText($f) | ConvertFrom-Json
    $null = & $change $v
    [IO.File]::WriteAllText($f, ($v | ConvertTo-Json -Depth 12))
}
# Shared — текст файла, который другая программа держит открытым на запись:
# File.ReadAllText его не откроет.
function Shared([string] $path) {
    $f = [IO.FileStream]::new($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try { return [IO.StreamReader]::new($f, [Text.Encoding]::UTF8).ReadToEnd() } finally { $f.Dispose() }
}
# Seen — что получили подставная модель и система: она пишет этот файл и во
# время чтения.
function Seen { return Shared $seen }
function Setting([string] $name) { return ([IO.File]::ReadAllText((Join-Path $data $name)) | ConvertFrom-Json) }
function Ini([string] $name, [string] $text) { $f = Join-Path $work $name; [IO.File]::WriteAllText($f, $text.Replace("`r`n", "`n").Replace("`n", "`r`n")); return $f }

function Fetch([string] $uri, [hashtable] $headers, [string] $body) {
    $r = Invoke-WebRequest -UseBasicParsing -SkipCertificateCheck -SkipHttpErrorCheck -Method Post -Uri $uri -Headers $headers -ContentType "application/json" -Body ([Text.Encoding]::UTF8.GetBytes($body))
    return [pscustomobject]@{ Status = [int] $r.StatusCode; Text = [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) }
}

# Call — вызов инструмента агентом: ответ и отказ ли он.
function Call([string] $token, [int] $port, [string] $tool, $with) {
    $r = Fetch "https://localhost:$port/mcp" @{ Authorization = "Bearer $token"; Accept = "application/json, text/event-stream" } `
        (@{ jsonrpc = "2.0"; id = 1; method = "tools/call"; params = @{ name = $tool; arguments = $with } } | ConvertTo-Json -Depth 8)
    $text = @($r.Text -split "`n" | Where-Object { $_ -like "data: *" } | ForEach-Object { $_.Substring(6) }) + $r.Text | Select-Object -First 1
    if ($r.Status -ne 200) { return [pscustomobject]@{ Ok = $false; Text = "$($r.Status) $text" } }
    $v = $text | ConvertFrom-Json
    if (-not $v.PSObject.Properties["result"]) { return [pscustomobject]@{ Ok = $false; Text = $text } }
    return [pscustomobject]@{ Ok = -not ($v.result.PSObject.Properties["isError"] -and $v.result.isError); Text = (@($v.result.content | ForEach-Object { $_.text }) -join " ") }
}

# Папка, как распакованный архив выпуска.
$kit = Join-Path $work "evidencestore-office"
$null = New-Item -ItemType Directory $kit
Copy-Item (Join-Path $Bin "*.exe") $kit
Copy-Item (Join-Path $root "deploy\windows\*") $kit
Copy-Item -Recurse (Join-Path $root "configs\systems") (Join-Path $kit "systems")
foreach ($s in @("install.ps1", "install-store.ps1", "gpo-share.ps1")) {
    $tokens = $null
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $kit $s), [ref] $tokens, [ref] $errors)
    $odd = @($tokens | Where-Object { $_.Kind -ne "Comment" -and $_.Text -match '[^\x00-\x7f]' })
    foreach ($t in @($errors) + $odd) { Write-Host "     $($t.Extent.StartLineNumber): $t" }
    Check (@($errors).Count -eq 0 -and $odd.Count -eq 0) "$s parses, and has no letters outside ASCII but in comments"
}

# Своя модель и система с задачами (как Jira) — на 127.0.0.1:18080, в своём
# процессе; что пришло — в файл.
$seen = Join-Path $work "seen.log"
$stub = Join-Path $work "stub.ps1"
[IO.File]::WriteAllText($stub, @'
param($log)
$l = [System.Net.HttpListener]::new()
$l.Prefixes.Add("http://127.0.0.1:18080/")
$l.Start()
while ($true) {
    $ctx = $l.GetContext()
    $body = [IO.StreamReader]::new($ctx.Request.InputStream, [Text.Encoding]::UTF8).ReadToEnd()
    $path = $ctx.Request.Url.AbsolutePath
    # Проверка может читать файл в этот же миг: строка не теряется, а ждёт.
    $line = "$($ctx.Request.HttpMethod) $path auth=$($ctx.Request.Headers['Authorization']) $body`n"
    while ($true) { try { [IO.File]::AppendAllText($log, $line); break } catch { Start-Sleep -Milliseconds 20 } }
    $answer = switch -regex ($path) {
        '/models$' { '{"object":"list","data":[{"id":"bge-m3"},{"id":"office-model"}]}' }
        '/issue/SUP-1' { '{"key":"SUP-1","fields":{"summary":"Printer","priority":{"name":"Low"},"status":{"name":"To Do"},"updated":"2026-12-24T10:00:00.000+0500"}}' }
        default { '{"id":"c1","object":"chat.completion","created":1,"model":"office-model","choices":[{"index":0,"message":{"role":"assistant","content":"answered in the office"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":7}}' }
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes($answer)
    $ctx.Response.ContentType = "application/json"
    $ctx.Response.ContentLength64 = $bytes.Length
    $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
    $ctx.Response.Close()
}
'@)
$model = Start-Process (Get-Process -Id $PID).Path -ArgumentList @("-NoProfile", "-File", $stub, $seen) -PassThru -WindowStyle Hidden
$null = Waits { try { (Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:18080/v1/models").StatusCode -eq 200 } catch { $false } }

try {
    # 0. До установки: образец, план и отказы — без единой записи.
    $r = Office @("-Template")
    Check ($r.Code -eq 0 -and $r.Text.StartsWith("# The office server") -and $r.Text -notmatch "Press any key") "install.cmd -Template prints the answers file and nothing else"
    $r = Office @("-Answers", (Ini "template.ini" $r.Text), "-Plan")
    Check ($r.Code -eq 0 -and $r.Text -match 'install-server\.ps1 -Name gate\.office\.example -Manager director') "the template is a valid answers file as it is"
    $office = "[office]`nnames = localhost, 127.0.0.1`nmanager = director`n"
    foreach ($bad in @(
            @("${office}portt = 1", "portt is not a setting"), @("$office[chat]`nadmin = a@b", "runs in Docker on Linux"),
            @("$office[system jira]`nkind = jira`nurl = http://127.0.0.1:18080`nsecret.login = C:\none", "no such file"),
            @("$office[postgres pg]`ndatabase = shop`ntables = public.orders`napprove_over = 5", "needs approvers"), @("[model]`nurl = http://127.0.0.1:18080", "\[office\] is missing"))) {
        $r = Office @("-Answers", (Ini "bad.ini" $bad[0]))
        Check ($r.Code -ne 0 -and $r.Text -match $bad[1] -and -not (Test-Path $data) -and -not (Test-Path $programs)) "refused before anything is written: $($bad[1])"
    }

    # 1. Офис по файлу ответов.
    $login = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("bot@office.example:jira-token"))
    $key = Ini "jira.login" $login
    $jira = "[system jira]`nkind = jira`nurl = http://127.0.0.1:18080`nsecret.login = $key`nwriters = ivanov`napprove_over = 0`napprovers = petrova`n"
    $own = "$office[model]`nurl = http://127.0.0.1:18080`nname = office-model`nwords = Romashka LLP`nwhen_down = yes`nrequests = 2`n"
    $r = Office @("-Answers", (Ini "office.ini" "$own$jira"))
    Check ($r.Code -eq 0 -and (Running @("esgate", "esview", "esapprove", "esmcp-jira"))) "install.cmd -Answers installs the gateway, the page, the page of approvals and the server of Jira"
    Check ($r.Text.IndexOf("The plan") -lt $r.Text.IndexOf("[1 of 2]")) "the plan is shown before the first step"
    $g = [IO.File]::ReadAllText((Join-Path $data "esgate\gate.json")) | ConvertFrom-Json
    Check (@($g.routes | Where-Object { $_.PSObject.Properties["when_down"] -and $_.when_down -eq "local" }).Count -eq 3) "when_down = yes: the office's model answers the agents while the cloud does not, on every route"
    Check ($g.max_local_requests -eq 2) "requests = 2: the office's model gets two requests at once"
    Check ($r.Text -match "the page starts with these settings" -and $r.Text -match "director sees every department") "the page's settings are checked too, with who sees what"
    $once = $r.Text.Substring($r.Text.LastIndexOf("Shown only once"))
    Check ($once -match 'the token of director [^:]*: estk_[A-Za-z0-9_-]{43}' -and $once -match 'the token of petrova [^:]*: estk_') "the tokens are repeated at the end"
    $about = [IO.File]::ReadAllText((Join-Path $data "server.json")) | ConvertFrom-Json
    Check ($about.servers.jira -ge 8444 -and (Get-Acl (Join-Path $data "server.json")).GetOwner([Security.Principal.SecurityIdentifier]).Value -eq "S-1-5-32-544") "server.json names the port of the server and belongs to the administrators"

    # 2. Сотрудник: адрес шлюза и серверы его прав — в его файле.
    $esgate = Join-Path $programs "esgate.exe"
    $f = Join-Path $work "ivanov.essetup"
    $null = & $esgate users add -name ivanov -access "llm,jira" -department Sales -setup $f 2>&1
    $ivanov = [IO.File]::ReadAllText($f) | ConvertFrom-Json
    Check ($LASTEXITCODE -eq 0 -and $ivanov.gateway -eq "https://localhost:8443" -and @($ivanov.mcp)[0] -eq "jira:$($about.servers.jira)") "the employee's file names the gateway and the servers of their access"
    Check (Waits { (Call $ivanov.token $about.servers.jira "get_issue" @{ key = "SUP-1" }).Ok }) "the agent reads an issue"
    Check ((Seen).Contains("auth=Basic $login")) "the system gets the key of the answers file"
    $r = Call $ivanov.token $about.servers.jira "update_issue" @{ key = "SUP-1"; fields = @{ priority = "High" } }
    Check (-not $r.Ok -and $r.Text.Contains("https://localhost:8097/") -and (Seen) -notmatch '(?m)^PUT ') "a change waits for a person, with the address of the page: $($r.Text)"
    # Кнопка «Остановить агентов» на странице одобрений (п. 164): стоит и чтение.
    $hers = @{ Authorization = "Bearer $([regex]::Match($once, 'the token of petrova [^:]*: (estk_[A-Za-z0-9_-]{43})').Groups[1].Value)" }
    $r = Fetch "https://localhost:8097/api/stop" $hers '{"stop": true, "comment": "wrong prices"}'
    $c = Call $ivanov.token $about.servers.jira "get_issue" @{ key = "SUP-1" }
    $s = Office @("-Status")
    Check ($r.Status -eq 200 -and -not $c.Ok -and $c.Text.Contains("petrova has stopped all agents (") -and $c.Text.Contains("wrong prices") -and
        $s.Code -eq 0 -and $s.Text -match "(?m)^ok +approvals .*ALL AGENTS ARE STOPPED by petrova since 20\d\d-") "petrova stops the agents with one button, and -Status says so: $($c.Text)"
    $r = Fetch "https://localhost:8097/api/stop" $hers '{"stop": false}'
    Check ($r.Status -eq 200 -and (Call $ivanov.token $about.servers.jira "get_issue" @{ key = "SUP-1" }).Ok) "she lets them go on, and the agent reads again"
    $r = Fetch "https://localhost:8443/openai/chat/completions" @{ "x-es-token" = $ivanov.token; Authorization = "Bearer x" } '{"model":"gpt-5.2","messages":[{"role":"user","content":"the contract of Romashka LLP"}]}'
    Check ($r.Status -eq 200 -and $r.Text.Contains("answered in the office")) "a request with a word of the company is answered by the office's model"

    # 3. Состояние, повтор и новое.
    $r = Office @("-Status")
    Check ($r.Code -eq 0 -and $r.Text -notmatch "(?m)^BAD" -and @($r.Text -split "`n" | Where-Object { $_ -like "ok *" }).Count -eq 4 -and $r.Text -match "certificate  until") "-Status: four services are well"
    Check ($r.Text -match "(?m)^programs +[^:]+\)\s*$" -and $r.Text -notmatch "by hand") "every program is of one release, and no service is set up by hand"
    # Службу, заведённую руками, обновление не тронет: она названа (P-1054).
    $null = New-Service "es-old" -BinaryPathName "`"$work\escollect.exe`" -config nowhere.json" -StartupType Manual
    $r = Office @("-Status")
    Check ($r.Code -eq 0 -and $r.Text -match "(?m)^by hand +es-old: ") "-Status names a service that was set up by hand"
    $null = & sc.exe delete "es-old"
    Stop-Service "esmcp-jira"
    $r = Office @("-Status")
    Check ($r.Code -eq 1 -and $r.Text -match "(?m)^BAD  jira" -and $r.Text -match "Not right: esmcp-jira") "-Status names the server that is stopped, with exit code 1"
    Start-Service "esmcp-jira"
    # Кого звать, названо один раз, у шлюза (P-1051); вписанное рукой остаётся,
    # когда ответы другие (P-1052).
    Check ($r.Text -match "(?m)^alerts +nobody is told of an action in jira that waits") "-Status says that nobody is told of an action that waits"
    ByHand "esgate\gate.json" { param($v) $v | Add-Member notify ([pscustomobject]@{ to = @([pscustomobject]@{ type = "json"; url = "http://127.0.0.1:18080/hook" }) }) }
    ByHand "esmcp\jira\mcp.json" { param($v) $v.http | Add-Member action_timeout "19s"; $v | Add-Member allowed_origins @("https://tools.office.example") }
    $jira = $jira.Replace("kind = jira", "kind = jira`ntitle = Tasks")
    $r = Office @("-Answers", (Ini "office.ini" "$own$jira"))
    $now = Setting "esmcp\jira\mcp.json"
    Check ($r.Code -eq 0 -and $now.http.PSObject.Properties["action_timeout"] -and $now.http.action_timeout -eq "19s" -and @($now.allowed_origins) -contains "https://tools.office.example" -and $now.PSObject.Properties["approvals"]) "another title in the answers, and what was written into the settings by hand stays"
    Check ($now.PSObject.Properties["notify"] -and @($now.notify.to).Count -eq 1 -and @($now.notify.to)[0].url -eq "http://127.0.0.1:18080/hook") "the server tells those whom the gateway tells"
    # Другое изменение, чем в разделе 2: о том же самом второй раз не зовут.
    $null = Call $ivanov.token $about.servers.jira "update_issue" @{ key = "SUP-1"; fields = @{ priority = "Medium" } }
    Check (Waits { (Seen) -match '(?m)^POST /hook .*needs-approval' }) "a request for approval reaches people"
    $r = Office @("-Status")
    Check ($r.Code -eq 0 -and $r.Text -match "(?m)^alerts +to json\s*$") "-Status says who is told"
    $before = Pids
    $r = Office @("-Answers", (Join-Path $work "office.ini"))
    Check ($r.Code -eq 0 -and $r.Text -match "Nothing to do" -and @(Moved $before).Count -eq 0) "the same answers once more: nothing is done, nothing is restarted"
    Remove-Item $key
    $people = Ini "people.csv" "name,access,department`na.kim,llm,Sales`n"
    $r = Office @("-Answers", (Ini "office.ini" "$own$jira[people]`ncsv = $people`nfiles = $(Join-Path $work 'people')`n"))
    Check ($r.Code -eq 0 -and @(Moved $before).Count -eq 0 -and $r.Text -match "the token of a\.kim: estk_" -and (Test-Path (Join-Path $work "people\a.kim.essetup"))) "a table of employees is all that is new; the deleted key of Jira is no reason to touch its server"
    $null = Ini "people.csv" "name,access,department`na.kim,llm,Sales`nb.lee,llm,Law`n"
    $r = Office @("-Answers", (Join-Path $work "office.ini"))
    Check ($r.Code -eq 0 -and $r.Text -match "the token of b\.lee: estk_" -and $r.Text -notmatch "the token of a\.kim: estk_") "a table that has grown: only the new employee gets a token"

    # Описание с опечаткой видит только сам установщик сервера: шаг встаёт, а
    # всё, что стояло, работает; исправили — тот же запуск доделывает остальное.
    $desk = '{"name": "desk", "tools": {"get_issue": {"KIND": "read", "about": "An issue.", "args": {"key": "string"}, "request": {"method": "GET", "path": "rest/api/2/issue/{key}"}, "show": {"key": "/key"}}}}'
    $own2 = "$own$jira[system desk]`nkind = $(Ini 'own.json' $desk.Replace('KIND', 'kynd'))`nurl = http://127.0.0.1:18080`n"
    $before = Pids
    $r = Office @("-Answers", (Ini "office2.ini" $own2))
    Check ($r.Code -ne 0 -and $r.Text -match "kynd" -and $r.Text -match "step 1 of 1 did not finish" -and -not (Running "esmcp-desk") -and @(Moved $before).Count -eq 0) "a step that stops names its reason; what was installed is not touched"
    $null = Ini "own.json" $desk.Replace("KIND", "kind")
    $r = Office @("-Answers", (Join-Path $work "office2.ini"))
    Check ($r.Code -eq 0 -and (Running "esmcp-desk")) "the reason corrected, the same run goes on from that step"
    $r = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $kit "install-mcp.ps1") -Name desk -Remove 2>&1
    Check ($LASTEXITCODE -eq 0 -and -not (Get-Service -Name "esmcp-desk" -ErrorAction SilentlyContinue)) "one server is deleted by its own installer"
    # Страница одобрений дальше без него (P-1202): папку его могут и удалить.
    $asks = [IO.File]::ReadAllText((Join-Path $data "esapprove\approve.json")) | ConvertFrom-Json
    Check ((Running "esapprove") -and @($asks.servers | Where-Object { $_.name -eq "desk" }).Count -eq 0 -and @($asks.servers).Count -ge 1) "the page of approvals goes on without it"

    # 4. Мастер: человек добавляет базу. PostgreSQL на машине CI есть, служба
    # выключена, пароль postgres — root.
    $pg = @(Get-Service -Name "postgresql*" -ErrorAction SilentlyContinue) | Select-Object -First 1
    $psql = @(Get-ChildItem (Join-Path $env:ProgramFiles "PostgreSQL\*\bin\psql.exe") -ErrorAction SilentlyContinue) | Select-Object -Last 1
    if ($pg -and $psql) {
        Set-Service $pg.Name -StartupType Manual
        Start-Service $pg.Name
        $env:PGPASSWORD = "root"
        $sql = { param($db, $q) & $psql.FullName -X -h 127.0.0.1 -U postgres -d $db -v ON_ERROR_STOP=1 -Atqc $q }
        Check (Waits { (& $sql "postgres" "SELECT 1") -eq "1" }) "PostgreSQL of this machine answers"
        & $sql "postgres" "CREATE DATABASE shop"
        & $sql "shop" "CREATE TABLE orders (id serial PRIMARY KEY, status text); INSERT INTO orders (status) SELECT 'new' FROM generate_series(1, 20)"
    }
    $answers = @("1", "pg-shop", "Warehouse", "", "", "shop", "public.orders") + $(if ($psql) { , "y" }) + @("ivanov", "n", "0", "", "y")
    $r = Office @("--window") $answers
    $ini = [IO.File]::ReadAllText((Join-Path $data "office.ini"))
    Check ($r.Code -eq 0 -and (Running "esmcp-pg-shop") -and @(Moved $before | Where-Object { @("esview", "esapprove") -notcontains $_ }).Count -eq 0) "the wizard adds a database, and nothing but the two pages is restarted"
    Check ($ini -match '(?s)\[postgres pg-shop\].*title = Warehouse.*tables = public\.orders.*writers = ivanov' -and -not (Test-Path (Join-Path $data ".install"))) "the answers are kept"
    $null = & $esgate users access -name ivanov -access "llm,jira,pg-shop" 2>&1
    $port = ([IO.File]::ReadAllText((Join-Path $data "server.json")) | ConvertFrom-Json).servers."pg-shop"
    if ($pg -and $psql) {
        Check (Waits { (Call $ivanov.token $port "query" @{ sql = "SELECT 1" }).Ok }) "the role is made in the database, and the agent works"
        $r = Call $ivanov.token $port "execute" @{ sql = "UPDATE orders SET status = 'paid' WHERE id = 1" }
        Check ($r.Ok -and (& $sql "shop" "SELECT status FROM orders WHERE id = 1") -eq "paid") "and changes a row: $($r.Text)"
    } else {
        Write-Host "skip the role in the database: no PostgreSQL on this machine"
        Check ($r.Text -match "psql -v ON_ERROR_STOP=1|setup\.sql") "without PostgreSQL here the command for the database's administrator is shown"
    }

    # 5. Хранилище на другой машине. Его здесь нет (порт 9, никто не слушает):
    # сборщик проходит свои проверки и останавливается на нём. Удалённый сервер
    # desk в списке остаётся: его квитанции ещё на диске, как и под Linux.
    $list = Join-Path $work "office.json"
    $r = Store @("-Describe", $list)
    $named = ([IO.File]::ReadAllText($list) | ConvertFrom-Json).sources
    $keyOf = ([IO.File]::ReadAllText((Join-Path $data "esview\view.json")) | ConvertFrom-Json).gateway_key
    Check ($r.Code -eq 0 -and [IO.File]::ReadAllBytes($list)[0] -eq 0x7b -and (@($named | ForEach-Object { $_.name }) -join ",") -eq "esgate,esapprove,esmcp-desk,esmcp-jira,esmcp-pg-shop" -and $named[0].gateway_key -eq $keyOf) "the list for the store names every chain of receipts of this machine, with its public key"
    $r = Store @()
    Check ($r.Code -ne 0 -and $r.Text -match "does not know a store") "without a bundle it says how to get one"
    $issued = Join-Path $work "issued"
    $null = New-Item -ItemType Directory $issued
    foreach ($n in @($named | ForEach-Object { $_.name })) {
        $c = Join-Path $work "c-$n"
        $null = & (Join-Path $Bin "esgate.exe") cert -name $n -dir $c
        Copy-Item (Join-Path $c "gate.crt") (Join-Path $issued "$n.crt")
        [IO.File]::WriteAllText((Join-Path $issued "$n.key"), [IO.File]::ReadAllText((Join-Path $c "gate.key")))
        Copy-Item -Force (Join-Path $c "office-ca.crt") (Join-Path $issued "ca.crt")
    }
    [IO.File]::WriteAllText((Join-Path $issued "connection.json"), "{`"server`": `"https://127.0.0.1:9`", `"store_key`": `"$([Convert]::ToBase64String([byte[]]::new(32)))`"}")
    & tar.exe -czf (Join-Path $work "part.tgz") --exclude "./esmcp-pg-shop.*" -C $issued .
    & tar.exe -czf (Join-Path $work "office.tgz") -C $issued .
    $r = Store @("-Bundle", (Join-Path $work "part.tgz"))
    Check ($r.Code -ne 0 -and $r.Text -match "no certificate for esmcp-pg-shop" -and -not (Get-Service -Name "escollect-office" -ErrorAction SilentlyContinue)) "a server the store does not know yet is named, and nothing is installed"
    $before = Pids
    $r = Store @("-Bundle", (Join-Path $work "office.tgz"))
    $colDir = Join-Path $data "escollect\office"
    $colText = if (Test-Path (Join-Path $colDir "log\escollect.log")) { Shared (Join-Path $colDir "log\escollect.log") } else { "" }
    Check ($r.Code -ne 0 -and ($r.Text -replace '\s+', '') -match "nothingissentyet:escollect-office,esgate,esapprove,esmcp-desk,esmcp-jira,esmcp-pg-shop\." -and $colText.Contains("127.0.0.1:9") -and $colText.Contains("waiting for the store") -and
        $colText -notmatch "open to other users|Access is denied|may not read") "the collector passes its checks and waits for the store, which does not answer: every source it has not taken is named"
    Check ((Get-CimInstance Win32_Service -Filter "Name='escollect-office'").StartName -eq "NT SERVICE\escollect-office" -and @(Moved $before).Count -eq 0) "it runs as an account of its own, and no other service is restarted"
    $sent = ([IO.File]::ReadAllText((Join-Path $colDir "collector.json")) | ConvertFrom-Json).sources
    Check (@($sent).Count -eq 5 -and @($sent | Where-Object { $_.glob -eq "C:/ProgramData/evidencestore/esmcp/jira/receipts/receipts.jsonl*" }).Count -eq 1 -and @(Get-ChildItem ([IO.Path]::GetTempPath()) -Filter "es-bundle-*").Count -eq 0) "one source for each chain; the unpacked bundle with its keys is gone"
    $r = Office @("-Status")
    Check ($r.Code -eq 1 -and $r.Text -match "(?m)^\s*BAD\s+collector office" -and ($r.Text -replace '\s+', '') -match "nothingofesgate,.*issentyet") "-Status names the collector that has sent nothing"
    ByHand "escollect\office\collector.json" { param($v) $v | Add-Member metrics_listen "127.0.0.1:19465" }
    $null = Store @()
    $kept = Setting "escollect\office\collector.json"
    Check ($kept.PSObject.Properties["metrics_listen"] -and $kept.metrics_listen -eq "127.0.0.1:19465" -and @($kept.sources).Count -eq 5) "what was written into its settings by hand stays on the next run"
    $r = Store @("-Remove")
    Check ($r.Code -eq 0 -and (Waits { -not (Get-Service -Name "escollect-office" -ErrorAction SilentlyContinue) }) -and (Test-Path (Join-Path $colDir "pki\esgate.key"))) "-Remove deletes the service and keeps its settings"

    # 6. Обновление, удаление и возврат по тем же ответам. Опечатка, оставленная
    # руками, работающей службе не мешает: обновление узнаёт о ней до первой
    # остановки (P-1053).
    $before = Pids
    foreach ($slip in "esgate\gate.json", "esmcp\jira\mcp.json") {
        $kept = [IO.File]::ReadAllText((Join-Path $data $slip))
        ByHand $slip { param($v) $v | Add-Member no_such_setting 1 }
        $r = Office @("-Update")
        $same = if ($slip -like "esgate*") { @(Moved $before).Count -eq 0 } else { @(Moved $before) -notcontains "esmcp-jira" }
        Check ($r.Code -ne 0 -and $r.Text -match "no_such_setting" -and ($r.Text -replace '\s+', '') -match "wouldnotstartagain" -and $same -and
            (Call $ivanov.token $about.servers.jira "get_issue" @{ key = "SUP-1" }).Ok) "a slip in ${slip}: -Update says so before it stops the service, and the service works on"
        [IO.File]::WriteAllText((Join-Path $data $slip), $kept)
    }
    $before = Pids
    $r = Office @("-Update")
    # Страница одобрений перезапускается, только когда её программа другая.
    Check ($r.Text -notmatch "(?m)^BAD" -and $r.Code -eq 0 -and @(Moved $before | Where-Object { $_ -ne "esapprove" }).Count -eq 4 -and (Call $ivanov.token $about.servers.jira "get_issue" @{ key = "SUP-1" }).Ok) "-Update: every service is restarted with the programs of the folder and works"
    $steps = [regex]::Matches($r.Text, "(?m)^\[(\d+) of (\d+)\] .* \.\.\. (\w+)\s*$")
    Check ($steps.Count -gt 1 -and $steps.Count -eq [int] $steps[0].Groups[2].Value -and @($steps | Where-Object { $_.Groups[3].Value -ne "done" }).Count -eq 0 -and ($r.Text -split "`n").Count -lt 40) "it prints one line for a step: $(($r.Text -split "`n").Count) lines in all"
    $r = Office @("-Remove", "-Yes")
    Check ($r.Code -eq 0 -and (Waits { @(Get-Service -Name "esgate", "esview", "esapprove", "esmcp-*" -ErrorAction SilentlyContinue).Count -eq 0 }) -and -not (Test-Path $esgate)) "-Remove deletes the services and the programs"
    Check ((Test-Path (Join-Path $data "users.json")) -and (Test-Path (Join-Path $data "esgate\keys\gate.key")) -and (Test-Path (Join-Path $data "office.ini"))) "the data and the settings stay"
    $r = Office @("-Status")
    Check ($r.Code -ne 0 -and $r.Text -match "nothing of evidencestore is installed") "-Status says that nothing is installed"
    # Файла с ключом Jira уже нет (раздел 3): настройки сервера остались.
    $r = Office @("-Answers", (Join-Path $work "office.ini"))
    Check ($r.Code -eq 0 -and (Running @("esgate", "esview", "esapprove", "esmcp-jira")) -and (Waits { (Call $ivanov.token $about.servers.jira "get_issue" @{ key = "SUP-1" }).Ok })) "the same answers bring the office back, and the tokens of the employees work"
} catch {
    foreach ($f in @(Get-ChildItem -Recurse -File -Filter "*.log" $data -ErrorAction SilentlyContinue)) {
        Write-Host "==== $($f.FullName)"
        Get-Content -Encoding UTF8 $f.FullName -Tail 20 | ForEach-Object { Write-Host "  $_" }
    }
    throw
} finally {
    Stop-Process -Id $model.Id -Force -ErrorAction SilentlyContinue
}
Write-Host "windows-office: all checks passed"
exit 0
