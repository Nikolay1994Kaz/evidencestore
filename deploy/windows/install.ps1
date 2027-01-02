<#
.SYNOPSIS
  Installs the office server of evidencestore on Windows: asks what the office
  needs, shows the plan and runs the installers of this folder in the right
  order. A double click on install.cmd starts it.

.DESCRIPTION
  The office server is the gateway before the model APIs, the manager's page,
  the servers before databases and systems, and the page of approvals. Each is
  a Windows service.

    install.cmd                          a double click: asks, shows the plan, installs
    .\install.ps1 -Template              prints an answers file with comments
    .\install.ps1 -Answers office.ini    the same without questions
    .\install.ps1 -Status                what is installed and whether it works
    .\install.ps1 -Update                the programs of this folder in place of the installed ones
    .\install.ps1 -Remove                deletes services and programs; the data stays

  Run it again to add a database or a system: what is installed stays as it is.
  The questions are few on purpose. Everything else is in the installers this
  script calls: install-server.ps1, install-mcp.ps1 and install-store.ps1
  (Get-Help .\install-mcp.ps1 -Detailed).

  The evidence store and the employees' chat run on Linux (install.sh of the
  Linux archive). A store on a Linux machine takes the receipts of this server
  too: install-store.ps1 connects them.

.EXAMPLE
  .\install.ps1 -Answers office.ini -Plan

.LINK
  https://github.com/Nikolay1994Kaz/evidencestore/blob/master/docs/install-windows.md
#>
[CmdletBinding()]
param(
    # A file with the answers: -Template prints one to fill in.
    [string] $Answers = "",
    # Print an answers file with comments, and stop.
    [switch] $Template,
    # With -Answers: print the commands, and stop.
    [switch] $Plan,
    # Do not ask before starting.
    [switch] $Yes,
    # What is installed and whether it works; the exit code is 1 when it does not.
    [switch] $Status,
    # The programs of this folder in place of the installed ones.
    [switch] $Update,
    # Delete the services, the firewall rules and the programs; the data stays.
    [switch] $Remove,
    # The folder with the programs; the folder of this script by default.
    [string] $Bin = "",
    [string] $Data = (Join-Path $env:ProgramData "evidencestore"),
    [string] $Programs = (Join-Path $env:ProgramFiles "evidencestore")
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3
# Отказ — одной фразой, без разметки PowerShell: её читает администратор офиса.
trap { Write-Host ""; Write-Host "install.ps1: $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
# Не в param: у Windows PowerShell 5.1 $PSScriptRoot там ещё пуст.
if (-not $Bin) { $Bin = $PSScriptRoot }

$templateText = @'
# The office server of evidencestore on Windows: answers for
#     .\install.ps1 -Answers office.ini
# A line that begins with '#' is off. Keys and passwords are not written here:
# name the files they are in.

[office]
# How the machines of the office call this server: a DNS name, an address, or
# several with commas. The first one goes into the employees' files.
names = gate.office.example
# own: a certificate made here, with a CA of its own.
# files: yours (tls_cert, tls_key).
certificate = own
#tls_cert = C:\keys\gate.crt
#tls_key = C:\keys\gate.key
# The first manager: sees the requests of every department.
manager = director

# The office's own model. Requests with something private go to it instead of
# the cloud. Without the section they go to the cloud and are only marked.
#[model]
#url = http://127.0.0.1:11434
#name = qwen3:8b
#key_file = C:\keys\litellm.key
# Words that make a request private: names of customers, of projects.
#words = Romashka LLP, project Falcon
# yes: while the cloud does not answer, this model answers the agents (Claude
# Code, Codex) for it. no, or no line: they get an error.
#when_down = yes
# How many requests it answers at once: 1 for Ollama, unless OLLAMA_NUM_PARALLEL
# raises it. The others wait for their turn, what is private first. Without the
# line it gets everything that comes.
#requests = 1

# A PostgreSQL database agents work with. The name after 'postgres' goes into
# the access of the employees. A section for each database.
#[postgres pg-shop]
#title = Warehouse
#host = 127.0.0.1
#port = 5432
#database = shop
#tables = public.customers, public.orders
# Who may change data; everybody else the server lets in only reads.
#writers = ivanov, petrova
# A change of more rows than this waits for one of the approvers. They have a page in
# the browser, and a button there stops all agents at once. Without approve_over nothing
# waits for them, and the button is there.
#approve_over = 50
#approvers = petrova
# yes: make the server's role in the database now, with psql of this machine as
# the user postgres; psql asks for the password. no: print the command.
#prepare = yes

# A system with an HTTP API: amocrm, bitrix24, jira, kaspi, moysklad, ozon,
# yandex-tracker, or a path to a description of your own.
#[system jira]
#kind = jira
#url = https://example.atlassian.net
# The keys the description asks for, each in a file of its own.
#secret.login = C:\keys\jira.login
#value.org = 12345
#writers = ivanov
#approve_over = 0
#approvers = petrova

# 1C:Enterprise (docs/1c.md).
#[1c 1c-trade]
#url = https://1c.office.example/trade/hs/es
#user = esmcp
#password_file = C:\keys\1c.password
#writers = ivanov

# The evidence store on a Linux machine takes the receipts of this server: the
# bundle its install-store.sh made there. First the list for it, once the
# office is installed: .\install-store.ps1 -Describe office.json
#[store]
#bundle = C:\keys\office.tgz

# Employees from a table (CSV as Excel saves it: name, access, department,
# sees, expires, email, owner). Each gets a file for their machine.
#[people]
#csv = people.csv
#files = people
'@

$known = @{
    office   = @("names", "certificate", "tls_cert", "tls_key", "manager", "gateway_port", "page_port")
    model    = @("url", "name", "key_file", "words", "when_down", "requests")
    postgres = @("title", "host", "port", "database", "sslmode", "sslrootcert", "tables", "writers", "approve_over", "approvers", "prepare", "listen_port")
    system   = @("title", "kind", "url", "writers", "approve_over", "approvers", "listen_port")
    "1c"     = @("title", "url", "user", "password_file", "writers", "approve_over", "approvers", "listen_port")
    store    = @("bundle")
    people   = @("csv", "files")
}
# Готовые описания систем и чего они просят (docs/http.md): для мастера; сами
# имена сверяет install-mcp.ps1 по описанию.
$systems = @(
    @{ kind = "amocrm"; title = "amoCRM"; url = "https://example.amocrm.ru"; wants = @(@("token", $true, "a long-lived token of the integration")) }
    @{ kind = "bitrix24"; title = "Bitrix24"; url = "https://example.bitrix24.kz/rest/1/{webhook}"; wants = @(@("webhook", $true, "the inbound webhook's secret (permission crm)")) }
    @{ kind = "jira"; title = "Jira Cloud"; url = "https://example.atlassian.net"; wants = @() }
    @{ kind = "kaspi"; title = "Kaspi Shop"; url = "https://kaspi.kz/shop/api/v2"; wants = @(@("token", $true, "the API token of the shop")) }
    @{ kind = "moysklad"; title = "MoySklad"; url = "https://api.moysklad.ru/api/remap/1.2"; wants = @(@("token", $true, "an access token")) }
    @{ kind = "ozon"; title = "Ozon Seller"; url = "https://api-seller.ozon.ru"; wants = @(@("client", $false, "the Client-Id"), @("key", $true, "the Api-Key")) }
    @{ kind = "yandex-tracker"; title = "Yandex Tracker"; url = "https://api.tracker.yandex.net"; wants = @(@("token", $true, "an OAuth token"), @("org", $false, "the organization's id")) }
)

function Words([string] $text) { return @($text -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }

function YesNo([string] $text, [bool] $default = $false) {
    switch -regex ($text.Trim().ToLowerInvariant()) {
        '^(yes|y|true|1|on)$' { return $true }
        '^(no|n|false|0|off)$' { return $false }
        '^$' { return $default }
    }
    throw "'$text': yes or no"
}

function ReadJson([string] $file) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return $null }
    try { return [IO.File]::ReadAllText($file).TrimStart([char] 0xFEFF) | ConvertFrom-Json } catch { return $null }
}

# Val — значение name у объекта JSON или словаря; нет его — пусто.
function Val($object, [string] $name) {
    if ($null -eq $object) { return $null }
    if ($object -is [Collections.IDictionary]) { return $(if ($object.Contains($name)) { $object[$name] } else { $null }) }
    if ($object.PSObject.Properties[$name]) { return $object.$name }
    return $null
}

function PortOf([string] $file, [int] $default) {
    if ([string] (Val (ReadJson $file) "listen") -match ':(\d+)$') { return [int] $matches[1] }
    return $default
}

# Installed — что на машине от этих установщиков: службы, чьи программы лежат
# в $Programs.
function Installed {
    $prefix = '"' + $Programs.TrimEnd('\') + '\'
    $names = @(Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.Name })
    return @{
        server     = $names -contains "esgate"
        approvals  = $names -contains "esapprove"
        servers    = @($names | Where-Object { $_ -like "esmcp-*" } | ForEach-Object { $_.Substring(6) } | Sort-Object)
        collectors = @($names | Where-Object { $_ -like "escollect-*" } | Sort-Object)
    }
}

# ByHand — службы наших программ, которые завели не установщики: их они не
# обновят, а все строки состояния при этом — ok (P-1054).
function ByHand($have) {
    $ours = @()
    if ($have.server) { $ours += @("esgate", "esview") }
    if ($have.approvals) { $ours += "esapprove" }
    $ours += @($have.servers | ForEach-Object { "esmcp-$_" }) + @($have.collectors)
    $exe = '^"?[^"]*\\(esgate|esview|esapprove|esmcp|escollect|eswitness)\.exe("|\s|$)'
    return @(Get-CimInstance Win32_Service | Where-Object { $_.PathName -match $exe -and $ours -notcontains $_.Name } | ForEach-Object { $_.Name } | Sort-Object)
}

# Nothing — отказ, когда установщики здесь ничего не ставили; заведённое руками названо.
function Nothing([string] $what, $have) {
    $hand = @(ByHand $have)
    throw ($what + $(if ($hand.Count -gt 0) { "; set up by hand: $($hand -join ', ') (docs/upgrade.md, Installed by hand)" } else { "" }))
}

# Versions — версии стоящих программ по порядку: @{ v; names }. Разные они после
# обновления, что остановилось на середине (P-1054).
function Versions {
    $ErrorActionPreference = "Continue"
    $seen = @()
    foreach ($n in @("esgate", "esview", "esreceipt", "esmcp", "esapprove", "escollect", "esverify")) {
        $file = Join-Path $Programs "$n.exe"
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
        $v = "$(@(& $file -version 2>$null) | Select-Object -First 1)"
        $v = if ($v.StartsWith("$n ")) { $v.Substring($n.Length + 1) } else { "version not known" }
        $same = @($seen | Where-Object { $_.v -ceq $v })
        if ($same.Count -gt 0) { $same[0].names += $n } else { $seen += @{ v = $v; names = @($n) } }
    }
    return @($seen | Sort-Object { -$_.names.Count })
}

# ---- файл ответов

# ParseAnswers — разделы по порядку: @{ kind; name; v }. Чужая настройка —
# отказ с перечнем: опечатка иначе молча ничего не значила бы.
function ParseAnswers([string] $text, [string] $from) {
    $out = New-Object Collections.ArrayList
    $now = $null
    $n = 0
    foreach ($line in ($text.TrimStart([char] 0xFEFF) -split "`r?`n")) {
        $n++
        $line = $line.Trim()
        if (-not $line -or $line[0] -eq '#' -or $line[0] -eq ';') { continue }
        if ($line -match '^\[(.+)\]$') {
            $title = $matches[1].Trim()
            $kind, $name = $title -split '\s+', 2
            $name = if ($name) { $name.Trim() } else { "" }
            if ($kind -ceq "chat") { throw "${from}: [chat]: the employees' chat runs in Docker on Linux: install.sh of the Linux archive" }
            if (@($known.Keys) -cnotcontains $kind) { throw "${from}, line ${n}: [$title]: the sections are $((@('office', 'model', 'postgres', 'system', '1c', 'store', 'people') | ForEach-Object { "[$_]" }) -join ', ')" }
            $takes = @("postgres", "system", "1c") -contains $kind
            if ($takes -and -not $name) { throw "${from}, line ${n}: [$title]: name the server: [$kind pg-shop]" }
            if (-not $takes -and $name) { throw "${from}, line ${n}: [$title]: this section takes no name" }
            if ($name -and $name -cnotmatch '^[a-z0-9][a-z0-9_-]{0,47}$') { throw "${from}, line ${n}: [$title]: the server's name: lowercase letters, digits, '-' and '_', up to 48" }
            foreach ($s in $out) { if ($s.kind -ceq $kind -and $s.name -ceq $name -or $name -and $s.name -ceq $name) { throw "${from}, line ${n}: [$title] is there twice" } }
            $now = @{ kind = $kind; name = $name; v = [ordered]@{} }
            $null = $out.Add($now)
            continue
        }
        if ($line -notmatch '^([^=\s]+)\s*=\s*(.*)$') { throw "${from}, line ${n}: 'setting = value' is expected: $line" }
        $k, $x = $matches[1], $matches[2].Trim()
        if (-not $now) { throw "${from}, line ${n}: $k comes before the first [section]" }
        if ($known[$now.kind] -cnotcontains $k -and -not ($now.kind -eq "system" -and $k -cmatch '^(secret|value)\.[a-z][a-z0-9_]*$')) {
            throw "${from}, line ${n}: [$($now.kind)]: $k is not a setting of this section on Windows. It takes $($known[$now.kind] -join ', ')$(if ($now.kind -eq 'system') { ', secret.NAME, value.NAME' })"
        }
        if ($now.v.Contains($k)) { throw "${from}, line ${n}: $k is there twice" }
        if ($x) { $now.v[$k] = $x }
    }
    return , $out.ToArray()
}

function DumpAnswers($sections) {
    $b = @("# The answers given to install.ps1. Change them and run it again:", "#     .\install.ps1 -Answers $(Join-Path $Data 'office.ini')", "# Every setting with its comment: .\install.ps1 -Template")
    foreach ($s in $sections) {
        $b += ""
        $b += "[$($s.kind)$(if ($s.name) { ' ' + $s.name })]"
        foreach ($k in $s.v.Keys) { $b += "$k = $($s.v[$k])" }
    }
    return ($b -join "`r`n") + "`r`n"
}

# ---- что уже сделано по этим ответам: повтор с тем же файлом не трогает того,
# что стоит (перезапуск шлюза обрывает ответы агентам)

$appliedFile = Join-Path $Data "office.applied.json"
function KeyOf($s) { return ("$($s.kind) $($s.name)").Trim() }

# FilesOf — файлы, которые называет раздел, и какие они сейчас: новый ключ в
# том же файле — повод поставить раздел заново. Ключи удаляют — это не повод.
function FilesOf($s) {
    $names = @{ office = @("tls_cert", "tls_key"); model = @("key_file"); postgres = @("sslrootcert"); "1c" = @("password_file"); store = @("bundle"); people = @("csv"); system = @("kind") }[$s.kind]
    $files = @($s.v.Keys | Where-Object { $names -ccontains $_ -or $_ -like "secret.*" } | ForEach-Object { $s.v[$_] })
    return (@($files | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | ForEach-Object { $f = Get-Item -LiteralPath $_; "$($f.FullName) $($f.Length) $($f.LastWriteTimeUtc.Ticks)" }) -join "`n")
}
function AnswersOf($s) { return (@($s.v.Keys | Sort-Object | ForEach-Object { "$_ = $($s.v[$_])" }) -join "`n") }

function AsApplied($s) {
    $was = Val (ReadJson $appliedFile) (KeyOf $s)
    if (-not $was -or $was.answers -cne (AnswersOf $s)) { return $false }
    $known = @($was.files -split "`n")
    return @((FilesOf $s) -split "`n" | Where-Object { $_ -and $known -cnotcontains $_ }).Count -eq 0
}

function Applied($s) {
    $all = [ordered]@{}
    $was = ReadJson $appliedFile
    if ($was) { foreach ($p in $was.PSObject.Properties) { $all[$p.Name] = $p.Value } }
    $all[(KeyOf $s)] = [ordered]@{ answers = (AnswersOf $s); files = (FilesOf $s) }
    [IO.File]::WriteAllText($appliedFile, ($all | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $false))
}

# SamePrograms — программы папки те же, что стоят.
function SamePrograms {
    foreach ($f in @(Get-ChildItem -LiteralPath $Programs -Filter "*.exe" -ErrorAction SilentlyContinue)) {
        $new = Join-Path $Bin $f.Name
        if ((Test-Path -LiteralPath $new) -and (Get-FileHash -LiteralPath $new).Hash -ne (Get-FileHash -LiteralPath $f.FullName).Hash) { return $false }
    }
    return $true
}

# ---- план: какие установщики и с чем

function Need($s, [string[]] $keys) {
    foreach ($k in $keys) { if (-not (Val $s.v $k)) { throw "[$(("$($s.kind) $($s.name)").Trim())]: $k is missing" } }
}

function FullFile([string] $where, [string] $path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "${where} = ${path}: no such file" }
    return (Resolve-Path -LiteralPath $path).ProviderPath
}

# MakePlan — шаги по порядку: @{ what; script; with; of; units }: of — разделы
# шага, units — его службы. Проверяется всё, что можно проверить до первой
# записи: половина офиса хуже, чем отказ сразу.
function MakePlan($sections, $have) {
    $by = @{}
    foreach ($s in $sections) { if (-not $s.name) { $by[$s.kind] = $s } }
    $steps = New-Object Collections.ArrayList
    $office, $model, $store = $by["office"], $by["model"], $by["store"]
    if (-not $office -and -not $have.server) { throw "[office] is missing: the names of this server and the first manager" }
    $with = [ordered]@{}
    if ($office) {
        Need $office @("names")
        $with["Name"] = @(Words $office.v["names"])
        $how = Val $office.v "certificate"
        if (-not $how) { $how = "own" }
        if (@("own", "files") -cnotcontains $how) { throw "[office]: certificate = own or files: $how" }
        if ($how -eq "files") {
            Need $office @("tls_cert", "tls_key")
            # Файлы после установки могли убрать: стоит сервер — его
            # сертификат остаётся прежним.
            if (-not ((Test-Path -LiteralPath (Join-Path $Data "tls\tls.crt")) -and -not ((Test-Path -LiteralPath $office.v["tls_cert"]) -and (Test-Path -LiteralPath $office.v["tls_key"])))) {
                $with["TlsCert"] = FullFile "[office]: tls_cert" $office.v["tls_cert"]
                $with["TlsKey"] = FullFile "[office]: tls_key" $office.v["tls_key"]
            }
        }
        if (Val $office.v "manager") { $with["Manager"] = $office.v["manager"] }
        elseif (-not $have.server) { throw "[office]: manager is missing: the login of the first manager" }
        foreach ($p in @(@("gateway_port", "GatewayPort"), @("page_port", "ViewPort"))) {
            if (Val $office.v $p[0]) { $with[$p[1]] = [int] $office.v[$p[0]] }
        }
    }
    if ($model) {
        Need $model @("url")
        $with["LocalModel"] = $model.v["url"]
        if (Val $model.v "name") { $with["PrivateModel"] = $model.v["name"] }
        if (Val $model.v "key_file") { $with["LocalModelKey"] = FullFile "[model]: key_file" $model.v["key_file"] }
        $w = @(Words ([string] (Val $model.v "words")))
        if ($w.Count -gt 0) { $with["Terms"] = $w }
        if (Val $model.v "when_down") { $with["LocalWhenDown"] = if (YesNo $model.v["when_down"]) { "on" } else { "off" } }
        if (Val $model.v "requests") {
            if ($model.v["requests"] -notmatch '^\d{1,5}$') { throw "[model]: requests = $($model.v['requests']): how many requests the model answers at once, such as 1; 0 takes the limit off" }
            $with["LocalRequests"] = [int] $model.v["requests"]
        }
    }
    if ($with.Count -gt 0) { $null = $steps.Add(@{ what = "the gateway and the manager's page"; script = "install-server.ps1"; with = $with; of = @(@($office, $model) | Where-Object { $_ }); units = @("esgate", "esview") }) }

    $taken = @($have.servers | ForEach-Object { PortOf (Join-Path $Data "esmcp\$_\mcp.json") 0 })
    $taken += @($sections | ForEach-Object { [string] (Val $_.v "listen_port") } | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int] $_ })
    foreach ($s in @($sections | Where-Object { $_.name })) {
        $where = "[$($s.kind) $($s.name)]"
        # Настройки остаются и после -Remove: ключей к ним заново не просим.
        $there = Test-Path -LiteralPath (Join-Path $Data "esmcp\$($s.name)\mcp.json") -PathType Leaf
        $with = [ordered]@{ Name = $s.name }
        if (Val $s.v "title") { $with["Title"] = $s.v["title"] }
        $set = $true
        switch ($s.kind) {
            "postgres" {
                Need $s @("database", "tables")
                $dsn = @(foreach ($p in @(@("host", "host"), @("port", "port"), @("dbname", "database"), @("sslmode", "sslmode"), @("sslrootcert", "sslrootcert"))) {
                        $x = [string] (Val $s.v $p[1])
                        if ($x) { if ($x -match "^[^\s'\\]+$") { "$($p[0])=$x" } else { "$($p[0])='" + ($x -replace "(['\\])", '\$1') + "'" } }
                    })
                $with["Database"] = $dsn -join " "
                $with["Tables"] = @(Words $s.v["tables"])
                $about = "the database $($s.v['database'])"
            }
            "system" {
                Need $s @("kind", "url")
                $files = @($s.v.Keys | Where-Object { $_ -like "secret.*" })
                # Ключи после установки удаляют, как велит установщик: настройки
                # на месте, файлов уже нет — всё остаётся прежним.
                if ($there -and @($files | Where-Object { -not (Test-Path -LiteralPath $s.v[$_] -PathType Leaf) }).Count -gt 0) { $set = $false }
                else {
                    $kind = $s.v["kind"]
                    $with["System"] = if ($kind -cmatch '^[a-z0-9-]+$') { $kind } else { FullFile "${where}: kind" $kind }
                    $with["Url"] = $s.v["url"]
                    $keys = @($files | ForEach-Object { "$($_.Substring(7))=$(FullFile "${where}: $_" $s.v[$_])" })
                    if ($keys.Count -gt 0) { $with["Secret"] = $keys }
                    $values = @($s.v.Keys | Where-Object { $_ -like "value.*" } | ForEach-Object { "$($_.Substring(6))=$($s.v[$_])" })
                    if ($values.Count -gt 0) { $with["Value"] = $values }
                }
                $about = @($systems | Where-Object { $_.kind -ceq $s.v["kind"] } | ForEach-Object { $_.title }) + $s.v["kind"] | Select-Object -First 1
            }
            "1c" {
                Need $s @("url", "user", "password_file")
                if ($there -and -not (Test-Path -LiteralPath $s.v["password_file"] -PathType Leaf)) { $set = $false }
                else {
                    $with["OneC"] = $s.v["url"]
                    $with["User"] = $s.v["user"]
                    $with["PasswordFile"] = FullFile "${where}: password_file" $s.v["password_file"]
                }
                $about = "1C"
            }
        }
        if ($set) {
            # Порт пишется в настройки сервера вместе с самой системой.
            $port = [int] ("0" + [string] (Val $s.v "listen_port"))
            if (-not $port) { $port = PortOf (Join-Path $Data "esmcp\$($s.name)\mcp.json") 0 }
            if (-not $port) { $port = 8444; while ($taken -contains $port) { $port++ } }
            $taken += $port
            $with["Port"] = $port
        }
        $w = @(Words ([string] (Val $s.v "writers")))
        if ($w.Count -gt 0) { $with["Writers"] = $w }
        $who = @(Words ([string] (Val $s.v "approvers")))
        if ($null -ne (Val $s.v "approve_over")) {
            if ($s.v["approve_over"] -notmatch '^\d{1,9}$') { throw "${where}: approve_over = $($s.v['approve_over']): a number of rows" }
            if ($who.Count -eq 0 -and -not $have.approvals) { throw "${where}: approve_over needs approvers: who decides about the large changes" }
            $with["ApproveOver"] = [int] $s.v["approve_over"]
        }
        if ($who.Count -gt 0) { $with["Approvers"] = $who }
        $null = $steps.Add(@{ what = "$($s.name): agents and $about"; script = "install-mcp.ps1"; with = $with; of = @($s); units = @("esmcp-$($s.name)") })
        if ($s.kind -eq "postgres" -and (YesNo ([string] (Val $s.v "prepare")))) {
            $null = $steps.Add(@{ what = "$($s.name): the server's role in the database"; script = "psql"; with = [ordered]@{ Name = $s.name }; of = @($s); units = @() })
        }
    }

    if ($store) {
        Need $store @("bundle")
        # Набор после установки удаляют: служба стоит — он уже не нужен.
        $known = $have.collectors -contains "escollect-office"
        if (-not ($known -and -not (Test-Path -LiteralPath $store.v["bundle"] -PathType Leaf))) {
            $null = $steps.Add(@{ what = "the receipts of this server to the evidence store"; script = "install-store.ps1"; with = [ordered]@{ Bundle = (FullFile "[store]: bundle" $store.v["bundle"]) }; of = @($store); units = @("escollect-office") })
        }
    }

    $people = $by["people"]
    if ($people) {
        Need $people @("csv")
        $dir = Val $people.v "files"
        if (-not $dir) { $dir = "people" }
        $null = $steps.Add(@{ what = "the employees of $($people.v['csv'])"; script = "esgate"; of = @($people); units = @()
                with = [ordered]@{ csv = (FullFile "[people]: csv" $people.v["csv"]); "setup-dir" = $dir } })
    }
    if ($steps.Count -eq 0) { throw "the answers name nothing to install" }
    return , $steps.ToArray()
}

function Quoted([string] $x) { if ($x -match '^[\w.:/\\@=+-]+$') { return $x }; return "'" + ($x -replace "'", "''") + "'" }

function Shown($step) {
    if ($step.script -eq "psql") { return "psql -U postgres -f $(Join-Path $Data "esmcp\$($step.with['Name'])\setup.sql")" }
    $b = if ($step.script -eq "esgate") { "esgate.exe users issue -new" } else { ".\$($step.script)" }
    foreach ($k in $step.with.Keys) {
        $x = $step.with[$k]
        if ($x -is [switch] -or $x -is [bool]) { $b += " -$k" } else { $b += " -$k " + (@($x | ForEach-Object { Quoted ([string] $_) }) -join ",") }
    }
    return $b
}

# ---- запуск

# Psql — SQL роли сервера name, который написал install-mcp.ps1, — в базу
# от имени postgres. Пароль спрашивает psql (или берёт из PGPASSWORD).
function Psql([string] $name) {
    $sql = Join-Path $Data "esmcp\$name\setup.sql"
    $dsn = [string] (Val (ReadJson (Join-Path $Data "esmcp\$name\mcp.json")) "dsn")
    $at = @{ host = "127.0.0.1"; port = "5432"; dbname = "" }
    foreach ($k in @($at.Keys)) {
        if ($dsn -match "(?:^|\s)$k=(?:'((?:[^'\\]|\\.)*)'|([^\s']+))") { $at[$k] = if ($matches.ContainsKey(2)) { $matches[2] } else { $matches[1] -replace '\\(.)', '$1' } }
    }
    $psql = Find-Psql
    if (-not $psql) { throw "no psql on this machine: the command above, from a machine that has it, makes the role" }
    & $psql -X -q -v ON_ERROR_STOP=1 -h $at.host -p $at.port -U postgres -d $at.dbname -f $sql | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "psql: exit code $LASTEXITCODE" }
}
function Find-Psql {
    $c = Get-Command psql.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($c) { return $c.Source }
    return (Get-ChildItem (Join-Path $env:ProgramFiles "PostgreSQL\*\bin\psql.exe") -ErrorAction SilentlyContinue | Sort-Object FullName | Select-Object -Last 1 | ForEach-Object { $_.FullName })
}

# RunSteps — установщики по порядку, вывод — на экран. Что показывают один раз
# (токены), собирается и повторяется в конце: в длинном выводе это теряли.
# RunSteps — установщики по порядку, вывод — на экран. -Brief — обновление: у
# офиса с десятью системами это сотни строк о том, чего никто не менял.
# Показываются только предупреждения, а у шага, который не прошёл, — всё.
function RunSteps($steps, [string] $again = "run the same again", [switch] $Brief) {
    $script:once = @()
    for ($i = 0; $i -lt $steps.Count; $i++) {
        $step = $steps[$i]
        $held = New-Object Collections.Generic.List[string]
        if ($Brief) {
            Write-Host "[$($i + 1) of $($steps.Count)] " -ForegroundColor White -NoNewline
            Write-Host "$($step.what) ... " -NoNewline
        } else {
            Write-Host ""
            Write-Host "[$($i + 1) of $($steps.Count)] $($step.what)" -ForegroundColor White
            Write-Host "    $(Shown $step)"
        }
        try {
            switch ($step.script) {
                "psql" { Psql $step.with["Name"] }
                "esgate" {
                    $out = @(& (Join-Path $Programs "esgate.exe") users issue -new -csv $step.with["csv"] -setup-dir $step.with["setup-dir"])
                    if ($LASTEXITCODE -ne 0) { throw "esgate users issue: exit code $LASTEXITCODE" }
                    foreach ($line in $out) {
                        $f = $line -split "[,;]"
                        if ($f.Count -gt 1 -and $f[0] -cne "name") { $script:once += "the token of $($f[0]): $($f[1])"; $line = "$($f[0]): the token is at the end" }
                        Write-Host "    $line"
                    }
                }
                default {
                    $with = $step.with
                    $label = ""
                    & (Join-Path $PSScriptRoot $step.script) @with -Bin $Bin -Data $Data -Programs $Programs 6>&1 | ForEach-Object {
                        if ($Brief) {
                            $held.Add("    $_")
                        } elseif ($_ -is [Management.Automation.InformationRecord]) {
                            $text = [string] $_
                            if ($text -match '^The token of (.+), shown only now:$') { $label = $matches[1] }
                            Write-Host "    $text"
                        } elseif ([string] $_) {
                            if ($label) { $script:once += "the token of ${label}: $_"; $label = "" }
                            Write-Host "    $_"
                        }
                    }
                }
            }
            if ($Brief) {
                Write-Host "done"
                $held | Where-Object { $_ -match "WARNING:|NOTE:|level=(WARN|ERROR)" } | ForEach-Object { Write-Host $_ }
            }
        } catch {
            if ($Brief) { Write-Host "did not finish"; $held | ForEach-Object { Write-Host $_ } }
            ShowOnce
            $left = @($steps[$i..($steps.Count - 1)] | ForEach-Object { "    " + (Shown $_) }) -join "`n"
            throw "step $($i + 1) of $($steps.Count) did not finish: $($_.Exception.Message)`nWhat was installed before it works and stays. Correct the reason and $again, or go on by hand:`n$left"
        }
        # Раздел сделан, когда прошёл последний из его шагов.
        foreach ($s in @(Val $step "of" | Where-Object { $_ })) {
            $later = @(for ($j = $i + 1; $j -lt $steps.Count; $j++) { foreach ($o in @(Val $steps[$j] "of")) { if ($o -and (KeyOf $o) -ceq (KeyOf $s)) { 1 } } })
            if ($later.Count -eq 0) { Applied $s }
        }
    }
}

function ShowOnce {
    if ($script:once.Count -eq 0) { return }
    Write-Host ""
    Write-Host "Shown only once, write it down:" -ForegroundColor White
    $script:once | ForEach-Object { Write-Host "  $_" }
}

# ---- состояние

# Listens — на порту этой машины отвечают.
function Listens([int] $port) {
    $c = New-Object Net.Sockets.TcpClient
    try { return $c.ConnectAsync("127.0.0.1", $port).Wait(3000) } catch { return $false } finally { $c.Dispose() }
}

# Late — источники сборщика, которые ещё не начинали: до первого ответа хранилища он
# работает, но ничего не шлёт (P-1132).
function Late([string] $file) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return }
    $c = [IO.File]::ReadAllText($file).TrimStart([char] 0xFEFF) | ConvertFrom-Json
    $all = if ($c.PSObject.Properties["sources"]) { $c.sources } else { $c }
    foreach ($s in @($all)) {
        $spool = [string] $s.spool_dir
        if (-not [IO.Path]::IsPathRooted($spool)) { $spool = Join-Path (Split-Path -Parent $file) $spool }
        $in = Join-Path $spool "input.json"
        $begun = (Test-Path -LiteralPath (Join-Path $spool "files.json") -PathType Leaf) -or
            ((Test-Path -LiteralPath $in -PathType Leaf) -and [IO.File]::ReadAllText($in) -match '"started":\s*true')
        if (-not $begun) { Split-Path -Leaf $spool }
    }
}

function Ago([string] $mask) {
    $f = Get-ChildItem $mask -File -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 0 } | Sort-Object LastWriteTime | Select-Object -Last 1
    if (-not $f) { return "none yet" }
    $t = (Get-Date) - $f.LastWriteTime
    foreach ($u in @(@([int] [Math]::Floor($t.TotalDays), "day"), @([int] [Math]::Floor($t.TotalHours), "hour"), @([int] [Math]::Floor($t.TotalMinutes), "minute"))) {
        if ($u[0] -ge 1) { return "$($u[0]) $($u[1])$(if ($u[0] -gt 1) { 's' }) ago" }
    }
    return "just now"
}

# StoppedBy — кто и когда остановил агентов на странице одобрений (DECISIONS,
# п. 164); пусто — они работают.
function StoppedBy {
    $last, $at = $null, ""
    try {
        foreach ($line in @(Get-Content -LiteralPath (Join-Path $Data "esapprove\receipts\decisions.jsonl") -Encoding UTF8 -ErrorAction Stop)) {
            if (-not $line.Contains('"step":"stop"') -and -not $line.Contains('"step":"resume"')) { continue }
            $last = $line | ConvertFrom-Json
            $at = if ($line -match '"time":"(\d{4}-\d\d-\d\d)T(\d\d:\d\d)') { "$($matches[1]) $($matches[2]) UTC" } else { "" }
        }
    } catch { }
    if ((Val $last "step") -cne "stop") { return "" }
    return "ALL AGENTS ARE STOPPED by $(Val (Val $last "body") "by") since ${at}: the button on that page lets them go on; "
}

# Told — кого зовут, когда действие агента ждёт человека или исход его не
# известен: имена получателей и серверы, о которых не говорят никому. О 1С и
# системах с HTTP API говорит сам сервер, о базе — сборщик её журнала.
function Told($have) {
    $to = @()
    $silent = @()
    $base = $null
    foreach ($n in $have.collectors) {
        $x = Val (Val (ReadJson (Join-Path $Data "escollect\$($n.Substring(10))\collector.json")) "postgres") "notify"
        if ($x) { $base = $x }
    }
    foreach ($n in $have.servers) {
        $conf = ReadJson (Join-Path $Data "esmcp\$n\mcp.json")
        $kind = [string] (Val $conf "system")
        $notify = if ($kind -eq "" -or $kind -ceq "postgres") { $base } else { Val $conf "notify" }
        $names = @(foreach ($t in @(Val $notify "to")) { if ($t) { if (Val $t "name") { Val $t "name" } else { Val $t "type" } } })
        foreach ($x in $names) { if ($to -cnotcontains $x) { $to += $x } }
        if ($names.Count -eq 0) { $silent += $n }
    }
    return @{ To = $to; Silent = $silent }
}

# ShowStatus — службы, отвечают ли они, и срок сертификата; возвращает, что не так.
function ShowStatus($have) {
    if (-not $have.server -and $have.servers.Count -eq 0) { Nothing "nothing of evidencestore is installed on this machine" $have }
    $about = ReadJson (Join-Path $Data "server.json")
    $name = @(Val $about "names" | Where-Object { $_ }) + "127.0.0.1" | Select-Object -First 1
    if ($name.Contains(":")) { $name = "[$name]" }
    $rows = @()
    if ($have.server) {
        $port = PortOf (Join-Path $Data "esgate\gate.json") 8443
        $rows += , @("gateway", "esgate", $port, "https://${name}:$port", "last request: $(Ago (Join-Path $Data 'esgate\receipts\gate.jsonl*'))")
        $port = PortOf (Join-Path $Data "esview\view.json") 8096
        $rows += , @("manager's page", "esview", $port, "https://${name}:$port", "")
    }
    if ($have.approvals) {
        $port = PortOf (Join-Path $Data "esapprove\approve.json") 8097
        $rows += , @("approvals", "esapprove", $port, "https://${name}:$port", "$(StoppedBy)last decision: $(Ago (Join-Path $Data 'esapprove\receipts\decisions.jsonl*'))")
    }
    foreach ($n in $have.servers) {
        $conf = ReadJson (Join-Path $Data "esmcp\$n\mcp.json")
        $port = PortOf (Join-Path $Data "esmcp\$n\mcp.json") 0
        $url = if (Val $conf "tls_cert") { "https://${name}:$port/mcp" } else { "http://127.0.0.1:$port/mcp" }
        $rows += , @($n, "esmcp-$n", $port, $url, "last action: $(Ago (Join-Path $Data "esmcp\$n\receipts\receipts.jsonl*"))")
    }
    foreach ($n in $have.collectors) { $rows += , @("collector $($n.Substring(10))", $n, 0, "to the evidence store", "") }
    $bad = @()
    foreach ($r in $rows) {
        $state = [string] (Get-Service -Name $r[1]).Status
        $note = $r[4]
        if ($state -eq "Running" -and $r[2] -and -not (Listens $r[2])) { $state = "does not answer on port $($r[2])" }
        if ($state -eq "Running" -and $r[1] -like "escollect-*") {
            $late = @(Late (Join-Path $Data "escollect\$($r[1].Substring(10))\collector.json"))
            if ($late.Count -gt 0) { $state = "runs, and nothing of $($late -join ', ') is sent yet: the store has not answered it, or refuses it" }
        }
        if ($state -ne "Running") { $bad += $r[1]; $note = "$state (service $($r[1]); its log is in $Data)" }
        Write-Host ("{0}  {1,-18} {2,-46} {3}" -f $(if ($state -eq "Running") { "ok " } else { "BAD" }), $r[0], $r[3], $note)
    }
    Write-Host ""
    $seen = @(Versions)
    foreach ($x in $seen) {
        Write-Host ("{0,-12} {1}{2}" -f $(if ($x -eq $seen[0]) { "programs" } else { "" }), $x.v, $(if ($seen.Count -gt 1) { ": " + ($x.names -join ", ") } else { "" }))
    }
    $hand = @(ByHand $have)
    if ($hand.Count -gt 0) { Write-Host "by hand      $($hand -join ', '): set up without these installers and not touched by -Update (docs/upgrade.md, Installed by hand)" }
    $crt = Join-Path $Data "tls\tls.crt"
    if (Test-Path -LiteralPath $crt -PathType Leaf) {
        $end = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 $crt).NotAfter
        $days = [int] [Math]::Floor(($end - (Get-Date)).TotalDays)
        Write-Host ("certificate  until {0:yyyy-MM-dd} ({1} days)" -f $end, $days)
        if ($days -lt 14) { $bad += "the certificate"; Write-Host "             it ends soon: install-server.ps1 -NewCert, or -TlsCert and -TlsKey with a new one" }
    }
    # Чьих квитанций хранилищу никто не шлёт: сервер добавлен после него.
    $sent = Join-Path $Data "escollect\office\collector.json"
    if ($have.collectors -contains "escollect-office" -and (Test-Path -LiteralPath $sent -PathType Leaf)) {
        $text = [IO.File]::ReadAllText($sent)
        $left = @($have.servers | Where-Object { -not $text.Contains("/esmcp/$_/receipts/") })
        if ($left.Count -gt 0) { $bad += "the store"; Write-Host "store        the receipts of $($left -join ', ') do not go to it: .\install-store.ps1 -Describe office.json begins" }
    }
    if ($have.servers.Count -gt 0) {
        $told = Told $have
        if ($told.Silent.Count -gt 0) {
            Write-Host "alerts       $(if ($told.To.Count -gt 0) { "to $($told.To -join ', '); " })nobody is told of an action in $($told.Silent -join ', ') that waits for a person: docs/monitoring.md, Tell people"
        } else {
            Write-Host "alerts       to $($told.To -join ', ')"
        }
    }
    if ($bad.Count -gt 0) { Write-Host ""; Write-Host "Not right: $($bad -join ', ')" }
    return , $bad
}

# ---- вопросы

$script:asked = 0
function Head([string] $text, [string] $about = "") {
    $script:asked++
    Write-Host ""
    Write-Host "$($script:asked). $text" -ForegroundColor White
    if ($about) { Write-Host $about }
}

# Ask — ответ на вопрос q; пустой — default; check возвращает, чем ответ не годен.
function Ask([string] $q, [string] $default = "", [scriptblock] $check = $null, [string] $example = "") {
    while ($true) {
        $hint = if ($default) { " [$default]" } elseif ($example) { " (such as $example)" } else { "" }
        $a = ([string] (Read-Host "   $q$hint")).Trim()
        if (-not $a) { $a = $default }
        $why = if ($check) { [string] (& $check $a) } else { "" }
        if (-not $why) { return $a }
        Write-Host "   $why"
    }
}
function AskYes([string] $q, [bool] $default) {
    $a = Ask ("$q" + $(if ($default) { " (Y/n)" } else { " (y/N)" })) "" { param($a) if (@("", "y", "yes", "n", "no") -notcontains $a.ToLowerInvariant()) { "y or n" } }
    if (-not $a) { return $default }
    return $a.ToLowerInvariant().StartsWith("y")
}
function Choose($options, [string] $default = "") {
    foreach ($o in $options) { Write-Host "     $($o[0])  $($o[1])" }
    $keys = @($options | ForEach-Object { $_[0] })
    return Ask "Which one" $default { param($a) if ($keys -notcontains $a) { "one of " + ($keys -join ", ") } }.GetNewClosure()
}
$needed = { param($a) if (-not $a) { "an answer is needed" } }
$someNames = { param($a) foreach ($n in @($a -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ })) { if ($n -cnotmatch '^[A-Za-z0-9._@-]{1,128}$') { return "logins with commas: ivanov, petrova" } } }
$aFile = { param($a) if (-not $a -or -not (Test-Path -LiteralPath $a -PathType Leaf)) { "no such file" } }
$anUrl = { param($a) if ($a -notmatch '^https?://[^\s/]') { "an address such as https://crm.office.example/api" } }

function AskSecret([string] $q) {
    Write-Host "   (what you type is not shown)"
    while ($true) {
        $s = Read-Host "   $q" -AsSecureString
        $a = (New-Object Net.NetworkCredential "", $s).Password.Trim()
        if ($a) { return $a }
        Write-Host "   an answer is needed"
    }
}

# KeepKey — ключ, набранный в мастере, — файлом в папке, закрытой всем, кроме
# SYSTEM и администраторов; после установки папка удаляется.
$keepDir = Join-Path $Data ".install"
# CloseDir — папка только для SYSTEM и администраторов. В ProgramData папку может
# завести любой пользователь, и заранее: чужие права с неё снимаются.
function CloseDir([string] $dir) {
    $null = New-Item -ItemType Directory -Force $dir
    foreach ($do in "/setowner *S-1-5-32-544", "/reset", "/inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F") {
        & icacls.exe $dir @($do -split " ") | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls ${dir}: exit code $LASTEXITCODE" }
    }
}
function KeepKey([string] $name, [string] $key, [string] $text) {
    # В $Data у служб свои права: на стоящем сервере их не трогаем.
    if (-not (Test-Path -LiteralPath $Data)) { CloseDir $Data }
    CloseDir $keepDir
    $path = Join-Path $keepDir "$name.$key"
    [IO.File]::WriteAllText($path, $text + "`n", (New-Object Text.UTF8Encoding $false))
    return $path
}

function ModelList([string] $base) {
    try { return @((Invoke-RestMethod -UseBasicParsing -TimeoutSec 5 -Uri "$base/v1/models").data | ForEach-Object { [string] $_.id }) } catch { return @() }
}

function AskPeople($v, [string] $kind) {
    $w = Ask "Who may change data there? Logins with commas; everybody else only reads" "" $someNames "ivanov, petrova"
    if (-not $w) { return }
    $v["writers"] = $w
    $every = $kind -eq "system"
    if (-not (AskYes "Should a person approve $(if ($every) { 'every change before it is made' } else { 'large changes' })?" $every)) { return }
    $v["approve_over"] = if ($every) { "0" } else { Ask "From how many rows" "50" { param($a) if ($a -notmatch '^\d{1,3}$') { "a number below 1000" } } }
    Write-Host "   Nobody decides about their own agent: name somebody besides the people above."
    $v["approvers"] = Ask "Who decides" "" { param($a) if (-not $a) { "an answer is needed" } else { & $someNames $a } } "director"
}

# Questions — разделы файла ответов по ответам человека.
function Questions($have) {
    $out = New-Object Collections.ArrayList
    Write-Host "The office server of evidencestore. Enter takes the answer in [brackets];"
    Write-Host "nothing is changed before you say yes at the end."
    if (-not $have.server) {
        Head "This server"
        $address = @(Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.IPv4DefaultGateway } | ForEach-Object { $_.IPv4Address.IPAddress }) | Select-Object -First 1
        $domain = [string] (Get-CimInstance Win32_ComputerSystem).Domain
        $names = @($(if ($domain.Contains(".")) { "$($env:COMPUTERNAME).$domain".ToLowerInvariant() }), $address) | Where-Object { $_ }
        Write-Host "   How do the machines of the office call this server? A DNS name or an address;"
        Write-Host "   several with commas. The first one goes into the employees' files."
        $v = [ordered]@{ names = (Ask "Names" ($names -join ", ") $needed "gate.office.example"); certificate = "own" }
        Write-Host "   The certificate:"
        if ((Choose @(@("1", "made here, with a CA of its own: it reaches the machines inside the employees' files"), @("2", "files you have: a certificate and its key (PEM)")) "1") -eq "2") {
            $v["certificate"] = "files"
            $v["tls_cert"] = (Resolve-Path -LiteralPath (Ask "The certificate" "" $aFile)).ProviderPath
            $v["tls_key"] = (Resolve-Path -LiteralPath (Ask "Its key" "" $aFile)).ProviderPath
        }
        $v["manager"] = Ask "The login of the first manager: sees the requests of every department" "director" { param($a) if ($a -cnotmatch '^[A-Za-z0-9._@-]{1,128}$') { "Latin letters, digits and . _ @ - (the login of the person)" } }
        $null = $out.Add(@{ kind = "office"; name = ""; v = $v })

        Head "The office's own model" "   Requests with something private (tax numbers, cards, phones, your words) can go to a`n   model on this machine instead of the cloud. Without one they go to the cloud and`n   are only marked on the manager's page."
        $m = [ordered]@{}
        foreach ($base in @("http://127.0.0.1:11434", "http://127.0.0.1:4000")) {
            $models = @(ModelList $base)
            if ($models.Count -eq 0) { continue }
            Write-Host "   Found at ${base}: $($models -join ', ')"
            if (AskYes "Send private requests there?" $true) {
                $first = @($models | Where-Object { $_ -notmatch 'embed|bge|e5-' }) + $models | Select-Object -First 1
                $m["url"] = $base
                $m["name"] = Ask "The model that answers" $first { param($a) if ($models -cnotcontains $a -and -not ($models -join " ").Contains("*")) { "one of " + ($models -join ", ") } }.GetNewClosure()
            }
            break
        }
        if ($m.Count -eq 0) {
            $url = Ask "The address of your model, or Enter when there is none" "" { param($a) if ($a) { & $anUrl $a } } "http://127.0.0.1:11434"
            if ($url) {
                $m["url"] = $url.TrimEnd("/")
                $n = Ask "Its name there, or Enter when it takes any" "" $null "qwen3:8b"
                if ($n) { $m["name"] = $n }
            }
        }
        if ($m.Count -gt 0) {
            $w = Ask "Words that make a request private, with commas" "" { param($a) if (@($a -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_.Length -lt 3 }).Count -gt 0) { "at least 3 letters each" } } "Romashka LLP, project Falcon"
            if ($w) { $m["words"] = $w }
            Write-Host "   When the cloud does not answer, this model can answer the agents (Claude Code,"
            Write-Host "   Codex) for it. A conversation it has answered then stays with it to its end."
            if (AskYes "Let it answer them then?" $false) { $m["when_down"] = "yes" }
            Write-Host "   Ollama answers one request at a time, unless OLLAMA_NUM_PARALLEL raises that. When"
            Write-Host "   you name the number, the others wait for their turn, what is private first."
            $n = Ask "How many requests it answers at once, or Enter to send it everything" "" { param($a) if ($a -and $a -notmatch '^[1-9]\d{0,4}$') { "a number, such as 1" } } "1"
            if ($n) { $m["requests"] = $n }
            $null = $out.Add(@{ kind = "model"; name = ""; v = $m })
        }
    } else {
        Write-Host ""
        Write-Host "Installed already: $((@('the gateway and the manager''s page') + $have.servers + $(if ($have.approvals) { 'the page of approvals' }) + $have.collectors | Where-Object { $_ }) -join ', ')."
        Write-Host "What you name below is added; the rest stays as it is."
    }

    Head "What agents may work with" "   Each database or system gets a server of its own, with rules, limits and receipts."
    while ($true) {
        $added = @($out | Where-Object { $_.name })
        Write-Host $(if ($added.Count -gt 0) { "   Add one more?" } else { "   Add one?" })
        $a = Choose @(@("1", "a PostgreSQL database"), @("2", "a system with an HTTP API: Jira, a CRM, a shop"), @("3", "1C:Enterprise"), @("0", "no more")) "0"
        if ($a -eq "0") { break }
        $kind = @{ "1" = "postgres"; "2" = "system"; "3" = "1c" }[$a]
        $used = @($have.servers) + @($added | ForEach-Object { $_.name })
        $v = [ordered]@{}
        $default = @{ postgres = "pg-main"; "1c" = "1c-main"; system = "" }[$kind]
        $sys = $null
        if ($kind -eq "system") {
            $options = @()
            for ($i = 0; $i -lt $systems.Count; $i++) { $options += , @("$($i + 1)", $systems[$i].title) }
            $options += , @("9", "another one: a description of your own")
            $i = Choose $options
            if ($i -ne "9") { $sys = $systems[[int] $i - 1]; $v["kind"] = $sys.kind; $default = $sys.kind }
            else { $v["kind"] = (Resolve-Path -LiteralPath (Ask "The file with the description (docs/http-description.md)" "" $aFile)).ProviderPath }
        }
        if ($used -ccontains $default) { $default = "" }
        $name = Ask "A short name for it: it goes into the access of the employees" $default {
            param($a)
            if ($used -ccontains $a) { "taken already" } elseif ($a -cnotmatch '^[a-z0-9][a-z0-9_-]{0,47}$') { "lowercase letters, digits, '-' and '_', up to 48" }
        }.GetNewClosure() "pg-shop"
        $title = Ask "How the manager's page calls it" $name
        if ($title -cne $name) { $v["title"] = $title }
        if ($kind -eq "postgres") {
            $v["host"] = Ask "The database's host" "127.0.0.1"
            $v["port"] = Ask "Its port" "5432" { param($a) if ($a -notmatch '^\d{1,5}$') { "a number" } }
            $v["database"] = Ask "The name of the database" "" $needed "shop"
            $v["tables"] = Ask "The tables agents work with, with their schema" "" { param($a) if (-not $a -or @($a -split "," | Where-Object { $_.Trim() -notmatch '^[\w$-]+\.[\w$-]+$' }).Count -gt 0) { "schema.table with commas" } } "public.customers, public.orders"
            if (Find-Psql) {
                $v["prepare"] = if (AskYes "Make the server's role in the database now? psql will ask for the password of postgres" $true) { "yes" } else { "no" }
            } else {
                Write-Host "   The script will write the SQL that makes the server's role to a file and show the"
                Write-Host "   command: the database's administrator runs it."
            }
        } elseif ($kind -eq "system") {
            $example = if ($sys) { $sys.url } else { "https://crm.office.example/api" }
            $v["url"] = Ask "The address of its API" $(if ($example.Contains("example")) { "" } else { $example }) $anUrl $example
            if ($sys -and $sys.kind -eq "jira") {
                $who = Ask "The email of the account the server works under" "" { param($a) if (-not $a.Contains("@")) { "an email" } }
                $v["secret.login"] = KeepKey $name "login" ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${who}:" + (AskSecret "Its API token"))))
            } elseif ($sys) {
                foreach ($w in $sys.wants) {
                    $q = $w[2].Substring(0, 1).ToUpperInvariant() + $w[2].Substring(1)
                    if ($w[1]) { $v["secret.$($w[0])"] = KeepKey $name $w[0] (AskSecret $q) } else { $v["value.$($w[0])"] = Ask $q "" $needed }
                }
            } else {
                while ($true) {
                    $k = Ask "A key the description asks for ({name} in its headers), or Enter" "" { param($a) if ($a -and $a -cnotmatch '^[a-z][a-z0-9_]{0,31}$') { "small letters, digits and _" } }
                    if (-not $k) { break }
                    $v["secret.$k"] = KeepKey $name $k (AskSecret "The key $k")
                }
            }
        } else {
            $v["url"] = Ask "The address of the extension's service (docs/1c.md)" "" $anUrl "https://1c.office.example/trade/hs/es"
            $v["user"] = Ask "The 1C user made for this server" "esmcp" $needed
            $v["password_file"] = KeepKey $name "password" (AskSecret "Its password")
        }
        AskPeople $v $kind
        $null = $out.Add(@{ kind = $kind; name = $name; v = $v })
    }

    # Кнопка «Остановить агентов» — на странице одобрений, одна на все серверы (DECISIONS, п. 164).
    $added = @($out | Where-Object { @("postgres", "system", "1c") -contains $_.kind })
    if ($added.Count -gt 0 -and -not $have.approvals -and @($added | Where-Object { Val $_.v "approvers" }).Count -eq 0) {
        Write-Host ""
        Write-Host "   When something goes wrong, one button can stop every agent at all of these systems"
        Write-Host "   at once: a page in the browser."
        if (AskYes "Set it up?" $true) {
            $manager = [string] (@($out | Where-Object { $_.kind -eq "office" } | ForEach-Object { Val $_.v "manager" }) + "" | Select-Object -First 1)
            $added[0].v["approvers"] = Ask "Who may press it? Logins with commas" $manager { param($a) if (-not $a) { "an answer is needed" } else { & $someNames $a } } "director"
        }
    }

    if ($have.collectors.Count -eq 0) {
        Head "The evidence store" "   A store on a Linux machine keeps the receipts so that any later change of a record is`n   seen. Its machine makes a bundle for this server from the list that`n   .\install-store.ps1 -Describe office.json writes here, once the office is installed."
        $b = Ask "The bundle (.tgz), or Enter when there is none yet" "" { param($a) if ($a) { & $aFile $a } }
        if ($b) { $null = $out.Add(@{ kind = "store"; name = ""; v = [ordered]@{ bundle = (Resolve-Path -LiteralPath $b).ProviderPath } }) }
    }
    return , $out.ToArray()
}

function LastWords {
    $have = Installed
    $about = ReadJson (Join-Path $Data "server.json")
    $name = @(Val $about "names" | Where-Object { $_ }) + "<this server's name>" | Select-Object -First 1
    $esgate = Join-Path $Programs "esgate.exe"
    Write-Host ""
    Write-Host "Done. What is installed and whether it works:  .\install.ps1 -Status" -ForegroundColor White
    Write-Host ""
    if (-not $have.server) { return }
    $access = (@("llm") + $have.servers) -join ","
    Write-Host "The manager opens     https://${name}:$(PortOf (Join-Path $Data 'esview\view.json') 8096) and signs in with the token above"
    Write-Host "Add an employee       & `"$esgate`" users add -name ivanov -access `"$access`" -department Sales -setup ivanov.essetup"
    Write-Host "Many at once          & `"$esgate`" users issue -csv people.csv -setup-dir people   (a table from Excel: name, access, department)"
    Write-Host "On their machine      ivanov.essetup next to essetup.exe, and a double click on essetup.exe"
    if ((Told $have).Silent.Count -gt 0) {
        Write-Host "Tell people           when an action waits for them: a Telegram chat or a webhook, named once (docs/monitoring.md, Tell people)"
    }
    if ($have.collectors.Count -eq 0) {
        Write-Host "The evidence store    on a Linux machine, so that a later change of a record shows: .\install-store.ps1 -Describe office.json, and then what it says"
    }
}

# ---- начало

if ($Template) { Write-Output $templateText; return }
if (@($Answers, $Status, $Update, $Remove | Where-Object { $_ }).Count -gt 1) { throw "-Answers, -Status, -Update and -Remove: one of them" }
if ($Plan -and -not $Answers) { throw "-Plan goes with -Answers FILE" }
if ($Plan) {
    $have = if ($env:OS -eq "Windows_NT") { Installed } else { @{ server = $false; approvals = $false; servers = @(); collectors = @() } }
    foreach ($s in (MakePlan (ParseAnswers ([IO.File]::ReadAllText((FullFile "-Answers" $Answers))) $Answers) $have)) { Write-Output "# $($s.what)"; Write-Output (Shown $s) }
    return
}
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "run it as administrator: a double click on install.cmd asks for that itself"
}
$script:once = @()
$have = Installed
if ($Status) {
    $bad = ShowStatus $have
    if ($bad.Count -gt 0) { exit 1 }
    return
}
if ($Remove) {
    $steps = @($have.servers | ForEach-Object { @{ what = $_; script = "install-mcp.ps1"; with = [ordered]@{ Name = $_; Remove = $true } } })
    if ($have.server) { $steps += @{ what = "the gateway and the manager's page"; script = "install-server.ps1"; with = [ordered]@{ Remove = $true } } }
    if ($steps.Count -eq 0) { throw "nothing of evidencestore is installed on this machine" }
    Write-Host "This deletes the services and the programs. The data, the keys and the settings stay in"
    Write-Host "${Data}:"
    $steps | ForEach-Object { Write-Host "  $(Shown $_)" }
    if (-not $Yes -and -not (AskYes "Delete them?" $false)) { throw "nothing is changed" }
    RunSteps $steps
    return
}
if ($Update) {
    if (-not $have.server) { Nothing "nothing to update: the office server is not installed on this machine" $have }
    $steps = @(@{ what = "the gateway and the manager's page"; script = "install-server.ps1"; with = [ordered]@{} })
    $steps += @($have.servers | ForEach-Object { @{ what = $_; script = "install-mcp.ps1"; with = [ordered]@{ Name = $_ } } })
    RunSteps $steps -Brief
    Write-Host ""
    if ((ShowStatus (Installed)).Count -gt 0) { exit 1 }
    return
}

# Папку данных мог заранее завести рядовой пользователь (P-653): отказ — до
# вопросов, и набранный в мастере ключ в неё не ляжет. Теми же словами
# отказал бы и install-server.ps1.
if (-not $have.server -and (Test-Path -LiteralPath $Data)) {
    if ((Get-Item -LiteralPath $Data -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$Data is a link, not a folder: remove it, after you check where it leads and who made it, and run again" }
    $owner = (Get-Acl -LiteralPath $Data).GetOwner([Security.Principal.SecurityIdentifier])
    $mine = @("S-1-5-18", "S-1-5-32-544", [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    try { $mine += @(Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop | ForEach-Object { $_.SID.Value }) } catch { }
    if ($mine -notcontains $owner.Value) { throw "$Data belongs to $($owner.Value), not to SYSTEM or the administrators: check who made it and why; if it is yours to keep, take it over (takeown /F `"$Data`" /A /R /D Y) and run again" }
}

$sections = if ($Answers) { ParseAnswers ([IO.File]::ReadAllText((FullFile "-Answers" $Answers))) $Answers } else { Questions $have }
if ($sections.Count -eq 0) { Write-Host ""; Write-Host "Nothing to add. What is installed: .\install.ps1 -Status"; return }
$steps = MakePlan $sections $have
if (SamePrograms) {
    $there = @($steps | Where-Object { @($_.of | Where-Object { -not (AsApplied $_) }).Count -eq 0 -and @($_.units | Where-Object { -not (Get-Service -Name $_ -ErrorAction SilentlyContinue) }).Count -eq 0 })
    $steps = @($steps | Where-Object { $there -notcontains $_ })
    if ($there.Count -gt 0) { Write-Host ""; Write-Host "Installed as the answers say, not touched:"; $there | ForEach-Object { Write-Host "  $($_.what)" } }
}
if ($steps.Count -eq 0) { Write-Host ""; Write-Host "Nothing to do. What is installed and whether it works: .\install.ps1 -Status"; return }
Write-Host ""
Write-Host "The plan" -ForegroundColor White
for ($i = 0; $i -lt $steps.Count; $i++) { Write-Host "  $($i + 1). $($steps[$i].what)"; Write-Host "     $(Shown $steps[$i])" }
Write-Host ""
if (-not $Yes -and -not $Answers -and -not (AskYes "Start?" $true)) {
    Remove-Item -Recurse -Force -LiteralPath $keepDir -ErrorAction SilentlyContinue
    throw "nothing is changed"
}
if ($Answers) { RunSteps $steps }
else {
    # Ответы мастера — в файл до первого шага: сбой на середине не должен
    # стоить всех вопросов заново. В них нет ни ключей, ни паролей; прежние
    # разделы, о которых сейчас не спрашивали, остаются.
    $saved = Join-Path $Data "office.ini"
    $old = @()
    if (Test-Path -LiteralPath $saved -PathType Leaf) { $old = @(ParseAnswers ([IO.File]::ReadAllText($saved)) $saved) }
    $keep = @($old | Where-Object { $o = $_; @($sections | Where-Object { $_.kind -ceq $o.kind -and $_.name -ceq $o.name }).Count -eq 0 })
    if (-not (Test-Path -LiteralPath $Data)) { CloseDir $Data }
    [IO.File]::WriteAllText($saved, (DumpAnswers ($keep + $sections)), (New-Object Text.UTF8Encoding $false))
    RunSteps $steps "run .\install.ps1 -Answers $(Quoted $saved) (your answers are there)"
}
# Ключи, набранные в мастере, установщики уже положили к своим серверам.
Remove-Item -Recurse -Force -LiteralPath $keepDir -ErrorAction SilentlyContinue
ShowOnce
LastWords
if (-not $Answers) { Write-Host "Your answers          $(Join-Path $Data 'office.ini') (no keys in it): change them and run install.ps1 -Answers with it" }
