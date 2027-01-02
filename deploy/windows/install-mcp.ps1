<#
.SYNOPSIS
  Installs an MCP server of evidencestore (esmcp) on the office server in one
  run: the gateway between the employees' agents and one PostgreSQL database,
  one 1C base or one system with an HTTP API (a CRM, an issue tracker), with
  rules, limits, receipts and undo, as a Windows service under its own virtual
  account. It also puts the server on the tab of the manager's page that shows
  what agents did in the databases.

.DESCRIPTION
  Run it in PowerShell (Windows PowerShell 5.1 or PowerShell 7) as
  administrator, on the machine where install-server.ps1 has run, in the
  folder with esmcp from a release (esmcp.exe or esmcp-windows-amd64.exe).

  Which system the server stands before is named in one of four ways:

  -Database "host=127.0.0.1 port=5432 dbname=shop" -Tables public.customers,
  public.orders: a PostgreSQL database. The script makes up the role the
  server enters it with, esmcp_<Name> ('_' in place of '-'), and a password
  for it, and writes the SQL that makes this role in the database to a file:
  the database's superuser runs it once. The role gets the rows of these
  tables and nothing else; to change them only when a rule of <Name> lets
  somebody change data. The password is not in that file. To a database on
  another machine the connection is encrypted (sslmode=require), unless the
  address says otherwise.

  -System jira -Url https://example.atlassian.net -Secret login=jira.login:
  a system with an HTTP API: amocrm, bitrix24, jira, kaspi, moysklad, ozon,
  yandex-tracker, or a file with a description of your own. -Secret NAME=FILE
  is the file with a key the description asks for, -Value NAME=TEXT a value
  that is no secret.

  -OneC https://1c.office.example/trade/hs/es -User esmcp -PasswordFile F:
  1C:Enterprise, by the address of the extension's service (docs/1c.md).

  -Settings FILE: a file with what only the office knows (JSON, UTF-8), for
  what the parameters above do not say: a database ("dsn"), 1C ("system":
  "1c" and the section "1c") or a system with an HTTP API ("system": "http"
  and the section "http"):

    {"dsn": "host=127.0.0.1 user=esmcp_bot password=... dbname=shop sslmode=disable"}

  The files that the section http names are copied next to the server's
  settings, and the paths are taken from this file.

  The script adds the rest: the address to listen on (-Port), the server's
  certificate and users file (those of install-server.ps1), "service" (-Name:
  the name employees get in their access), "policy" (the rules file), the
  receipts file, the key and the log. It keeps everything in
  C:\ProgramData\evidencestore\esmcp\<Name>, closed to all but SYSTEM, the
  administrators and the service, opens the port in the firewall for -Allow,
  names the server in "actions" of the page's settings and restarts the page.

  Employees come in with the personal tokens they have for the gateway: give
  a person the server's name in their access (esgate users add ... -access
  "llm,<Name>"). What each of them may do there is in the rules file: the
  gateway's (policy of its settings), or C:\ProgramData\evidencestore\rules.json.
  When it has no rule of <Name> yet, the script adds two: the people of
  -Writers may change data, 100 rows an action, 1000 rows an hour, 10 actions
  a minute (the group <Name>-writers); everyone the server lets in may read,
  200 rows a read. Without -Writers everyone only reads. Rules of <Name>
  already there are kept: change them in the file. The server takes a change
  of the file within 10 seconds, without a restart; check a new version
  first with esmcp.exe -config <its mcp.json> -check -rules <the new file>.
  The limits an earlier version kept in the settings (action_row_limit,
  window_rows, window, actions_per_minute, max_rows) go to the rules the
  script adds, or are dropped when the rules are there.

  With -ApproveOver N a change of more than N rows waits for a person's
  approval: up to N rows an agent changes by itself, up to the row_limit of
  its rule with an approval, more not at all. The script writes approve_over
  to the rules of <Name> that let people change data and have none (rules it
  adds itself get a row_limit of 1000 then, not 100), and sets up the page
  where people decide: esapprove, one for all the servers of this machine, a
  service with a key and a virtual account of its own (esapprove\ in the same
  folder). It needs esapprove.exe in the folder with esmcp. -Approvers are the
  people who decide: they get "approve" in their access, and those who see
  nobody's requests see all departments; a name that is not on the users file
  is added to it, and the token is printed once. Nobody decides about their
  own agent. A server set up for approvals stays so on later runs; to stop
  asking people, take approve_over out of its rule.

  A button on that page stops all agents at every server of this machine at
  once. -Approvers without -ApproveOver sets the page up for that button
  alone: nothing waits for a person. Where the page is on the machine, every
  server of this script follows it: a new one from its first start, those
  that are there already at the next run of this script for any of them.

  Run again without a system, it updates the program and keeps the settings;
  -Database, -System and -OneC change what they name and keep the rest, also
  what you wrote there by hand; -Settings writes them anew from the file.
  -Port and -Loopback are read with any of these four. A server before 1C or
  an HTTP API with no "notify" of its own tells those whom the gateway tells
  (docs/monitoring.md, Tell people).

  -Remove deletes the service and the firewall rule, and keeps the data and
  the tab; with the last server the page of approvals is deleted too, and its
  key and the decisions stay. Delete the -Settings file once the server runs:
  it holds the password of the database or of the 1C user, and the script
  keeps its own copy.

.EXAMPLE
  .\install-mcp.ps1 -Name pg-shop -Database "host=127.0.0.1 port=5432 dbname=shop" -Tables public.customers,public.orders -Title "Warehouse" -Writers ivanov,petrova

.EXAMPLE
  .\install-mcp.ps1 -Name jira -System jira -Url https://example.atlassian.net -Secret login=jira.login -Port 8445 -Writers ivanov

.EXAMPLE
  .\install-mcp.ps1 -Name 1c-trade -OneC https://1c.office.example/trade/hs/es -User esmcp -PasswordFile 1c.password -Port 8446 -Title "1C Trade"

.EXAMPLE
  .\install-mcp.ps1 -Name pg-shop -ApproveOver 50 -Approvers petrova

.EXAMPLE
  .\install-mcp.ps1 -Name pg-shop -Remove

.LINK
  https://github.com/Nikolay1994Kaz/evidencestore/blob/master/docs/postgres.md#on-windows
#>
[CmdletBinding()]
param(
    # The server's name: in the access of the users file, in the name of the
    # service (esmcp-<Name>) and of its folder. Lowercase letters, digits, '-'
    # and '_'.
    [string] $Name = "",
    # A PostgreSQL database: its address and name, without a user, and the
    # tables agents work with (schema.table).
    [string] $Database = "",
    [string[]] $Tables = @(),
    # A system with an HTTP API: a ready description or a file with your own,
    # the address of its API, the files with its keys (NAME=FILE) and the
    # values that are no secret (NAME=TEXT).
    [string] $System = "",
    [string] $Url = "",
    [string[]] $Secret = @(),
    [string[]] $Value = @(),
    # 1C:Enterprise: the address of the extension's service, the user made for
    # this server and the file with the password, one line.
    [string] $OneC = "",
    [string] $User = "",
    [string] $PasswordFile = "",
    # In place of them: a file with the settings of the system (JSON, UTF-8).
    [string] $Settings = "",
    # The port employees' agents connect to: https://<server>:<Port>/mcp.
    # Each server has its own.
    [ValidateRange(1, 65535)] [int] $Port = 8444,
    # How the manager's page calls the server, 1 to 64 characters; -Name by
    # default.
    [string] $Title = "",
    # Who may change data through the server, by their names on the users
    # file: written to the rules when the rules file has none of -Name yet.
    [string[]] $Writers = @(),
    # A change of more than this many rows waits for a person's approval on
    # the page of esapprove, which the script sets up.
    [ValidateRange(0, 999999999)] [int] $ApproveOver = 0,
    # Who decides there and can stop all agents, by their names on the users
    # file.
    [string[]] $Approvers = @(),
    # The port of that page: https://<server>:<ApprovePort>/; 8097 by default.
    [ValidateRange(1, 65535)] [int] $ApprovePort = 8097,
    # How the office's machines call this server, for the link to that page
    # that agents give people: the first name of the certificate by default.
    [string] $ServerName = "",
    # Listen on 127.0.0.1 only, without TLS and without a firewall rule: for
    # a trial with the agents on this same machine.
    [switch] $Loopback,
    # The folder with the program.
    [string] $Bin = "",
    [string] $Data = (Join-Path $env:ProgramData "evidencestore"),
    [string] $Programs = (Join-Path $env:ProgramFiles "evidencestore"),
    # Who may reach the port: New-NetFirewallRule -RemoteAddress.
    [string] $Allow = "LocalSubnet",
    [switch] $Remove
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3
# Отказ — одной фразой, без разметки PowerShell; install.ps1 ловит его сам.
trap {
    if (@(Get-PSCallStack | Where-Object { $_.ScriptName -like "*\install.ps1" }).Count -gt 0) { break }
    Write-Host ""
    Write-Host "install-mcp.ps1: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
# Не в param: у Windows PowerShell 5.1, запущенного с -File, $PSScriptRoot там пуст.
if (-not $Bin) { $Bin = $PSScriptRoot }
# Windows PowerShell 5.1 пишет массив, прочитанный ConvertFrom-Json, как
# {"value": [...], "Count": n} (см. install-server.ps1).
if ($PSVersionTable.PSVersion.Major -lt 6) { Remove-TypeData System.Array -ErrorAction SilentlyContinue }

function Say([string] $text) { Write-Host "== $text" }

# Run — внешняя программа; код выхода не 0 — отказ установки. Её stderr идёт
# на экран.
function Run([string] $exe, [string[]] $arguments) {
    $eap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { $out = & $exe @arguments } finally { $ErrorActionPreference = $eap }
    if ($LASTEXITCODE -ne 0) { throw "$exe $($arguments -join ' '): exit code $LASTEXITCODE" }
    return $out
}

function Grant([string] $path, [string] $account, [string] $rights) {
    $null = Run "icacls.exe" @($path, "/grant", "${account}:$rights")
}

# WriteText — UTF-8 без метки порядка байтов; читается тоже UTF-8.
function WriteText([string] $path, [string] $text) {
    [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false))
}

function WriteJson([string] $path, $value) { WriteText $path (($value | ConvertTo-Json -Depth 8) + "`n") }

# Bytes — файл как есть; нет его — $null. Same — те же ли это байты.
function Bytes([string] $path) {
    if (Test-Path $path -PathType Leaf) { return , [IO.File]::ReadAllBytes($path) }
    return $null
}
function Same($a, $b) { return $null -ne $a -and $null -ne $b -and [Convert]::ToBase64String($a) -ceq [Convert]::ToBase64String($b) }

# Noted — кто поменял правила: запиской шлюзу (DECISIONS, п. 165). В его квитанции о смене
# будет эта команда, а не «правили руками». Тот же файл — записывать нечего. Программа
# прежнего выпуска такого слова не знает и обходится без записки; зовём её из папки Windows:
# там нет gate.json, который она приняла бы за свои настройки. Файл записок — раньше первой
# записки: права новому дала бы папка, а службам она закрыта.
function Noted([string] $path, $was, [string] $with) {
    $program = Join-Path $Programs "esgate.exe"
    if (-not (Test-Path $program -PathType Leaf) -or -not (Test-Path $path -PathType Leaf) -or (Same $was (Bytes $path))) { return }
    $eap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $copy = ""
    Push-Location $env:SystemRoot
    try {
        if (-not (Test-Path "$path.by")) { WriteText "$path.by" "" }
        if (Get-Service -Name "esgate" -ErrorAction SilentlyContinue) { Grant "$path.by" "NT SERVICE\esgate" "R" }
        $ask = @("changed", "-file", $path, "-with", $with)
        if ($null -ne $was) {
            $copy = [IO.Path]::GetTempFileName()
            [IO.File]::WriteAllBytes($copy, $was)
            $ask += @("-was", $copy)
        }
        $null = & $program @ask 2>&1
    } catch { Write-Verbose "no note of who changed ${path}: $($_.Exception.Message)" } finally {
        Pop-Location
        $ErrorActionPreference = $eap
        if ($copy) { Remove-Item -Force -ErrorAction SilentlyContinue $copy }
    }
}

function Slash([string] $path) { return $path -replace '\\', '/' }

function SetProp($object, [string] $name, $value) {
    $object.PSObject.Properties.Remove($name)
    $object | Add-Member -NotePropertyName $name -NotePropertyValue $value
}

# Owned — путь (если есть) — настоящая папка или файл, а не ссылка, и
# владелец его — SYSTEM, администраторы, служба или тот, кто ставит
# (install-server.ps1, P-653).
$trusted = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
try { $trusted += @(Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop | ForEach-Object { $_.SID.Value }) } catch { }
function Owned([string] $path) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    $item = Get-Item -LiteralPath $path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "$path is a link (a junction or a symbolic link), not a folder or a file: remove it, after you check where it leads and who made it, and run again"
    }
    $owner = (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($trusted -notcontains $owner -and $owner -notlike "S-1-5-80-*") {
        throw "$path does not belong to SYSTEM or the administrators: its owner can change its permissions and read or replace what the service keeps there. Check who made it and why; if it is yours to keep, take it over (takeown /F `"$path`" /A /R /D Y) and run again"
    }
}

# Servers — службы esmcp этой установки: esmcp-*, чьи программы лежат в
# $Programs.
function Servers {
    $prefix = '"' + $Programs.TrimEnd('\') + '\'
    @(Get-CimInstance Win32_Service | Where-Object {
            $_.Name -like "esmcp-*" -and $_.PathName -and $_.PathName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
        } | ForEach-Object { $_.Name })
}

# Has — у объекта JSON есть непустое свойство name.
function Has($object, [string] $name) {
    return [bool] ($null -ne $object -and $object.PSObject.Properties[$name] -and $object.$name)
}

# ReadJson — объект из файла JSON; файла нет или он пуст — пустой объект.
function ReadJson([string] $file) {
    $text = if (Test-Path $file -PathType Leaf) { [IO.File]::ReadAllText($file).TrimStart([char] 0xFEFF) } else { "" }
    if (-not $text.Trim()) { return [pscustomobject]@{} }
    return ($text | ConvertFrom-Json)
}

# Listed — порт этого сервера в файле сервера (server.json): оттуда его берёт
# esgate users для файла сотрудника. 0 — сервера на машине нет или он на петле.
function Listed([int] $at) {
    $file = Join-Path $Data "server.json"
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return }
    try { $about = ReadJson $file } catch { Write-Warning "${file}: $($_.Exception.Message)"; return }
    $now = [ordered]@{}
    if (Has $about "servers") { $about.servers.PSObject.Properties | Where-Object { $_.Name -cne $Name } | ForEach-Object { $now[$_.Name] = $_.Value } }
    if ($at -gt 0) { $now[$Name] = $at }
    SetProp $about "servers" ([pscustomobject] $now)
    WriteJson $file $about
}

# IsLocal — адрес петли.
function IsLocal([string] $name) { return $name -eq "localhost" -or $name -eq "[::1]" -or $name -like "127.*" }

# Fell — какие из служб units за эти секунды хоть раз не работали: та, что
# падает, поднимается сама и мгновениями тоже Running.
function Fell([string[]] $units, [int] $seconds) {
    $down = @{}
    for ($i = 0; $i -lt $seconds * 4; $i++) {
        foreach ($u in $units) { if ((Get-Service -Name $u).Status -ne "Running") { $down[$u] = $true } }
        Start-Sleep -Milliseconds 250
    }
    $down.Keys
}

# InstallService — служба name под своей виртуальной учётной записью: программа
# exe с настройками file, запуск вместе с машиной. За службой ждут люди и
# агенты: после падения она поднимается сразу, а если падает снова — всё реже,
# до раза в минуту (P-1049).
function InstallService([string] $name, [string] $exe, [string] $file) {
    $path = "`"$exe`" -config `"$file`""
    $svc = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if (-not $svc) {
        $null = New-Service -Name $name -BinaryPathName $path -StartupType Automatic
    } elseif ($svc.PathName -ne $path) {
        $changed = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = $path }
        if ($changed.ReturnValue -ne 0) { throw "service ${name}: its path is not changed (Win32_Service.Change: $($changed.ReturnValue))" }
    }
    $null = Run "sc.exe" @("config", $name, "obj=", "NT SERVICE\$name", "start=", "auto")
    $null = Run "sc.exe" @("failure", $name, "reset=", "3600", "actions=", "restart/2000/restart/10000/restart/60000")
    $null = Run "sc.exe" @("failureflag", $name, "1")
}

# Страница одобрений (esapprove; DECISIONS, п. 127 и 129) — одна на машину.

# PageService — служба esapprove этой машины; нет её — ничего.
function PageService { return Get-CimInstance Win32_Service -Filter "Name='esapprove'" }

# StillStarts — до первой остановки: та программа, что стоит, примет файлы
# службы ещё раз. Опечатка, оставленная руками в настройках, правилах или
# списке сотрудников, работающей службе не мешает — она держит прочтённое
# раньше, — а остановленная уже не поднялась бы (P-1053). Программа выпуска, в
# котором проверки нет, пропускается.
function StillStarts([string] $service, [string] $exe, [string] $conf) {
    $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne "Running" -or -not (Test-Path $exe) -or -not (Test-Path $conf)) { return }
    $eap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { $said = @(& $exe -config $conf -check 2>&1 | ForEach-Object { [string] $_ }) } finally { $ErrorActionPreference = $eap }
    if ($LASTEXITCODE -eq 0 -or ($said -join "`n") -like "*not defined: -check*") { return }
    foreach ($line in @($said | Select-Object -Last 12)) { Write-Host "   $line" }
    throw "$service works on what it read earlier, and would not start again with its files as they are now (the reason is above). Correct them and run this script again: nothing is stopped. To go on all the same, stop it first: Stop-Service $service"
}

# PageOurs — её поставил этот скрипт: программа — в $Programs. Поставленную
# руками (docs/postgres.md) он не трогает.
function PageOurs {
    $s = PageService
    return [bool] ($s -and $s.PathName -and $s.PathName.StartsWith('"' + $esapprove + '"', [StringComparison]::OrdinalIgnoreCase))
}

# KindOf — чьим решениям верит сервер с настройками c: "" — раздела approvals
# нет, ours — страницы этой установки, other — другой, её скрипт не трогает.
function KindOf($c) {
    if (-not (Has $c "approvals")) { return "" }
    if ((Has $c.approvals "receipts") -and (Slash ([string] $c.approvals.receipts)) -eq (Slash $decisions)) { return "ours" }
    return "other"
}

# Ownerless — агенты из настроек сервера c, о которых не сказано, чьи они: с
# разделом approvals программа таких не берёт — изменения своего агента не
# одобряет никто, а чей он, было бы не узнать.
function Ownerless($c) {
    $who = @(if (Has $c "agents") { foreach ($a in @($c.agents)) { if (-not (Has $a "owner") -and (Has $a "name")) { [string] $a.name } } })
    return $who -join ", "
}

# KeysOf — открытые ключи раздела: gateway_key или gateway_keys (со сроками).
function KeysOf($entry) {
    if (Has $entry "gateway_keys") {
        foreach ($k in @($entry.gateway_keys)) { if ($k -is [string]) { $k } elseif (Has $k "key") { [string] $k.key } }
    } elseif (Has $entry "gateway_key") {
        [string] $entry.gateway_key
    }
}

# MineIn — раздел страницы (actions, servers) — об этом сервере: читает его
# файл квитанций, по маске или по имени.
function MineIn($entry) {
    if (-not (Has $entry "receipts")) { return $false }
    return @(@($entry.receipts) | Where-Object { @($mask, (Slash $receipts)) -contains (Slash ([string] $_)) }).Count -gt 0
}

# Gone — сервер этой установки, от которого не осталось и папки квитанций: его
# сняли и удалили его данные. Страница одобрений с ним проверку не прошла бы
# (P-1202).
function Gone($entry) {
    if (-not (Has $entry "receipts")) { return $false }
    $root = Slash (Join-Path $Data "esmcp")
    $there = @(@($entry.receipts) | ForEach-Object { (Slash ([string] $_)) -replace '/[^/]*$', '' } | Where-Object {
            ($_ -replace '/[^/]+/[^/]+$', '') -ne $root -or (Test-Path -LiteralPath $_ -PathType Container) })
    return $there.Count -eq 0
}

# WritesHere — правило, по которому через службу name меняют данные.
function WritesHere($rule, [string] $name) {
    return (Has $rule "service") -and $rule.service -ceq $name -and (Has $rule "access") -and $rule.access -ceq "write"
}

function LimitOf($rule) {
    if (Has $rule "row_limit") { return [long] $rule.row_limit }
    return [long] 0
}

# CertName — первое имя сертификата службы; маска (*.office.example) — не имя.
function CertName {
    try {
        $crt = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (Join-Path $tlsDir "tls.crt")
        $n = $crt.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false)
        if ($n -and -not $n.Contains("*")) { return $n }
    } catch { }
    return ""
}

# ShownName — как этот сервер зовут люди, для строк итога: -ServerName или имя
# сертификата, IPv6 — в скобках; имени нет — место, куда его вписать (P-1011).
function ShownName {
    $n = if ($ServerName) { $ServerName } else { CertName }
    if (-not $n) { return "<this server's name>" }
    if ($n.Contains(":") -and -not $n.StartsWith("[")) { $n = "[$n]" }
    return $n
}

# PageUrl — адрес страницы, каким его зовут люди: по -ServerName, а нет его —
# по имени прежней ссылки или сертификата; на петле — сама эта машина. Имени
# нет — пусто.
function PageUrl([string] $at, [int] $p, [bool] $tls) {
    if (IsLocal $at) {
        $scheme = if ($tls) { "https" } else { "http" }
        return "${scheme}://127.0.0.1:$p/"
    }
    $n = $ServerName
    if (-not $n -and (KindOf $confWas) -eq "ours" -and (Has $confWas.approvals "url")) {
        $u = [Uri] ([string] $confWas.approvals.url)
        if (-not $u.IsLoopback) { $n = $u.Host }
    }
    if (-not $n) { $n = CertName }
    if (-not $n) { return "" }
    if ($n.Contains(":") -and -not $n.StartsWith("[")) { $n = "[$n]" }
    return "https://${n}:$p/"
}

# SetApprovals — раздел approvals настроек сервера file: решения этой страницы,
# её ключ и адрес; прочее в нём (wait) — как было.
function SetApprovals([string] $file, [string] $key, [string] $url) {
    $c = ReadJson $file
    $a = [ordered]@{}
    if (Has $c "approvals") { foreach ($p in $c.approvals.PSObject.Properties) { $a[$p.Name] = $p.Value } }
    $was = [pscustomobject] $a | ConvertTo-Json -Depth 8 -Compress
    $a["receipts"] = Slash $decisions
    if (@(KeysOf ([pscustomobject] $a)) -cnotcontains $key) {
        $a.Remove("gateway_keys")
        $a["gateway_key"] = $key
    }
    if ($url) { $a["url"] = $url }
    if (([pscustomobject] $a | ConvertTo-Json -Depth 8 -Compress) -ceq $was) { return }
    SetProp $c "approvals" ([pscustomobject] $a)
    WriteJson $file $c
    Say "the server follows the decisions of the page of approvals (approvals in $file)"
}

# ApproveRules — approve_over n — в правила записи службы name, где его ещё нет;
# правило со своим остаётся: скрипт пределов агента не расширяет.
function ApproveRules([string] $file, [string] $name, [int] $n) {
    $r = ReadJson $file
    $changed = $false
    $took = $false
    $rules = @(foreach ($x in @($r.rules)) {
            if (-not (WritesHere $x $name)) { $x; continue }
            $who = if (Has $x "who") { $x.who } else { "" }
            if ($x.PSObject.Properties["approve_over"]) {
                Say "the rule of $name for $who has approve_over $($x.approve_over) already, and it is kept: change it in $file"
                $took = $true
                $x
            } elseif ((LimitOf $x) -gt $n) {
                $y = [ordered]@{}
                foreach ($p in $x.PSObject.Properties) {
                    $y[$p.Name] = $p.Value
                    if ($p.Name -eq "row_limit") { $y["approve_over"] = $n }
                }
                Say "the rule of $name for ${who}: up to $n rows an agent changes by itself, up to $(LimitOf $x) with a person's approval (approve_over, row_limit in $file)"
                $took = $true
                $changed = $true
                [pscustomobject] $y
            } else {
                Say "the rule of $name for $who stays without approve_over: its row_limit $(LimitOf $x) is not more than $n"
                $x
            }
        })
    if (-not $took) { throw "no rule of $name in $file takes approve_over $n" }
    if ($changed) {
        SetProp $r "rules" $rules
        WriteJson $file $r
    }
}

# Person — запись списка сотрудников; нет её — ничего.
function Person([string] $name) {
    $list = ReadJson $users
    if (Has $list "users") { return (@($list.users) | Where-Object { $_.name -ceq $name } | Select-Object -First 1) }
}

# GiveApprovers — те, кто решает: "approve" в их access, а кто не видит ничьих
# запросов — видит все отделы. Человека не из списка скрипт добавляет и печатает
# его токен. Чей токен годится и программам, тот, может быть, уже держит его на
# своей машине, и агент прочтёт его там (п. 146): право дано, а что сделать,
# сказано одной строкой — install.ps1 показывает из этого вывода только строки со
# словом WARNING.
function GiveApprovers {
    $esgate = Join-Path $Programs "esgate.exe"
    foreach ($a in $Approvers) {
        $u = Person $a
        if (-not $u) {
            $token = Run $esgate @("users", "add", "-file", $users, "-name", $a, "-access", "approve", "-sees", "*")
            Write-Host ""
            Write-Host "The token of $a for the page of approvals, shown only now:"
            Write-Output $token
            Write-Host ""
            continue
        }
        $access = @(if (Has $u "access") { @($u.access) })
        $change = @()
        if ($access -cnotcontains "approve") { $change += @("-access", ((@($access) + "approve") -join ",")) }
        if (-not (Has $u "sees")) { $change += @("-sees", "*") }
        if ($change.Count -gt 0) {
            $change = @("users", "access", "-file", $users, "-name", $a) + $change
            $eap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            try { $said = @(& $esgate @change 2>&1 | ForEach-Object { [string] $_ } | Where-Object { $_ }) } finally { $ErrorActionPreference = $eap }
            if ($LASTEXITCODE -ne 0) {
                $said | Select-Object -Last 3 | ForEach-Object { Write-Host "   $_" }
                throw "-Approvers: the access of $a is not changed (exit code $LASTEXITCODE). When the reason above is the command itself, $esgate is of an earlier release: run install-server.ps1 of this one first"
            }
            # Первая строка — что стало с правами; остальное сказано ниже — и
            # тому, чьи права не менялись.
            if ($said.Count -gt 0) { Say $said[0] }
        }
        $works = @($access | Where-Object { $_ -cne "approve" -and $_ -cne "view" }) -join ","
        if ($works) {
            $why = "WARNING: the token of $a is also for $works, so it may be on their machine already, in the settings of Claude Code and Codex. An agent can read it there and decide for $a on the changes of other people's agents (never on its own)."
            $own = Person "$a-agent"
            if ($own -and (Has $own "owner") -and $own.owner -ceq $a) {
                Say "$why $a-agent has a token of its own: if the one of $a was ever on a machine, give $a a new one, for the browser only: esgate.exe users renew -name $a"
            } else {
                Say "$why Give the agent a token of its own and set the machine up with the new file: esgate.exe users add -name $a-agent -access `"$works`" -owner $a -setup $a.essetup. Then give $a a new token, for the browser only: esgate.exe users renew -name $a"
            }
        }
    }
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal] $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "run this script in PowerShell as administrator"
}
if ($Name -cnotmatch '^[a-z0-9][a-z0-9_-]{0,47}$') {
    throw "-Name: the server's name, such as pg-shop: lowercase letters, digits, '-' and '_', up to 48. Employees get it in their access (esgate users add ... -access `"llm,pg-shop`")"
}

$service = "esmcp-$Name"
$rule = "evidencestore $service"
$dir = Join-Path $Data "esmcp\$Name"
$conf = Join-Path $dir "mcp.json"
$key = Join-Path $dir "keys\esmcp.key"
$receipts = Join-Path $dir "receipts\receipts.jsonl"
$log = Join-Path $dir "log\esmcp.log"
$users = Join-Path $Data "users.json"
$tlsDir = Join-Path $Data "tls"
$viewConf = Join-Path $Data "esview\view.json"
$esmcp = Join-Path $Programs "esmcp.exe"
$esreceipt = Join-Path $Programs "esreceipt.exe"
$gateConf = Join-Path $Data "esgate\gate.json"
$defaultRules = Join-Path $Data "rules.json"
$esapprove = Join-Path $Programs "esapprove.exe"
$pageDir = Join-Path $Data "esapprove"
$pageConf = Join-Path $pageDir "approve.json"
$pageKey = Join-Path $pageDir "keys\esapprove.key"
$decisions = Join-Path $pageDir "receipts\decisions.jsonl"
$pageLog = Join-Path $pageDir "log\esapprove.log"
$pageRule = "evidencestore esapprove"
$sqlFile = Join-Path $dir "setup.sql"
# Пределы, которые прежние версии держали в настройках сервера: теперь они в
# правилах (п. 118).
$movedLimits = @("action_row_limit", "window_rows", "window", "actions_per_minute", "max_rows")

if ($Remove) {
    Listed 0
    if (@(Servers) -contains $service) {
        if ((Get-Service -Name $service).Status -ne "Stopped") { Say "stopping $service"; Stop-Service -Name $service }
        $null = Run "sc.exe" @("delete", $service)
        Say "service $service deleted"
    } else {
        Say "no service $service of this installation"
    }
    Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if (@(Servers).Count -eq 0) {
        Remove-Item -Force -ErrorAction SilentlyContinue $esmcp
        # Одобрять больше нечего: серверов на машине не осталось.
        if (PageOurs) {
            if ((Get-Service -Name "esapprove").Status -ne "Stopped") { Say "stopping esapprove"; Stop-Service -Name "esapprove" }
            $null = Run "sc.exe" @("delete", "esapprove")
            Get-NetFirewallRule -DisplayName $pageRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            Remove-Item -Force -ErrorAction SilentlyContinue $esapprove
            Say "service esapprove deleted: no server is left whose changes people approve; its key and the decisions stay in $pageDir"
        }
    } elseif (PageOurs) {
        # Серверы ещё есть: страница одобрений ведёт дальше их одних. Папку
        # квитанций снятого могут и удалить, а с ней страница не прошла бы
        # проверку (P-1202).
        $pc = ReadJson $pageConf
        $mask = (Slash $receipts) + "*"
        $were = @(if (Has $pc "servers") { @($pc.servers) })
        $left = @($were | Where-Object { -not (MineIn $_) })
        if ($left.Count -gt 0 -and $left.Count -lt $were.Count) {
            SetProp $pc "servers" $left
            WriteJson $pageConf $pc
            if ((Get-Service -Name "esapprove").Status -ne "Stopped") { Restart-Service -Name "esapprove" }
            Say "the page of approvals no longer has $Name"
        }
    }
    Say "the data stays in $dir, and the manager's page goes on showing what the agents did"
    return
}

if (-not (Test-Path $users -PathType Leaf) -or -not (Test-Path $esreceipt -PathType Leaf)) {
    throw "no $users or ${esreceipt}: run install-server.ps1 on this machine first. This script uses its users file, its certificate and its programs"
}
# Чем названа система: файлом (-Settings) или параметрами, и тогда настройки
# скрипт собирает сам (Compose, ниже).
$ways = @(@($Settings, $Database, $System, $OneC) | Where-Object { $_ }).Count
if ($ways -gt 1) { throw "-Settings, -Database, -System and -OneC each name the system this server stands before: give one of them" }
$given = $ways -eq 1
$Tables = @($Tables | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($t in $Tables) {
    if ($t -notmatch '^[A-Za-z0-9_$-]+\.[A-Za-z0-9_$-]+$') { throw "-Tables ${t}: tables with their schema, separated by commas, such as public.customers,public.orders" }
}
if ($Database -and $Tables.Count -eq 0) { throw "-Database needs -Tables: the tables agents work with, such as public.customers,public.orders" }
if ($Tables.Count -gt 0 -and ($System -or $OneC)) { throw "-Tables is for a PostgreSQL database" }
if ($System -and -not $Url) { throw "-System $System needs -Url: the address of its API" }
if (-not $System -and ($Url -or $Secret.Count -gt 0 -or $Value.Count -gt 0)) { throw "-Url, -Secret and -Value go with -System" }
if ($OneC) {
    if (-not $User -or -not $PasswordFile) { throw "-OneC needs -User and -PasswordFile: the 1C user made for this server, and the file with the password" }
    if (-not (Test-Path $PasswordFile -PathType Leaf)) { throw "-PasswordFile ${PasswordFile}: no such file" }
} elseif ($User -or $PasswordFile) {
    throw "-User and -PasswordFile go with -OneC"
}
if ($given -and -not $Loopback -and -not (Test-Path (Join-Path $tlsDir "tls.key") -PathType Leaf)) {
    throw "no certificate in ${tlsDir}: run install-server.ps1 -Name ... on this machine first"
}
if ($Settings) {
    if (-not (Test-Path $Settings -PathType Leaf)) { throw "-Settings ${Settings}: no such file" }
} elseif (-not $given -and -not (Test-Path $conf -PathType Leaf)) {
    throw "which system does $Name stand before? -Database with -Tables (PostgreSQL), -System with -Url (a system with an HTTP API), -OneC with -User and -PasswordFile (1C), or -Settings FILE for everything else"
} elseif (-not $given -and ($Loopback -or $PSBoundParameters.ContainsKey("Port"))) {
    throw "-Port and -Loopback are written to the server's settings together with the system: name it again (-Database, -System, -OneC or -Settings)"
}
if ($Title -and ($Title.Trim() -ne $Title -or $Title.Length -gt 64 -or $Title -match '[\x00-\x1f\x7f]')) {
    throw "-Title: how the manager's page calls the server, 1 to 64 characters"
}
$Writers = @($Writers | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
foreach ($w in $Writers) {
    if ($w -cnotmatch '^[A-Za-z0-9._@-]{1,128}$') { throw "-Writers ${w}: names on the users file, such as ivanov,petrova (letters, digits and . _ @ -)" }
}
$Approvers = @($Approvers | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
foreach ($a in $Approvers) {
    if ($a -cnotmatch '^[A-Za-z0-9._@-]{1,128}$') { throw "-Approvers ${a}: names on the users file, such as ivanov,petrova (letters, digits and . _ @ -)" }
}
if ($ServerName -and $ServerName -notmatch '^[A-Za-z0-9.:-]{1,253}$') {
    throw "-ServerName ${ServerName}: the DNS name or address of this server alone, such as gate.office.example"
}

# Программа: esmcp.exe или имя из выпуска; обе, и они разные, — отказ (P-751).
$found = @("esmcp.exe", "esmcp-windows-amd64.exe" | ForEach-Object { Join-Path $Bin $_ } | Where-Object { Test-Path $_ -PathType Leaf })
if ($found.Count -gt 1 -and (Get-FileHash $found[0]).Hash -ne (Get-FileHash $found[1]).Hash) {
    throw "esmcp.exe and esmcp-windows-amd64.exe in $Bin are two different programs: keep the one to install"
}
if ($found.Count -eq 0 -and -not (Test-Path $esmcp -PathType Leaf)) {
    throw "no esmcp.exe (or esmcp-windows-amd64.exe) in ${Bin}: -Bin names the folder with the program"
}
$foundPage = @("esapprove.exe", "esapprove-windows-amd64.exe" | ForEach-Object { Join-Path $Bin $_ } | Where-Object { Test-Path $_ -PathType Leaf })
if ($foundPage.Count -gt 1 -and (Get-FileHash $foundPage[0]).Hash -ne (Get-FileHash $foundPage[1]).Hash) {
    throw "esapprove.exe and esapprove-windows-amd64.exe in $Bin are two different programs: keep the one to install"
}

# Настройки: файл офиса, в котором скрипт пишет своё. Читается как UTF-8, и
# не UTF-8 — отказ: PowerShell 5.1 молча прочёл бы кириллицу как ANSI.
$m = $null
$port = $Port
if ($Settings) {
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path $Settings).ProviderPath)
    if ($bytes.Length -ge 2 -and (($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) -or ($bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF))) {
        throw "-Settings ${Settings} is UTF-16 (PowerShell's > and Out-File write it): save it as UTF-8"
    }
    try { $text = (New-Object Text.UTF8Encoding $false, $true).GetString($bytes) } catch { throw "-Settings ${Settings} is not UTF-8: save it as UTF-8" }
    try { $m = $text.TrimStart([char] 0xFEFF) | ConvertFrom-Json } catch { throw "-Settings ${Settings}: not JSON: $($_.Exception.Message)" }
    if ($null -eq $m -or $m -isnot [Management.Automation.PSCustomObject]) { throw "-Settings ${Settings}: a JSON object is expected, such as {`"dsn`": `"...`"}" }
}

# Pairs — строка подключения libpq (key=value, значение с пробелами — в
# кавычках) словарём; DsnOf — обратно.
function Pairs([string] $dsn) {
    $d = [ordered]@{}
    $rest = $dsn.Trim()
    while ($rest) {
        if ($rest -notmatch "^(\w+)\s*=\s*(?:'((?:[^'\\]|\\.)*)'|([^\s']+))\s*") {
            throw "-Database: write it as `"host=127.0.0.1 port=5432 dbname=shop`": not clear from `"$rest`""
        }
        $d[$matches[1]] = if ($matches.ContainsKey(3)) { $matches[3] } else { $matches[2] -replace '\\(.)', '$1' }
        $rest = $rest.Substring($matches[0].Length)
    }
    return $d
}
function DsnOf($d) {
    return (@($d.Keys | ForEach-Object {
                $x = [string] $d[$_]
                if ($x -match "^[^\s'\\]+$") { "$_=$x" } else { "$_='" + ($x -replace "(['\\])", '\$1') + "'" }
            }) -join " ")
}

# Named — NAME=... параметров -Secret и -Value словарём.
function Named([string] $flag, [string[]] $list, [string] $what) {
    $d = [ordered]@{}
    foreach ($x in $list) {
        if ($x -cnotmatch '^([a-z][a-z0-9_]{0,31})=(.+)$') { throw "${flag}: write it as NAME=$what, the name as in the description" }
        $d[$matches[1]] = $matches[2]
    }
    return $d
}

# Compose — настройки системы из параметров: файла JSON руками писать не
# нужно. Роль и пароль базы — свои; прежние остаются, пока база та же.
function Compose {
    if ($Database) {
        $d = Pairs $Database
        foreach ($k in @("user", "password")) {
            if ($d.Contains($k)) { throw "-Database: the address of the database without ${k}: the script makes a role of its own for the server. A role you made yourself goes with -Settings" }
        }
        $known = @("host", "port", "dbname", "sslmode", "sslrootcert")
        $odd = @($d.Keys | Where-Object { $known -notcontains $_ })
        if ($odd.Count -gt 0) { throw "-Database: $($odd -join ', '): the address takes $($known -join ', ')" }
        if (-not $d["dbname"]) { throw "-Database: name the database: dbname=shop" }
        if (-not $d["host"]) { $d["host"] = "127.0.0.1" }
        if (-not $d["port"]) { $d["port"] = "5432" }
        if (-not $d["sslmode"]) {
            $here = (IsLocal $d["host"]) -or $d["host"] -eq "::1"
            $d["sslmode"] = if ($here) { "disable" } else { "require" }
            if (-not $here) { Say "the connection to $($d['host']) is encrypted (sslmode=require). It does not check whose server answers: sslmode=verify-full with sslrootcert=FILE does" }
        }
        if ($d["sslrootcert"]) { $d["sslrootcert"] = Slash (Resolve-Path $d["sslrootcert"]).ProviderPath }
        $d["user"] = "esmcp_" + ($Name -replace '-', '_')
        $raw = New-Object byte[] 24
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($raw)
        $d["password"] = -join ($raw | ForEach-Object { $_.ToString("x2") })
        try {
            $was = Pairs ([string] (ReadJson $conf).dsn)
            if ($was["password"] -and @(@("host", "port", "dbname", "user") | Where-Object { $was[$_] -cne $d[$_] }).Count -eq 0) { $d["password"] = $was["password"] }
        } catch { }
        return [pscustomobject]@{ dsn = (DsnOf $d) }
    }
    if ($OneC) {
        $pass = [IO.File]::ReadAllText((Resolve-Path $PasswordFile).ProviderPath).Trim([char[]] @(0xFEFF, 13, 10))
        if ($pass -eq "" -or $pass -match "[`r`n]") { throw "-PasswordFile ${PasswordFile}: the password, one line" }
        return [pscustomobject]@{ system = "1c"; "1c" = [pscustomobject]@{ url = $OneC; user = $User; password = $pass } }
    }
    $file = $System
    if ($System -cmatch '^[a-z0-9-]+$') {
        $at = @((Join-Path $Bin "systems"), (Join-Path $Bin "..\..\configs\systems") | Where-Object { Test-Path $_ -PathType Container })
        $file = @($at | ForEach-Object { Join-Path $_ "$System.json" } | Where-Object { Test-Path $_ -PathType Leaf }) | Select-Object -First 1
        if (-not $file) {
            $there = @($at | ForEach-Object { Get-ChildItem $_ -Filter "*.json" } | ForEach-Object { $_.BaseName } | Select-Object -Unique) -join ", "
            throw "-System ${System}: no ready description of this name in $(Join-Path $Bin 'systems')$(if ($there) { ": there are $there" }). A file with your own goes with its path: -System .\crm.json"
        }
    }
    if (-not (Test-Path $file -PathType Leaf)) { throw "-System ${file}: no such file" }
    $keys = Named "-Secret" $Secret "FILE"
    $values = Named "-Value" $Value "TEXT"
    # Имена, которых ждут заголовки описания и адрес; прочие {имена} описания
    # — параметры инструментов агента.
    $about = [IO.File]::ReadAllText((Resolve-Path $file).ProviderPath) | ConvertFrom-Json
    $heads = if (Has $about "headers") { @($about.headers.PSObject.Properties | ForEach-Object { [string] $_.Value }) -join " " } else { "" }
    $lacking = @([regex]::Matches("$heads $Url", '\{([a-z][a-z0-9_]*)\}') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique |
            Where-Object { -not $keys.Contains($_) -and -not $values.Contains($_) })
    if ($lacking.Count -gt 0) {
        throw "-System $System asks for $($lacking -join ', '): give each as -Secret NAME=FILE (a key, in a file) or -Value NAME=TEXT (not a secret). docs/http.md says what each system calls so"
    }
    $h = [ordered]@{ description = (Resolve-Path $file).ProviderPath; base_url = $Url }
    if ($keys.Count -gt 0) {
        foreach ($k in @($keys.Keys)) {
            if (-not (Test-Path $keys[$k] -PathType Leaf)) { throw "-Secret $k=$($keys[$k]): no such file" }
            $keys[$k] = (Resolve-Path $keys[$k]).ProviderPath
        }
        $h["secrets"] = [pscustomobject] $keys
    }
    if ($values.Count -gt 0) { $h["values"] = [pscustomobject] $values }
    return [pscustomobject]@{ system = "http"; http = [pscustomobject] $h }
}
if ($given -and -not $Settings) { $m = Compose }

# BesideOf — файлы системы с HTTP API (п. 130): описание, сертификаты центра и
# ключи — в папку сервера, которую читают только служба и администраторы. Пути
# — от файла офиса. Возвращает [имя, байты]; сперва читаются все: нет одного —
# не пишется ничего.
function BesideOf($c) {
    if (-not (Has $c "system") -or $c.system -cne "http" -or -not (Has $c "http")) { return , @() }
    $from = if ($Settings) { Split-Path (Resolve-Path $Settings).ProviderPath } else { (Get-Location).ProviderPath }
    $take = {
        param($holder, [string] $key, [string] $to)
        if (-not (Has $holder $key) -or $holder.$key -isnot [string]) { return }
        $at = $holder.$key
        if (-not [IO.Path]::IsPathRooted($at)) { $at = Join-Path $from $at }
        if (-not (Test-Path $at -PathType Leaf)) { throw "http: ${key}: ${at}: no such file" }
        $script:taken += , @($to, [IO.File]::ReadAllBytes($at))
        $holder.$key = $to
    }
    $script:taken = @()
    & $take $c.http "description" "system.json"
    & $take $c.http "ca" "ca.pem"
    if (Has $c.http "secrets") {
        foreach ($p in @($c.http.secrets.PSObject.Properties)) {
            if ($p.Name -cnotmatch '^[a-z][a-z0-9_]{0,31}$') { throw "http.secrets.$($p.Name): a name is small letters, digits and _" }
            & $take $c.http.secrets $p.Name "$($p.Name).key"
        }
    }
    return , $script:taken
}
$beside = @()
if ($m) { $beside = BesideOf $m }

if ($given -and -not $PSBoundParameters.ContainsKey("Port") -and (Test-Path $conf -PathType Leaf)) {
    # Порт прежней установки остаётся, пока не назван другой.
    try {
        $was = [IO.File]::ReadAllText($conf) | ConvertFrom-Json
        if ($was.PSObject.Properties["listen"] -and $was.listen -match ':(\d+)$') { $port = [int] $matches[1] }
    } catch { }
}

# Страница руководителя: как она назовёт сервер. Имя, которое на ней уже
# носит другой сервер, — отказ до любой записи. Свой источник — тот, что
# читает файл квитанций этого сервера: по маске или по имени, как его вписали
# бы руками.
$tab = ""
$v = $null
$mask = (Slash $receipts) + "*"
if (Test-Path $viewConf -PathType Leaf) {
    $before = [IO.File]::ReadAllText($viewConf)
    $v = $before | ConvertFrom-Json
    $list = @()
    if ($v.PSObject.Properties["actions"] -and $v.actions) { $list = @($v.actions) }
    $files = @($mask, (Slash $receipts))
    $mine = @($list | Where-Object { @(@($_.receipts) | Where-Object { $files -contains (Slash ([string] $_)) }).Count -gt 0 })
    $rest = @($list | Where-Object { @(@($_.receipts) | Where-Object { $files -contains (Slash ([string] $_)) }).Count -eq 0 })
    $tab = if ($Title) { $Title } elseif ($mine.Count -gt 0) { [string] $mine[0].name } else { $Name }
    if (@($rest | Where-Object { $_.name -ceq $tab }).Count -gt 0) {
        throw "the manager's page already has a server called `"$tab`": give this one another name with -Title"
    }
}

# Файл правил (п. 118): тот же, что у шлюза. Прежний — у настроек сервера
# (запуск без -Settings), а нет — у шлюза, а нет и его — общий по
# умолчанию; путь в настройках — от их папки.
function PolicyOf([string] $file) {
    if (-not (Test-Path $file -PathType Leaf)) { return "" }
    $c = [IO.File]::ReadAllText($file) | ConvertFrom-Json
    if (-not $c.PSObject.Properties["policy"] -or -not $c.policy) { return "" }
    $p = [string] $c.policy
    if (-not [IO.Path]::IsPathRooted($p)) { $p = Join-Path (Split-Path $file) $p }
    return [IO.Path]::GetFullPath($p)
}
$rulesFile = ""
if (-not $given) { $rulesFile = PolicyOf $conf }
if (-not $rulesFile) { $rulesFile = PolicyOf $gateConf }
if (-not $rulesFile) { $rulesFile = $defaultRules }

# До любой записи: всё, что скрипт тронет в папке данных, — своё.
foreach ($p in @($Data, (Join-Path $Data "esmcp"), $dir, "$dir\keys", "$dir\receipts", "$dir\log", $conf, $key, $rulesFile)) { Owned $p }

# Правила по умолчанию — серверу, у которого их ещё не было: новому или с
# прежними настройками без файла правил; с -Writers — по просьбе. Правила,
# убранные потом, остаются убранными: так базу и закрывают (P-852).
$first = $true
try { if (PolicyOf $conf) { $first = $false } } catch { }

# Одобрения (п. 127, 129): чьим решениям сервер верит — по файлу офиса, а нет
# там раздела approvals — по прежним настройкам. Решения не этой страницы
# (other) скрипт не трогает: approve_over тогда — только в правила.
$approve = $PSBoundParameters.ContainsKey("ApproveOver")
$confWas = $null
# Прежние настройки, которых не прочесть, пишутся заново.
try { $confWas = ReadJson $conf } catch { if (-not $given) { throw } }
$kind = KindOf $m
if (-not $kind) { $kind = KindOf $confWas }
$page = $kind -eq "ours" -or (($approve -or $Approvers.Count -gt 0) -and -not $kind)
# Страница на машине уже есть — её решениям верит и этот сервер: кнопка на ней
# останавливает всех агентов (п. 164), а не тех, чьи большие изменения ждут
# человека. Агентов без owner программа с разделом approvals не берёт — такому
# серверу раздел сам собой не пишется, и об этом сказано в конце.
$lone = ""
if (-not $page -and -not $kind -and (PageOurs)) {
    $lone = Ownerless $(if ($m) { $m } else { $confWas })
    if (-not $lone) { $page = $true }
}
if (-not $page -and ($Approvers.Count -gt 0 -or $ServerName -or $PSBoundParameters.ContainsKey("ApprovePort"))) {
    if ($kind -eq "other") {
        throw "-Approvers, -ApprovePort and -ServerName are for the page this script sets up, and this server follows the decisions of another one (approvals in its settings)"
    }
    throw "-ApprovePort and -ServerName go with -Approvers: the page where people approve changes and stop the agents"
}
# Система с HTTP API меняет одной командой одну запись (п. 130): с числом
# больше нуля человека не спросили бы никогда.
$http = if ($m) { (Has $m "system") -and $m.system -ceq "http" } else { (Has $confWas "system") -and $confWas.system -ceq "http" }
if ($approve -and $http -and $ApproveOver -gt 0) {
    throw "-ApproveOver ${ApproveOver}: in a system with an HTTP API an action changes one record, so nothing would ever wait for a person: with -ApproveOver 0 every change does"
}
if ($approve) {
    # Есть ли правило, которому approve_over по силам. Нет ни правила записи,
    # ни -Writers — одобрять было бы нечего.
    $rulesNow = ReadJson $rulesFile
    $have = @(if (Has $rulesNow "rules") { @($rulesNow.rules) | Where-Object { (Has $_ "service") -and $_.service -ceq $Name } })
    $ws = @($have | Where-Object { WritesHere $_ $Name })
    if (@($ws | Where-Object { $_.PSObject.Properties["approve_over"] }).Count -eq 0) {
        if ($ws.Count -eq 0 -and ($have.Count -gt 0 -or $Writers.Count -eq 0)) {
            $how = if ($have.Count -gt 0) { "add a rule to write to $rulesFile" } else { "name those who may with -Writers" }
            throw "-ApproveOver: by the rules nobody changes data through $Name, so there is nothing to approve: $how"
        }
        $top = if ($http) { [long] 1 } else { [long] 1000 }
        if ($ws.Count -gt 0) { $top = [long] ($ws | ForEach-Object { LimitOf $_ } | Measure-Object -Maximum).Maximum }
        if ($ApproveOver -ge $top) {
            $how = if ($ws.Count -gt 0) { "raise row_limit in $rulesFile, or name a smaller number" } else { "name a smaller number" }
            throw "-ApproveOver ${ApproveOver}: the rule of $Name allows up to $top rows an action (row_limit), and over that an action is refused whatever a person says: $how"
        }
    }
}
$net = -not $Loopback
if (-not $given -and (Has $confWas "listen") -and $confWas.listen -match '^(.+):\d+$') { $net = -not (IsLocal $matches[1]) }
if ($page) {
    if ((PageService) -and -not (PageOurs)) {
        throw "a service esapprove that this script did not set up is on this machine. Add this server to its settings by hand (docs/postgres.md, Approval by a person), or delete that service and run this script again"
    }
    if ($foundPage.Count -eq 0 -and -not (Test-Path $esapprove -PathType Leaf)) {
        throw "no esapprove.exe (or esapprove-windows-amd64.exe) in ${Bin}: it is the page where people approve, from the same release as esmcp"
    }
    if ($net -and -not (Test-Path (Join-Path $tlsDir "tls.key") -PathType Leaf)) {
        throw "no certificate in $tlsDir for the page of approvals: run install-server.ps1 -TlsCert ... -TlsKey ... on this machine first"
    }
    foreach ($p in @($pageDir, "$pageDir\keys", "$pageDir\receipts", "$pageDir\log", $pageConf, $pageKey)) { Owned $p }
    foreach ($a in $Approvers) {
        $u = Person $a
        if ((Has $u "owner") -or (Has $u "vouches")) { throw "-Approvers: $a on the users file is an agent or a service, not a person: a person decides" }
    }
    GiveApprovers
}

# RepeatedKey — ключ, повторённый в одном объекте JSON (и другим регистром:
# «who» и «WHO»), парой @(первый, повтор), или $null. Из точного повтора
# ConvertFrom-Json берёт последний, и правило «читать» стало бы «писать»
# (P-858): такой файл шлюз и серверы баз не примут, и скрипт не переписывает
# его молча, без повтора. Файл не JSON — $null: о нём скажет ConvertFrom-Json.
function RepeatedKey([string] $text) {
    $objects = New-Object System.Collections.Generic.List[object]
    $isKey = $false
    $i = 0
    try {
        while ($i -lt $text.Length) {
            $ch = $text[$i]
            if ($ch -ceq '"') {
                $sb = New-Object Text.StringBuilder
                $i++
                while ($i -lt $text.Length -and $text[$i] -cne '"') {
                    if ($text[$i] -ceq '\') {
                        $e = $text[$i + 1]
                        if ($e -ceq 'u') { $null = $sb.Append([char] ([Convert]::ToInt32($text.Substring($i + 2, 4), 16))); $i += 6; continue }
                        $j = "bfnrt".IndexOf($e)
                        if ($j -ge 0) { $null = $sb.Append([char] (@(8, 12, 10, 13, 9)[$j])) } else { $null = $sb.Append($e) }
                        $i += 2
                        continue
                    }
                    $null = $sb.Append($text[$i])
                    $i++
                }
                if ($isKey) {
                    $k = $sb.ToString()
                    $fold = $k.ToUpperInvariant().ToLowerInvariant()
                    $seen = $objects[$objects.Count - 1]
                    if ($seen.ContainsKey($fold)) { return @($seen[$fold], $k) }
                    $seen[$fold] = $k
                    $isKey = $false
                }
            } elseif ($ch -ceq '{') {
                $objects.Add((New-Object 'System.Collections.Generic.Dictionary[string,string]'))
                $isKey = $true
            } elseif ($ch -ceq '[') {
                $objects.Add($null)
            } elseif ($ch -ceq '}' -or $ch -ceq ']') {
                $objects.RemoveAt($objects.Count - 1)
                $isKey = $false
            } elseif ($ch -ceq ',') {
                $isKey = $null -ne $objects[$objects.Count - 1]
            }
            $i++
        }
    } catch { return $null }
    return $null
}

# SystemOf — перед чем стоит сервер: у PostgreSQL поле system не обязательно.
function SystemOf($c) {
    if (Has $c "system") { return [string] $c.system }
    return "postgres"
}

# KeepHand — в новые настройки to переходит то, что есть в прежних from и чего
# не говорят параметры скрипта; ours — что скрипт пишет сам.
function KeepHand($from, $to, [string[]] $ours) {
    $part = SystemOf $to
    $said = @{ http = @("description", "base_url", "secrets", "values"); "1c" = @("url", "user", "password") }
    if ($said.ContainsKey($part) -and (Has $from $part)) {
        foreach ($p in @($from.$part.PSObject.Properties | Where-Object { $said[$part] -cnotcontains $_.Name })) { SetProp $to.$part $p.Name $p.Value }
    }
    foreach ($p in @($from.PSObject.Properties | Where-Object { $ours -cnotcontains $_.Name -and -not $to.PSObject.Properties[$_.Name] })) { SetProp $to $p.Name $p.Value }
}

# Moved — прежние пределы из настроек c: их значения, а из c они убраны.
function Moved($c) {
    $old = [ordered]@{}
    foreach ($k in $movedLimits) {
        if ($c.PSObject.Properties[$k]) { $old[$k] = $c.$k; $c.PSObject.Properties.Remove($k) }
    }
    return $old
}

# AddRules — правила службы name в файле правил file, когда их там нет:
# writers меняют (группа <name>-writers), остальные читают; правила других
# служб — как были. Правила службы есть — остаются. Их нет, а сервер уже
# работал по файлу правил (first — нет) и writers нет: их убрали, так базу и
# закрывают (P-852), — скрипт их не возвращает.
# top — предел строк действия в новом правиле записи: с одобрением больше
# approve_over решает человек, и он выше — до окна в час.
# most — строк за окно в час: у системы с HTTP API действие меняет одну запись,
# и каждую человек потом может проверить только сам, — предел другой (п. 130).
function AddRules([string] $file, [string] $name, [string[]] $writers, $old, [bool] $first, [int] $top = 100, [long] $most = 1000) {
    $text = if (Test-Path $file -PathType Leaf) { [IO.File]::ReadAllText($file).TrimStart([char] 0xFEFF) } else { "" }
    $twice = RepeatedKey $text
    if ($twice) {
        throw "${file}: the keys `"$($twice[0])`" and `"$($twice[1])`" in one object are one key for the gateway and the MCP servers, which take the last: keep one of them"
    }
    $r = if ($text.Trim()) { $text | ConvertFrom-Json } else { [pscustomobject]@{} }
    if ($r -isnot [Management.Automation.PSCustomObject]) { throw "${file}: a JSON object is expected, such as {`"rules`": [...]}" }
    $have = @()
    if ($r.PSObject.Properties["rules"] -and $r.rules) { $have = @($r.rules) }
    $said = (@($old.Keys | ForEach-Object { "$_ $($old[$_] | ConvertTo-Json -Compress)" }) -join ", ")
    if (@($have | Where-Object { $_.PSObject.Properties["service"] -and $_.service -ceq $name }).Count -gt 0) {
        if ($old.Count -gt 0) { Say "the limits of the server's earlier settings ($said) are dropped: its rules in $file are there already" }
        Say "the rules of $name in $file are kept: change them there"
        return
    }
    if (-not $first -and $writers.Count -eq 0) {
        Say "no rules of $name in ${file}: the server refuses every call until one is added there (the script writes its rules on the first install only, or with -Writers)"
        return
    }
    if ($old.Count -gt 0) {
        $where = if ($writers.Count -gt 0) { "the rules of $name" } else { "the rule to read (without -Writers nobody changes data)" }
        Say "the limits of the server's earlier settings ($said) go to $where"
    }
    $groups = @()
    if ($r.PSObject.Properties["groups"] -and $r.groups) { $groups = @($r.groups) }
    $add = @()
    $limit = { param($k, $def) if ($old.Contains($k) -and $old[$k]) { $old[$k] } else { $def } }
    if ($writers.Count -gt 0) {
        $gname = "$name-writers"
        $same = @($groups | Where-Object { $_.name -ceq $gname })
        if ($same.Count -gt 0) {
            $people = @()
            if ($same[0].PSObject.Properties["people"] -and $same[0].people) { $people = @($same[0].people) }
            SetProp $same[0] "people" @(@($people) + $writers | Select-Object -Unique)
        } else {
            $groups += [pscustomobject][ordered]@{ name = $gname; people = @($writers) }
        }
        $rows = & $limit "action_row_limit" $top
        # Окна в прежних настройках могло не быть, а строк действия — больше
        # 1000: окно не меньше действия, иначе правило не годно и запуск не
        # проходит (P-857).
        $wr = [ordered]@{ service = $name; who = $gname; access = "write"; row_limit = $rows
            window_rows = (& $limit "window_rows" ([Math]::Max($most, [long] (& $limit "action_row_limit" 0))))
            # Прежнее окно по умолчанию — 10 минут.
            window = (& $limit "window" $(if ($old.Contains("window_rows") -and $old["window_rows"]) { "10m" } else { "1h" })); actions_per_minute = (& $limit "actions_per_minute" 10)
            # Чтения — с квитанциями, без предела (п. 141).
            log_reads = $true }
        if ($old.Contains("max_rows") -and $old["max_rows"]) { $wr["max_rows"] = $old["max_rows"] }
        $add += [pscustomobject] $wr
    }
    $rd = [ordered]@{ service = $name; who = "*"; access = "read"; log_reads = $true }
    if ($old.Contains("max_rows") -and $old["max_rows"]) { $rd["max_rows"] = $old["max_rows"] }
    $add += [pscustomobject] $rd
    $out = [ordered]@{}
    if ($groups.Count -gt 0 -or $r.PSObject.Properties["groups"]) { $out["groups"] = @($groups) }
    foreach ($p in $r.PSObject.Properties) { if ($p.Name -ne "groups" -and $p.Name -ne "rules") { $out[$p.Name] = $p.Value } }
    $out["rules"] = @(@($have) + $add)
    WriteJson $file ([pscustomobject] $out)
    $whoWrites = if ($writers.Count -gt 0) { "; $($writers -join ', ') change data (the group $name-writers)" } else { "" }
    Say "the rules of $name in ${file}: everyone the server lets in reads$whoWrites"
}

# Программа у всех серверов этой установки одна: когда она меняется,
# останавливаются все и все потом запускаются. Пока ничего не остановлено, о
# каждом из них известно, поднимется ли он снова (P-1053). Прежние настройки
# сервера, которому -Settings даёт новые, не нужны.
$all = @(Servers)
$stopped = @()
$new = $found.Count -gt 0 -and (-not (Test-Path $esmcp) -or (Get-FileHash $found[0]).Hash -ne (Get-FileHash $esmcp).Hash)
foreach ($s in $all) {
    if ($s -eq $service) { if ($Settings) { continue } } elseif (-not $new) { continue }
    StillStarts $s $esmcp (Join-Path $Data "esmcp\$($s.Substring(6))\mcp.json")
}
# Сервер, который сняли прежним выпуском, а папку его удалили: страница с ним не
# запустилась бы (P-1202).
$pageGone = $false
if (($page -or (PageOurs)) -and (Test-Path $pageConf -PathType Leaf)) {
    $pc = ReadJson $pageConf
    $were = @(if (Has $pc "servers") { @($pc.servers) })
    $left = @($were | Where-Object { -not (Gone $_) })
    if (($left.Count -gt 0 -or $page) -and $left.Count -lt $were.Count) {
        foreach ($s in $were) { if (Gone $s) { Say "the page of approvals no longer has $($s.name): the folder of its receipts is gone" } }
        SetProp $pc "servers" $left
        WriteJson $pageConf $pc
        $pageGone = $true
    }
}
if ((PageOurs) -and (Test-Path $esapprove) -and ($page -or ($foundPage.Count -gt 0 -and (Get-FileHash $foundPage[0]).Hash -ne (Get-FileHash $esapprove).Hash))) {
    StillStarts "esapprove" $esapprove $pageConf
}
foreach ($s in $all) {
    if (($new -or $s -eq $service) -and (Get-Service -Name $s).Status -ne "Stopped") {
        Say "stopping $s"
        Stop-Service -Name $s
        $stopped += $s
    }
}
if ($new) {
    Say "the program to $Programs"
    $null = New-Item -ItemType Directory -Force $Programs
    Copy-Item -Force $found[0] $esmcp
}

# Страница одобрений — того же выпуска, что серверы: стоит она — обновляется с
# ними, и без -ApproveOver.
$pageRestart = $pageGone
$pageStopped = $false
if (($page -or (PageOurs)) -and $foundPage.Count -gt 0 -and
    (-not (Test-Path $esapprove) -or (Get-FileHash $foundPage[0]).Hash -ne (Get-FileHash $esapprove).Hash)) {
    if ((PageOurs) -and (Get-Service -Name "esapprove").Status -ne "Stopped") {
        Say "stopping esapprove"
        Stop-Service -Name "esapprove"
        $pageStopped = $true
    }
    Say "the program of the page of approvals to $Programs"
    $null = New-Item -ItemType Directory -Force $Programs
    Copy-Item -Force $foundPage[0] $esapprove
    $pageRestart = $true
}

# StartOthers — установка этого сервера не дошла до запуска: другие серверы,
# остановленные ради программы, снова запущены, а не остаются стоять (P-857).
# all — и сам этот сервер, если он работал: его настройки — прежние (P-928).
function StartOthers([bool] $all = $false) {
    $again = @($stopped | Where-Object { $all -or $_ -ne $service })
    if ($pageStopped) { $again += "esapprove" }
    foreach ($s in $again) {
        try { Start-Service -Name $s } catch { Write-Warning "${s}: $($_.Exception.Message)" }
    }
    if ($again.Count -gt 0) { Say "started again: $($again -join ', ')" }
}

# Программа сменилась: настройки других серверов прежнего вида (без policy)
# новая не примет (п. 118), и они не запустились бы. Их пределы уходят в
# правила, как у этого сервера, — правила, если у той службы их нет: читают
# все, меняет никто, пока в правилах нет правила записи (P-856). Запускаются
# потом те, что скрипт остановил.
function UpgradeOther([string] $n, [string] $c) {
    $text = [IO.File]::ReadAllText($c)
    $rf = ""
    $existed = $true
    $rText = $null
    try {
        $rf = PolicyOf $gateConf
        if (-not $rf) { $rf = $defaultRules }
        $existed = Test-Path $rf -PathType Leaf
        $rWas = Bytes $rf
        Owned $rf
        if ($existed) { $rText = [IO.File]::ReadAllText($rf) }
        $cc = $text.TrimStart([char] 0xFEFF) | ConvertFrom-Json
        $o = Moved $cc
        SetProp $cc "policy" (Slash $rf)
        if (-not $cc.PSObject.Properties["service"]) { SetProp $cc "service" $n }
        WriteJson $c $cc
        AddRules $rf $n @() $o $true
        $eap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try { $null = & $esmcp -config $c -check 2>&1 } finally { $ErrorActionPreference = $eap }
        if ($LASTEXITCODE -ne 0) { throw "esmcp.exe -config $c -check: exit code $LASTEXITCODE" }
        Grant $rf "NT SERVICE\esmcp-$n" "R"
        Noted $rf $rWas "install-mcp.ps1 -Name $Name"
        Say "esmcp-${n}: its settings name the rules file $rf now, its limits are there; everyone it lets in reads, and nobody changes data until a rule to write is added there"
    } catch {
        WriteText $c $text
        if ($null -ne $rText) { WriteText $rf $rText } elseif ($rf -and -not $existed) { Remove-Item -Force -ErrorAction SilentlyContinue $rf }
        Write-Warning "esmcp-${n}: its earlier settings could not move to the rules file ($($_.Exception.Message)), and the new program does not take them: run .\install-mcp.ps1 -Name $n"
    }
}
if ($new) {
    foreach ($s in $all) {
        $n = $s.Substring("esmcp-".Length)
        $c = Join-Path $Data "esmcp\$n\mcp.json"
        if ($s -eq $service -or -not (Test-Path $c -PathType Leaf)) { continue }
        $had = $false
        try { $had = [bool] (PolicyOf $c) } catch { continue }
        if (-not $had) { UpgradeOther $n $c }
    }
}

Say "data in $dir, closed to all but SYSTEM, the administrators and the service"
foreach ($d in @("$dir\keys", "$dir\receipts", "$dir\log")) { $null = New-Item -ItemType Directory -Force $d }
if (-not (Test-Path $key)) {
    $null = Run $esreceipt @("keygen", "-key", $key)
    Say "the server's key $key"
}

# Настройки и правила до этого запуска: шаг настроек или правил не прошёл —
# они возвращаются как были, настройки — с прежними пределами (P-857), а
# другие серверы снова запущены.
$confBefore = if (Test-Path $conf -PathType Leaf) { [IO.File]::ReadAllText($conf) } else { $null }
$rulesBefore = if (Test-Path $rulesFile -PathType Leaf) { [IO.File]::ReadAllText($rulesFile) } else { $null }
$rulesWas = Bytes $rulesFile
$pageBefore = if (Test-Path $pageConf -PathType Leaf) { [IO.File]::ReadAllText($pageConf) } else { $null }
$pageUrl = ""
$pageNet = $false
$pagePort = 8097
$pageCheck = @()
try {
    $old = [ordered]@{}
    if ($m) {
        # Своё скрипт пишет всегда; остальное — как в файле офиса.
        $ours = @("listen", "tls_cert", "tls_key", "users_file", "service", "policy", "receipts", "key", "log")
        $replaced = @($ours | Where-Object { $m.PSObject.Properties[$_] })
        if ($replaced.Count -gt 0) { Say "from ${Settings}, the script sets itself: $($replaced -join ', ')" }
        foreach ($p in $ours) { $m.PSObject.Properties.Remove($p) }
        if (-not $Settings -and $confWas -and (SystemOf $confWas) -ceq (SystemOf $m)) {
            # Параметры называют систему и вход в неё. Остальное — notify,
            # pooler, сроки — вписано рукой, как велит справка, и повтор с новым
            # -Title или -Writers его не теряет (P-1052).
            KeepHand $confWas $m $ours
        } else {
            # Файл -Settings — настройки целиком. Не из него — то, что завели
            # сами установщики: одобрения (правило с approve_over без них не
            # годно) и имя источника базы в хранилище улик: по нему сборщик
            # узнаёт действия агентов, и без него счёл бы их правками мимо
            # сервера (P-1020).
            if (-not (Has $m "approvals") -and (Has $confWas "approvals")) { SetProp $m "approvals" $confWas.approvals }
            if ((SystemOf $m) -ceq "postgres" -and -not (Has $m "pg_source") -and (Has $confWas "pg_source")) { SetProp $m "pg_source" $confWas.pg_source }
        }
        $old = Moved $m
        if ($Loopback) {
            SetProp $m "listen" "127.0.0.1:$port"
        } else {
            SetProp $m "listen" "0.0.0.0:$port"
            SetProp $m "tls_cert" (Slash (Join-Path $tlsDir "tls.crt"))
            SetProp $m "tls_key" (Slash (Join-Path $tlsDir "tls.key"))
        }
        SetProp $m "users_file" (Slash $users)
        SetProp $m "service" $Name
        SetProp $m "policy" (Slash $rulesFile)
        SetProp $m "receipts" "receipts/receipts.jsonl"
        SetProp $m "key" "keys/esmcp.key"
        SetProp $m "log" "log/esmcp.log"
        foreach ($f in $beside) { [IO.File]::WriteAllBytes((Join-Path $dir $f[0]), $f[1]) }
        if ($beside.Count -gt 0) { Say "the files of the system next to the server's settings: $(@($beside | ForEach-Object { $_[0] }) -join ', ')" }
        WriteJson $conf $m
        Say "the server's settings $conf"
    } else {
        # Прежние настройки: файл правил и имя службы, если их нет; пределы — в
        # правила.
        $c = [IO.File]::ReadAllText($conf) | ConvertFrom-Json
        $old = Moved $c
        $changed = $old.Count -gt 0
        if (-not $c.PSObject.Properties["policy"]) { SetProp $c "policy" (Slash $rulesFile); $changed = $true }
        if (-not $c.PSObject.Properties["service"]) { SetProp $c "service" $Name; $changed = $true }
        if ($changed) { WriteJson $conf $c; Say "the server's settings ${conf}: the rules file $rulesFile" }
    }
    # Кому говорить о действии, которое ждёт человека или исход которого не
    # известен: о 1С и системе с HTTP API говорит сам сервер, и без раздела
    # notify — никому. Получатели — те же, что у шлюза (P-1051).
    $c = ReadJson $conf
    $g = ReadJson $gateConf
    if ((SystemOf $c) -cne "postgres" -and -not $c.PSObject.Properties["notify"] -and (Has $g "notify") -and (Has $g.notify "to")) {
        $to = @(foreach ($t in $g.notify.to) { $t })
        SetProp $c "notify" ([pscustomobject]@{ to = $to })
        WriteJson $conf $c
        Say "its alerts go where the gateway sends its own ($(@($to | ForEach-Object { if (Has $_ 'name') { $_.name } else { $_.type } }) -join ', ')): notify in $conf"
    }

    # Страница одобрений: каталоги, ключ и настройки — свои. Права службам
    # даются ниже, когда они есть.
    if ($page) {
        foreach ($d in @("$pageDir\keys", "$pageDir\receipts", "$pageDir\log")) { $null = New-Item -ItemType Directory -Force $d }
        if (-not (Test-Path $pageKey)) {
            $null = Run $esreceipt @("keygen", "-key", $pageKey)
            Say "the key of the page of approvals $pageKey"
        }
        $pagePub = ([string] (Run $esreceipt @("pubkey", "-key", $pageKey) | Select-Object -Last 1)).Trim()
        $serverPub = ([string] (Run $esreceipt @("pubkey", "-key", $key) | Select-Object -Last 1)).Trim()
        $pc = ReadJson $pageConf
        $out = [ordered]@{}
        foreach ($p in $pc.PSObject.Properties) { $out[$p.Name] = $p.Value }
        $at = if ($net) { "0.0.0.0" } else { "127.0.0.1" }
        if ((Has $pc "listen") -and $pc.listen -match '^(.+):(\d+)$') {
            $was = $matches[1]
            $pagePort = [int] $matches[2]
            # Страница, поставленная для пробы на петле, выходит в сеть с
            # первым сервером, который в сети, — с TLS.
            if (-not ($net -and (IsLocal $was) -and -not (Has $pc "tls_cert"))) { $at = $was }
        }
        if ($PSBoundParameters.ContainsKey("ApprovePort")) { $pagePort = $ApprovePort }
        $pageNet = -not (IsLocal $at)
        $out["listen"] = "${at}:$pagePort"
        if ($pageNet -and -not (Has $pc "tls_cert")) {
            $out["tls_cert"] = Slash (Join-Path $tlsDir "tls.crt")
            $out["tls_key"] = Slash (Join-Path $tlsDir "tls.key")
        }
        $defaults = [ordered]@{ users_file = (Slash $users); service = "approve"; key = "keys/esapprove.key"
            receipts = "receipts/decisions.jsonl"; view_log = "log/views.jsonl"; log = "log/esapprove.log" }
        foreach ($k in @($defaults.Keys)) { if (-not $out.Contains($k)) { $out[$k] = $defaults[$k] } }
        $asked = @(if (Has $pc "servers") { @($pc.servers) })
        $own = @($asked | Where-Object { MineIn $_ })
        $entry = [ordered]@{}
        if ($own.Count -gt 0) { foreach ($p in $own[0].PSObject.Properties) { $entry[$p.Name] = $p.Value } }
        $entry["name"] = if ($tab) { $tab } else { $Name }
        if (-not $entry.Contains("receipts")) { $entry["receipts"] = @($mask) }
        if (@(KeysOf ([pscustomobject] $entry)) -cnotcontains $serverPub) {
            $entry.Remove("gateway_keys")
            $entry["gateway_key"] = $serverPub
        }
        $out["servers"] = @(foreach ($s in $asked) { if (MineIn $s) { [pscustomobject] $entry } else { $s } })
        if ($own.Count -eq 0) { $out["servers"] = @($asked) + [pscustomobject] $entry }
        $text = ([pscustomobject] $out | ConvertTo-Json -Depth 8) + "`n"
        if ($null -eq $pageBefore -or $text -cne $pageBefore) {
            WriteText $pageConf $text
            $pageRestart = $true
            Say "the settings of the page of approvals $pageConf"
        }
        $pageUrl = PageUrl $at $pagePort ([bool] $out.Contains("tls_cert"))
        SetApprovals $conf $pagePub $pageUrl
    }

    # Правила службы: нет в файле правил этого сервера — дописываются: -Writers
    # меняют (группа <Name>-writers), остальные читают; чужие правила остаются.
    # Версия, которую сервер не примет, возвращается к прежней.
    AddRules $rulesFile $Name $Writers $old $first $(if ($http) { 1 } elseif ($approve) { 1000 } else { 100 }) $(if ($http) { 50 } else { 1000 })
    if ($approve) { ApproveRules $rulesFile $Name $ApproveOver }
    Noted $rulesFile $rulesWas "install-mcp.ps1 -Name $Name"
    # Сервер читает настройки и правила, как при запуске (права на файл служба
    # получает ниже, когда она есть).
    $eap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { $check = & $esmcp -config $conf -check 2>&1 | ForEach-Object { [string] $_ } } finally { $ErrorActionPreference = $eap }
    if ($LASTEXITCODE -ne 0) {
        $check | ForEach-Object { Write-Host "   $_" }
        throw "the server does not start with these settings: the reason is above. $rulesFile and the server's settings are as they were"
    }
    # Роль сервера в базе (-Tables): SQL даёт сама программа — она же и
    # проверяет роль на каждом соединении. Менять строки роли можно, когда это
    # кому-то разрешают правила.
    if ($Tables.Count -gt 0) {
        $ask = @("-config", $conf, "-setup-sql", "-tables", ($Tables -join ","))
        $may = @((ReadJson $rulesFile).rules | Where-Object { WritesHere $_ $Name }).Count -gt 0
        if (-not $may) { $ask += "-read-only" }
        WriteText $sqlFile (((Run $esmcp $ask) -join "`n") + "`n")
    }
    # Страница — тем же, чем её проверяет запуск; кто решает, она говорит здесь.
    if ($page) {
        $eap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try { $pageCheck = @(& $esapprove -config $pageConf -check 2>&1 | ForEach-Object { [string] $_ }) } finally { $ErrorActionPreference = $eap }
        if ($LASTEXITCODE -ne 0) {
            $pageCheck | ForEach-Object { Write-Host "   $_" }
            throw "the page of approvals does not take its settings (above): $rulesFile, the server's settings and the page's are as they were"
        }
    }
} catch {
    $taken = Bytes $rulesFile
    if ($null -ne $rulesBefore) { WriteText $rulesFile $rulesBefore } else { Remove-Item -Force -ErrorAction SilentlyContinue $rulesFile }
    # Шлюз мог уже увидеть и записать новые правила.
    Noted $rulesFile $taken "install-mcp.ps1 -Name $Name, which did not finish and put the rules back"
    if ($null -ne $confBefore) { WriteText $conf $confBefore } else { Remove-Item -Force -ErrorAction SilentlyContinue $conf }
    if ($null -ne $pageBefore) { WriteText $pageConf $pageBefore } else { Remove-Item -Force -ErrorAction SilentlyContinue $pageConf }
    StartOthers ($null -ne $confBefore)
    throw
}

# Открытый ключ сервера; заодно сервер читает настройки и говорит, что в них
# не так, до запуска службы.
$pub = ([string](Run $esmcp @("-config", $conf, "-pubkey") | Select-Object -Last 1)).Trim()
# Где сервер слушает — из его настроек: при запуске без -Settings они прежние.
$listen = [string] ([IO.File]::ReadAllText($conf) | ConvertFrom-Json).listen
if ($listen -notmatch '^(.+):(\d+)$') { throw "${conf}: listen `"$listen`": an address and a port are expected; write the settings anew with -Settings" }
$port = [int] $matches[2]
$local = $matches[1] -eq "127.0.0.1" -or $matches[1] -eq "localhost" -or $matches[1] -eq "[::1]"

Say "service $service"
InstallService $service $esmcp $conf
$account = "NT SERVICE\$service"

# Служба читает свои настройки (в них пароль роли или пользователя 1С),
# список сотрудников и сертификат, пишет только в свои папки.
Grant $Data $account "RX"
Grant $users $account "R"
if (-not $local) { Grant $tlsDir $account "(OI)(CI)RX" }
Grant $dir $account "(OI)(CI)RX"
foreach ($d in @("keys", "receipts", "log")) { Grant (Join-Path $dir $d) $account "(OI)(CI)M" }
# Файл правил читают серверы баз и шлюз; остальным он закрыт, как папка
# данных.
Grant $rulesFile $account "R"
if (Get-Service -Name "esgate" -ErrorAction SilentlyContinue) { Grant $rulesFile "NT SERVICE\esgate" "R" }
# Ключ esreceipt создаёт со своим списком доступа, без наследования.
Grant $key $account "R"

Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if (-not $local) {
    Say "firewall: port $port for $Allow"
    $null = New-NetFirewallRule -DisplayName $rule -Direction Inbound -Protocol TCP -LocalPort $port -RemoteAddress $Allow -Action Allow
}

# Страница одобрений: пишет только в свои папки, читает квитанции серверов, а
# серверы — её решения.
if ($page) {
    if (-not (PageOurs)) { Say "service esapprove"; $pageRestart = $true }
    InstallService "esapprove" $esapprove $pageConf
    $pageAccount = "NT SERVICE\esapprove"
    Grant $Data $pageAccount "RX"
    Grant $users $pageAccount "R"
    if ($pageNet) { Grant $tlsDir $pageAccount "(OI)(CI)RX" }
    Grant $pageDir $pageAccount "(OI)(CI)RX"
    foreach ($d in @("keys", "receipts", "log")) { Grant (Join-Path $pageDir $d) $pageAccount "(OI)(CI)M" }
    Grant $pageKey $pageAccount "R"
    Grant (Join-Path $dir "receipts") $pageAccount "(OI)(CI)RX"
    Grant (Join-Path $pageDir "receipts") $account "(OI)(CI)RX"
    Get-NetFirewallRule -DisplayName $pageRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if ($pageNet) {
        Say "firewall: port $pagePort for $Allow (the page of approvals)"
        $null = New-NetFirewallRule -DisplayName $pageRule -Direction Inbound -Protocol TCP -LocalPort $pagePort -RemoteAddress $Allow -Action Allow
    }
    # Другие серверы этой установки, у которых раздела approvals нет, — тоже на
    # этой странице: её кнопка останавливает всех агентов (п. 164), а не тех,
    # чей сервер назвали сейчас. Их правила и пределы прежние. С чем сервер или
    # страница не встали бы, не пишется, и об этом сказано.
    foreach ($s in @(Servers | Where-Object { $_ -ne $service })) {
        $n = $s.Substring(6)
        $d = Join-Path $Data "esmcp\$n"
        $c = Join-Path $d "mcp.json"
        $o = $null
        try { $o = ReadJson $c } catch { continue }
        if (-not (Has $o "listen") -or (KindOf $o)) { continue }
        $who = Ownerless $o
        if ($who) {
            Write-Warning "$s does not follow the page of approvals, and the button there does not stop its agents: $c does not say whose they are ($who). Add `"owner`" to each, then run .\install-mcp.ps1 -Name $n"
            continue
        }
        $confOf = [IO.File]::ReadAllText($c)
        $pageWas = [IO.File]::ReadAllText($pageConf)
        try {
            $theirs = @("$(Slash (Join-Path $d 'receipts\receipts.jsonl'))*", (Slash (Join-Path $d "receipts\receipts.jsonl")))
            $reads = { param($x) (Has $x "receipts") -and @(@($x.receipts) | Where-Object { $theirs -contains (Slash ([string] $_)) }).Count -gt 0 }
            $shown = @(if ($v -and (Has $v "actions")) { @($v.actions) | Where-Object { & $reads $_ } | ForEach-Object { [string] $_.name } })
            $pc = ReadJson $pageConf
            $entry = [pscustomobject] [ordered]@{ name = $(if ($shown.Count -gt 0) { $shown[0] } else { $n }); receipts = @($theirs[0])
                gateway_key = ([string] (Run $esreceipt @("pubkey", "-key", (Join-Path $d "keys\esmcp.key")) | Select-Object -Last 1)).Trim() }
            SetProp $pc "servers" (@(@($pc.servers) | Where-Object { -not (& $reads $_) }) + $entry)
            WriteJson $pageConf $pc
            SetApprovals $c $pagePub $pageUrl
            Grant (Join-Path $d "receipts") $pageAccount "(OI)(CI)RX"
            Grant (Join-Path $pageDir "receipts") "NT SERVICE\$s" "(OI)(CI)RX"
            foreach ($x in @(@($esmcp, $c), @($esapprove, $pageConf))) {
                $eap = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                try { $said = @(& $x[0] -config $x[1] -check 2>&1 | ForEach-Object { [string] $_ }) } finally { $ErrorActionPreference = $eap }
                if ($LASTEXITCODE -ne 0) { throw (@($said | Select-Object -Last 3) -join "; ") }
            }
            $pageCheck = $said
            $pageRestart = $true
            Say "$s follows the page of approvals too: the button there stops its agents"
            if ((Get-Service -Name $s).Status -ne "Stopped") {
                Stop-Service -Name $s
                $stopped += $s
            }
        } catch {
            WriteText $c $confOf
            WriteText $pageConf $pageWas
            Write-Warning "$s does not follow the page of approvals, and the button there does not stop its agents: $($_.Exception.Message). Its settings are as they were: put them right, then run .\install-mcp.ps1 -Name $n"
        }
    }
    # Адрес страницы сменился (порт, имя сервера) — ссылку в нём дают агентам и
    # другие её серверы.
    foreach ($d in @(Get-ChildItem -LiteralPath (Join-Path $Data "esmcp") -Directory)) {
        $c = Join-Path $d.FullName "mcp.json"
        if (-not $pageUrl -or $d.Name -eq $Name -or -not (Test-Path $c -PathType Leaf)) { continue }
        $o = $null
        try { $o = ReadJson $c } catch { continue }
        if ((KindOf $o) -ne "ours" -or ((Has $o.approvals "url") -and $o.approvals.url -ceq $pageUrl)) { continue }
        SetProp $o.approvals "url" $pageUrl
        WriteJson $c $o
        $s = "esmcp-$($d.Name)"
        Say "${s}: the page of approvals is at $pageUrl now"
        if (@(Servers) -contains $s -and (Get-Service -Name $s).Status -ne "Stopped") {
            Stop-Service -Name $s
            $stopped += $s
        }
    }
}

# Вкладка действий страницы руководителя: сервер — источник в "actions" её
# настроек, по маске файла квитанций и открытому ключу.
if ($v) {
    $same = $mine.Count -eq 1 -and $mine[0].name -ceq $tab -and (@($mine[0].receipts) -join "|") -eq $mask -and
        $mine[0].PSObject.Properties["gateway_key"] -and $mine[0].gateway_key -eq $pub
    Grant (Join-Path $dir "receipts") "NT SERVICE\esview" "(OI)(CI)RX"
    if (-not $same) {
        SetProp $v "actions" (@($rest) + [ordered]@{ name = $tab; receipts = @($mask); gateway_key = $pub })
        WriteJson $viewConf $v
        Say "the manager's page shows the server as `"$tab`" ($viewConf)"
        if (Get-Service -Name "esview" -ErrorAction SilentlyContinue) {
            Say "restarting esview"
            try { Restart-Service -Name "esview" } catch { Write-Warning "esview: $($_.Exception.Message)" }
            if (@(Fell @("esview") 3).Count -gt 0) {
                # Страница с новым источником не поднялась: её настройки —
                # как были, и она запускается с ними.
                WriteText $viewConf $before
                try { Start-Service -Name "esview" } catch { Write-Warning "esview: $($_.Exception.Message)" }
                StartOthers
                throw "the manager's page did not start with the server `"$tab`" in its settings: $viewConf is as it was, and the reason is in $(Join-Path $Data 'esview\log\esview.log'). The service $service is installed and not started"
            }
        }
    }
} else {
    Say "no manager's page on this machine ($viewConf): the tab is not set"
}

# ReadFrom — текст файла с места offset; файл служба держит открытым на запись.
function ReadFrom([string] $path, [long] $offset) {
    if (-not (Test-Path $path)) { return "" }
    $f = New-Object IO.FileStream $path, ([IO.FileMode]::Open), ([IO.FileAccess]::Read), ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
    try {
        if ($offset -gt $f.Length) { $offset = 0 }
        $null = $f.Seek($offset, [IO.SeekOrigin]::Begin)
        return (New-Object IO.StreamReader $f, ([Text.Encoding]::UTF8)).ReadToEnd()
    } finally { $f.Dispose() }
}

$start = @(@($stopped) + $service | Select-Object -Unique)
if ((PageOurs) -and ($pageRestart -or (Get-Service -Name "esapprove").Status -ne "Running")) {
    if ((Get-Service -Name "esapprove").Status -ne "Stopped") { Say "stopping esapprove"; Stop-Service -Name "esapprove" }
    $start = @("esapprove") + $start
}
$logged = if (Test-Path $log) { (Get-Item -LiteralPath $log).Length } else { 0 }
$pageLogged = if (Test-Path $pageLog) { (Get-Item -LiteralPath $pageLog).Length } else { 0 }
Say "starting $($start -join ', ')"
foreach ($s in $start) {
    try { Start-Service -Name $s } catch { Write-Warning "${s}: $($_.Exception.Message)" }
}
# Сервер сперва пробует базу или 1С (до четверти минуты, если та молчит) и
# потом слушает: ждём строки об этом в его журнале или остановки службы.
$text = ""
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    $text = ReadFrom $log $logged
    if ($text.Contains("esmcp is listening") -or (Get-Service -Name $service).Status -ne "Running") { break }
}
$failed = @()
$down = @(Fell $start 1)
foreach ($s in $start) {
    $status = if ($down -contains $s) { "keeps stopping" } else { "Running" }
    Write-Host ("   {0,-28} {1}" -f $s, $status)
    if ($status -ne "Running") { $failed += $s }
    if ($status -ne "Running" -and $s -eq "esapprove") {
        @((ReadFrom $pageLog $pageLogged) -split "`r?`n" | Where-Object { $_ } | Select-Object -Last 5) | ForEach-Object { Write-Host "     $_" }
    }
}
# Что сервер записал в журнал с этого запуска: не поднялся — там причина;
# поднялся — достал ли он до базы или до 1С. О том, что решать некому, сказано
# ниже.
$lines = @($text -split "`r?`n" | Where-Object { $_ -and $_ -notlike "*nobody can decide on*" } | Select-Object -Last 8)
if ($lines.Count -gt 0) {
    Write-Host "   the server's log, ${log}:"
    $lines | ForEach-Object { Write-Host "     $_" }
}

$address = if ($local) { "http://127.0.0.1:$port/mcp" } else { "https://$(ShownName):$port/mcp" }
Listed $(if ($local) { 0 } else { $port })
$esgateCmd = "& `"$(Join-Path $Programs 'esgate.exe')`" users"
Write-Host ""
Write-Host "MCP server:       $address   log: $log"
Write-Host "A new employee:   $esgateCmd add -name ivanov -access `"llm,$Name`" -department Sales -setup ivanov.essetup"
Write-Host "One on the list:  $esgateCmd access -name ivanov -access `"llm,$Name`", then renew -name ivanov -setup ivanov.essetup"
Write-Host "The rules:        $rulesFile (esmcp.exe -config `"$conf`" -check prints those of this server):"
$check | Where-Object { $_ -notlike "warning: *" } | ForEach-Object { Write-Host "                  $_" }
if (-not $local) { Write-Host "Their machine:    add -Mcp ${Name}:$port to the command of setup-client.ps1 (Claude Code and Codex at once), or by hand:" }
Write-Host "Claude Code:      claude mcp add --transport http $Name $address --header `"Authorization: Bearer <their token>`""
# Codex бросает вызов через минуту, если ему не сказать иначе, а вызов с
# номером одобрения ждёт человека (п. 128).
$codex = if ($page -or $kind -eq "other") { ", http_headers = { `"x-es-wait`" = `"600`" }, tool_timeout_sec = 900" } else { "" }
Write-Host "Codex:            [mcp_servers.$Name] in config.toml: url = `"$address`", bearer_token_env_var = `"ES_TOKEN`"$codex"
if ($page) {
    Write-Host "Approvals:        $(if ($pageUrl) { $pageUrl } else { "port $pagePort of this server" })   log: $pageLog"
    Write-Host "                  one button there stops all agents of: $(@((ReadJson $pageConf).servers | ForEach-Object { $_.name }) -join ', ')"
    $pageCheck | Where-Object { $_ -notlike "server *" -and $_ -notlike "*nobody on the users list may use*" } | ForEach-Object { Write-Host "                  $_" }
    if (-not $pageUrl) {
        Write-Warning "the agents cannot name this page to people: the certificate names no server. Run this script again with -ServerName, how the office's machines call this server"
    }
}
# Решать некому: не решает никто — или никто не решит об агентах, которых
# назвала проверка сервера (п. 147).
if ($lone) {
    Write-Warning "this server does not follow the page of approvals, and the button there does not stop its agents: $conf does not say whose they are ($lone). Add `"owner`", the person who answers for the agent, to each, then run this script again"
}
if ($page -and ($pageCheck -join "`n") -like "*nobody decides yet*") {
    Write-Warning "a change that waits for a person has nobody to decide on it, and nobody can stop the agents: run this script again with -Approvers"
} else {
    $check | Where-Object { $_ -like "warning: *" } | ForEach-Object { Write-Warning $_.Substring(9) }
}
if ($tab) { Write-Host "Manager's page:   the tab of actions in the databases, the server `"$tab`"" }
Write-Host "The server's key: $pub"
if ($Settings) { Write-Host "Delete ${Settings}, and the files with keys it names: the server keeps its own copies in $dir" }
elseif ($PasswordFile -or $Secret.Count -gt 0) { Write-Host "Delete the files with keys and passwords you gave: the server keeps its own copies in $dir" }
if ($Tables.Count -gt 0) {
    $d = Pairs ([string] (ReadJson $conf).dsn)
    $psql = @(Get-ChildItem (Join-Path $env:ProgramFiles "PostgreSQL\*\bin\psql.exe") -ErrorAction SilentlyContinue | Sort-Object FullName | Select-Object -Last 1 | ForEach-Object { "& `"$($_.FullName)`"" })
    if ($psql.Count -eq 0) { $psql = @("psql") }
    Say "NOW make the server's role in the database, as its superuser (until then every call is refused):"
    Write-Host "   $($psql[0]) -v ON_ERROR_STOP=1 -h $($d['host']) -p $($d['port']) -U postgres -d $($d['dbname']) -f `"$sqlFile`""
    Write-Host "   No password is in that file. Nothing has to be restarted after it."
}
if ($failed) {
    throw "not running: $($failed -join ', '). Windows starts each again, at least once a minute; the reason is in its log, or in the Application log of the Event Viewer"
}
