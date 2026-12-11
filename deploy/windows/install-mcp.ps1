<#
.SYNOPSIS
  Installs an MCP server of evidencestore (esmcp) on the office server in one
  run: the gateway between the employees' agents and one PostgreSQL database
  or one 1C base, with limits, receipts and undo, as a Windows service under
  its own virtual account. It also puts the server on the tab of the
  manager's page that shows what agents did in the databases.

.DESCRIPTION
  Run it in PowerShell (Windows PowerShell 5.1 or PowerShell 7) as
  administrator, on the machine where install-server.ps1 has run, in the
  folder with esmcp from a release (esmcp.exe or esmcp-windows-amd64.exe).

  -Settings names a file with what only the office knows: the database
  ("dsn") or 1C ("system": "1c" and the section "1c"), and the limits. A
  database with three limits is this much:

    {"dsn": "host=127.0.0.1 user=esmcp_bot password=... dbname=shop sslmode=disable",
     "action_row_limit": 500, "actions_per_minute": 30}

  The script adds the rest: the address to listen on (-Port), the server's
  certificate and users file (those of install-server.ps1), "service" (-Name:
  the name employees get in their access), the receipts file, the key and the
  log. It keeps everything in C:\ProgramData\evidencestore\esmcp\<Name>,
  closed to all but SYSTEM, the administrators and the service, opens the
  port in the firewall for -Allow, names the server in "actions" of the
  page's settings and restarts the page.

  Employees come in with the personal tokens they have for the gateway: give
  a person the server's name in their access (esgate users add ... -access
  "llm,<Name>").

  Run again without -Settings, it updates the program and keeps the settings;
  with -Settings it writes them anew from the file (-Port and -Loopback are
  read then). -Remove deletes the service and the firewall rule, and keeps
  the data and the tab. Delete the -Settings file once the server runs: it
  holds the password of the database or of the 1C user, and the script keeps
  its own copy.

.EXAMPLE
  .\install-mcp.ps1 -Name pg-shop -Settings pg-shop.json -Title "Warehouse (PostgreSQL)"

.EXAMPLE
  .\install-mcp.ps1 -Name 1c-trade -Settings 1c-trade.json -Port 8445 -Title "1C Trade"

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
    # The file with the database or 1C and the limits (JSON, UTF-8).
    [string] $Settings = "",
    # The port employees' agents connect to: https://<server>:<Port>/mcp.
    # Each server has its own.
    [ValidateRange(1, 65535)] [int] $Port = 8444,
    # How the manager's page calls the server, 1 to 64 characters; -Name by
    # default.
    [string] $Title = "",
    # Listen on 127.0.0.1 only, without TLS and without a firewall rule: for
    # a trial with the agents on this same machine.
    [switch] $Loopback,
    # The folder with the program.
    [string] $Bin = $PSScriptRoot,
    [string] $Data = (Join-Path $env:ProgramData "evidencestore"),
    [string] $Programs = (Join-Path $env:ProgramFiles "evidencestore"),
    # Who may reach the port: New-NetFirewallRule -RemoteAddress.
    [string] $Allow = "LocalSubnet",
    [switch] $Remove
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3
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

if ($Remove) {
    if (@(Servers) -contains $service) {
        if ((Get-Service -Name $service).Status -ne "Stopped") { Say "stopping $service"; Stop-Service -Name $service }
        $null = Run "sc.exe" @("delete", $service)
        Say "service $service deleted"
    } else {
        Say "no service $service of this installation"
    }
    Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if (@(Servers).Count -eq 0) { Remove-Item -Force -ErrorAction SilentlyContinue $esmcp }
    Say "the data stays in $dir, and the manager's page goes on showing what the agents did"
    return
}

if (-not (Test-Path $users -PathType Leaf) -or -not (Test-Path $esreceipt -PathType Leaf)) {
    throw "no $users or ${esreceipt}: run install-server.ps1 on this machine first. This script uses its users file, its certificate and its programs"
}
if ($Settings -and -not $Loopback -and -not (Test-Path (Join-Path $tlsDir "tls.key") -PathType Leaf)) {
    throw "no certificate in ${tlsDir}: run install-server.ps1 -TlsCert ... -TlsKey ... on this machine first"
}
if ($Settings) {
    if (-not (Test-Path $Settings -PathType Leaf)) { throw "-Settings ${Settings}: no such file" }
} elseif (-not (Test-Path $conf -PathType Leaf)) {
    throw "-Settings: the file with the database (`"dsn`") or 1C (`"system`": `"1c`" and `"1c`") and the limits; docs/postgres.md and docs/1c.md describe it"
} elseif ($Loopback -or $PSBoundParameters.ContainsKey("Port")) {
    throw "-Port and -Loopback are written to the server's settings together with -Settings: name the file again"
}
if ($Title -and ($Title.Trim() -ne $Title -or $Title.Length -gt 64 -or $Title -match '[\x00-\x1f\x7f]')) {
    throw "-Title: how the manager's page calls the server, 1 to 64 characters"
}

# Программа: esmcp.exe или имя из выпуска; обе, и они разные, — отказ (P-751).
$found = @("esmcp.exe", "esmcp-windows-amd64.exe" | ForEach-Object { Join-Path $Bin $_ } | Where-Object { Test-Path $_ -PathType Leaf })
if ($found.Count -gt 1 -and (Get-FileHash $found[0]).Hash -ne (Get-FileHash $found[1]).Hash) {
    throw "esmcp.exe and esmcp-windows-amd64.exe in $Bin are two different programs: keep the one to install"
}
if ($found.Count -eq 0 -and -not (Test-Path $esmcp -PathType Leaf)) {
    throw "no esmcp.exe (or esmcp-windows-amd64.exe) in ${Bin}: -Bin names the folder with the program"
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
if ($Settings -and -not $PSBoundParameters.ContainsKey("Port") -and (Test-Path $conf -PathType Leaf)) {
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

# До любой записи: всё, что скрипт тронет в папке данных, — своё.
foreach ($p in @($Data, (Join-Path $Data "esmcp"), $dir, "$dir\keys", "$dir\receipts", "$dir\log", $conf, $key)) { Owned $p }

# Программа у всех серверов этой установки одна: когда она меняется,
# останавливаются все и все потом запускаются.
$all = @(Servers)
$stopped = @()
$new = $found.Count -gt 0 -and (-not (Test-Path $esmcp) -or (Get-FileHash $found[0]).Hash -ne (Get-FileHash $esmcp).Hash)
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

Say "data in $dir, closed to all but SYSTEM, the administrators and the service"
foreach ($d in @("$dir\keys", "$dir\receipts", "$dir\log")) { $null = New-Item -ItemType Directory -Force $d }
if (-not (Test-Path $key)) {
    $null = Run $esreceipt @("keygen", "-key", $key)
    Say "the server's key $key"
}

if ($m) {
    # Своё скрипт пишет всегда; остальное — как в файле офиса.
    $ours = @("listen", "tls_cert", "tls_key", "users_file", "service", "receipts", "key", "log")
    $replaced = @($ours | Where-Object { $m.PSObject.Properties[$_] })
    if ($replaced.Count -gt 0) { Say "from ${Settings}, the script sets itself: $($replaced -join ', ')" }
    foreach ($p in $ours) { $m.PSObject.Properties.Remove($p) }
    if ($Loopback) {
        SetProp $m "listen" "127.0.0.1:$port"
    } else {
        SetProp $m "listen" "0.0.0.0:$port"
        SetProp $m "tls_cert" (Slash (Join-Path $tlsDir "tls.crt"))
        SetProp $m "tls_key" (Slash (Join-Path $tlsDir "tls.key"))
    }
    SetProp $m "users_file" (Slash $users)
    SetProp $m "service" $Name
    SetProp $m "receipts" "receipts/receipts.jsonl"
    SetProp $m "key" "keys/esmcp.key"
    SetProp $m "log" "log/esmcp.log"
    WriteJson $conf $m
    Say "the server's settings $conf"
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
$path = "`"$esmcp`" -config `"$conf`""
$svc = Get-CimInstance Win32_Service -Filter "Name='$service'"
if (-not $svc) {
    $null = New-Service -Name $service -BinaryPathName $path -StartupType Automatic
} elseif ($svc.PathName -ne $path) {
    $changed = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = $path }
    if ($changed.ReturnValue -ne 0) { throw "service ${service}: its path is not changed (Win32_Service.Change: $($changed.ReturnValue))" }
}
$account = "NT SERVICE\$service"
$null = Run "sc.exe" @("config", $service, "obj=", $account, "start=", "auto")
$null = Run "sc.exe" @("failure", $service, "reset=", "86400", "actions=", "restart/60000/restart/60000/restart/60000")
$null = Run "sc.exe" @("failureflag", $service, "1")

# Служба читает свои настройки (в них пароль роли или пользователя 1С),
# список сотрудников и сертификат, пишет только в свои папки.
Grant $Data $account "RX"
Grant $users $account "R"
if (-not $local) { Grant $tlsDir $account "(OI)(CI)RX" }
Grant $dir $account "(OI)(CI)RX"
foreach ($d in @("keys", "receipts", "log")) { Grant (Join-Path $dir $d) $account "(OI)(CI)M" }
# Ключ esreceipt создаёт со своим списком доступа, без наследования.
Grant $key $account "R"

Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if (-not $local) {
    Say "firewall: port $port for $Allow"
    $null = New-NetFirewallRule -DisplayName $rule -Direction Inbound -Protocol TCP -LocalPort $port -RemoteAddress $Allow -Action Allow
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
            Start-Sleep -Seconds 3
            if ((Get-Service -Name "esview").Status -ne "Running") {
                # Страница с новым источником не поднялась: её настройки —
                # как были, и она запускается с ними.
                WriteText $viewConf $before
                try { Start-Service -Name "esview" } catch { Write-Warning "esview: $($_.Exception.Message)" }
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
$logged = if (Test-Path $log) { (Get-Item -LiteralPath $log).Length } else { 0 }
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
foreach ($s in $start) {
    $status = (Get-Service -Name $s).Status
    Write-Host ("   {0,-28} {1}" -f $s, $status)
    if ($status -ne "Running") { $failed += $s }
}
# Что сервер записал в журнал с этого запуска: не поднялся — там причина;
# поднялся — достал ли он до базы или до 1С.
$lines = @($text -split "`r?`n" | Where-Object { $_ } | Select-Object -Last 8)
if ($lines.Count -gt 0) {
    Write-Host "   the server's log, ${log}:"
    $lines | ForEach-Object { Write-Host "     $_" }
}

$address = if ($local) { "http://127.0.0.1:$port/mcp" } else { "https://<this server's name>:$port/mcp" }
Write-Host ""
Write-Host "MCP server:       $address   log: $log"
Write-Host "An employee:      & `"$(Join-Path $Programs 'esgate.exe')`" users add -file `"$users`" -name ivanov -access `"llm,$Name`" -department Sales"
if (-not $local) { Write-Host "Their machine:    add -Mcp ${Name}:$port to the command of setup-client.ps1 (Claude Code and Codex at once), or by hand:" }
Write-Host "Claude Code:      claude mcp add --transport http $Name $address --header `"Authorization: Bearer <their token>`""
Write-Host "Codex:            [mcp_servers.$Name] in config.toml: url = `"$address`", bearer_token_env_var = `"ES_TOKEN`""
if ($tab) { Write-Host "Manager's page:   the tab of actions in the databases, the server `"$tab`"" }
Write-Host "The server's key: $pub"
if ($Settings) { Write-Host "Delete ${Settings}: it holds the password, and the server keeps its own copy in $conf" }
if ($failed) {
    throw "not running: $($failed -join ', '). Each starts again a minute after a stop; the reason is in its log, or in the Application log of the Event Viewer"
}
