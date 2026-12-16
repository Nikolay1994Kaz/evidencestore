<#
.SYNOPSIS
  Installs an MCP server of evidencestore (esmcp) on the office server in one
  run: the gateway between the employees' agents and one PostgreSQL database
  or one 1C base, with rules, limits, receipts and undo, as a Windows service
  under its own virtual account. It also puts the server on the tab of the
  manager's page that shows what agents did in the databases.

.DESCRIPTION
  Run it in PowerShell (Windows PowerShell 5.1 or PowerShell 7) as
  administrator, on the machine where install-server.ps1 has run, in the
  folder with esmcp from a release (esmcp.exe or esmcp-windows-amd64.exe).

  -Settings names a file with what only the office knows: the database
  ("dsn") or 1C ("system": "1c" and the section "1c"). A database is this
  much:

    {"dsn": "host=127.0.0.1 user=esmcp_bot password=... dbname=shop sslmode=disable"}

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

  Run again without -Settings, it updates the program and keeps the settings;
  with -Settings it writes them anew from the file (-Port and -Loopback are
  read then). -Remove deletes the service and the firewall rule, and keeps
  the data and the tab. Delete the -Settings file once the server runs: it
  holds the password of the database or of the 1C user, and the script keeps
  its own copy.

.EXAMPLE
  .\install-mcp.ps1 -Name pg-shop -Settings pg-shop.json -Title "Warehouse (PostgreSQL)" -Writers ivanov,petrova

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
    # Who may change data through the server, by their names on the users
    # file: written to the rules when the rules file has none of -Name yet.
    [string[]] $Writers = @(),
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
$gateConf = Join-Path $Data "esgate\gate.json"
$defaultRules = Join-Path $Data "rules.json"
# Пределы, которые прежние версии держали в настройках сервера: теперь они в
# правилах (п. 118).
$movedLimits = @("action_row_limit", "window_rows", "window", "actions_per_minute", "max_rows")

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
$Writers = @($Writers | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
foreach ($w in $Writers) {
    if ($w -cnotmatch '^[A-Za-z0-9._@-]{1,128}$') { throw "-Writers ${w}: names on the users file, such as ivanov,petrova (letters, digits and . _ @ -)" }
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
if (-not $Settings) { $rulesFile = PolicyOf $conf }
if (-not $rulesFile) { $rulesFile = PolicyOf $gateConf }
if (-not $rulesFile) { $rulesFile = $defaultRules }

# До любой записи: всё, что скрипт тронет в папке данных, — своё.
foreach ($p in @($Data, (Join-Path $Data "esmcp"), $dir, "$dir\keys", "$dir\receipts", "$dir\log", $conf, $key, $rulesFile)) { Owned $p }

# Правила по умолчанию — серверу, у которого их ещё не было: новому или с
# прежними настройками без файла правил; с -Writers — по просьбе. Правила,
# убранные потом, остаются убранными: так базу и закрывают (P-852).
$first = $true
try { if (PolicyOf $conf) { $first = $false } } catch { }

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
function AddRules([string] $file, [string] $name, [string[]] $writers, $old, [bool] $first) {
    $text = if (Test-Path $file -PathType Leaf) { [IO.File]::ReadAllText($file).TrimStart([char] 0xFEFF) } else { "" }
    $twice = RepeatedKey $text
    if ($twice) {
        throw "${file}: the keys `"$($twice[0])`" and `"$($twice[1])`" in one object are one key for the gateway and the database servers, which take the last: keep one of them"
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
        $rows = & $limit "action_row_limit" 100
        # Окна в прежних настройках могло не быть, а строк действия — больше
        # 1000: окно не меньше действия, иначе правило не годно и запуск не
        # проходит (P-857).
        $wr = [ordered]@{ service = $name; who = $gname; access = "write"; row_limit = $rows
            window_rows = (& $limit "window_rows" ([Math]::Max([long] 1000, [long] (& $limit "action_row_limit" 0))))
            # Прежнее окно по умолчанию — 10 минут.
            window = (& $limit "window" $(if ($old.Contains("window_rows") -and $old["window_rows"]) { "10m" } else { "1h" })); actions_per_minute = (& $limit "actions_per_minute" 10) }
        if ($old.Contains("max_rows") -and $old["max_rows"]) { $wr["max_rows"] = $old["max_rows"] }
        $add += [pscustomobject] $wr
    }
    $rd = [ordered]@{ service = $name; who = "*"; access = "read" }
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

# StartOthers — установка этого сервера не дошла до запуска: другие серверы,
# остановленные ради программы, снова запущены, а не остаются стоять (P-857).
function StartOthers {
    $again = @($stopped | Where-Object { $_ -ne $service })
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
try {
    $old = [ordered]@{}
    if ($m) {
        # Своё скрипт пишет всегда; остальное — как в файле офиса.
        $ours = @("listen", "tls_cert", "tls_key", "users_file", "service", "policy", "receipts", "key", "log")
        $replaced = @($ours | Where-Object { $m.PSObject.Properties[$_] })
        if ($replaced.Count -gt 0) { Say "from ${Settings}, the script sets itself: $($replaced -join ', ')" }
        foreach ($p in $ours) { $m.PSObject.Properties.Remove($p) }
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

    # Правила службы: нет в файле правил этого сервера — дописываются: -Writers
    # меняют (группа <Name>-writers), остальные читают; чужие правила остаются.
    # Версия, которую сервер не примет, возвращается к прежней.
    AddRules $rulesFile $Name $Writers $old $first
    # Сервер читает настройки и правила, как при запуске (права на файл служба
    # получает ниже, когда она есть).
    $eap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { $check = & $esmcp -config $conf -check 2>&1 | ForEach-Object { [string] $_ } } finally { $ErrorActionPreference = $eap }
    if ($LASTEXITCODE -ne 0) {
        $check | ForEach-Object { Write-Host "   $_" }
        throw "the server does not take the rules in $rulesFile (above): the file and the server's settings are as they were"
    }
} catch {
    if ($null -ne $rulesBefore) { WriteText $rulesFile $rulesBefore } else { Remove-Item -Force -ErrorAction SilentlyContinue $rulesFile }
    if ($null -ne $confBefore) { WriteText $conf $confBefore } else { Remove-Item -Force -ErrorAction SilentlyContinue $conf }
    StartOthers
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
Write-Host "The rules:        $rulesFile (esmcp.exe -config `"$conf`" -check prints those of this server):"
$check | ForEach-Object { Write-Host "                  $_" }
if (-not $local) { Write-Host "Their machine:    add -Mcp ${Name}:$port to the command of setup-client.ps1 (Claude Code and Codex at once), or by hand:" }
Write-Host "Claude Code:      claude mcp add --transport http $Name $address --header `"Authorization: Bearer <their token>`""
Write-Host "Codex:            [mcp_servers.$Name] in config.toml: url = `"$address`", bearer_token_env_var = `"ES_TOKEN`""
if ($tab) { Write-Host "Manager's page:   the tab of actions in the databases, the server `"$tab`"" }
Write-Host "The server's key: $pub"
if ($Settings) { Write-Host "Delete ${Settings}: it holds the password, and the server keeps its own copy in $conf" }
if ($failed) {
    throw "not running: $($failed -join ', '). Each starts again a minute after a stop; the reason is in its log, or in the Application log of the Event Viewer"
}
