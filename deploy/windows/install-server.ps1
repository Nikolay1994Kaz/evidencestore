<#
.SYNOPSIS
  Installs the office server of evidencestore in one run: the gateway in front
  of the model APIs (esgate), the manager's page (esview) and, with a
  collector bundle, the collector that sends the gateway's receipts to the
  store (escollect). Each runs as a Windows service under its own virtual
  account.

.DESCRIPTION
  Run it in PowerShell (Windows PowerShell 5.1 or PowerShell 7) as
  administrator, in the folder with the programs from a release:
  esgate, esview, esreceipt and, for the collector, escollect, named either
  esgate.exe or esgate-windows-amd64.exe.

  It copies the programs to "C:\Program Files\evidencestore", keeps
  everything else in "C:\ProgramData\evidencestore", closed to all but SYSTEM
  and the administrators, and grants each service only the folders it needs.
  It makes the gateway's key, the settings of the services, one users file
  for the gateway and the page, and, with -Manager, the first manager, whose
  token it prints once. With -LocalModel it writes the routes and the private
  check, so that private requests go to the office's local model.

  -Name is how the office's machines call this server: its DNS name or its
  address, several with commas. With nothing else about a certificate, the
  script makes one for these names itself, with a CA of its own, whose
  certificate reaches the employees' machines inside their files (esgate
  users add -setup). -TlsCert and -TlsKey name a certificate you have. Before the
  services start it checks the gateway's settings as a start does (esgate
  -check) and stops with the reason if they are wrong. The services start at
  boot and again a minute after a stop on an error; the two ports are opened
  in the firewall for -Allow.

  Run again, it updates the programs and keeps the key, the users file and
  the settings (-Force writes the settings anew and keeps the servers of
  install-mcp.ps1 on the page; -TlsCert and -TlsKey replace the certificate;
  -LocalModel, -LocalModelKey, -LocalWhenDown, -LocalRequests and -Terms change
  only the local model's part of the gateway's settings). -Remove deletes the
  services, the firewall rules and the programs, and keeps the data.

.EXAMPLE
  .\install-server.ps1 -Name gate.office.example -Manager director

.EXAMPLE
  .\install-server.ps1 -Name gate.office.example,10.0.0.5 -Manager director -LocalModel http://127.0.0.1:11434 -PrivateModel qwen3:8b -Terms "Romashka LLP", "Project North"

.EXAMPLE
  .\install-server.ps1 -TlsCert gate.crt -TlsKey gate.key -Collector llm-gate.tgz -Manager director

.EXAMPLE
  .\install-server.ps1 -Remove

.LINK
  https://github.com/Nikolay1994Kaz/evidencestore/blob/master/docs/llm-gateway.md#on-windows
#>
[CmdletBinding()]
param(
    # How the office's machines call this server: DNS names or addresses. The
    # first one goes into the employees' files. Without -TlsCert the script
    # makes the certificate for these names itself. The first run needs -Name,
    # or -TlsCert with -TlsKey.
    [string[]] $Name = @(),
    # Make a new certificate although one is installed. It comes with a new CA,
    # which every employee's machine has to be given again.
    [switch] $NewCert,
    # The certificate (PEM) of this server's name, issued by a CA the office's
    # machines trust, and its key (PEM). The gateway and the page both use them.
    [string] $TlsCert = "",
    [string] $TlsKey = "",
    # The folder with the programs.
    [string] $Bin = "",
    # The collector bundle the store made (add-collector NAME > NAME.tgz):
    # the .tgz or the folder unpacked from it.
    [string] $Collector = "",
    [string] $Data = (Join-Path $env:ProgramData "evidencestore"),
    [string] $Programs = (Join-Path $env:ProgramFiles "evidencestore"),
    [ValidateRange(1, 65535)] [int] $GatewayPort = 8443,
    [ValidateRange(1, 65535)] [int] $ViewPort = 8096,
    # Who may reach the two ports: New-NetFirewallRule -RemoteAddress.
    [string] $Allow = "LocalSubnet",
    # The first manager on the users file: sees every department.
    [string] $Manager = "",
    # The office's local model for private requests (LiteLLM in front of
    # Ollama): its address without a path, such as http://127.0.0.1:4000.
    # Every route of the gateway then checks its requests and sends those with
    # something private there instead of the cloud.
    [string] $LocalModel = "",
    # The model that answers what is private, by its name at the local model,
    # such as qwen3:8b: Ollama answers only to its own names. Without it the
    # request leaves under the name the agent gave, which fits LiteLLM set to
    # take every name.
    [string] $PrivateModel = "",
    # The file with the local model's key, one line (LITELLM_MASTER_KEY).
    [string] $LocalModelKey = "",
    # on: while the cloud does not answer, the agents' other requests go to the
    # local model too. The gateway first waits 20 seconds for the cloud to
    # come back. A conversation the local model has answered stays with it to its
    # end; a new one starts in the cloud again. off: the agents get an error
    # until the cloud answers. Without it the settings stay as they are; new ones
    # have it off.
    [ValidateSet("", "on", "off")] [string] $LocalWhenDown = "",
    # How many requests the local model answers at once: 1 for Ollama, unless
    # OLLAMA_NUM_PARALLEL raises it. The others wait for their turn in the
    # gateway, what is private first. A request that finds the queue full or has
    # waited a minute is told that the model is busy. 0 takes the limit off.
    # Without it the settings stay as they are; new ones have no limit, and the
    # local model gets everything that comes.
    [ValidateRange(-1, 65536)] [int] $LocalRequests = -1,
    # The company's words that make a request private: names of clients,
    # code names.
    [string[]] $Terms = @(),
    [switch] $Force,
    [switch] $Remove
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3
# Не в param: у Windows PowerShell 5.1, запущенного с -File, $PSScriptRoot там пуст.
if (-not $Bin) { $Bin = $PSScriptRoot }
# Windows PowerShell 5.1 пишет массив, прочитанный ConvertFrom-Json, как
# {"value": [...], "Count": n}: у System.Array там свойство Count из
# types.ps1xml. Без него gate.json с маршрутами переписывается как был.
if ($PSVersionTable.PSVersion.Major -lt 6) { Remove-TypeData System.Array -ErrorAction SilentlyContinue }

function Say([string] $text) { Write-Host "== $text" }

# Run — внешняя программа; код выхода не 0 — отказ установки. Её stderr идёт
# на экран: Windows PowerShell при "Stop" сделал бы его ошибкой.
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

# WriteText — UTF-8 без метки порядка байтов: Go её не читает. Читается
# тоже UTF-8 (ReadAllText): Windows PowerShell 5.1 без -Encoding прочёл бы
# файл в кодировке ANSI, и отделы и слова кириллицей испортились бы при записи.
function WriteText([string] $path, [string] $text) {
    [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false))
}

function WriteJson([string] $path, $value) { WriteText $path (($value | ConvertTo-Json -Depth 6) + "`n") }

# Slash — путь с прямыми косыми: так его пишут в настройках.
function Slash([string] $path) { return $path -replace '\\', '/' }

# SetProp — свойство name настроек, прочитанных из файла: заменить или добавить.
function SetProp($object, [string] $name, $value) {
    $object.PSObject.Properties.Remove($name)
    $object | Add-Member -NotePropertyName $name -NotePropertyValue $value
}

# LocalRoutes — маршруты шлюза с адресом локальной модели ($local) у каждого:
# прежние ($routes), а нет их — три обычных (те, что шлюз обслуживает без
# "routes": llmgate.DefaultRoutes). У формата anthropic адрес — сам $local, у
# openai — $local/v1: так их отдаёт LiteLLM.
function LocalRoutes($routes) {
    if (-not $routes) {
        $routes = @(
            [ordered]@{ path = "/anthropic"; api = "anthropic"; upstream = "https://api.anthropic.com" },
            [ordered]@{ path = "/openai"; api = "openai"; upstream = "https://api.openai.com/v1" },
            [ordered]@{ path = "/chatgpt"; api = "openai"; upstream = "https://chatgpt.com/backend-api/codex" })
    }
    $out = @()
    foreach ($r in @($routes)) {
        $o = [ordered]@{}
        if ($r -is [Collections.IDictionary]) { foreach ($k in $r.Keys) { $o[$k] = $r[$k] } }
        else { foreach ($p in $r.PSObject.Properties) { $o[$p.Name] = $p.Value } }
        # Маршрут к своей модели (local) личного не проверяет: адрес локальной
        # модели у него — ошибка настроек.
        if ($o["local"]) { $out += $o; continue }
        $o["private"] = if ($o["api"] -eq "anthropic") { $local } else { "$local/v1" }
        # Имя модели — названное в этот раз: не названо — прежнее снимается,
        # иначе оно ушло бы по новому адресу, где такой модели может не быть.
        if ($PrivateModel) { $o["private_model"] = $PrivateModel } else { $o.Remove("private_model") }
        $out += $o
    }
    return , $out
}

# HasLocal — у маршрута ($r, из файла настроек) есть адрес локальной модели.
function HasLocal($r) { return $null -ne $r.PSObject.Properties["private"] -and [bool] $r.private }

# LocalPrivate — раздел "private" настроек шлюза: прежний ($private), в
# котором заменено только названное параметрами — ключ локальной модели и
# слова компании.
function LocalPrivate($private) {
    $o = [ordered]@{}
    if ($private) { foreach ($p in $private.PSObject.Properties) { $o[$p.Name] = $p.Value } }
    if ($LocalModelKey) { $o["key"] = "keys/local-model.key" }
    if ($Terms.Count -gt 0) { $o["terms"] = @($Terms) }
    return $o
}

# Program — программа name из -Bin: name.exe или имя из выпуска. Обе, и они
# разные, — отказ: обновление, распакованное в папку прошлого, молча
# поставило бы прошлую (P-751).
function Program([string] $name) {
    $found = @("$name.exe", "$name-windows-amd64.exe" | ForEach-Object { Join-Path $Bin $_ } | Where-Object { Test-Path $_ -PathType Leaf })
    if ($found.Count -eq 0) { return $null }
    if ($found.Count -gt 1 -and (Get-FileHash $found[0]).Hash -ne (Get-FileHash $found[1]).Hash) {
        throw "$name.exe and $name-windows-amd64.exe in $Bin are two different programs: keep the one to install"
    }
    return $found[0]
}

# Ours — службы этой установки: esgate, esview и escollect-*, чьи программы
# лежат в $Programs. Чужие (поставленные вручную по docs/install.md) не
# трогаются.
function Ours {
    $prefix = '"' + $Programs.TrimEnd('\') + '\'
    @(Get-CimInstance Win32_Service | Where-Object {
            ($_.Name -eq "esgate" -or $_.Name -eq "esview" -or $_.Name -like "escollect-*") -and
            $_.PathName -and $_.PathName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
        } | ForEach-Object { $_.Name })
}

# Owned — путь (если есть) — настоящая папка или файл, а не ссылка, и
# владелец его — SYSTEM, администраторы, TrustedInstaller, служба (NT
# SERVICE\*), член группы администраторов или тот, кто ставит. Папку данных
# мог заранее создать рядовой пользователь (группа Users создаёт папки в
# ProgramData): владелец меняет права и после /inheritance:r и подменил бы
# настройки, список сотрудников и сертификат служб (P-653). Ссылка вместо
# папки увела бы ключ и квитанции туда, куда ей велели.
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
        $name = $owner
        try { $name = (New-Object Security.Principal.SecurityIdentifier $owner).Translate([Security.Principal.NTAccount]).Value } catch { }
        throw "$path belongs to $name, not to SYSTEM or the administrators: its owner can change its permissions and read or replace what the services keep there. Check who made it and why; if it is yours to keep, take it over (takeown /F `"$path`" /A /R /D Y) and run again"
    }
}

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

function Stop-Ours([string[]] $names) {
    foreach ($name in $names) {
        if ((Get-Service -Name $name).Status -ne "Stopped") {
            Say "stopping $name"
            Stop-Service -Name $name
        }
    }
}

# Отказ — одной фразой, без разметки PowerShell (install.ps1 ловит его сам), и
# на любом шаге не оставляет распакованный набор сборщика с его закрытым ключом
# во временной папке.
$unpacked = ""
trap {
    if ($unpacked -and (Test-Path $unpacked)) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $unpacked }
    if (@(Get-PSCallStack | Where-Object { $_.ScriptName -like "*\install.ps1" }).Count -gt 0) { break }
    Write-Host ""
    Write-Host "install-server.ps1: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal] $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "run this script in PowerShell as administrator"
}

$exes = @("esgate", "esview", "esreceipt", "escollect")
$rules = @("evidencestore esgate", "evidencestore esview")

if ($Remove) {
    $names = Ours
    Stop-Ours $names
    foreach ($name in $names) {
        $null = Run "sc.exe" @("delete", $name)
        Say "service $name deleted"
    }
    foreach ($r in $rules) { Get-NetFirewallRule -DisplayName $r -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
    foreach ($e in $exes) { Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $Programs "$e.exe") }
    if ((Test-Path $Programs) -and -not (Get-ChildItem $Programs -Force)) { Remove-Item $Programs }
    Say "the data stays in $Data"
    return
}

$gateDir = Join-Path $Data "esgate"
$viewDir = Join-Path $Data "esview"
$tlsDir = Join-Path $Data "tls"
$users = Join-Path $Data "users.json"
$receipts = Join-Path $gateDir "receipts\gate.jsonl"
$key = Join-Path $gateDir "keys\gate.key"
$localKey = Join-Path $gateDir "keys\local-model.key"
$gateConf = Join-Path $gateDir "gate.json"
$viewConf = Join-Path $viewDir "view.json"

# Имена сервера и файл сервера (server.json): что эта установка знает о себе и
# что esgate users берёт, когда в команде этого нет (cmd/esgate/serverfile.go).
$serverFile = Join-Path $Data "server.json"
$officeCa = Join-Path $tlsDir "office-ca.crt"
$Name = @($Name | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
foreach ($n in $Name) {
    if ($n -notmatch '^[A-Za-z0-9.:-]{1,253}$') { throw "-Name ${n}: a DNS name or an address of this server alone, such as gate.office.example" }
}
$known = $null
if (Test-Path $serverFile -PathType Leaf) { try { $known = [IO.File]::ReadAllText($serverFile) | ConvertFrom-Json } catch { } }
$knownNames = @()
if ($known -and $known.PSObject.Properties["names"] -and $known.names) { $knownNames = @($known.names) }

# Сертификат: свой (-Name) или готовый (-TlsCert); при первой установке нужен
# один из двух, потом — по желанию (замена).
if (($TlsCert -eq "") -ne ($TlsKey -eq "")) { throw "-TlsCert and -TlsKey go together" }
$make = $false
if ($TlsCert) {
    if ($NewCert) { throw "-NewCert makes a certificate here, -TlsCert names yours: one or the other" }
    foreach ($f in @($TlsCert, $TlsKey)) { if (-not (Test-Path $f -PathType Leaf)) { throw "no file $f" } }
} elseif (-not (Test-Path (Join-Path $tlsDir "tls.key"))) {
    if ($Name.Count -eq 0) { throw "-Name: how the office's machines call this server, such as gate.office.example (the script makes the certificate for it), or -TlsCert and -TlsKey: a certificate you have" }
    $make = $true
} elseif ($NewCert) {
    if ($Name.Count -eq 0) { $Name = $knownNames }
    if ($Name.Count -eq 0) { throw "-NewCert goes with -Name: how the office's machines call this server" }
    $make = $true
} elseif ($Name.Count -gt 0 -and (Test-Path $officeCa -PathType Leaf) -and @($Name | Where-Object { $knownNames -notcontains $_ }).Count -gt 0) {
    throw "the certificate made here is for $($knownNames -join ', '): with -NewCert the script makes one for $($Name -join ', '). It comes with a new CA, which every employee's machine has to be given again (a new employee's file)"
}
if ($Name.Count -eq 0) { $Name = $knownNames }

# Локальная модель: адрес без пути. По открытому HTTP — только на адресе
# петли (так решает и шлюз): в запросе, который туда идёт, — личное.
$local = ""
if ($LocalModel) {
    $lu = $null
    if (-not [Uri]::TryCreate($LocalModel, [UriKind]::Absolute, [ref] $lu) -or ($lu.Scheme -ne "http" -and $lu.Scheme -ne "https") -or $lu.AbsolutePath -ne "/" -or $lu.Query -or $lu.UserInfo) {
        throw "-LocalModel: the local model's address without a path, such as http://127.0.0.1:4000"
    }
    if ($lu.Scheme -eq "http" -and -not $lu.IsLoopback) {
        throw "-LocalModel ${LocalModel}: plain HTTP only to a loopback address (127.0.0.1, localhost): private requests go there. A model on another machine needs https, or a tunnel to this one"
    }
    $local = $lu.GetLeftPart([UriPartial]::Authority)
    if ($LocalModelKey) {
        if (-not (Test-Path $LocalModelKey -PathType Leaf)) { throw "no file $LocalModelKey" }
        # Одна строка с ключом: иное шлюз не примет, а службы к тому времени
        # уже остановлены.
        $one = [IO.File]::ReadAllText((Resolve-Path $LocalModelKey).ProviderPath).Trim([char[]] @(0xFEFF, 32, 9, 13, 10))
        if ($one -eq "" -or $one -match "[`r`n]") { throw "-LocalModelKey ${LocalModelKey}: one line with the local model's key is expected" }
    }
    if ($PrivateModel -and ($PrivateModel.Trim() -cne $PrivateModel -or $PrivateModel.Length -gt 200 -or $PrivateModel -match '[\x00-\x1f\x7f]')) {
        throw "-PrivateModel: the model's name as the local model lists it, such as qwen3:8b"
    }
    # Имя модели — в списке локальной, пока ничего не тронуто: модель, которая
    # отвечает только на свои имена, на чужое отвечает 404 — и каждый личный
    # запрос кончался бы ошибкой. Списка нет — это сказано.
    $list = $null
    try {
        $head = @{}
        if ($LocalModelKey) { $head["Authorization"] = "Bearer $one" }
        $list = @((Invoke-RestMethod -UseBasicParsing -TimeoutSec 20 -Uri "$local/v1/models" -Headers $head).data | ForEach-Object { [string] $_.id })
    } catch { Say "the local model at $local does not give its list ($($_.Exception.Message)): the name $PrivateModel is not checked" }
    if ($null -ne $list -and @($list | Where-Object { $_.Contains("*") }).Count -eq 0) {
        if ($PrivateModel -and $list -cnotcontains $PrivateModel) { throw "-PrivateModel ${PrivateModel}: the local model at $local has no model of this name. It lists: $($list -join ', ')" }
        if (-not $PrivateModel) { Say "NOTE: the local model at $local lists $($list -join ', '). A private request of an agent reaches it under the name of the cloud's model; a local model that answers only to its own names (Ollama does) refuses it: name one with -PrivateModel" }
    }
} elseif ($LocalModelKey -or $PrivateModel -or $Terms.Count -gt 0) {
    throw "-LocalModelKey, -PrivateModel and -Terms go with -LocalModel, the local model's address"
}
# Замена облаку — на маршрутах с локальной моделью: названной сейчас или
# записанной прошлым запуском (-Force пишет настройки заново, без неё).
if ($LocalWhenDown -eq "on" -and -not $local) {
    $was = if (-not $Force -and (Test-Path $gateConf)) { [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json } else { $null }
    if (-not $was -or -not $was.PSObject.Properties["routes"] -or @($was.routes | Where-Object { HasLocal $_ }).Count -eq 0) {
        throw "-LocalWhenDown on goes with a local model: name it with -LocalModel (and -PrivateModel)"
    }
}
# Предел запросов к модели офиса — у всякого маршрута, который к ней ведёт.
if ($LocalRequests -gt 0 -and -not $local) {
    $was = if (-not $Force -and (Test-Path $gateConf)) { [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json } else { $null }
    if (-not $was -or -not $was.PSObject.Properties["routes"] -or @($was.routes | Where-Object { (HasLocal $_) -or ($_.PSObject.Properties["local"] -and $_.local) }).Count -eq 0) {
        throw "-LocalRequests goes with a local model: name it with -LocalModel (and -PrivateModel)"
    }
}

# Набор сборщика: .tgz от add-collector или папка, распакованная из него.
$source = ""
if ($Collector) {
    if (-not (Test-Path $Collector)) { throw "-Collector ${Collector}: no such file or folder" }
    $bundle = $Collector
    if (Test-Path $Collector -PathType Leaf) {
        # Во временную папку: в наборе закрытый ключ сборщика, она удаляется,
        # как только он скопирован на место.
        $unpacked = Join-Path ([IO.Path]::GetTempPath()) ("es-bundle-" + [Guid]::NewGuid().ToString("N"))
        $null = New-Item -ItemType Directory $unpacked
        $bundle = $unpacked
        $null = Run "tar.exe" @("-xzf", $Collector, "-C", $unpacked)
    }
    $conf = @(Get-ChildItem $bundle -Depth 1 -Filter "collector.json" -File)
    if ($conf.Count -ne 1) { throw "-Collector ${Collector}: one collector.json expected (the bundle of add-collector), found $($conf.Count)" }
    $bundle = $conf[0].DirectoryName
    $c = [IO.File]::ReadAllText($conf[0].FullName) | ConvertFrom-Json
    foreach ($p in @("server", "ca", "cert", "key", "store_key")) {
        if (-not $c.PSObject.Properties[$p] -or -not $c.$p) { throw "$($conf[0].FullName): no `"$p`"" }
    }
    foreach ($p in @("ca", "cert", "key")) {
        if ($c.$p -match '[\\/:]' -or -not (Test-Path (Join-Path $bundle $c.$p) -PathType Leaf)) {
            throw "$($conf[0].FullName): `"$p`": $($c.$p) is not a file next to it"
        }
    }
    $source = [IO.Path]::GetFileNameWithoutExtension($c.cert)
    if ($source -cnotmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { throw "the source's name $source (from `"cert`"): lowercase letters, digits, '-' and '_'" }
}

$have = Ours
# Программы: три всегда; сборщик — когда он ставится или уже стоит.
$need = @("esgate", "esview", "esreceipt")
if ($source -or @($have | Where-Object { $_ -like "escollect-*" }).Count -gt 0) { $need += "escollect" }
$copy = @{}
foreach ($e in $need) {
    $p = Program $e
    if ($p) { $copy[$e] = $p }
    elseif ($e -eq "escollect" -and -not $source -and (Test-Path (Join-Path $Programs "escollect.exe"))) { Say "no escollect in $Bin; the installed one stays" }
    else { throw "no $e.exe (or $e-windows-amd64.exe) in ${Bin}: -Bin names the folder with the programs" }
}

# До любой записи: папка данных и всё, что установщик в ней тронет, — свои.
$ours = @($Data, $gateDir, "$gateDir\keys", "$gateDir\receipts", "$gateDir\log", $viewDir, "$viewDir\log", $tlsDir,
    (Join-Path $tlsDir "tls.crt"), (Join-Path $tlsDir "tls.key"), $officeCa, $serverFile, $users, $key, $localKey, (Join-Path $gateDir "gate.json"), (Join-Path $viewDir "view.json"))
if ($source) {
    $ours += @((Join-Path $Data "escollect"), (Join-Path $Data "escollect\$source"), (Join-Path $Data "escollect\$source\spool"),
        (Join-Path $Data "escollect\$source\log"), (Join-Path $Data "escollect\$source\collector.json"))
}
foreach ($p in $ours) { Owned $p }

# Настройки, которые этот запуск пишет заново (-Force), прежними не нужны.
if (-not $Force) {
    StillStarts "esgate" (Join-Path $Programs "esgate.exe") $gateConf
    StillStarts "esview" (Join-Path $Programs "esview.exe") $viewConf
}

# Службы прежней установки держат свои программы открытыми.
Stop-Ours $have

Say "programs to $Programs"
$null = New-Item -ItemType Directory -Force $Programs
foreach ($e in $copy.Keys) { Copy-Item -Force $copy[$e] (Join-Path $Programs "$e.exe") }
$esgate = Join-Path $Programs "esgate.exe"

Say "data in $Data, closed to all but SYSTEM and the administrators"
$null = New-Item -ItemType Directory -Force $Data
# Владелец — администраторы: и следующий запуск другим администратором
# узнает папку своей (Owned).
$null = Run "icacls.exe" @($Data, "/setowner", "*S-1-5-32-544")
$null = Run "icacls.exe" @($Data, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
foreach ($d in @("$gateDir\keys", "$gateDir\receipts", "$gateDir\log", "$viewDir\log", $tlsDir)) {
    $null = New-Item -ItemType Directory -Force $d
}
if ($TlsCert) {
    foreach ($f in @(@($TlsCert, "tls.crt"), @($TlsKey, "tls.key"))) {
        $to = Join-Path $tlsDir $f[1]
        if ((Resolve-Path $f[0]).ProviderPath -ne $to) { Copy-Item -Force $f[0] $to }
    }
    # Сертификат теперь не наш: прежний свой центр ни при чём.
    Remove-Item -Force -ErrorAction SilentlyContinue $officeCa
    Say "the certificate in $tlsDir"
} elseif ($make) {
    # Во временную папку внутри закрытой: ключ не лежит нигде больше.
    $newDir = Join-Path $tlsDir "new"
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $newDir
    $null = New-Item -ItemType Directory $newDir
    $ask = @("cert", "-dir", $newDir)
    foreach ($n in $Name) { $ask += @("-name", $n) }
    $null = Run $esgate $ask
    Move-Item -Force (Join-Path $newDir "gate.crt") (Join-Path $tlsDir "tls.crt")
    Move-Item -Force (Join-Path $newDir "gate.key") (Join-Path $tlsDir "tls.key")
    Move-Item -Force (Join-Path $newDir "office-ca.crt") $officeCa
    Remove-Item -Recurse -Force $newDir
    # Права — папки: esgate cert даёт ключу свой список доступа, и службы его
    # не прочли бы.
    foreach ($f in @("tls.crt", "tls.key", "office-ca.crt")) { $null = Run "icacls.exe" @((Join-Path $tlsDir $f), "/reset") }
    Say "a certificate for $($Name -join ', '), made here; its CA reaches the employees' machines inside their files"
}
if (-not (Test-Path $users)) {
    WriteText $users "{`"users`": []}`n"
    Say "the users file $users"
}
if (-not (Test-Path $key)) {
    $null = Run (Join-Path $Programs "esreceipt.exe") @("keygen", "-key", $key)
    Say "the gateway's key $key"
}
if ($LocalModelKey -and (Resolve-Path $LocalModelKey).ProviderPath -ne $localKey) {
    # Копия — в папке ключей шлюза: права она берёт у папки.
    Copy-Item -Force $LocalModelKey $localKey
}

$spool = ""
if ($source) {
    $collDir = Join-Path $Data "escollect\$source"
    $spool = Join-Path $collDir "spool"
    foreach ($d in @($spool, "$collDir\log")) { $null = New-Item -ItemType Directory -Force $d }
    foreach ($p in @("ca", "cert", "key")) { Copy-Item -Force (Join-Path $bundle $c.$p) $collDir }
    if ($unpacked) { Remove-Item -Recurse -Force $unpacked }
    $collConf = Join-Path $collDir "collector.json"
    if ($Force -or -not (Test-Path $collConf)) {
        # Набор сделан для Docker: файл журнала и буфер — пути контейнера.
        foreach ($p in @("file", "glob", "spool_dir", "log", "from_start", "sources")) { $c.PSObject.Properties.Remove($p) }
        $c | Add-Member -NotePropertyName "glob" -NotePropertyValue ((Slash $receipts) + "*")
        $c | Add-Member -NotePropertyName "from_start" -NotePropertyValue $true
        $c | Add-Member -NotePropertyName "spool_dir" -NotePropertyValue "spool"
        $c | Add-Member -NotePropertyName "log" -NotePropertyValue "log/escollect.log"
        WriteJson $collConf $c
        Say "the collector's settings $collConf (source $source)"
    }
}

$fresh = $Force -or -not (Test-Path $gateConf)
if ($fresh) {
    $g = [ordered]@{
        listen         = "0.0.0.0:$GatewayPort"
        tls_cert       = Slash (Join-Path $tlsDir "tls.crt")
        tls_key        = Slash (Join-Path $tlsDir "tls.key")
        users_file     = Slash $users
        receipts       = "receipts/gate.jsonl"
        key            = "keys/gate.key"
        log            = "log/esgate.log"
        metrics_listen = "127.0.0.1:9466"
    }
    if ($spool) { $g["collector_spools"] = @(Slash $spool) }
    if ($local) {
        $g["routes"] = LocalRoutes $null
        $p = LocalPrivate $null
        if ($p.Count -gt 0) { $g["private"] = $p }
    }
    WriteJson $gateConf $g
    Say "the gateway's settings $gateConf"
} elseif ($spool) {
    # Сборщик добавлен к прежней установке: шлюз должен знать его буфер, иначе
    # повёрнутые файлы квитанций не удаляются никогда.
    $g = [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json
    $list = @()
    if ($g.PSObject.Properties["collector_spools"] -and $g.collector_spools) { $list = @($g.collector_spools) }
    if (@($list | Where-Object { $_ -eq (Slash $spool) }).Count -eq 0) {
        $g.PSObject.Properties.Remove("collector_spools")
        $g | Add-Member -NotePropertyName "collector_spools" -NotePropertyValue (@($list) + (Slash $spool))
        WriteJson $gateConf $g
        Say "collector_spools of $gateConf names the collector of $source"
    }
}
if ($local -and -not $fresh) {
    # Прежние настройки остаются: меняется только адрес локальной модели у
    # маршрутов и названное параметрами в разделе private.
    $g = [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json
    $routes = if ($g.PSObject.Properties["routes"]) { $g.routes } else { $null }
    $private = if ($g.PSObject.Properties["private"]) { $g.private } else { $null }
    SetProp $g "routes" (LocalRoutes $routes)
    $p = LocalPrivate $private
    if ($p.Count -gt 0) { SetProp $g "private" $p }
    WriteJson $gateConf $g
}
if ($local) { Say "private requests go to the local model at $local$(if ($PrivateModel) { " as $PrivateModel" }) (routes and private of $gateConf)" }
if ($LocalWhenDown) {
    # Облако маршрута не отвечает — к локальной модели идут и остальные запросы
    # агентов (when_down; DECISIONS, п. 148). Маршруту без неё идти некуда.
    $g = [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json
    if ($g.PSObject.Properties["routes"]) {
        foreach ($r in @($g.routes)) {
            if ($LocalWhenDown -eq "on" -and (HasLocal $r)) { SetProp $r "when_down" "local" } else { $r.PSObject.Properties.Remove("when_down") }
        }
        WriteJson $gateConf $g
    }
    if ($LocalWhenDown -eq "on") { Say "while the cloud does not answer, the agents' other requests go to the local model too (when_down in $gateConf)" }
    else { Say "while the cloud does not answer, the agents get an error (no when_down in $gateConf)" }
}
if ($LocalRequests -ge 0) {
    # Сколько запросов модель офиса отвечает разом, остальные ждут в шлюзе
    # (max_local_requests; DECISIONS, п. 171). Ноль — без предела, а с ним и без очереди.
    $g = [IO.File]::ReadAllText($gateConf) | ConvertFrom-Json
    if ($LocalRequests -gt 0) { SetProp $g "max_local_requests" $LocalRequests }
    else { foreach ($k in @("max_local_requests", "max_local_queue", "local_wait_seconds")) { $g.PSObject.Properties.Remove($k) } }
    WriteJson $gateConf $g
    if ($LocalRequests -gt 0) { Say "the local model gets $LocalRequests at once, and the others wait for their turn (max_local_requests in $gateConf)" }
    else { Say "the local model gets every request that comes (no max_local_requests in $gateConf)" }
}

$pub = ([string](Run $esgate @("-config", $gateConf, "-pubkey") | Select-Object -Last 1)).Trim()

if ($Force -or -not (Test-Path $viewConf)) {
    # Серверы действий на странице вписал install-mcp.ps1: -Force пишет
    # заново то, что пишет этот скрипт, а их оставляет.
    $actions = @()
    if (Test-Path $viewConf) {
        try {
            $old = [IO.File]::ReadAllText($viewConf) | ConvertFrom-Json
            if ($old.PSObject.Properties["actions"] -and $old.actions) { $actions = @($old.actions) }
        } catch { Write-Warning "${viewConf} is not read (it is written anew): $($_.Exception.Message)" }
    }
    $v = [ordered]@{
        listen         = "0.0.0.0:$ViewPort"
        tls_cert       = Slash (Join-Path $tlsDir "tls.crt")
        tls_key        = Slash (Join-Path $tlsDir "tls.key")
        receipts       = @((Slash $receipts) + "*")
        gateway_key    = $pub
        users_file     = Slash $users
        view_log       = "log/views.jsonl"
        log            = "log/esview.log"
        metrics_listen = "127.0.0.1:9467"
    }
    if ($actions.Count -gt 0) { $v["actions"] = $actions }
    WriteJson $viewConf $v
    Say "the page's settings $viewConf"
}

# Файл сервера: порты — из настроек, какими они стали.
$gatePortNow = $GatewayPort
if (([IO.File]::ReadAllText($gateConf) | ConvertFrom-Json).listen -match ':(\d+)$') { $gatePortNow = [int] $matches[1] }
if ($Name.Count -gt 0) {
    $first = if ($Name[0].Contains(":") -and -not $Name[0].StartsWith("[")) { "[$($Name[0])]" } else { $Name[0] }
    $about = [ordered]@{ names = @($Name); gateway = "https://${first}:$gatePortNow"; users_file = Slash $users }
    if (Test-Path $officeCa -PathType Leaf) { $about["ca"] = Slash $officeCa }
    # Чужие ключи файла (серверы баз, их пишет install-mcp.ps1) остаются.
    if ($known) { $known.PSObject.Properties | Where-Object { @("names", "gateway", "users_file", "ca") -cnotcontains $_.Name } | ForEach-Object { $about[$_.Name] = $_.Value } }
    WriteJson $serverFile ([pscustomobject] $about)
    # Владелец — администраторы, кто бы ни ставил: esgate users берёт из файла
    # адрес шлюза и список людей и чужому файлу не верит (winacl.CheckOwner).
    $null = Run "icacls" @($serverFile, "/setowner", "*S-1-5-32-544")
}

if ($Manager) {
    $listed = @(([IO.File]::ReadAllText($users) | ConvertFrom-Json).users | Where-Object { $_.name -ceq $Manager })
    if ($listed.Count -eq 0) {
        $token = Run $esgate @("users", "add", "-file", $users, "-name", $Manager, "-access", "view", "-sees", "*")
        Write-Host ""
        Write-Host "The token of $Manager for the manager's page, shown only now:"
        Write-Output $token
        Write-Host ""
    } else {
        Say "$Manager is on the users file already (esgate users renew gives a new token)"
    }
}

Say "services"
$paths = @{
    "esgate" = "`"$esgate`" -config `"$gateConf`""
    "esview" = "`"$(Join-Path $Programs 'esview.exe')`" -config `"$viewConf`""
}
if ($source) { $paths["escollect-$source"] = "`"$(Join-Path $Programs 'escollect.exe')`" -config `"$(Join-Path $Data "escollect\$source\collector.json")`"" }
# Не $name: у PowerShell это тот же $Name — параметр-список, и строка в нём
# становилась бы списком (New-Service -Name такого не берёт).
foreach ($unit in $paths.Keys) {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$unit'"
    if (-not $svc) {
        $null = New-Service -Name $unit -BinaryPathName $paths[$unit] -StartupType Automatic
    } elseif ($svc.PathName -ne $paths[$unit]) {
        # Через диспетчер служб, а не sc.exe binPath=: Windows PowerShell 5.1
        # портит кавычки внутри аргумента внешней программы.
        $changed = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = $paths[$unit] }
        if ($changed.ReturnValue -ne 0) { throw "service ${unit}: its path is not changed (Win32_Service.Change: $($changed.ReturnValue))" }
    }
    $null = Run "sc.exe" @("config", $unit, "obj=", "NT SERVICE\$unit", "start=", "auto")
    # За шлюзом и страницей ждут люди: после падения они поднимаются сразу, а
    # если падают снова — всё реже. Сборщик — через минуту: отказ хранилища он
    # встречает на каждом запуске, и каждый такой запуск оставляет запись там
    # (P-665, P-1049).
    $reset, $again = if ($unit -like "escollect-*") { "86400", "restart/60000/restart/60000/restart/60000" } else { "3600", "restart/2000/restart/10000/restart/60000" }
    $null = Run "sc.exe" @("failure", $unit, "reset=", $reset, "actions=", $again)
    $null = Run "sc.exe" @("failureflag", $unit, "1")
}

# Каждая служба читает свои настройки и пишет только в свои папки. RX на саму
# папку данных, без наследования: шлюз и страница проверяют, что список
# сотрудников и его папка закрыты от других, и читают её список доступа.
foreach ($unit in @("esgate", "esview")) {
    Grant $Data "NT SERVICE\$unit" "RX"
    Grant $users "NT SERVICE\$unit" "R"
    Grant $tlsDir "NT SERVICE\$unit" "(OI)(CI)RX"
}
# Записки команд о том, кто поменял список сотрудников и правила (DECISIONS, п. 165): читает
# их шлюз. Файлы — раньше записок: права новому файлу дала бы папка, а службам она закрыта.
foreach ($f in @($users, (Join-Path $Data "rules.json"))) {
    if (-not (Test-Path "$f.by")) { WriteText "$f.by" "" }
    Grant "$f.by" "NT SERVICE\esgate" "R"
}
Grant $gateDir "NT SERVICE\esgate" "(OI)(CI)RX"
foreach ($d in @("keys", "receipts", "log")) { Grant (Join-Path $gateDir $d) "NT SERVICE\esgate" "(OI)(CI)M" }
# Ключ esreceipt создаёт со своим списком доступа, без наследования.
Grant $key "NT SERVICE\esgate" "R"
Grant $viewDir "NT SERVICE\esview" "(OI)(CI)RX"
Grant (Join-Path $viewDir "log") "NT SERVICE\esview" "(OI)(CI)M"
Grant (Join-Path $gateDir "receipts") "NT SERVICE\esview" "(OI)(CI)RX"
if ($source) {
    $acct = "NT SERVICE\escollect-$source"
    Grant $collDir $acct "(OI)(CI)RX"
    Grant $spool $acct "(OI)(CI)M"
    Grant (Join-Path $collDir "log") $acct "(OI)(CI)M"
    Grant (Join-Path $gateDir "receipts") $acct "(OI)(CI)RX"
    # Шлюз удаляет повёрнутый файл квитанций, когда сборщик его отправил: это
    # он читает в буфере сборщика.
    Grant $spool "NT SERVICE\esgate" "(OI)(CI)RX"
}

# Настройки шлюза — тем же, чем их проверяет запуск (esgate -check): отказ —
# здесь, с причиной на экране, а не в журнале службы, которая не поднялась.
Say "the gateway's settings, checked as at a start (esgate -check)"
$eap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    $checked = @(& $esgate -config $gateConf -check 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
} finally { $ErrorActionPreference = $eap }
$checked | ForEach-Object { Write-Host "   $_" }
if ($code -ne 0) { throw "the gateway does not start with ${gateConf}: correct what is named above and run this script again (the services are not started)" }
# Страница — так же, но шлюз её не ждёт: что не так, названо, службы идут.
Say "the page's settings (esview -check)"
$ErrorActionPreference = "Continue"
try {
    $checked = @(& (Join-Path $Programs "esview.exe") -config $viewConf -check 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
} finally { $ErrorActionPreference = $eap }
$checked | ForEach-Object { Write-Host "   $_" }
if ($code -ne 0) { Say "NOTE: the manager's page will not show what it should: correct what is named above in $viewConf and restart esview. The gateway does not depend on it" }

Say "firewall: ports $GatewayPort and $ViewPort for $Allow"
foreach ($r in @(@{ Name = $rules[0]; Port = $GatewayPort }, @{ Name = $rules[1]; Port = $ViewPort })) {
    Get-NetFirewallRule -DisplayName $r.Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $null = New-NetFirewallRule -DisplayName $r.Name -Direction Inbound -Protocol TCP -LocalPort $r.Port -RemoteAddress $Allow -Action Allow
}

$all = Ours
Say "starting $($all -join ', ')"
foreach ($unit in $all) {
    try { Start-Service -Name $unit } catch { Write-Warning "${unit}: $($_.Exception.Message)" }
}
# Служба, которая сразу падает, к этому времени уже остановлена; та, что падает и
# поднимается снова, не работает хоть раз за две последние секунды. А сборщик без
# хранилища работает и ждёт: по службе этого не видно.
Start-Sleep -Seconds 6
$down = @(Fell $all 2)
$logs = @{ "esgate" = "$gateDir\log\esgate.log"; "esview" = "$viewDir\log\esview.log" }
$failed = @()
$late = @()
foreach ($unit in $all) {
    $status = if ($down -contains $unit) { "keeps stopping" } else { "Running" }
    if ($status -eq "Running" -and $unit -like "escollect-*" -and @(Late (Join-Path $Data ("escollect\" + $unit.Substring(10) + "\collector.json"))).Count -gt 0) {
        $status = "Running, but it has sent nothing yet"
        $late += $unit
    } elseif ($status -ne "Running") {
        $failed += $unit
    }
    Write-Host ("   {0,-28} {1}" -f $unit, $status)
    if ($status -ne "Running") {
        $log = $logs[$unit]
        if (-not $log -and $unit -like "escollect-*") { $log = Join-Path $Data ("escollect\" + $unit.Substring(10) + "\log\escollect.log") }
        if ($log -and (Test-Path $log)) {
            Write-Host "   the end of ${log}:"
            Get-Content -Encoding UTF8 $log -Tail 5 | ForEach-Object { Write-Host "     $_" }
        }
    }
}

Write-Host ""
# Как этот сервер зовут люди: первое имя сертификата; маска (*.office.example)
# — не имя, и тогда — место, куда его вписать (P-1011).
$shown = if ($Name.Count -gt 0) { $Name[0] } else { "" }
try {
    $crt = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (Join-Path $tlsDir "tls.crt")
    if (-not $shown) { $shown = $crt.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false) }
} catch { }
if (-not $shown -or $shown.Contains("*")) { $shown = "<this server's name>" }
Write-Host "Gateway:          https://${shown}:$GatewayPort   log: $gateDir\log\esgate.log"
Write-Host "Manager's page:   https://${shown}:$ViewPort   log: $viewDir\log\esview.log"
Write-Host "Metrics:          http://127.0.0.1:9466/metrics, http://127.0.0.1:9467/metrics"
if ($Name.Count -gt 0) {
    Write-Host "An employee:      & `"$esgate`" users add -name ivanov -access llm -department Sales -setup ivanov.essetup"
    Write-Host "Their machine:    ivanov.essetup next to essetup.exe, and a double click on essetup.exe"
} else {
    Write-Host "An employee:      & `"$esgate`" users add -file `"$users`" -name ivanov -access llm -department Sales"
    Write-Host "Their machine:    setup-client.ps1 -Gateway https://${shown}:$GatewayPort -Token <their token>   (-Name on a next run records how the machines call this server; esgate users add -setup then writes the employee's file)"
}
Write-Host "A database, 1C:   install-mcp.ps1 -Name pg-shop -Database `"host=127.0.0.1 port=5432 dbname=shop`" -Tables public.customers,public.orders"
if (-not $local -and -not ([IO.File]::ReadAllText($gateConf) -match '"private"')) {
    Write-Host "Private data:     marked, NOT stopped: requests with something private go to the cloud as they are and are marked on the manager's page. -LocalModel and -PrivateModel name the office's own model for them"
}
Write-Host "The gateway's key:  $pub"
if ($source) {
    Write-Host "At the store, the source ${source}: {`"content_type`": `"receipt/v2`", `"gateway_key`": `"$pub`", `"subject_field`": `"action`"}"
} else {
    Write-Host "  (gateway_key of the receipts' source at the store; then run this script again with -Collector)"
}
if ($failed) {
    throw "not running: $($failed -join ', '). Windows starts each again, at least once a minute; the reason is in its log"
}
if ($late) {
    throw "nothing is sent yet: $($late -join ', '). The store has not taken this collector, and the reason is in its log. If the store does not answer, the collector waits for it and goes on by itself: what is written meanwhile is sent then"
}
