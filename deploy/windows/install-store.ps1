<#
.SYNOPSIS
  Sends the receipts of an office server on Windows to an evidence store on a
  Linux machine.

.DESCRIPTION
  The gateway, the servers of install-mcp.ps1 and the page of approvals write
  signed receipts on this machine. In the store every record is chained and
  time-stamped, and a later change of one shows. The store runs on Linux, best
  on a machine that the administrator of this one does not administer.

  Three steps:

  1. here                      .\install-store.ps1 -Describe office.json
  2. on the store's machine    sudo ./install-store.sh --name logs.office.example --sources office.json --out office.tgz
  3. here                      .\install-store.ps1 -Bundle office.tgz

  The file of the first step holds names and public keys, nothing secret. The
  bundle of the second holds the private keys of the collectors: carry it over
  a safe way and delete it on both machines afterwards.

  The third step installs one service, escollect-office, under a virtual
  account of its own. It reads the receipts and nothing else of the other
  services. While the store is away, what is not sent waits in its folder.

  After a new server of install-mcp.ps1 repeat the three steps: only the new
  sources are added. Nothing else on this machine is restarted.

  A store that runs in Docker makes a bundle of another kind, one for each
  source (docker compose exec -T store add-collector llm-gate > llm-gate.tgz):
  that one goes to install-server.ps1 -Collector.

.EXAMPLE
  .\install-store.ps1 -Describe office.json
.EXAMPLE
  .\install-store.ps1 -Bundle office.tgz
.EXAMPLE
  .\install-store.ps1 -Remove
#>
[CmdletBinding()]
param(
    # Write the list of what this machine sends: names and public keys.
    [string] $Describe = "",
    # The file install-store.sh --out made on the store's machine.
    [string] $Bundle = "",
    # The folder with the programs of the release; by default the script's own.
    [string] $Bin = "",
    [string] $Programs = "$env:ProgramFiles\evidencestore",
    [string] $Data = "$env:ProgramData\evidencestore",
    # Delete the service. The settings, the certificates and what is not sent
    # yet stay.
    [switch] $Remove
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3
# Отказ — одной фразой, без разметки PowerShell; install.ps1 ловит его сам.
trap {
    if (@(Get-PSCallStack | Where-Object { $_.ScriptName -like "*\install.ps1" }).Count -gt 0) { break }
    Write-Host ""
    Write-Host "install-store.ps1: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
# Не в param: у Windows PowerShell 5.1, запущенного с -File, $PSScriptRoot там пуст.
if (-not $Bin) { $Bin = $PSScriptRoot }
# Как в install-server.ps1: иначе 5.1 пишет прочитанный массив объектом.
if ($PSVersionTable.PSVersion.Major -lt 6) { Remove-TypeData System.Array -ErrorAction SilentlyContinue }

function Say([string] $text) { Write-Host "== $text" }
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
function WriteText([string] $path, [string] $text) {
    [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false))
}
function Slash([string] $path) { return $path -replace '\\', '/' }
function ReadJson([string] $file) { return ([IO.File]::ReadAllText($file).TrimStart([char] 0xFEFF) | ConvertFrom-Json) }

$service = "escollect-office"
$account = "NT SERVICE\$service"
$dir = Join-Path $Data "escollect\office"
$pki = Join-Path $dir "pki"
$conf = Join-Path $dir "collector.json"
$log = Join-Path $dir "log\escollect.log"
$exe = Join-Path $Programs "escollect.exe"
$again = ".\install-store.ps1 -Describe office.json here, then ./install-store.sh --name NAME --sources office.json --out office.tgz on the store's machine, then .\install-store.ps1 -Bundle office.tgz here"

$me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "run it in PowerShell as administrator: it reads the services' keys and installs a service"
}
if (@($Describe, $Bundle, $(if ($Remove) { "-Remove" }) | Where-Object { $_ }).Count -gt 1) { throw "-Describe, -Bundle and -Remove: one of them" }

# Collectors — службы сборщиков этой установки: программа у них одна.
function Collectors {
    $prefix = '"' + $exe + '"'
    @(Get-CimInstance Win32_Service | Where-Object { $_.Name -like "escollect-*" -and $_.PathName -and $_.PathName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.Name })
}

if ($Remove) {
    if ((Collectors) -contains $service) {
        if ((Get-Service -Name $service).Status -ne "Stopped") { Say "stopping $service"; Stop-Service -Name $service }
        $null = Run "sc.exe" @("delete", $service)
        Say "service $service deleted; its settings, certificates and what is not sent yet stay in $dir"
    } else {
        Say "no service $service"
    }
    if (@(Collectors | Where-Object { $_ -ne $service }).Count -eq 0) { Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $exe }
    return
}

$esreceipt = Join-Path $Programs "esreceipt.exe"
if (-not (Test-Path -LiteralPath $esreceipt -PathType Leaf) -or -not (Test-Path -LiteralPath (Join-Path $Data "esgate\keys\gate.key") -PathType Leaf)) {
    throw "no $esreceipt or no key of the gateway in ${Data}: run install-server.ps1 on this machine first"
}

# Что отправлять: по источнику на каждую цепочку квитанций этой машины. Имена —
# те же, что даёт install-store.sh под Linux: у хранилища они одни.
$sources = @(@{ name = "esgate"; key = "esgate\keys\gate.key"; receipts = "esgate\receipts"; mask = "gate.jsonl*" })
if (Test-Path -LiteralPath (Join-Path $Data "esapprove\keys\esapprove.key") -PathType Leaf) {
    $sources += @{ name = "esapprove"; key = "esapprove\keys\esapprove.key"; receipts = "esapprove\receipts"; mask = "decisions.jsonl*" }
}
foreach ($d in @(Get-ChildItem -Directory -ErrorAction SilentlyContinue (Join-Path $Data "esmcp") | Sort-Object Name)) {
    if (Test-Path -LiteralPath (Join-Path $d.FullName "mcp.json") -PathType Leaf) {
        $sources += @{ name = "esmcp-$($d.Name)"; key = "esmcp\$($d.Name)\keys\esmcp.key"; receipts = "esmcp\$($d.Name)\receipts"; mask = "receipts.jsonl*" }
    }
}

if ($Describe) {
    $list = @(foreach ($s in $sources) {
            $pub = ([string] (Run $esreceipt @("pubkey", "-key", (Join-Path $Data $s.key)) | Select-Object -Last 1)).Trim()
            if ($pub -cnotmatch '^[0-9a-f]{64}$') { throw "the public key of $($s.name) is not read from $(Join-Path $Data $s.key)" }
            [ordered]@{ name = $s.name; content_type = "receipt/v2"; gateway_key = $pub; subject_field = "action" }
        })
    # Полный путь: .NET считает от своей текущей папки, а не от папки PowerShell.
    $to = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Describe)
    WriteText $to ((ConvertTo-Json -Depth 4 ([ordered]@{ sources = $list })) + "`n")
    Say "$to names $(@($sources | ForEach-Object { $_.name }) -join ', '): names and public keys, nothing secret"
    Write-Host "On the store's machine, in the folder of the Linux release:"
    Write-Host "  sudo ./install-store.sh --name <the name this server reaches it by> --sources $(Split-Path -Leaf $to) --out office.tgz"
    Write-Host "then here:"
    Write-Host "  .\install-store.ps1 -Bundle office.tgz"
    return
}

# ---- набор: распаковать, сверить имена; закрытые ключи — на место, папка удаляется
$from = ""
try {
    if ($Bundle) {
        if (-not (Test-Path -LiteralPath $Bundle -PathType Leaf)) { throw "-Bundle ${Bundle}: no such file" }
        $from = Join-Path ([IO.Path]::GetTempPath()) ("es-bundle-" + [Guid]::NewGuid().ToString("N"))
        $null = New-Item -ItemType Directory $from
        $null = Run "tar.exe" @("-xzf", (Resolve-Path -LiteralPath $Bundle).ProviderPath, "-C", $from)
        if (@(Get-ChildItem -Recurse -Filter "collector.json" -File $from).Count -gt 0) {
            throw "-Bundle ${Bundle}: the bundle of a store in Docker, for one source: .\install-server.ps1 -Collector $Bundle"
        }
        foreach ($f in "connection.json", "ca.crt") {
            if (-not (Test-Path -LiteralPath (Join-Path $from $f) -PathType Leaf)) { throw "-Bundle ${Bundle}: no $f in it: not a bundle of install-store.sh --out" }
        }
        $link = ReadJson (Join-Path $from "connection.json")
    } elseif (Test-Path -LiteralPath $conf -PathType Leaf) {
        $link = ReadJson $conf
    } else {
        throw "nothing to do yet: this machine does not know a store. $again"
    }
    if (-not $link.PSObject.Properties["server"] -or $link.server -cnotmatch '^https://[^\s/"]+$' -or -not $link.PSObject.Properties["store_key"] -or -not $link.store_key) {
        throw "the address of the store or its public key is not in $(if ($Bundle) { "connection.json of $Bundle" } else { $conf })"
    }

    # Каждому источнику — свой сертификат: новый из набора или прежний.
    $missing = @(foreach ($s in $sources) {
            $here = @($from, $pki | Where-Object { $_ -and (Test-Path -LiteralPath (Join-Path $_ "$($s.name).crt") -PathType Leaf) -and (Test-Path -LiteralPath (Join-Path $_ "$($s.name).key") -PathType Leaf) })
            if ($here.Count -eq 0) { $s.name }
        })
    if ($missing.Count -gt 0) { throw "no certificate for $($missing -join ', '): the store does not know it yet. $again" }

    # ---- программа
    $found = @("escollect.exe", "escollect-windows-amd64.exe" | ForEach-Object { Join-Path $Bin $_ } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
    if ($found.Count -gt 1 -and (Get-FileHash $found[0]).Hash -ne (Get-FileHash $found[1]).Hash) {
        throw "escollect.exe and escollect-windows-amd64.exe in $Bin are two different programs: keep the one to install"
    }
    if ($found.Count -eq 0 -and -not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw "no escollect.exe in ${Bin}: -Bin names the folder with the programs of the release" }
    $stopped = @()
    if ($found.Count -gt 0 -and (-not (Test-Path -LiteralPath $exe -PathType Leaf) -or (Get-FileHash $found[0]).Hash -ne (Get-FileHash $exe).Hash)) {
        foreach ($c in @(Collectors)) { if ((Get-Service -Name $c).Status -ne "Stopped") { Say "stopping $c"; Stop-Service -Name $c; $stopped += $c } }
        Copy-Item -Force $found[0] $exe
        Say "the program $exe"
    }

    # ---- файлы: папка наследует права папки данных (SYSTEM и администраторы)
    foreach ($d in @($pki, (Join-Path $dir "spool"), (Join-Path $dir "log"))) { $null = New-Item -ItemType Directory -Force $d }
    if ($from) {
        $names = @("ca.crt") + @($sources | ForEach-Object { "$($_.name).crt"; "$($_.name).key" })
        foreach ($n in $names) { if (Test-Path -LiteralPath (Join-Path $from $n) -PathType Leaf) { Copy-Item -Force -LiteralPath (Join-Path $from $n) $pki } }
    }
} finally {
    if ($from) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue -LiteralPath $from }
}
# Что в файл вписали рукой (metrics_listen, свой источник), в нём и остаётся:
# пишется он при каждом запуске (P-1052).
$settings = [ordered]@{}
$were = @{}
if (Test-Path -LiteralPath $conf -PathType Leaf) {
    foreach ($p in (ReadJson $conf).PSObject.Properties) {
        if ($p.Name -ceq "sources") { foreach ($x in $p.Value) { $were[[string] $x.cert] = $x } } else { $settings[$p.Name] = $p.Value }
    }
}
$settings["server"] = $link.server
$settings["ca"] = "pki/ca.crt"
$settings["store_key"] = $link.store_key
$settings["log"] = "log/escollect.log"
$settings["sources"] = @(foreach ($s in $sources) {
        $one = [ordered]@{}
        $cert = "pki/$($s.name).crt"
        if ($were.ContainsKey($cert)) { foreach ($p in $were[$cert].PSObject.Properties) { $one[$p.Name] = $p.Value }; $were.Remove($cert) }
        $one["cert"] = $cert
        $one["key"] = "pki/$($s.name).key"
        $one["spool_dir"] = "spool/$($s.name)"
        $one["glob"] = (Slash (Join-Path $Data $s.receipts)) + "/" + $s.mask
        $one["from_start"] = $true
        $one
    }) + @($were.Keys | Sort-Object | ForEach-Object { $were[$_] })
WriteText $conf ((ConvertTo-Json -Depth 12 $settings) + "`n")

# ---- служба
$path = "`"$exe`" -config `"$conf`""
$svc = Get-CimInstance Win32_Service -Filter "Name='$service'"
if (-not $svc) {
    $null = New-Service -Name $service -BinaryPathName $path -StartupType Automatic
    Say "service $service"
} elseif ($svc.PathName -ne $path) {
    $changed = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = $path }
    if ($changed.ReturnValue -ne 0) { throw "service ${service}: its path is not changed (Win32_Service.Change: $($changed.ReturnValue))" }
}
$null = Run "sc.exe" @("config", $service, "obj=", $account, "start=", "auto")
$null = Run "sc.exe" @("failure", $service, "reset=", "86400", "actions=", "restart/60000/restart/60000/restart/60000")
$null = Run "sc.exe" @("failureflag", $service, "1")
Grant $dir $account "(OI)(CI)RX"
foreach ($d in "spool", "log") { Grant (Join-Path $dir $d) $account "(OI)(CI)M" }
foreach ($s in $sources) {
    $d = Join-Path $Data $s.receipts
    if (-not (Test-Path -LiteralPath $d -PathType Container)) { $null = New-Item -ItemType Directory -Force $d }
    Grant $d $account "(OI)(CI)RX"
}
if ((Get-Service -Name $service).Status -ne "Stopped") { Stop-Service -Name $service }
Say "starting $((@($service) + @($stopped | Where-Object { $_ -ne $service })) -join ', ')"
foreach ($c in @($service) + @($stopped | Where-Object { $_ -ne $service })) {
    try { Start-Service -Name $c } catch { Write-Warning "${c}: $($_.Exception.Message)" }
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

# Сколько записей каждого источника хранилище подтвердило.
function Acked {
    @(foreach ($s in $sources) {
            $n = 0
            try { $n = [long] (ReadJson (Join-Path $dir "spool\$($s.name)\state.json")).acked } catch { }
            "$($s.name)=$n"
        })
}
for ($i = 0; $i -lt 10; $i++) {
    Start-Sleep -Seconds 1
    if ((Get-Service -Name $service).Status -ne "Running") { break }
    if ($i -ge 4 -and (Acked)[0] -notmatch '=0$') { break }
}
$status = (Get-Service -Name $service).Status
$late = @(Late $conf)
Write-Host ""
Write-Host "The store:        $($link.server)"
Write-Host "The collector:    $service, $status   log: $log"
Write-Host "In the store:     $((Acked) -join ', ') (records of each source it has confirmed)"
if ($Bundle) { Write-Host "Delete the bundle here and on the store's machine: it holds the collectors' private keys." }
if ($status -ne "Running" -or $late) {
    if (Test-Path -LiteralPath $log -PathType Leaf) {
        Write-Host "The end of its log:"
        Get-Content -Encoding UTF8 $log -Tail 4 | ForEach-Object { Write-Host "  $_" }
    }
    if ($status -ne "Running") { throw "not running: $service. It starts again a minute after a stop: the reason is in its log" }
    throw "nothing is sent yet: $service, $($late -join ', '). The store has not taken these sources, and the reason is in the log. If the store does not answer, the collector waits for it and goes on by itself: what is written meanwhile is sent then"
}
