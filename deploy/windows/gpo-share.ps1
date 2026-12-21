<#
.SYNOPSIS
  Prepares a shared folder for a logon script of a group policy: each
  employee's file (NAME.essetup) in it is read only by the account NAME, and
  essetup.exe and essetup-logon.cmd by everyone who signs in.

.DESCRIPTION
  Run it in PowerShell (Windows PowerShell 5.1 or PowerShell 7) as
  administrator on the file server, once the folder holds essetup.exe,
  essetup-logon.cmd (both come with the release) and the employees' files
  (esgate users issue ... -setup-dir writes one for each person). Run it
  again after new files are added.

  NAME of each file must be the person's Windows sign-in name (the
  sAMAccountName, as in CORP\ivanov): the logon script takes
  %USERNAME%.essetup. A file whose NAME is not an account of -Domain stays
  readable by administrators only, and the script names it.

  The folder: administrators and SYSTEM have full control; everyone signed in
  (Authenticated Users) may open the folder and read the two programs, and
  no employee's file but their own.

  -Share NAME shares the folder under that name (read for Authenticated
  Users, full control for administrators) with access-based enumeration: a
  person sees only the files they may read. Without it, share the folder
  yourself.

  Then, in the Group Policy Management console, a policy linked to the
  employees' organizational unit: User Configuration > Policies > Windows
  Settings > Scripts (Logon/Logoff) > Logon > Add:
  \\SERVER\SHARE\essetup-logon.cmd, without parameters.

.EXAMPLE
  .\gpo-share.ps1 -Folder C:\Shares\essetup -Domain CORP -Share 'essetup$'

.LINK
  https://github.com/Nikolay1994Kaz/evidencestore/blob/master/docs/llm-gateway.md#many-machines-a-group-policy
#>
[CmdletBinding()]
param(
    # The folder that is shared: essetup.exe, essetup-logon.cmd and NAME.essetup files.
    [Parameter(Mandatory = $true)] [string] $Folder,
    # The domain of the accounts, as in CORP\ivanov; for accounts of this machine, its name.
    [string] $Domain = $env:USERDOMAIN,
    # The name of the share to make, such as essetup$ (a $ at the end hides it from the list of shares).
    [string] $Share = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3

function Say([string] $text) { Write-Host "== $text" }

# Icacls — icacls.exe; отказ — с его словами.
function Icacls([string[]] $arguments) {
    $out = & icacls.exe @arguments 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "icacls $($arguments -join ' '): $($out -join ' ')" }
}

# Account — SID учётной записи DOMAIN\NAME; нет такой — $null.
function Account([string] $name) {
    try {
        return (New-Object Security.Principal.NTAccount $Domain, $name).Translate([Security.Principal.SecurityIdentifier]).Value
    } catch {
        return $null
    }
}

# Имена групп — по SID: на русской Windows «Authenticated Users» зовётся
# иначе, а New-SmbShare берёт имя.
function NameOf([string] $sid) {
    return (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value
}

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run it as administrator: it changes the permissions of the folder."
}
$Folder = (Resolve-Path -LiteralPath $Folder).ProviderPath
foreach ($name in @("essetup.exe", "essetup-logon.cmd")) {
    if (-not (Test-Path -LiteralPath (Join-Path $Folder $name) -PathType Leaf)) {
        throw "No $name in ${Folder}: copy it there (it comes with the release) and run the script again."
    }
}
$files = @(Get-ChildItem -LiteralPath $Folder -Filter "*.essetup" -File | Sort-Object Name)
if ($files.Count -eq 0) {
    throw "No employee's files (NAME.essetup) in ${Folder}: esgate users issue ... -setup-dir writes them."
}

# Папка: прежние права — только унаследованные (/reset), они снимаются
# (/inheritance:r); администраторы и SYSTEM — всё, и на файлы внутри;
# вошедшие (S-1-5-11) — открыть саму папку, без OI и CI: файлы этого не
# наследуют.
Icacls @($Folder, "/reset")
Icacls @($Folder, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-11:RX")
# Файлы — только то, что наследуется от папки (администраторы и SYSTEM), и
# своё: программы — всем вошедшим, файл сотрудника — только ему.
foreach ($name in @("essetup.exe", "essetup-logon.cmd")) {
    $path = Join-Path $Folder $name
    Icacls @($path, "/reset")
    Icacls @($path, "/grant:r", "*S-1-5-11:RX")
}
Say "essetup.exe and essetup-logon.cmd: read by everyone who signs in"
$missing = 0
foreach ($f in $files) {
    Icacls @($f.FullName, "/reset")
    $sid = Account $f.BaseName
    if ($null -eq $sid) {
        $missing++
        Write-Warning "$($f.Name): $Domain\$($f.BaseName) is not an account, so only administrators read the file: name it as the person signs in to Windows"
        continue
    }
    Icacls @($f.FullName, "/grant:r", "*${sid}:R")
    Say "$($f.Name): read by $Domain\$($f.BaseName) only"
}

if ($Share -ne "") {
    $everyone = NameOf "S-1-5-11"
    $admins = NameOf "S-1-5-32-544"
    $existing = Get-SmbShare -Name $Share -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        if ($existing.Path.TrimEnd('\') -ne $Folder.TrimEnd('\')) {
            throw "The share $Share is $($existing.Path), not ${Folder}: name another share."
        }
        Set-SmbShare -Name $Share -FolderEnumerationMode AccessBased -Force
        Say "the share \\$env:COMPUTERNAME\$Share was there: a person sees only the files they may read now"
    } else {
        $null = New-SmbShare -Name $Share -Path $Folder -ReadAccess $everyone -FullAccess $admins -FolderEnumerationMode AccessBased
        Say "the share \\$env:COMPUTERNAME\${Share}: a person sees only the files they may read"
    }
    $unc = "\\$env:COMPUTERNAME\$Share"
} else {
    $unc = "\\SERVER\SHARE"
}
Write-Host ""
Write-Host "Done: $($files.Count - $missing) of $($files.Count) employees' files are read by their own accounts only."
Write-Host "Next, in a group policy linked to the employees: User Configuration > Policies > Windows Settings > Scripts (Logon/Logoff) > Logon > Add: $unc\essetup-logon.cmd"
Write-Host "Windows runs logon scripts five minutes after the sign-in by default (Computer Configuration > Administrative Templates > System > Group Policy > Configure Logon Script Delay)."
