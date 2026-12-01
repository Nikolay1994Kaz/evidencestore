# «Приложение» стенда: держит журнал открытым, как обычный логгер .NET
# (другим можно читать, но не писать и не удалять), и пишет строку раз в
# IntervalMs. Номер продолжается с того, что уже есть в файлах журнала.
param([string]$Path = "C:\logs\app.log", [int]$IntervalMs = 50, [int]$Count = 0)
New-Item -ItemType Directory -Force -Path (Split-Path $Path) | Out-Null
$n = 0
Get-ChildItem -Path ((Split-Path $Path) + "\app.log*") -ErrorAction SilentlyContinue | ForEach-Object {
  Get-Content $_.FullName | ForEach-Object { if ($_ -match '^seq=(\d+) ') { $v = [int]$Matches[1]; if ($v -gt $n) { $n = $v } } }
}
$fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
$w = New-Object System.IO.StreamWriter($fs)
$w.AutoFlush = $true
$written = 0
while ($Count -eq 0 -or $written -lt $Count) {
  $n++; $written++
  $w.WriteLine("seq=$n pid=$PID time=" + (Get-Date -Format o))
  Start-Sleep -Milliseconds $IntervalMs
}
$w.Close()
