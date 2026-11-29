@echo off
rem Конец установки Windows в стенде: сервер OpenSSH и вход по ключу для
rem администратора — чтобы тесты сборщика запускались с хоста без рук.
powershell -NoProfile -ExecutionPolicy Bypass -Command "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0" > C:\OEM\install.log 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "Set-Service -Name sshd -StartupType Automatic; Start-Service sshd" >> C:\OEM\install.log 2>&1
copy /Y C:\OEM\authorized_keys C:\ProgramData\ssh\administrators_authorized_keys >> C:\OEM\install.log 2>&1
icacls C:\ProgramData\ssh\administrators_authorized_keys /inheritance:r /grant *S-1-5-32-544:F /grant *S-1-5-18:F >> C:\OEM\install.log 2>&1
netsh advfirewall firewall add rule name="es-sshd" dir=in action=allow protocol=TCP localport=22 >> C:\OEM\install.log 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "Restart-Service sshd" >> C:\OEM\install.log 2>&1
echo done >> C:\OEM\install.log
