# Registers .secf files in Windows Explorer (No Admin required)
New-Item -Path "HKCU:\Software\Classes\.secf" -Force | Out-Null
Set-ItemProperty -Path "HKCU:\Software\Classes\.secf" -Name "(Default)" -Value "SECF.Format"

New-Item -Path "HKCU:\Software\Classes\SECF.Format\shell\open\command" -Force | Out-Null
Set-ItemProperty -Path "HKCU:\Software\Classes\SECF.Format\shell\open\command" -Name "(Default)" -Value 'wsl.exe bash -c "/usr/local/bin/secf \"$(wslpath -u ''%1'')\"; read -p ''Press Enter to close...''"'

Write-Host "Registered .secf in Windows Explorer successfully!"
