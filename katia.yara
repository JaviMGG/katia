/*
  KATIA - Conjunto de reglas YARA por defecto
  -------------------------------------------
  Archivo:    katia.yara
  Proyecto:   KATIA (https://github.com/JaviMGG/katia)
  Licencia:   MIT
  Propósito:  Reglas heurísticas para análisis estático local en KATIA.
              Diseñadas como punto de partida; el usuario puede importar sus
              propios conjuntos y habilitar/deshabilitar este.

  AVISO IMPORTANTE
  - Estas reglas son heurísticas: una coincidencia NO confirma malware.
  - La ausencia de coincidencias NO significa que un archivo sea seguro.
  - No sustituyen a un análisis profesional ni a un motor antimalware.
  - El origen de estas reglas es el proyecto KATIA; KATIA no verifica
    firmas externas ni garantiza cobertura completa.

  Uso en KATIA
  - KATIA importa este archivo como conjunto de reglas local.
  - Los escaneos son estáticos: la muestra nunca se ejecuta.
  - Las coincidencias muestran la regla y los identificadores de cadena.
  - Puedes deshabilitar, editar el origen declarado o eliminar este conjunto
    desde la pestaña "Reglas YARA".

  Convenciones
  - Prefijo de regla: KATIA_
  - Meta "category": malware_family / capability / technique / generic
  - Meta "confidence": heuristic
  - Meta "description": qué busca la regla
  - Meta "author": origen declarado
*/


rule KATIA_Script_PowerShell_Download_Cradle : capability technique
{
    meta:
        description = "Script con patrones típicos de descarga/ejecución en PowerShell"
        author = "KATIA (proyecto)"
        category = "capability"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1059.001, T1105"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $ps1 = "powershell" ascii wide nocase
        $iex1 = "IEX" ascii wide
        $iex2 = "Invoke-Expression" ascii wide nocase
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadFile" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $dl4 = "iwr " ascii wide nocase
        $dl5 = "wget " ascii wide nocase
        $dl6 = "curl " ascii wide nocase
        $net1 = "Net.WebClient" ascii wide nocase
        $net2 = "System.Net.Http" ascii wide nocase
        $enc1 = "-EncodedCommand" ascii wide nocase
        $enc2 = "-enc " ascii wide nocase
        $b64 = "FromBase64String" ascii wide nocase

    condition:
        filesize < 5MB and
        1 of ($ps1, $iex*) and
        1 of ($dl*, $net*, $enc*, $b64)
}

rule KATIA_Script_Obfuscated_Base64_Execution : technique
{
    meta:
        description = "Script con indicios de carga ofuscada mediante Base64 y ejecución dinámica"
        author = "KATIA (proyecto)"
        category = "technique"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1027, T1140, T1059"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $b64a = "FromBase64String" ascii wide nocase
        $b64b = "base64" ascii wide nocase
        $b64c = "b64decode" ascii wide nocase
        $b64d = "atob(" ascii wide nocase
        $exec1 = "Invoke-Expression" ascii wide nocase
        $exec2 = "IEX" ascii wide
        $exec3 = "eval(" ascii wide nocase
        $exec4 = "exec(" ascii wide nocase
        $exec5 = "Function(" ascii wide nocase
        $exec6 = "CreateThread" ascii wide nocase
        $enc = "-EncodedCommand" ascii wide nocase

    condition:
        filesize < 5MB and
        1 of ($b64*, $enc) and
        1 of ($exec*)
}

rule KATIA_Windows_Suspicious_Process_Injection_APIs : capability
{
    meta:
        description = "Cadenas asociadas a APIs de inyección de procesos en Windows"
        author = "KATIA (proyecto)"
        category = "capability"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1055"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $a1 = "VirtualAllocEx" ascii wide nocase
        $a2 = "WriteProcessMemory" ascii wide nocase
        $a3 = "CreateRemoteThread" ascii wide nocase
        $a4 = "NtCreateThreadEx" ascii wide nocase
        $a5 = "QueueUserAPC" ascii wide nocase
        $a6 = "RtlCreateUserThread" ascii wide nocase
        $a7 = "SetThreadContext" ascii wide nocase
        $a8 = "NtUnmapViewOfSection" ascii wide nocase
        $a9 = "ZwUnmapViewOfSection" ascii wide nocase
        $o1 = "OpenProcess" ascii wide nocase

    condition:
        filesize < 20MB and
        ($a3 or ($a1 and $a2) or ($a5 and $o1) or ($a7 and $o1) or $a4 or $a6 or 2 of ($a8, $a9, $a1, $a2))
}

rule KATIA_Windows_Persistence_Registry_Run_Keys : capability
{
    meta:
        description = "Cadenas de claves de autorun/registro usadas habitualmente para persistencia"
        author = "KATIA (proyecto)"
        category = "capability"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1547.001"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $r1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $r2 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii wide nocase
        $r3 = "CurrentVersion\\Policies\\Explorer\\Run" ascii wide nocase
        $r4 = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" ascii wide nocase
        $r5 = "System\\CurrentControlSet\\Services" ascii wide nocase
        $api1 = "RegSetValue" ascii wide nocase
        $api2 = "RegCreateKey" ascii wide nocase
        $api3 = "schtasks" ascii wide nocase
        $api4 = "CreateService" ascii wide nocase

    condition:
        filesize < 20MB and
        1 of ($r*) and
        1 of ($api*)
}

rule KATIA_Windows_Credential_Access_Strings : capability
{
    meta:
        description = "Cadenas asociadas a acceso a credenciales o volcado de memoria"
        author = "KATIA (proyecto)"
        category = "capability"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1003"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $s1 = "lsass.exe" ascii wide nocase
        $s2 = "sekurlsa" ascii wide nocase
        $s3 = "mimikatz" ascii wide nocase
        $s4 = "procdump" ascii wide nocase
        $s5 = "comsvcs.dll, MiniDump" ascii wide nocase
        $s6 = "MiniDumpWriteDump" ascii wide nocase
        $s7 = "SAM\\Domains\\Account" ascii wide nocase
        $s8 = "SECURITY\\Policy\\Secrets" ascii wide nocase

    condition:
        filesize < 20MB and
        2 of them
}

rule KATIA_Ransomware_Generic_Ransom_Note_Indicators : capability
{
    meta:
        description = "Indicadores genéricos de nota de rescate o comportamiento de ransomware"
        author = "KATIA (proyecto)"
        category = "capability"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1486"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $r1 = "your files have been encrypted" ascii wide nocase
        $r2 = "decrypt your files" ascii wide nocase
        $r3 = "recover your files" ascii wide nocase
        $r4 = "ransom" ascii wide nocase
        $r5 = "bitcoin" ascii wide nocase
        $r6 = "payment" ascii wide nocase
        $r7 = "tor browser" ascii wide nocase
        $r8 = ".onion" ascii wide nocase
        $r9 = "README_TO_DECRYPT" ascii wide nocase
        $r10 = "HOW_TO_RECOVER" ascii wide nocase
        $r11 = "vssadmin delete shadows" ascii wide nocase
        $r12 = "wbadmin delete catalog" ascii wide nocase
        $r13 = "bcdedit /set {default} recoveryenabled no" ascii wide nocase

    condition:
        filesize < 10MB and
        (
            3 of ($r1, $r2, $r3, $r4, $r5, $r6, $r7, $r8, $r9, $r10) or
            2 of ($r11, $r12, $r13)
        )
}

rule KATIA_Network_Suspicious_Reverse_Shell_Strings : capability
{
    meta:
        description = "Cadenas comunes en reverse shells y canales de comando remotos"
        author = "KATIA (proyecto)"
        category = "capability"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1059, T1071"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $sh1 = "/bin/sh" ascii wide
        $sh2 = "/bin/bash" ascii wide
        $sh3 = "cmd.exe" ascii wide nocase
        $net1 = "socket" ascii wide nocase
        $net2 = "connect(" ascii wide nocase
        $net3 = "nc -e" ascii wide
        $net4 = "ncat" ascii wide nocase
        $net5 = "mkfifo" ascii wide
        $net6 = "/dev/tcp/" ascii wide
        $ps1 = "System.Net.Sockets.TCPClient" ascii wide nocase
        $ps2 = "GetStream()" ascii wide
        $ps3 = "Start-Process" ascii wide nocase

    condition:
        filesize < 10MB and
        1 of ($sh*) and
        2 of ($net*, $ps*)
}

rule KATIA_Document_Office_Macro_AutoExec_Indicators : technique
{
    meta:
        description = "Indicadores textuales de macros Office con autoejecución"
        author = "KATIA (proyecto)"
        category = "technique"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1204.002, T1059.005"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $a1 = "AutoOpen" ascii wide nocase
        $a2 = "AutoClose" ascii wide nocase
        $a3 = "Document_Open" ascii wide nocase
        $a4 = "Workbook_Open" ascii wide nocase
        $a5 = "AutoExec" ascii wide nocase
        $b1 = "Shell(" ascii wide nocase
        $b2 = "CreateObject(" ascii wide nocase
        $b3 = "WScript.Shell" ascii wide nocase
        $b4 = "PowerShell" ascii wide nocase
        $b5 = "Chr(" ascii wide nocase

    condition:
        filesize < 10MB and
        1 of ($a*) and
        1 of ($b*)
}

rule KATIA_PE_Suspicious_Embedded_URL_Or_IP : generic
{
    meta:
        description = "Ejecutable PE con cadenas de URL/IP y pocas señales de contexto benigno (heurística débil)"
        author = "KATIA (proyecto)"
        category = "generic"
        confidence = "heuristic"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $mz = "MZ"
        $http = "http://" ascii wide nocase
        $https = "https://" ascii wide nocase
        $ip = /\b([0-9]{1,3}\.){3}[0-9]{1,3}\b/ ascii

    condition:
        $mz at 0 and filesize < 10MB and
        ($http or $https) and $ip and
        #http + #https + #ip > 8
}

rule KATIA_PE_Packed_UPX : generic
{
    meta:
        description = "Ejecutable PE con marcadores UPX (empaquetado; no implica malware)"
        author = "KATIA (proyecto)"
        category = "generic"
        confidence = "heuristic"
        reference = "UPX packer"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $mz = "MZ"
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX!" ascii
        $upx_sig = "UPX!" ascii

    condition:
        $mz at 0 and filesize < 30MB and
        2 of ($upx0, $upx1, $upx2, $upx_sig)
}

rule KATIA_Linux_ELF_Suspicious_Shell_Or_Persistence : capability
{
    meta:
        description = "ELF con cadenas sospechosas de shell remota o persistencia básica"
        author = "KATIA (proyecto)"
        category = "capability"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1059.004, T1547"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $elf = { 7F 45 4C 46 }
        $s1 = "/bin/sh" ascii
        $s2 = "/bin/bash" ascii
        $s3 = "/dev/tcp/" ascii
        $s4 = "crontab" ascii
        $s5 = "/etc/cron" ascii
        $s6 = ".ssh/authorized_keys" ascii
        $s7 = "LD_PRELOAD" ascii
        $s8 = "wget http" ascii
        $s9 = "curl http" ascii
        $s10 = "chmod +x" ascii
        $s11 = "nohup " ascii

    condition:
        $elf at 0 and filesize < 20MB and
        1 of ($s1, $s2) and
        2 of ($s3, $s4, $s5, $s6, $s7, $s8, $s9, $s10, $s11)
}

rule KATIA_Generic_Webshell_PHP_Indicators : capability
{
    meta:
        description = "Indicadores genéricos de webshell PHP"
        author = "KATIA (proyecto)"
        category = "capability"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1505.003"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $php = "<?php" ascii nocase
        $f1 = "eval($_" ascii nocase
        $f2 = "system($_" ascii nocase
        $f3 = "shell_exec($_" ascii nocase
        $f4 = "passthru($_" ascii nocase
        $f5 = "base64_decode($_" ascii nocase
        $f6 = "assert($_" ascii nocase
        $f7 = "preg_replace('/.*/e'" ascii nocase
        $f8 = "move_uploaded_file(" ascii nocase
        $g1 = "$_GET" ascii nocase
        $g2 = "$_POST" ascii nocase
        $g3 = "$_REQUEST" ascii nocase

    condition:
        filesize < 2MB and
        $php and
        1 of ($f*) and
        1 of ($g*)
}

rule KATIA_Generic_Suspicious_Archive_Script_Dropper_Names : generic
{
    meta:
        description = "Cadenas de nombres/rutas típicos usadas por droppers en scripts y archivos comprimidos"
        author = "KATIA (proyecto)"
        category = "generic"
        confidence = "heuristic"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $n1 = "AppData\\Roaming\\" ascii wide nocase
        $n2 = "\\Temp\\" ascii wide nocase
        $n3 = "/tmp/" ascii
        $n4 = "Startup" ascii wide nocase
        $n5 = ".scr" ascii wide nocase
        $n6 = ".bat" ascii wide nocase
        $n7 = ".cmd" ascii wide nocase
        $n8 = ".vbs" ascii wide nocase
        $n9 = ".js" ascii wide nocase
        $n10 = "powershell" ascii wide nocase
        $n11 = "curl " ascii wide nocase
        $n12 = "wget " ascii wide nocase

    condition:
        filesize < 5MB and
        2 of ($n1, $n2, $n3, $n4) and
        2 of ($n5, $n6, $n7, $n8, $n9, $n10, $n11, $n12)
}

rule KATIA_Generic_Suspicious_Obfuscation_Long_Base64 : technique
{
    meta:
        description = "Cadena Base64 larga que puede indicar payload ofuscado (señal débil)"
        author = "KATIA (proyecto)"
        category = "technique"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1027"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $b64 = /[A-Za-z0-9+\/]{120,}={0,2}/ ascii wide

    condition:
        filesize < 5MB and
        $b64
}

rule KATIA_Generic_AntiVM_Or_Sandbox_Strings : capability
{
    meta:
        description = "Cadenas comunes de detección de VM/sandbox (también presentes en software legítimo)"
        author = "KATIA (proyecto)"
        category = "capability"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1497"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $v1 = "VMware" ascii wide nocase
        $v2 = "VirtualBox" ascii wide nocase
        $v3 = "VBOX" ascii wide nocase
        $v4 = "QEMU" ascii wide nocase
        $v5 = "Sandboxie" ascii wide nocase
        $v6 = "wine_get_unix_file_name" ascii wide
        $v7 = "SbieDll.dll" ascii wide nocase
        $v8 = "vmtoolsd" ascii wide nocase
        $v9 = "vboxservice" ascii wide nocase
        $v10 = "SELECT * FROM Win32_ComputerSystem" ascii wide nocase
        $v11 = "Win32_BIOS" ascii wide nocase

    condition:
        filesize < 20MB and
        3 of them
}

rule KATIA_InformationStealer_Generic_Browser_Data_Paths : capability
{
    meta:
        description = "Rutas/cadenas asociadas a extracción de datos de navegador (señal heurística)"
        author = "KATIA (proyecto)"
        category = "capability"
        confidence = "heuristic"
        reference = "MITRE ATT&CK T1555.003"
        date = "2026-05-15"
        version = "1.0"

    strings:
        $c1 = "Login Data" ascii wide
        $c2 = "Cookies" ascii wide
        $c3 = "Web Data" ascii wide
        $b1 = "Google\\Chrome\\User Data" ascii wide nocase
        $b2 = "Mozilla\\Firefox\\Profiles" ascii wide nocase
        $b3 = "Microsoft\\Edge\\User Data" ascii wide nocase
        $b4 = "BraveSoftware\\Brave-Browser" ascii wide nocase
        $b5 = "Opera Software\\Opera Stable" ascii wide nocase
        $x1 = "sqlite3" ascii wide nocase
        $x2 = "SELECT" ascii wide

    condition:
        filesize < 20MB and
        1 of ($b*) and
        2 of ($c*, $x*)
}
