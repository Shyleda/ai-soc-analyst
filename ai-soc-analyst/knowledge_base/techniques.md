## T1059 | Command and Scripting Interpreter | https://attack.mitre.org/techniques/T1059/
Attackers run commands through shells and script engines. Check the parent process, the full command line and what the child did next. Admin scripts look similar.

## T1059.001 | PowerShell | https://attack.mitre.org/techniques/T1059/001/
PowerShell is used to run code, download files and act in memory. Review script block logging (Event ID 4104), the parent process and network activity from the same process.

## T1027.010 | Command Obfuscation | https://attack.mitre.org/techniques/T1027/010/
Encoding or string tricks can hide what a command does. Decode it for reading only and judge the decoded content. Encoding alone is also used by management tools.

## T1047 | Windows Management Instrumentation | https://attack.mitre.org/techniques/T1047/
WMI can start processes locally or remotely, often shown by WmiPrvSE.exe as the parent. Check logons around that time and which host made the request.

## T1546.003 | WMI Event Subscription | https://attack.mitre.org/techniques/T1546/003/
A filter bound to a consumer can rerun code when an event occurs. Review Sysmon Event IDs 19, 20 and 21 and confirm who created the subscription.

## T1036.005 | Match Legitimate Resource Name or Location | https://attack.mitre.org/techniques/T1036/005/
A file may copy a system program name but run from another folder. Compare its path, signature and hash with the genuine file.

## T1105 | Ingress Tool Transfer | https://attack.mitre.org/techniques/T1105/
Files may be brought onto a host using tools such as certutil. Identify the source address, the saved file and whether it later ran.

## T1218.005 | Mshta | https://attack.mitre.org/techniques/T1218/005/
mshta.exe can run script from a file or web address. Inspect the argument, the parent process and any child processes.

## T1218.010 | Regsvr32 | https://attack.mitre.org/techniques/T1218/010/
regsvr32.exe can be misused to load scriptlets, including remote ones. Inspect the arguments and outbound connections.

## T1218.011 | Rundll32 | https://attack.mitre.org/techniques/T1218/011/
rundll32.exe runs library functions and can be misused to run script or a malicious DLL. Verify the DLL path and signature.

## T1197 | BITS Jobs | https://attack.mitre.org/techniques/T1197/
The Background Intelligent Transfer Service can download files and persist jobs. List BITS jobs and check their destinations. Updaters use BITS normally.

## T1571 | Non-Standard Port | https://attack.mitre.org/techniques/T1571/
Command traffic may use unusual ports. Check the destination reputation, how often it connects and which process opened the connection.
