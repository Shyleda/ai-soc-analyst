"""Explainable rules. A match is a reason to investigate, not proof of malware."""
import base64
import binascii
import ipaddress
import re

from soc_analyst.detection.models import Finding, Rule
from soc_analyst.normalization.schema import NormalizedEvent

POWERSHELL = {"powershell.exe", "pwsh.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SHELLS = POWERSHELL | {"cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
ENCODED = re.compile(
    r"(?i)\s[-/]e(?:c|n[a-z]*)?\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})"
)


def _is_process(e: NormalizedEvent) -> bool:
    return e.category == "process_creation"


class EncodedPowerShell(Rule):
    rule_id, name = "SOC-001", "Encoded PowerShell command"
    explanation = "PowerShell received a Base64-encoded command, which hides its content."
    benign_causes = "Management and deployment tools often encode commands."
    confidence = "medium"

    def check(self, e):
        if not (_is_process(e) and e.process_name in POWERSHELL):
            return None
        match = ENCODED.search(e.command_line or "")
        if not match:
            return None
        try:  # decoded only for display, never executed
            text = base64.b64decode(match[1], validate=True).decode("utf-16-le")
        except (binascii.Error, UnicodeDecodeError):
            text = "(could not decode)"
        return Finding({"command_line": e.command_line, "decoded": text[:2000]},
                       ("T1059.001", "T1027.010"))


class PowerShellIndicators(Rule):
    rule_id, name = "SOC-002", "Suspicious PowerShell content"
    explanation = "The command or script uses features common in download or evasion activity."
    benign_causes = "Installers and admin scripts also download files or bypass policy."
    PATTERNS = {
        "download": r"downloadstring|downloadfile|invoke-webrequest|net\.webclient",
        "dynamic execution": r"invoke-expression|\biex\b",
        "base64 decoding": r"frombase64string",
        "hidden window": r"-w(?:indowstyle)?\s+hidden",
        "policy bypass": r"-(?:ep|executionpolicy)\s+bypass",
    }

    def check(self, e):
        if e.category != "script_block" and e.process_name not in POWERSHELL:
            return None
        if e.category not in ("script_block", "process_creation"):
            return None
        text = e.script_block or e.command_line or ""
        hits = [n for n, p in self.PATTERNS.items() if re.search(p, text, re.I)]
        if not hits:
            return None
        return Finding({"indicators": ", ".join(hits), "content": text[:2000]},
                       ("T1059.001",), confidence="medium" if len(hits) > 1 else "low")


class OfficeChildProcess(Rule):
    rule_id, name = "SOC-003", "Office application started a shell"
    explanation = "Documents rarely need to launch command shells or script hosts."
    benign_causes = "Some business macros and add-ins launch scripts."
    severity, confidence = "high", "medium"

    def check(self, e):
        if _is_process(e) and e.parent_name in OFFICE and e.process_name in SHELLS:
            return Finding({"parent": e.parent_name, "child": e.process_name}, ("T1059",))
        return None


class WmiActivity(Rule):
    rule_id, name = "SOC-004", "Unusual WMI activity"
    explanation = "WMI launched a shell or recorded an event subscription."
    benign_causes = "Monitoring and endpoint management software use WMI heavily."

    def check(self, e):
        if _is_process(e) and e.parent_name == "wmiprvse.exe" and e.process_name in SHELLS:
            return Finding({"parent": e.parent_name, "child": e.process_name}, ("T1047",))
        if e.category == "wmi_activity":
            details = "; ".join(f"{k}={v}" for k, v in e.raw.items())
            return Finding({"record": details[:2000]}, ("T1546.003",))
        return None


class SuspiciousExecution(Rule):
    rule_id, name = "SOC-005", "Suspicious process location"
    explanation = "A program ran from a commonly abused folder or imitates a system file."
    benign_causes = "Installers and updaters frequently run from temporary folders."
    severity = "low"
    SYSTEM = {"svchost.exe", "lsass.exe", "services.exe", "csrss.exe"}

    def check(self, e):
        if not (_is_process(e) and e.process_path and "\\" in e.process_path):
            return None
        path = e.process_path.lower()
        if e.process_name in self.SYSTEM and not re.search(r"\\windows\\(system32|syswow64)\\", path):
            return Finding({"path": e.process_path}, ("T1036.005",),
                           severity="high", confidence="medium")
        if re.search(r"\\(users\\public|appdata\\local\\temp|windows\\temp)\\", path):
            return Finding({"path": e.process_path})
        return None


class LolbinAbuse(Rule):
    rule_id, name = "SOC-006", "Potential LOLBin abuse"
    explanation = "A built-in Windows tool was used with arguments often seen in abuse."
    benign_causes = "These are legitimate tools with valid administrative uses."
    confidence = "medium"
    PATTERNS = {
        "certutil.exe": (r"[-/]urlcache.*https?:", "T1105"),
        "mshta.exe": (r"https?:|javascript:|vbscript:", "T1218.005"),
        "regsvr32.exe": (r"/i:https?:|scrobj\.dll", "T1218.010"),
        "rundll32.exe": (r"javascript:", "T1218.011"),
        "bitsadmin.exe": (r"/transfer", "T1197"),
    }

    def check(self, e):
        rule = self.PATTERNS.get(e.process_name or "")
        if _is_process(e) and rule and re.search(rule[0], e.command_line or "", re.I):
            return Finding({"command_line": e.command_line}, (rule[1],))
        return None


class UnusualNetwork(Rule):
    rule_id, name = "SOC-007", "Unusual network connection"
    explanation = "A script host or system tool connected out, or an unusual port was used."
    benign_causes = "Update scripts, management agents and lab software may do this."
    PORTS = {1337, 4444, 5555, 31337}
    TOOLS = SHELLS | {"certutil.exe", "rundll32.exe", "regsvr32.exe", "bitsadmin.exe"}
    INTERNAL = [ipaddress.ip_network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
        "169.254.0.0/16", "224.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]

    def check(self, e):
        if e.category != "network_connection" or not e.destination_ip:
            return None
        try:
            address = ipaddress.ip_address(e.destination_ip)
        except ValueError:
            return None
        external = not any(address in net for net in self.INTERNAL)
        odd_port = e.destination_port in self.PORTS
        if not (odd_port or (external and e.process_name in self.TOOLS)):
            return None
        return Finding({"process": str(e.process_name), "destination": str(address),
                        "port": str(e.destination_port)},
                       ("T1571",) if odd_port else ())


DEFAULT_RULES: tuple[Rule, ...] = (
    EncodedPowerShell(), PowerShellIndicators(), OfficeChildProcess(), WmiActivity(),
    SuspiciousExecution(), LolbinAbuse(), UnusualNetwork(),
)
