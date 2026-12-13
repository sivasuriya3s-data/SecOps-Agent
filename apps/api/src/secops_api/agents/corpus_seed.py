"""Small approved seed corpora. Real deployments load the full MITRE ATT&CK and SigmaHQ sets."""

from uuid import UUID

from sqlalchemy.orm import Session

from . import rag

ATTACK = {
    "T1003": "OS credential dumping lsass mimikatz sekurlsa comsvcs minidump credential access",
    "T1059.001": "PowerShell command scripting interpreter encoded command downloadstring execution",
    "T1486": "Data encrypted for impact ransomware locked files ransom note",
    "T1490": "Inhibit system recovery vssadmin delete shadows bcdedit recoveryenabled",
    "T1105": "Ingress tool transfer certutil urlcache download remote file",
    "T1136": "Create account net user add local account persistence",
    "T1569.002": "Service execution psexec remote lateral movement",
    "T1018": "Remote system discovery nltest dclist whoami reconnaissance",
}
SIGMA = {
    "sigma-ps-enc": "title encoded powershell command line logsource process_creation windows",
    "sigma-lsass": "title lsass memory access credential dumping logsource windows sysmon",
}
SOP = {
    "sop-ransomware": "On suspected ransomware isolate the host collect memory notify incident commander",
    "sop-cred-theft": "On credential dumping reset the account revoke sessions review lateral movement",
}


def load(s: Session, tenant: UUID | None) -> None:
    for corpus, docs in (("attack", ATTACK), ("sigma", SIGMA), ("sop", SOP)):
        for doc_id, body in docs.items():
            rag.add_doc(s, tenant, corpus, doc_id, body)
