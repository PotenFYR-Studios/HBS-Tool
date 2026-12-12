// ATT&CK mapping for the dashboard's coverage view (README roadmap).
//
// There is no ATT&CK field in the report wire format, and adding one would mean
// touching every check in the Rust catalog plus both sides of the format. So the
// mapping lives here, keyed by check ID: `match` is either an exact ID or a
// `PREFIX*` family. Every entry says which ATT&CK technique(s) the control
// addresses - i.e. what an attacker would do if the check were failing.
//
// Rules this table follows:
//   - Only techniques the check genuinely touches. A check about log *sizes*
//     maps to log clearing; a check about a password *policy* maps to brute
//     force, not to "credential access" in general.
//   - A check may map to several techniques; a technique may be covered by
//     many checks.
//   - Families that are pure inventory/availability (GEN-INV-*, pending
//     reboots, free space) stay unmapped on purpose. The coverage view reports
//     them as unmapped rather than pretending they map to something.
//
// The dashboard never invents coverage: a technique only counts as observed
// when a mapped check actually appears in a scanned report.

export type AttackTactic =
  | "reconnaissance"
  | "resource-development"
  | "initial-access"
  | "execution"
  | "persistence"
  | "privilege-escalation"
  | "defense-evasion"
  | "credential-access"
  | "discovery"
  | "lateral-movement"
  | "collection"
  | "exfiltration"
  | "impact";

export const TACTIC_LABEL: Record<AttackTactic, string> = {
  reconnaissance: "Reconnaissance",
  "resource-development": "Resource Development",
  "initial-access": "Initial Access",
  execution: "Execution",
  persistence: "Persistence",
  "privilege-escalation": "Privilege Escalation",
  "defense-evasion": "Defense Evasion",
  "credential-access": "Credential Access",
  discovery: "Discovery",
  "lateral-movement": "Lateral Movement",
  collection: "Collection",
  exfiltration: "Exfiltration",
  impact: "Impact",
};

export const TACTIC_ORDER: AttackTactic[] = [
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "defense-evasion",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "exfiltration",
  "impact",
];

export type AttackTechnique = { id: string; name: string; tactics: AttackTactic[] };

export const TECHNIQUES: AttackTechnique[] = [
  { id: "T1021", name: "Remote Services", tactics: ["lateral-movement"] },
  { id: "T1021.001", name: "Remote Services: Remote Desktop Protocol", tactics: ["lateral-movement"] },
  { id: "T1021.002", name: "Remote Services: SMB/Windows Admin Shares", tactics: ["lateral-movement"] },
  { id: "T1021.004", name: "Remote Services: SSH", tactics: ["lateral-movement"] },
  { id: "T1021.006", name: "Remote Services: Windows Remote Management", tactics: ["lateral-movement"] },
  { id: "T1003", name: "OS Credential Dumping", tactics: ["credential-access"] },
  { id: "T1003.001", name: "OS Credential Dumping: LSASS Memory", tactics: ["credential-access"] },
  { id: "T1003.005", name: "OS Credential Dumping: Cached Domain Credentials", tactics: ["credential-access"] },
  { id: "T1003.008", name: "OS Credential Dumping: /etc/passwd and /etc/shadow", tactics: ["credential-access"] },
  { id: "T1110", name: "Brute Force", tactics: ["credential-access"] },
  { id: "T1078", name: "Valid Accounts", tactics: ["initial-access", "persistence", "privilege-escalation", "defense-evasion"] },
  { id: "T1078.002", name: "Valid Accounts: Domain Accounts", tactics: ["persistence", "privilege-escalation", "defense-evasion"] },
  { id: "T1078.003", name: "Valid Accounts: Local Accounts", tactics: ["persistence", "privilege-escalation", "defense-evasion"] },
  { id: "T1098", name: "Account Manipulation", tactics: ["persistence", "privilege-escalation"] },
  { id: "T1098.004", name: "Account Manipulation: SSH Authorized Keys", tactics: ["persistence"] },
  { id: "T1136", name: "Create Account", tactics: ["persistence"] },
  { id: "T1136.001", name: "Create Account: Local Account", tactics: ["persistence"] },
  { id: "T1134", name: "Access Token Manipulation", tactics: ["privilege-escalation", "defense-evasion"] },
  { id: "T1548", name: "Abuse Elevation Control Mechanism", tactics: ["privilege-escalation", "defense-evasion"] },
  { id: "T1548.001", name: "Abuse Elevation Control: Setuid and Setgid", tactics: ["privilege-escalation"] },
  { id: "T1548.002", name: "Abuse Elevation Control: Bypass User Account Control", tactics: ["privilege-escalation"] },
  { id: "T1548.003", name: "Abuse Elevation Control: Sudo and Sudo Caching", tactics: ["privilege-escalation"] },
  { id: "T1547", name: "Boot or Logon Autostart Execution", tactics: ["persistence", "privilege-escalation"] },
  { id: "T1547.001", name: "Boot or Logon Autostart: Registry Run Keys / Startup Folder", tactics: ["persistence"] },
  { id: "T1547.006", name: "Boot or Logon Autostart: Kernel Modules and Extensions", tactics: ["persistence"] },
  { id: "T1546", name: "Event Triggered Execution", tactics: ["persistence", "privilege-escalation"] },
  { id: "T1546.003", name: "Event Triggered Execution: WMI Event Subscription", tactics: ["persistence"] },
  { id: "T1546.004", name: "Event Triggered Execution: Unix Shell Configuration Modification", tactics: ["persistence"] },
  { id: "T1546.007", name: "Event Triggered Execution: Netsh Helper DLL", tactics: ["persistence"] },
  { id: "T1546.012", name: "Event Triggered Execution: Image File Execution Options Injection", tactics: ["persistence"] },
  { id: "T1543", name: "Create or Modify System Process", tactics: ["persistence", "privilege-escalation"] },
  { id: "T1543.002", name: "Create or Modify System Process: Systemd Service", tactics: ["persistence", "privilege-escalation"] },
  { id: "T1543.003", name: "Create or Modify System Process: Windows Service", tactics: ["persistence", "privilege-escalation"] },
  { id: "T1562", name: "Impair Defenses", tactics: ["defense-evasion"] },
  { id: "T1562.001", name: "Impair Defenses: Disable or Modify Tools", tactics: ["defense-evasion"] },
  { id: "T1562.004", name: "Impair Defenses: Disable or Modify System Firewall", tactics: ["defense-evasion"] },
  { id: "T1562.006", name: "Impair Defenses: Indicator Blocking", tactics: ["defense-evasion"] },
  { id: "T1070", name: "Indicator Removal", tactics: ["defense-evasion"] },
  { id: "T1070.001", name: "Indicator Removal: Clear Windows Event Logs", tactics: ["defense-evasion"] },
  { id: "T1070.002", name: "Indicator Removal: Clear Linux or Mac System Logs", tactics: ["defense-evasion"] },
  { id: "T1053", name: "Scheduled Task/Job", tactics: ["execution", "persistence", "privilege-escalation"] },
  { id: "T1053.002", name: "Scheduled Task/Job: At", tactics: ["execution", "persistence"] },
  { id: "T1053.003", name: "Scheduled Task/Job: Cron", tactics: ["execution", "persistence"] },
  { id: "T1053.005", name: "Scheduled Task/Job: Scheduled Task", tactics: ["execution", "persistence"] },
  { id: "T1053.006", name: "Scheduled Task/Job: Systemd Timers", tactics: ["execution", "persistence"] },
  { id: "T1059", name: "Command and Scripting Interpreter", tactics: ["execution"] },
  { id: "T1059.001", name: "Command and Scripting Interpreter: PowerShell", tactics: ["execution"] },
  { id: "T1047", name: "Windows Management Instrumentation", tactics: ["execution"] },
  { id: "T1552", name: "Unsecured Credentials", tactics: ["credential-access"] },
  { id: "T1552.001", name: "Unsecured Credentials: Credentials In Files", tactics: ["credential-access"] },
  { id: "T1552.002", name: "Unsecured Credentials: Credentials in Registry", tactics: ["credential-access"] },
  { id: "T1555.004", name: "Credentials from Password Stores: Windows Credential Manager", tactics: ["credential-access"] },
  { id: "T1556", name: "Modify Authentication Process", tactics: ["defense-evasion", "persistence", "credential-access"] },
  { id: "T1556.003", name: "Modify Authentication Process: Pluggable Authentication Modules", tactics: ["defense-evasion", "persistence"] },
  { id: "T1574", name: "Hijack Execution Flow", tactics: ["persistence", "privilege-escalation", "defense-evasion"] },
  { id: "T1574.006", name: "Hijack Execution Flow: Dynamic Linker Hijacking", tactics: ["persistence", "privilege-escalation"] },
  { id: "T1574.009", name: "Hijack Execution Flow: Path Interception by Unquoted Path", tactics: ["persistence", "privilege-escalation"] },
  { id: "T1610", name: "Deploy Container", tactics: ["execution", "defense-evasion"] },
  { id: "T1014", name: "Rootkit", tactics: ["defense-evasion"] },
  { id: "T1068", name: "Exploitation for Privilege Escalation", tactics: ["privilege-escalation"] },
  { id: "T1210", name: "Exploitation of Remote Services", tactics: ["lateral-movement"] },
  { id: "T1190", name: "Exploit Public-Facing Application", tactics: ["initial-access"] },
  { id: "T1195.001", name: "Supply Chain Compromise: Compromise Software Dependencies", tactics: ["initial-access"] },
  { id: "T1554", name: "Compromise Host Software Binary", tactics: ["persistence"] },
  { id: "T1222", name: "File and Directory Permissions Modification", tactics: ["defense-evasion"] },
  { id: "T1222.001", name: "File and Directory Permissions Modification: Linux and Mac", tactics: ["defense-evasion"] },
  { id: "T1222.002", name: "File and Directory Permissions Modification: Windows", tactics: ["defense-evasion"] },
  { id: "T1204", name: "User Execution", tactics: ["execution"] },
  { id: "T1557", name: "Adversary-in-the-Middle", tactics: ["collection", "credential-access"] },
  { id: "T1557.001", name: "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay", tactics: ["credential-access", "collection"] },
  { id: "T1499", name: "Endpoint Denial of Service", tactics: ["impact"] },
  { id: "T1486", name: "Data Encrypted for Impact", tactics: ["impact"] },
  { id: "T1490", name: "Inhibit System Recovery", tactics: ["impact"] },
  { id: "T1087.002", name: "Account Discovery: Domain Account", tactics: ["discovery"] },
  { id: "T1135", name: "Network Share Discovery", tactics: ["discovery"] },
  { id: "T1057", name: "Process Discovery", tactics: ["discovery"] },
  { id: "T1542.001", name: "Pre-OS Boot: System Firmware", tactics: ["defense-evasion", "persistence"] },
  { id: "T1005", name: "Data from Local System", tactics: ["collection"] },
];

export type CheckMapping = { match: string; techniques: string[] };

// ---------------------------------------------------------------------------
// Linux
// ---------------------------------------------------------------------------

const MAPPINGS: CheckMapping[] = [
  // Audit subsystem: the content of auditd rules is the detection surface an
  // attacker blinds (indicator blocking); log capacity/retention is what makes
  // erasing history hard (indicator removal).
  { match: "LIN-AU-*", techniques: ["T1562.006"] },
  { match: "LIN-AU-003", techniques: ["T1562.006", "T1070.002"] },
  { match: "LIN-AU-004", techniques: ["T1562.006", "T1070.002"] },

  // Host firewall.
  { match: "LIN-FW-*", techniques: ["T1562.004"] },

  // Mount hardening: a writable, executable, world-visible path is where a
  // dropped payload runs; nosuid blocks the classic local escalation; the
  // bootloader still holds the kernel command line (pre-OS boot).
  { match: "LIN-FS-001", techniques: ["T1204"] },
  { match: "LIN-FS-002", techniques: ["T1548"] },
  { match: "LIN-FS-003", techniques: ["T1548"] },
  { match: "LIN-FS-004", techniques: ["T1204"] },
  { match: "LIN-FS-005", techniques: ["T1204", "T1548"] },
  { match: "LIN-FS-006", techniques: ["T1204"] },
  { match: "LIN-FS-007", techniques: ["T1204"] },
  { match: "LIN-FS-008", techniques: ["T1204", "T1548"] },
  { match: "LIN-FS-009", techniques: ["T1204"] },
  { match: "LIN-FS-010", techniques: ["T1548"] },
  { match: "LIN-FS-011", techniques: ["T1548"] },
  { match: "LIN-FS-012", techniques: ["T1542.001"] },
  { match: "LIN-FS-013", techniques: ["T1542.001"] },
  { match: "LIN-FS-014", techniques: ["T1003"] },
  { match: "LIN-FS-015", techniques: ["T1005"] },

  // Logging and retention: everything here exists so history survives.
  { match: "LIN-LOG-*", techniques: ["T1070.002"] },

  // Kernel network knobs: spoofing paths are used to sit in the middle; SYN
  // flooding is the cheap DoS; hardlink/symlink protections stop file
  // redirection; unprivileged BPF is a privilege-escalation primitive.
  { match: "LIN-NET-001", techniques: ["T1557"] },
  { match: "LIN-NET-002", techniques: ["T1557"] },
  { match: "LIN-NET-003", techniques: ["T1499"] },
  { match: "LIN-NET-004", techniques: ["T1557"] },
  { match: "LIN-NET-005", techniques: ["T1557"] },
  { match: "LIN-NET-006", techniques: ["T1557"] },
  { match: "LIN-NET-007", techniques: ["T1557"] },
  { match: "LIN-NET-008", techniques: ["T1557"] },
  { match: "LIN-NET-009", techniques: ["T1557"] },
  { match: "LIN-NET-010", techniques: ["T1557"] },
  { match: "LIN-NET-011", techniques: ["T1557"] },
  { match: "LIN-NET-012", techniques: ["T1557"] },
  { match: "LIN-NET-013", techniques: ["T1557"] },
  { match: "LIN-NET-014", techniques: ["T1557"] },
  { match: "LIN-NET-015", techniques: ["T1499"] },
  { match: "LIN-NET-016", techniques: ["T1557"] },
  { match: "LIN-NET-017", techniques: ["T1499"] },
  { match: "LIN-NET-018", techniques: ["T1222"] },
  { match: "LIN-NET-019", techniques: ["T1222"] },
  { match: "LIN-NET-020", techniques: ["T1068"] },

  // Local authentication: password quality and lockout are brute-force
  // controls; sudo behaviour and shell assignment are escalation and account
  // validity controls.
  { match: "LIN-PAM-001", techniques: ["T1110"] },
  { match: "LIN-PAM-002", techniques: ["T1110"] },
  { match: "LIN-PAM-003", techniques: ["T1110"] },
  { match: "LIN-PAM-004", techniques: ["T1110"] },
  { match: "LIN-PAM-005", techniques: ["T1110"] },
  { match: "LIN-PAM-006", techniques: ["T1110"] },
  { match: "LIN-PAM-007", techniques: ["T1110"] },
  { match: "LIN-PAM-008", techniques: ["T1110"] },
  { match: "LIN-PAM-009", techniques: ["T1548.003"] },
  { match: "LIN-PAM-010", techniques: ["T1548.003"] },
  { match: "LIN-PAM-011", techniques: ["T1548.003"] },
  { match: "LIN-PAM-012", techniques: ["T1548.003"] },
  { match: "LIN-PAM-013", techniques: ["T1078.003"] },
  { match: "LIN-PAM-014", techniques: ["T1078.003"] },

  // SSH: the service itself is the lateral-movement path; empty passwords and
  // root login are also valid-account shortcuts.
  { match: "LIN-SSH-*", techniques: ["T1021.004"] },
  { match: "LIN-SSH-001", techniques: ["T1021.004", "T1078.003"] },
  { match: "LIN-SSH-012", techniques: ["T1021.004", "T1078"] },

  // Legacy network services (telnet, rsh, tftp, NIS) are exploited remotely.
  { match: "LIN-SV-*", techniques: ["T1210"] },

  // Kernel/runtime hardening: local privilege escalation, rootkits, and the
  // persistence mechanisms that hide there.
  { match: "LIN-TH-001", techniques: ["T1068"] },
  { match: "LIN-TH-002", techniques: ["T1068"] },
  { match: "LIN-TH-003", techniques: ["T1068"] },
  { match: "LIN-TH-004", techniques: ["T1068"] },
  { match: "LIN-TH-005", techniques: ["T1068"] },
  { match: "LIN-TH-006", techniques: ["T1068"] },
  { match: "LIN-TH-007", techniques: ["T1068"] },
  { match: "LIN-TH-008", techniques: ["T1068"] },
  { match: "LIN-TH-009", techniques: ["T1068"] },
  { match: "LIN-TH-010", techniques: ["T1014", "T1547.006"] },
  { match: "LIN-TH-011", techniques: ["T1014", "T1547.006"] },
  { match: "LIN-TH-012", techniques: ["T1003"] },
  { match: "LIN-TH-013", techniques: ["T1574.006"] },
  { match: "LIN-TH-014", techniques: ["T1543.002"] },
  { match: "LIN-TH-015", techniques: ["T1053.006"] },
  { match: "LIN-TH-016", techniques: ["T1546"] },
  { match: "LIN-TH-017", techniques: ["T1053.003"] },
  { match: "LIN-TH-018", techniques: ["T1053.002"] },
  { match: "LIN-TH-019", techniques: ["T1098.004"] },
  { match: "LIN-TH-020", techniques: ["T1546.004"] },
  { match: "LIN-TH-021", techniques: ["T1556.003"] },
  { match: "LIN-TH-022", techniques: ["T1548.001"] },
  { match: "LIN-TH-023", techniques: ["T1548"] },
  { match: "LIN-TH-024", techniques: ["T1136.001", "T1078.003"] },
  { match: "LIN-TH-025", techniques: ["T1548.003"] },
  { match: "LIN-TH-026", techniques: ["T1210"] },
  { match: "LIN-TH-027", techniques: ["T1610"] },
  { match: "LIN-TH-028", techniques: ["T1610"] },
  { match: "LIN-TH-029", techniques: ["T1610"] },
  { match: "LIN-TH-030", techniques: ["T1057"] },
  { match: "LIN-TH-031", techniques: ["T1610"] },
  { match: "LIN-TH-032", techniques: ["T1210"] },
  { match: "LIN-TH-033", techniques: ["T1210"] },
  { match: "LIN-TH-034", techniques: ["T1068"] },
  { match: "LIN-TH-035", techniques: ["T1210"] },
  { match: "LIN-TH-036", techniques: ["T1195.001"] },
  { match: "LIN-TH-037", techniques: ["T1068"] },
  { match: "LIN-TH-038", techniques: ["T1574.006"] },
  { match: "LIN-TH-039", techniques: ["T1195.001"] },
  { match: "LIN-TH-040", techniques: ["T1554"] },

  // Account files: permissions and duplicates are credential-dumping and
  // account-manipulation targets; PATH/dotfiles/umask are hijack surfaces.
  { match: "LIN-USER-001", techniques: ["T1003.008", "T1222.001"] },
  { match: "LIN-USER-002", techniques: ["T1003.008", "T1222.001"] },
  { match: "LIN-USER-003", techniques: ["T1003.008", "T1222.001"] },
  { match: "LIN-USER-004", techniques: ["T1003.008", "T1222.001"] },
  { match: "LIN-USER-005", techniques: ["T1003.008", "T1222.001"] },
  { match: "LIN-USER-006", techniques: ["T1222.001"] },
  { match: "LIN-USER-007", techniques: ["T1078.003"] },
  { match: "LIN-USER-008", techniques: ["T1078"] },
  { match: "LIN-USER-009", techniques: ["T1078"] },
  { match: "LIN-USER-010", techniques: ["T1078"] },
  { match: "LIN-USER-011", techniques: ["T1136.001", "T1078.003"] },
  { match: "LIN-USER-012", techniques: ["T1136.001", "T1078.003"] },
  { match: "LIN-USER-013", techniques: ["T1136.001"] },
  { match: "LIN-USER-014", techniques: ["T1136.001"] },
  { match: "LIN-USER-015", techniques: ["T1574"] },
  { match: "LIN-USER-016", techniques: ["T1222.001"] },
  { match: "LIN-USER-017", techniques: ["T1222.001"] },
  { match: "LIN-USER-018", techniques: ["T1098", "T1552.001"] },
  { match: "LIN-USER-019", techniques: ["T1222.001"] },
  { match: "LIN-USER-020", techniques: ["T1053.003"] },

  // -------------------------------------------------------------------------
  // Windows
  // -------------------------------------------------------------------------

  // Account policy: brute force, anonymous enumeration, local admin hygiene.
  { match: "WIN-ACC-001", techniques: ["T1110"] },
  { match: "WIN-ACC-002", techniques: ["T1110"] },
  { match: "WIN-ACC-003", techniques: ["T1110"] },
  { match: "WIN-ACC-004", techniques: ["T1110"] },
  { match: "WIN-ACC-005", techniques: ["T1110"] },
  { match: "WIN-ACC-006", techniques: ["T1110"] },
  { match: "WIN-ACC-007", techniques: ["T1110"] },
  { match: "WIN-ACC-008", techniques: ["T1078"] },
  { match: "WIN-ACC-009", techniques: ["T1110"] },
  { match: "WIN-ACC-010", techniques: ["T1003"] },
  { match: "WIN-ACC-011", techniques: ["T1087.002", "T1135"] },
  { match: "WIN-ACC-012", techniques: ["T1087.002", "T1135"] },
  { match: "WIN-ACC-013", techniques: ["T1078.003", "T1098"] },
  { match: "WIN-ACC-014", techniques: ["T1078.003"] },

  // Audit policy: subcategory auditing is what makes the rest detectable.
  { match: "WIN-AU-*", techniques: ["T1562.006"] },
  { match: "WIN-AU-004", techniques: ["T1562.006", "T1136"] },
  { match: "WIN-AU-005", techniques: ["T1562.006", "T1098"] },

  // Security options.
  { match: "WIN-SEC-001", techniques: ["T1003"] },
  { match: "WIN-SEC-002", techniques: ["T1003"] },
  { match: "WIN-SEC-003", techniques: ["T1557"] },
  { match: "WIN-SEC-004", techniques: ["T1557"] },
  { match: "WIN-SEC-005", techniques: ["T1548.002"] },
  { match: "WIN-SEC-006", techniques: ["T1548.002"] },
  { match: "WIN-SEC-007", techniques: ["T1548.002"] },
  { match: "WIN-SEC-008", techniques: ["T1548.002"] },
  { match: "WIN-SEC-009", techniques: ["T1548.002"] },
  { match: "WIN-SEC-010", techniques: ["T1003"] },
  { match: "WIN-SEC-012", techniques: ["T1078"] },
  { match: "WIN-SEC-013", techniques: ["T1078"] },
  { match: "WIN-SEC-014", techniques: ["T1078"] },
  { match: "WIN-SEC-019", techniques: ["T1210"] },
  { match: "WIN-SEC-021", techniques: ["T1003.005"] },
  { match: "WIN-SEC-022", techniques: ["T1087.002"] },

  // Defender / ASR.
  { match: "WIN-DEF-001", techniques: ["T1562.001"] },
  { match: "WIN-DEF-002", techniques: ["T1562.001"] },
  { match: "WIN-DEF-003", techniques: ["T1562.001"] },
  { match: "WIN-DEF-004", techniques: ["T1562.001", "T1059.001"] },
  { match: "WIN-DEF-005", techniques: ["T1562.001"] },
  { match: "WIN-DEF-006", techniques: ["T1562.001"] },
  { match: "WIN-DEF-007", techniques: ["T1562.001"] },
  { match: "WIN-DEF-008", techniques: ["T1562.001", "T1486"] },
  { match: "WIN-DEF-009", techniques: ["T1210"] },
  { match: "WIN-DEF-010", techniques: ["T1210"] },

  // Event log capacity/retention: clearing a log requires room to matter.
  { match: "WIN-EVT-*", techniques: ["T1070.001"] },

  // Registry/file ACLs, autoruns, unquoted service paths.
  { match: "WIN-REG-001", techniques: ["T1222.002"] },
  { match: "WIN-REG-002", techniques: ["T1222.002"] },
  { match: "WIN-REG-003", techniques: ["T1222.002"] },
  { match: "WIN-REG-004", techniques: ["T1222.002"] },
  { match: "WIN-REG-005", techniques: ["T1222.002"] },
  { match: "WIN-REG-006", techniques: ["T1222.002"] },
  { match: "WIN-REG-007", techniques: ["T1222.002"] },
  { match: "WIN-REG-008", techniques: ["T1547.001"] },
  { match: "WIN-REG-009", techniques: ["T1547.001"] },
  { match: "WIN-REG-010", techniques: ["T1574.009"] },

  // Network: firewall, name-resolution poisoning, remote-access services.
  { match: "WIN-NET-001", techniques: ["T1562.004"] },
  { match: "WIN-NET-002", techniques: ["T1562.004"] },
  { match: "WIN-NET-003", techniques: ["T1562.004"] },
  { match: "WIN-NET-004", techniques: ["T1562.004"] },
  { match: "WIN-NET-005", techniques: ["T1557"] },
  { match: "WIN-NET-006", techniques: ["T1557.001"] },
  { match: "WIN-NET-007", techniques: ["T1557"] },
  { match: "WIN-NET-008", techniques: ["T1557"] },
  { match: "WIN-NET-009", techniques: ["T1021.001"] },
  { match: "WIN-NET-010", techniques: ["T1021.001"] },
  { match: "WIN-NET-011", techniques: ["T1021.001"] },
  { match: "WIN-NET-012", techniques: ["T1021.001"] },
  { match: "WIN-NET-013", techniques: ["T1021.001"] },
  { match: "WIN-NET-014", techniques: ["T1021.001"] },
  { match: "WIN-NET-015", techniques: ["T1021.006"] },
  { match: "WIN-NET-016", techniques: ["T1021.006"] },
  { match: "WIN-NET-017", techniques: ["T1557"] },
  { match: "WIN-NET-018", techniques: ["T1557"] },

  // Legacy/remote services: every disabled one is a closed remote entry point.
  { match: "WIN-SVC-001", techniques: ["T1210"] },
  { match: "WIN-SVC-002", techniques: ["T1210"] },
  { match: "WIN-SVC-003", techniques: ["T1210"] },
  { match: "WIN-SVC-004", techniques: ["T1210"] },
  { match: "WIN-SVC-005", techniques: ["T1210"] },
  { match: "WIN-SVC-006", techniques: ["T1210"] },
  { match: "WIN-SVC-007", techniques: ["T1557"] },
  { match: "WIN-SVC-008", techniques: ["T1210"] },
  { match: "WIN-SVC-009", techniques: ["T1210"] },
  { match: "WIN-SVC-010", techniques: ["T1210"] },
  { match: "WIN-SVC-011", techniques: ["T1210"] },
  { match: "WIN-SVC-014", techniques: ["T1210"] },

  // Threat controls: credential protection, driver/kernel integrity, and the
  // specific persistence mechanisms Windows malware uses.
  { match: "WIN-TH-001", techniques: ["T1003.001"] },
  { match: "WIN-TH-002", techniques: ["T1003"] },
  { match: "WIN-TH-003", techniques: ["T1068"] },
  { match: "WIN-TH-004", techniques: ["T1068"] },
  { match: "WIN-TH-005", techniques: ["T1204"] },
  { match: "WIN-TH-006", techniques: ["T1003.001"] },
  { match: "WIN-TH-007", techniques: ["T1552.002"] },
  { match: "WIN-TH-008", techniques: ["T1555.004"] },
  { match: "WIN-TH-009", techniques: ["T1556"] },
  { match: "WIN-TH-010", techniques: ["T1003.001"] },
  { match: "WIN-TH-011", techniques: ["T1047", "T1021.002"] },
  { match: "WIN-TH-012", techniques: ["T1068"] },
  { match: "WIN-TH-013", techniques: ["T1486"] },
  { match: "WIN-TH-014", techniques: ["T1059.001"] },
  { match: "WIN-TH-015", techniques: ["T1546.012"] },
  { match: "WIN-TH-016", techniques: ["T1547.001"] },
  { match: "WIN-TH-017", techniques: ["T1053.005"] },
  { match: "WIN-TH-018", techniques: ["T1543.003"] },
  { match: "WIN-TH-019", techniques: ["T1546.003"] },
  { match: "WIN-TH-020", techniques: ["T1557"] },
  { match: "WIN-TH-021", techniques: ["T1562.004"] },
  { match: "WIN-TH-022", techniques: ["T1546.007"] },
  { match: "WIN-TH-024", techniques: ["T1210"] },
  { match: "WIN-TH-025", techniques: ["T1210"] },
  { match: "WIN-TH-026", techniques: ["T1078.003"] },
  { match: "WIN-TH-027", techniques: ["T1078.003"] },

  // Privileges: token manipulation and elevation abuse.
  { match: "WIN-UR-*", techniques: ["T1134"] },
  { match: "WIN-UR-001", techniques: ["T1134", "T1003"] },
  { match: "WIN-UR-002", techniques: ["T1134", "T1003"] },

  // -------------------------------------------------------------------------
  // Cross-platform server configuration
  // -------------------------------------------------------------------------

  { match: "GEN-SRV-008", techniques: ["T1210"] },
  { match: "GEN-SRV-009", techniques: ["T1557"] },
  { match: "GEN-SRV-011", techniques: ["T1486"] },
  { match: "GEN-SRV-013", techniques: ["T1562.006"] },
  { match: "GEN-SRV-014", techniques: ["T1562.004"] },
  { match: "GEN-SRV-015", techniques: ["T1021"] },
  { match: "GEN-SRV-016", techniques: ["T1078.002"] },
  { match: "GEN-SRV-017", techniques: ["T1110"] },
  { match: "GEN-SRV-018", techniques: ["T1548"] },
  { match: "GEN-SRV-020", techniques: ["T1222"] },
  { match: "GEN-SRV-024", techniques: ["T1557"] },
];

const TECHNIQUE_IDS = new Set(TECHNIQUES.map((technique) => technique.id));
for (const mapping of MAPPINGS) {
  for (const technique of mapping.techniques) {
    if (!TECHNIQUE_IDS.has(technique)) {
      throw new Error(`attack-map: ${mapping.match} references unknown technique ${technique}`);
    }
  }
}

export const ATTACK_MAPPINGS: readonly CheckMapping[] = MAPPINGS;

/** Techniques for a check id. Later, more specific entries add to earlier ones. */
export function techniquesForCheck(checkId: string): string[] {
  const found = new Set<string>();
  for (const mapping of MAPPINGS) {
    if (mapping.match.endsWith("*")) {
      if (!checkId.startsWith(mapping.match.slice(0, -1))) continue;
    } else if (mapping.match !== checkId) {
      continue;
    }
    for (const technique of mapping.techniques) found.add(technique);
  }
  return [...found];
}

export function isMapped(checkId: string): boolean {
  return techniquesForCheck(checkId).length > 0;
}
