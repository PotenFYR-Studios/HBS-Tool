use hbs_extractor::checks::{register_all, windows};
use hbs_extractor::context::ScanContext;
use hbs_extractor::engine::run_all;
use hbs_extractor::evidence::CmdInjector;
use hbs_extractor::model::{CheckResult, RegisteredCheck, Status};
use hbs_extractor::platform::{detect, Os};

fn windows_ctx(injector: CmdInjector) -> ScanContext {
    let mut platform = detect();
    platform.os = Os::Windows;
    ScanContext::new(platform, true).with_injector(injector)
}

fn sec_injector(pass: bool) -> CmdInjector {
    Box::new(move |program, args| match (program, args) {
        ("reg", ["query", path, "/v", name]) => {
            let p = *path;
            let n = *name;
            if pass {
                mock_reg_pass(p, n)
            } else {
                mock_reg_fail(p, n)
            }
        }
        _ => None,
    })
}

fn mock_reg_pass(path: &str, name: &str) -> Option<String> {
    match (path, name) {
        (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel") => {
            Some("\r\n    LmCompatibilityLevel    REG_DWORD    0x5\r\n".to_string())
        }
        (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "NoLMHash") => {
            Some("\r\n    NoLMHash    REG_DWORD    0x1\r\n".to_string())
        }
        (
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "RequireSecuritySignature",
        ) => Some("\r\n    RequireSecuritySignature    REG_DWORD    0x1\r\n".to_string()),
        (
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
            "RequireSecuritySignature",
        ) => Some("\r\n    RequireSecuritySignature    REG_DWORD    0x1\r\n".to_string()),
        (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA") => {
            Some("\r\n    EnableLUA    REG_DWORD    0x1\r\n".to_string())
        }
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "ConsentPromptBehaviorAdmin",
        ) => Some("\r\n    ConsentPromptBehaviorAdmin    REG_DWORD    0x2\r\n".to_string()),
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableInstallerDetection",
        ) => Some("\r\n    EnableInstallerDetection    REG_DWORD    0x1\r\n".to_string()),
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableSecureUIPaths",
        ) => Some("\r\n    EnableSecureUIPaths    REG_DWORD    0x1\r\n".to_string()),
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableVirtualization",
        ) => Some("\r\n    EnableVirtualization    REG_DWORD    0x1\r\n".to_string()),
        (
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            "ClearPageFileAtShutdown",
        ) => Some("\r\n    ClearPageFileAtShutdown    REG_DWORD    0x1\r\n".to_string()),
        (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "NoConnectedUser") => {
            Some("\r\n    NoConnectedUser    REG_DWORD    0x3\r\n".to_string())
        }
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "InactivityTimeoutSecs",
        ) => {
            Some("\r\n    InactivityTimeoutSecs    REG_DWORD    0x384\r\n".to_string())
            // 900
        }
        (
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop",
            "ScreenSaverIsSecure",
        ) => Some("\r\n    ScreenSaverIsSecure    REG_SZ    1\r\n".to_string()),
        (
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop",
            "ScreenSaveTimeOut",
        ) => Some("\r\n    ScreenSaveTimeOut    REG_SZ    900\r\n".to_string()),
        (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "ForceUnlockLogon") => {
            Some("\r\n    ForceUnlockLogon    REG_DWORD    0x1\r\n".to_string())
        }
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "dontdisplaylastusername",
        ) => Some("\r\n    dontdisplaylastusername    REG_DWORD    0x1\r\n".to_string()),
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "LegalNoticeCaption",
        ) => Some("\r\n    LegalNoticeCaption    REG_SZ    Authorized Use Only\r\n".to_string()),
        (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "LegalNoticeText") => {
            Some(
                "\r\n    LegalNoticeText    REG_SZ    All activities are monitored and logged.\r\n"
                    .to_string(),
            )
        }
        (r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1") => {
            Some("\r\n    SMB1    REG_DWORD    0x0\r\n".to_string())
        }
        (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoRestartShell") => {
            Some("\r\n    AutoRestartShell    REG_DWORD    0x0\r\n".to_string())
        }
        (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "CachedLogonsCount") => {
            Some("\r\n    CachedLogonsCount    REG_SZ    4\r\n".to_string())
        }
        (
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "RestrictNullSessAccess",
        ) => Some("\r\n    RestrictNullSessAccess    REG_DWORD    0x1\r\n".to_string()),
        _ => None,
    }
}

fn mock_reg_fail(path: &str, name: &str) -> Option<String> {
    match (path, name) {
        (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel") => {
            Some("\r\n    LmCompatibilityLevel    REG_DWORD    0x2\r\n".to_string())
        }
        (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "NoLMHash") => {
            Some("\r\n    NoLMHash    REG_DWORD    0x0\r\n".to_string())
        }
        (
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "RequireSecuritySignature",
        ) => Some("\r\n    RequireSecuritySignature    REG_DWORD    0x0\r\n".to_string()),
        (
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters",
            "RequireSecuritySignature",
        ) => Some("\r\n    RequireSecuritySignature    REG_DWORD    0x0\r\n".to_string()),
        (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA") => {
            Some("\r\n    EnableLUA    REG_DWORD    0x0\r\n".to_string())
        }
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "ConsentPromptBehaviorAdmin",
        ) => Some("\r\n    ConsentPromptBehaviorAdmin    REG_DWORD    0x0\r\n".to_string()),
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableInstallerDetection",
        ) => Some("\r\n    EnableInstallerDetection    REG_DWORD    0x0\r\n".to_string()),
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableSecureUIPaths",
        ) => Some("\r\n    EnableSecureUIPaths    REG_DWORD    0x0\r\n".to_string()),
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableVirtualization",
        ) => Some("\r\n    EnableVirtualization    REG_DWORD    0x0\r\n".to_string()),
        (
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            "ClearPageFileAtShutdown",
        ) => Some("\r\n    ClearPageFileAtShutdown    REG_DWORD    0x0\r\n".to_string()),
        (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "NoConnectedUser") => {
            Some("\r\n    NoConnectedUser    REG_DWORD    0x1\r\n".to_string())
        }
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "InactivityTimeoutSecs",
        ) => {
            Some("\r\n    InactivityTimeoutSecs    REG_DWORD    0x708\r\n".to_string())
            // 1800
        }
        (
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop",
            "ScreenSaverIsSecure",
        ) => Some("\r\n    ScreenSaverIsSecure    REG_SZ    0\r\n".to_string()),
        (
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop",
            "ScreenSaveTimeOut",
        ) => Some("\r\n    ScreenSaveTimeOut    REG_SZ    1800\r\n".to_string()),
        (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "ForceUnlockLogon") => {
            Some("\r\n    ForceUnlockLogon    REG_DWORD    0x0\r\n".to_string())
        }
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "dontdisplaylastusername",
        ) => Some("\r\n    dontdisplaylastusername    REG_DWORD    0x0\r\n".to_string()),
        (
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "LegalNoticeCaption",
        ) => Some("\r\n    LegalNoticeCaption    REG_SZ    \r\n".to_string()),
        (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "LegalNoticeText") => {
            Some("\r\n    LegalNoticeText    REG_SZ    \r\n".to_string())
        }
        (r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1") => {
            Some("\r\n    SMB1    REG_DWORD    0x1\r\n".to_string())
        }
        (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoRestartShell") => {
            Some("\r\n    AutoRestartShell    REG_DWORD    0x1\r\n".to_string())
        }
        (r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "CachedLogonsCount") => {
            Some("\r\n    CachedLogonsCount    REG_SZ    10\r\n".to_string())
        }
        (
            r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "RestrictNullSessAccess",
        ) => Some("\r\n    RestrictNullSessAccess    REG_DWORD    0x0\r\n".to_string()),
        _ => None,
    }
}

fn run_one(ctx: &mut ScanContext, id: &str) -> CheckResult {
    let mut registry: Vec<RegisteredCheck> = Vec::new();
    register_all(&mut registry);
    let subset: Vec<_> = registry.into_iter().filter(|c| c.tc.id == id).collect();
    assert!(!subset.is_empty(), "Check {id} not found in registry");
    run_all(&subset, ctx).remove(0)
}

#[test]
fn registers_twenty_two_stable_sec_options_ids() {
    let mut registry = Vec::new();
    windows::sec_options::register(&mut registry);
    let ids: Vec<_> = registry.iter().map(|c| c.tc.id).collect();
    assert_eq!(
        ids,
        (1..=22)
            .map(|n| format!("WIN-SEC-{n:03}"))
            .collect::<Vec<_>>()
    );
}

#[test]
fn compliant_registry_values_pass_all_twenty_two_checks() {
    let mut ctx = windows_ctx(sec_injector(true));
    for i in 1..=22 {
        let id = format!("WIN-SEC-{i:03}");
        let res = run_one(&mut ctx, &id);
        assert_eq!(
            res.status,
            Status::Compliant,
            "Check {id} failed: {}",
            res.evidence
        );
    }
}

#[test]
fn each_sec_check_chains_reg_powershell_and_native_sources() {
    // No external source answers: the recorded log must show the full
    // ordered chain, ending in the in-process native registry fallback.
    let mut ctx = windows_ctx(Box::new(|_, _| None));
    let res = run_one(&mut ctx, "WIN-SEC-019");
    let sources: Vec<&str> = res.fallback_log.iter().map(|a| a.source.as_str()).collect();
    assert_eq!(
        sources,
        [
            "reg query",
            "PowerShell Get-ItemProperty",
            "native registry"
        ],
        "{}",
        res.evidence
    );
}

#[test]
fn each_sec_check_accepts_a_single_independent_registry_source() {
    // Registry read succeeds and PowerShell is gone (Server Core shape):
    // the check must still resolve Compliant/NonCompliant.
    let mut ctx = windows_ctx(sec_injector(true));
    let res = run_one(&mut ctx, "WIN-SEC-019");
    assert_eq!(res.status, Status::Compliant, "{}", res.evidence);
    assert_eq!(
        res.fallback_log
            .iter()
            .map(|a| a.source.as_str())
            .collect::<Vec<_>>(),
        ["reg query"]
    );
}

#[test]
fn non_compliant_registry_values_fail_all_twenty_two_checks() {
    let mut ctx = windows_ctx(sec_injector(false));
    for i in 1..=22 {
        let id = format!("WIN-SEC-{i:03}");
        let res = run_one(&mut ctx, &id);
        assert_eq!(
            res.status,
            Status::NonCompliant,
            "Check {id} expected NonCompliant but got {:?}: {}",
            res.status,
            res.evidence
        );
    }
}

#[test]
fn missing_registry_keys_degrade_gracefully() {
    let mut ctx = windows_ctx(Box::new(|_, _| None));
    for i in 1..=22 {
        let id = format!("WIN-SEC-{i:03}");
        // With no read-only registry source available at all, every option
        // is missing evidence -> DegradedPartial, never NonCompliant/Error.
        let res = run_one(&mut ctx, &id);
        assert_eq!(
            res.status,
            Status::DegradedPartial,
            "Check {id} expected DegradedPartial on missing keys: {:?} - {}",
            res.status,
            res.evidence
        );
        assert!(
            res.degraded_reason.is_some(),
            "Check {id} degraded_reason missing"
        );
        assert!(
            !res.fallback_log.is_empty(),
            "Check {id} fallback_log missing"
        );
    }
}
