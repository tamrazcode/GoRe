use crate::Res;
use std::{os::windows::process::CommandExt, process::Command};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

// Restrict cleanup to named, local outbound blocks owned by this application.
const RESET: &str = r#"
$ErrorActionPreference='Stop'
Import-Module "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules\NetSecurity\NetSecurity.psd1"
$rules=@(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
 $_.Group -eq 'GoRe.KillSwitch' -and $_.Name -in @('GoRe.KillSwitch.IPv4','GoRe.KillSwitch.IPv6') -and $_.Direction -eq 'Outbound' -and $_.Action -eq 'Block'
})
if(!$rules.Count){exit 10}
if(!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){exit 11}
$rules | Remove-NetFirewallRule -ErrorAction Stop
exit 0
"#;
pub fn reset() -> Res<String> {
    let exe = std::path::PathBuf::from(
        std::env::var_os("SystemRoot").ok_or("Недоступен Windows PowerShell")?,
    )
    .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let result = Command::new(exe)
        .args(["-NoProfile", "-NonInteractive", "-Command", RESET])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| "Не удалось проверить брандмауэр")?;
    match result.status.code() {
        Some(10) => Ok("Блокирующих правил GoRe нет. Ничего не изменено.".into()),
        Some(11) => Err("Для сброса запустите GoRe от администратора.".into()),
        Some(0) => Ok("Блокирующие правила GoRe удалены.".into()),
        _ => Err("Не удалось проверить или сбросить правила GoRe. Проверьте права Windows.".into()),
    }
}
