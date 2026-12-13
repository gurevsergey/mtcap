//! Router-side watchdog installation and ownership checks.

use super::same;
use crate::api::{Api, Row};

const WATCHDOG: &str = "mtcap-watchdog";
const WATCHDOG_LIVES: &str = "4";

// A single, unique scheduler name is the cross-client lock. Keep it after expiry
// until the owning client has restored the snapshot.
pub(super) fn script(owner: &str) -> String {
    format!(
        r#":local id [/system scheduler find name="mtcap-watchdog"]; :local owner "{owner}"; :local c [:tonum [/system scheduler get $id comment]]; :if ($c < 0) do={{:return}}; :if ($c > 0) do={{/system scheduler set $id comment=($c - 1)}} else={{/tool sniffer stop; /tool sniffer set streaming-enabled=no}}"#
    )
}

pub(super) fn guard(api: &mut Api) -> Result<Option<Row>, String> {
    let mut rows = api.run(&[
        "/system/scheduler/print",
        "=.proplist=.id,on-event,comment,disabled",
        &format!("?name={WATCHDOG}"),
    ])?;
    if rows.len() > 1 {
        return Err("ambiguous watchdog ownership".into());
    }
    Ok(rows.pop())
}

pub(super) fn owned(api: &mut Api, owner: &str) -> Result<String, String> {
    let row = guard(api)?.ok_or("watchdog absent; router state requires inspection")?;
    if row.get("disabled").is_some_and(|v| same(v, "yes")) {
        return Err("watchdog disabled".into());
    }
    if row.get("on-event") != Some(&script(owner)) {
        return Err("watchdog belongs to another session".into());
    }
    row.get(".id").cloned().ok_or("watchdog missing .id".into())
}

pub(super) fn arm(api: &mut Api, owner: &str) -> Result<(), String> {
    api.run(&[
        "/system/scheduler/add",
        &format!("=name={WATCHDOG}"),
        "=interval=30s",
        "=comment=-1",
        "=policy=read,write,sniff,test",
        &format!("=on-event={}", script(owner)),
    ])?;
    owned(api, owner).map(|_| ())
}

pub(super) fn renew(api: &mut Api, id: &str) -> Result<(), String> {
    api.run(&[
        "/system/scheduler/set",
        &format!("=.id={id}"),
        &format!("=comment={WATCHDOG_LIVES}"),
    ])
    .map(|_| ())
}

pub(super) fn suspend(api: &mut Api, id: &str) -> Result<(), String> {
    api.run(&[
        "/system/scheduler/set",
        &format!("=.id={id}"),
        "=comment=-1",
    ])
    .map(|_| ())
}

pub(super) fn remove(api: &mut Api, id: &str) -> Result<(), String> {
    api.run(&["/system/scheduler/remove", &format!("=.id={id}")])
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_script_is_one_line() {
        assert!(!script("abc").contains('\n'));
        assert_ne!(script("abc"), script("def"));
    }
}
