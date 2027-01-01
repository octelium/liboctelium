// Copyright Octelium Labs, LLC. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::io;
use std::net::IpAddr;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::{Mutex, OnceLock};

use ring::rand::{SecureRandom, SystemRandom};
use tracing::{debug, warn};
use windows_registry::{Key, LOCAL_MACHINE};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_PATH_NOT_FOUND, FILETIME, STILL_ACTIVE,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::host::lock;
use crate::windows::{Library, has_err_code};

const RULES_PATH: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const POLICY_RULES_PATH: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

const RULE_VERSION: u32 = 1;
const RULE_CONFIG_GENERIC_DNS_SERVERS: u32 = 0x8;

const COMMENT_PREFIX: &str = "liboctelium";

type DnsFlushResolverCacheFn = unsafe extern "system" fn() -> i32;

static ACTIVE_RULES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

pub struct Rule {
    store: RuleStore,
    id: String,
}

#[derive(Clone)]
pub struct RuleStore {
    root: fn() -> &'static Key,
    path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Owner {
    pid: u32,
    created_at: u64,
}

impl Rule {
    pub fn new(store: RuleStore) -> io::Result<Rule> {
        let id = get_rule_id()?;
        lock(&ACTIVE_RULES).insert(id.clone());

        Ok(Rule { store, id })
    }

    pub fn set(&self, namespaces: &[String], servers: &[IpAddr]) -> io::Result<()> {
        self.store.set(&self.id, namespaces, servers)
    }

    pub fn delete(&self) -> io::Result<()> {
        self.store.delete(&self.id)
    }

    pub fn exists(&self) -> bool {
        self.store.exists(&self.id)
    }
}

impl Drop for Rule {
    fn drop(&mut self) {
        if let Err(err) = self.delete() {
            warn!("Could not delete the NRPT rule: {}: {err}", self.id);
        }

        lock(&ACTIVE_RULES).remove(&self.id);
    }
}

impl RuleStore {
    pub fn new() -> RuleStore {
        RuleStore {
            root: || LOCAL_MACHINE,
            path: RULES_PATH.to_string(),
        }
    }

    fn set(&self, id: &str, namespaces: &[String], servers: &[IpAddr]) -> io::Result<()> {
        let rules = (self.root)().create(&self.path)?;

        check_namespaces(&rules, id, namespaces)?;

        let servers: Vec<String> = servers.iter().map(|s| s.to_string()).collect();
        let namespaces: Vec<&str> = namespaces.iter().map(|s| s.as_str()).collect();

        let do_set = || -> io::Result<()> {
            let rule = rules
                .options()
                .read()
                .write()
                .create()
                .volatile()
                .open(id)?;

            rule.set_string("Comment", Owner::current()?.get_comment())?;
            rule.set_u32("Version", RULE_VERSION)?;
            rule.set_string("GenericDNSServers", servers.join(";"))?;
            rule.set_u32("ConfigOptions", RULE_CONFIG_GENERIC_DNS_SERVERS)?;
            rule.set_multi_string("Name", &namespaces)?;

            Ok(())
        };

        let ret = do_set();
        if ret.is_err() {
            let _ = self.delete(id);
        }

        ret
    }

    fn delete(&self, id: &str) -> io::Result<()> {
        ignore_not_found(
            (self.root)()
                .remove_tree(format!(r"{}\{id}", self.path))
                .map_err(|e| e.into()),
        )
    }

    fn exists(&self, id: &str) -> bool {
        match (self.root)().open(format!(r"{}\{id}", self.path)) {
            Ok(_) => true,
            Err(err) => !is_not_found_err(&err.into()),
        }
    }

    pub fn cleanup(&self) -> (usize, io::Result<()>) {
        let rules = match (self.root)().open(&self.path) {
            Ok(rules) => rules,
            Err(err) => return (0, ignore_not_found(Err(err.into()))),
        };

        let ids: Vec<String> = match rules.keys() {
            Ok(ids) => ids.collect(),
            Err(err) => return (0, Err(err.into())),
        };

        let mut n = 0;
        let mut ret = Ok(());

        for id in ids {
            if get_owner(&rules, &id).is_none_or(|owner| owner.is_active(&id)) {
                continue;
            }

            debug!("Deleting the stale NRPT rule: {id}");
            match self.delete(&id) {
                Ok(()) => n += 1,
                Err(err) => ret = Err(err),
            }
        }

        (n, ret)
    }
}

impl Owner {
    fn current() -> io::Result<Owner> {
        Ok(Owner {
            pid: std::process::id(),
            created_at: get_creation_time(unsafe { GetCurrentProcess() })?,
        })
    }

    fn get_comment(&self) -> String {
        format!("{COMMENT_PREFIX}:{}:{}", self.pid, self.created_at)
    }

    fn parse(arg: &str) -> Option<Owner> {
        let (pid, created_at) = arg
            .strip_prefix(COMMENT_PREFIX)?
            .strip_prefix(':')?
            .split_once(':')?;

        Some(Owner {
            pid: pid.parse().ok()?,
            created_at: created_at.parse().ok()?,
        })
    }

    fn is_active(&self, id: &str) -> bool {
        if Owner::current().is_ok_and(|owner| owner == *self) {
            return lock(&ACTIVE_RULES).contains(id);
        }

        self.is_running()
    }

    fn is_running(&self) -> bool {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, self.pid) };
        if handle.is_null() {
            return !has_err_code(&io::Error::last_os_error(), &[ERROR_INVALID_PARAMETER]);
        }

        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };

        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(handle.as_raw_handle(), &mut code) } != 0
            && code != STILL_ACTIVE as u32
        {
            return false;
        }

        get_creation_time(handle.as_raw_handle()).map_or(true, |t| t == self.created_at)
    }
}

pub fn has_policy_rules() -> io::Result<bool> {
    let ret = LOCAL_MACHINE
        .open(POLICY_RULES_PATH)
        .and_then(|key| key.keys().map(|mut keys| keys.next().is_some()))
        .map_err(io::Error::from);

    match ret {
        Err(err) if is_not_found_err(&err) => Ok(false),
        ret => ret,
    }
}

fn check_namespaces(rules: &Key, id: &str, namespaces: &[String]) -> io::Result<()> {
    for cur in rules.keys()?.filter(|cur| cur != id) {
        if !get_owner(rules, &cur).is_some_and(|owner| owner.is_active(&cur)) {
            continue;
        }

        let used = rules
            .open(&cur)
            .map(|rule| get_namespaces(&rule))
            .unwrap_or_default();

        if let Some(namespace) = namespaces
            .iter()
            .find(|n| used.iter().any(|u| u.eq_ignore_ascii_case(n)))
        {
            return Err(io::Error::other(format!(
                "The namespace: {namespace} is already used by another tunnel"
            )));
        }
    }

    Ok(())
}

fn get_owner(rules: &Key, id: &str) -> Option<Owner> {
    let comment = rules.open(id).ok()?.get_string("Comment").ok()?;

    Owner::parse(&comment)
}

fn get_namespaces(rule: &Key) -> Vec<String> {
    let mut ret = rule.get_multi_string("Name").unwrap_or_default();
    ret.retain(|n| !n.is_empty());

    ret
}

fn get_rule_id() -> io::Result<String> {
    let mut buf = [0u8; 16];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| io::Error::other("Could not generate the ID of the NRPT rule"))?;

    let id = u128::from_be_bytes(buf);

    Ok(format!(
        "{{{:08x}-{:04x}-{:04x}-{:04x}-{:012x}}}",
        (id >> 96) as u32,
        (id >> 80) as u16,
        (id >> 64) as u16,
        (id >> 48) as u16,
        id & 0xffff_ffff_ffff
    ))
}

pub fn flush_cache() -> io::Result<()> {
    static FLUSH: OnceLock<DnsFlushResolverCacheFn> = OnceLock::new();

    let flush = match FLUSH.get() {
        Some(ret) => *ret,
        None => {
            let ret = unsafe { Library::load_system("dnsapi.dll")?.get(c"DnsFlushResolverCache")? };
            *FLUSH.get_or_init(|| ret)
        }
    };

    if unsafe { flush() } == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

fn get_creation_time(process: *mut c_void) -> io::Result<u64> {
    let mut times = [FILETIME::default(); 4];
    let [created_at, exited_at, kernel, user] = &mut times;

    if unsafe { GetProcessTimes(process, created_at, exited_at, kernel, user) } == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(((created_at.dwHighDateTime as u64) << 32) | created_at.dwLowDateTime as u64)
}

fn is_not_found_err(err: &io::Error) -> bool {
    const FACILITY_WIN32: u32 = 0x8007_0000;

    has_err_code(
        err,
        &[
            FACILITY_WIN32 | ERROR_FILE_NOT_FOUND,
            FACILITY_WIN32 | ERROR_PATH_NOT_FOUND,
        ],
    )
}

fn ignore_not_found(res: io::Result<()>) -> io::Result<()> {
    match res {
        Err(err) if is_not_found_err(&err) => Ok(()),
        res => res,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use windows_registry::CURRENT_USER;

    struct TestStore {
        store: RuleStore,
    }

    impl TestStore {
        fn new(name: &str) -> TestStore {
            TestStore {
                store: RuleStore {
                    root: || CURRENT_USER,
                    path: format!(
                        r"Software\liboctelium-test-{}-{name}\DnsPolicyConfig",
                        std::process::id()
                    ),
                },
            }
        }

        fn get_ids(&self) -> Vec<String> {
            (self.store.root)()
                .open(&self.store.path)
                .unwrap()
                .keys()
                .unwrap()
                .collect()
        }

        fn open(&self, id: &str) -> Key {
            (self.store.root)()
                .options()
                .read()
                .write()
                .open(format!(r"{}\{id}", self.store.path))
                .unwrap()
        }
    }

    impl Drop for TestStore {
        fn drop(&mut self) {
            let path = self.store.path.strip_suffix(r"\DnsPolicyConfig").unwrap();
            let _ = (self.store.root)().remove_tree(path);
        }
    }

    #[test]
    fn test_rule() {
        let t = TestStore::new("rule");
        t.store.delete("{1}").unwrap();
        assert!(!t.store.exists("{1}"));
        let (n, ret) = t.store.cleanup();
        ret.unwrap();
        assert_eq!(n, 0);

        let servers = ["10.100.0.53".parse().unwrap(), "fdee::53".parse().unwrap()];
        t.store
            .set("{1}", &[".local.example.com".to_string()], &servers)
            .unwrap();
        t.store
            .set("{2}", &[".".to_string()], &servers[..1])
            .unwrap();
        assert_eq!(t.get_ids(), ["{1}", "{2}"]);
        assert!(t.store.exists("{1}"));

        let rule = t.open("{1}");
        assert_eq!(rule.get_u32("Version").unwrap(), 1);
        assert_eq!(rule.get_u32("ConfigOptions").unwrap(), 8);
        assert_eq!(get_namespaces(&rule), [".local.example.com"]);
        assert_eq!(
            rule.get_string("GenericDNSServers").unwrap(),
            "10.100.0.53;fdee::53"
        );

        t.store
            .set("{1}", &[".".to_string()], &servers[..1])
            .unwrap();
        assert_eq!(get_namespaces(&t.open("{1}")), ["."]);

        t.store.delete("{1}").unwrap();
        t.store.delete("{1}").unwrap();
        assert_eq!(t.get_ids(), ["{2}"]);
    }

    #[test]
    fn test_rule_conflict() {
        let t = TestStore::new("conflict");
        let servers = ["10.100.0.53".parse().unwrap()];

        let a = Rule::new(t.store.clone()).unwrap();
        let b = Rule::new(t.store.clone()).unwrap();
        assert_ne!(a.id, b.id);

        let get = |arg: &str| vec![arg.to_string()];

        a.set(&get(".local.example.com"), &servers).unwrap();
        a.set(&get(".local.example.com"), &servers).unwrap();
        b.set(&get("."), &servers).unwrap();

        let err = b.set(&get(".LOCAL.example.com"), &servers).unwrap_err();
        assert!(err.to_string().contains("another tunnel"), "{err}");
        assert_eq!(get_namespaces(&t.open(&b.id)), ["."]);

        assert!(a.exists());
        let id = a.id.clone();
        drop(a);
        assert!(!t.store.exists(&id));

        b.set(&get(".local.example.com"), &servers).unwrap();
        b.delete().unwrap();
        assert!(!b.exists());
    }

    #[test]
    fn test_cleanup() {
        let t = TestStore::new("cleanup");
        let servers = ["10.100.0.53".parse().unwrap()];
        for id in ["{1}", "{2}", "{3}", "{4}"] {
            t.store.set(id, &[".".to_string()], &servers).unwrap();
        }

        let rule = Rule::new(t.store.clone()).unwrap();
        rule.set(&[".".to_string()], &servers).unwrap();

        let owner = Owner::current().unwrap();
        t.open("{2}")
            .set_string(
                "Comment",
                Owner {
                    created_at: owner.created_at - 1,
                    ..owner
                }
                .get_comment(),
            )
            .unwrap();
        t.open("{3}").set_string("Comment", "other").unwrap();

        let mut child = std::process::Command::new("cmd")
            .args(["/c", "exit"])
            .spawn()
            .unwrap();
        let exited = Owner {
            pid: child.id(),
            created_at: get_creation_time(child.as_raw_handle()).unwrap(),
        };
        child.wait().unwrap();
        t.open("{4}")
            .set_string("Comment", exited.get_comment())
            .unwrap();

        let (n, ret) = t.store.cleanup();
        ret.unwrap();
        assert_eq!(n, 3);

        let mut ids = vec!["{3}".to_string(), rule.id.clone()];
        ids.sort();
        let mut ret = t.get_ids();
        ret.sort();
        assert_eq!(ret, ids);
    }

    #[test]
    fn test_owner() {
        let owner = Owner::current().unwrap();
        assert!(owner.is_running());
        assert_eq!(Owner::parse(&owner.get_comment()), Some(owner));

        for arg in [
            "",
            "liboctelium",
            "liboctelium:1",
            "liboctelium:a:1",
            "x:1:1",
        ] {
            assert_eq!(Owner::parse(arg), None, "{arg}");
        }
    }

    #[test]
    fn test_get_rule_id() {
        let id = get_rule_id().unwrap();
        assert_eq!(id.len(), 38, "{id}");
        assert!(id.starts_with('{') && id.ends_with('}'), "{id}");
        assert_eq!(id.matches('-').count(), 4, "{id}");
        assert_ne!(id, get_rule_id().unwrap());
    }

    #[test]
    fn test_has_policy_rules() {
        has_policy_rules().unwrap();
    }

    #[test]
    fn test_flush_cache() {
        flush_cache().unwrap();
    }
}
