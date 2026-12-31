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

use std::ffi::c_void;
use std::io;
use std::net::IpAddr;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use tracing::debug;
use windows_registry::{Key, LOCAL_MACHINE};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_PATH_NOT_FOUND, FILETIME, STILL_ACTIVE,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::windows::{Library, has_err_code};

const RULES_PATH: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const POLICY_RULES_PATH: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

const RULE_VERSION: u32 = 1;
const RULE_CONFIG_GENERIC_DNS_SERVERS: u32 = 0x8;

const COMMENT_PREFIX: &str = "liboctelium";

pub struct RuleStore {
    root: fn() -> &'static Key,
    path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Owner {
    pid: u32,
    created_at: u64,
}

impl RuleStore {
    pub fn new() -> RuleStore {
        RuleStore {
            root: || LOCAL_MACHINE,
            path: RULES_PATH.to_string(),
        }
    }

    pub fn set(&self, id: &str, namespaces: &[String], servers: &[IpAddr]) -> io::Result<()> {
        self.delete(id)?;

        let servers: Vec<String> = servers.iter().map(|s| s.to_string()).collect();
        let namespaces: Vec<&str> = namespaces.iter().map(|s| s.as_str()).collect();

        let rules = (self.root)().create(&self.path)?;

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

    pub fn delete(&self, id: &str) -> io::Result<()> {
        ignore_not_found(
            (self.root)()
                .remove_tree(format!(r"{}\{id}", self.path))
                .map_err(|e| e.into()),
        )
    }

    pub fn cleanup(&self) -> io::Result<usize> {
        let rules = match (self.root)().open(&self.path) {
            Ok(rules) => rules,
            Err(err) => return ignore_not_found(Err(err.into())).map(|_| 0),
        };

        let ids: Vec<String> = rules.keys()?.collect();

        let mut ret = 0;
        for id in ids {
            let owner = rules
                .open(&id)
                .and_then(|rule| rule.get_string("Comment"))
                .ok()
                .and_then(|comment| Owner::parse(&comment));

            if owner.is_some_and(|owner| !owner.is_running()) {
                debug!("Deleting the NRPT rule of a previous process: {id}");
                self.delete(&id)?;
                ret += 1;
            }
        }

        Ok(ret)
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

pub fn has_policy_rules() -> bool {
    LOCAL_MACHINE
        .open(POLICY_RULES_PATH)
        .and_then(|key| key.keys().map(|mut keys| keys.next().is_some()))
        .unwrap_or(false)
}

pub fn flush_cache() -> io::Result<()> {
    let flush: unsafe extern "system" fn() -> i32 =
        unsafe { Library::load_system("dnsapi.dll")?.get(c"DnsFlushResolverCache")? };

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

fn ignore_not_found(res: io::Result<()>) -> io::Result<()> {
    const FACILITY_WIN32: u32 = 0x8007_0000;

    match res {
        Err(err)
            if has_err_code(
                &err,
                &[
                    FACILITY_WIN32 | ERROR_FILE_NOT_FOUND,
                    FACILITY_WIN32 | ERROR_PATH_NOT_FOUND,
                ],
            ) =>
        {
            Ok(())
        }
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
        assert_eq!(t.store.cleanup().unwrap(), 0);

        let servers = ["10.100.0.53".parse().unwrap(), "fdee::53".parse().unwrap()];
        t.store
            .set("{1}", &[".local.example.com".to_string()], &servers)
            .unwrap();
        t.store
            .set("{2}", &[".".to_string()], &servers[..1])
            .unwrap();
        assert_eq!(t.get_ids(), ["{1}", "{2}"]);

        let rule = t.open("{1}");
        assert_eq!(rule.get_u32("Version").unwrap(), 1);
        assert_eq!(rule.get_u32("ConfigOptions").unwrap(), 8);
        assert_eq!(
            rule.get_multi_string("Name").unwrap(),
            [".local.example.com"]
        );
        assert_eq!(
            rule.get_string("GenericDNSServers").unwrap(),
            "10.100.0.53;fdee::53"
        );

        t.store
            .set("{1}", &[".".to_string()], &servers[..1])
            .unwrap();
        assert_eq!(t.open("{1}").get_multi_string("Name").unwrap(), ["."]);

        t.store.delete("{1}").unwrap();
        t.store.delete("{1}").unwrap();
        assert_eq!(t.get_ids(), ["{2}"]);
    }

    #[test]
    fn test_cleanup() {
        let t = TestStore::new("cleanup");
        let servers = ["10.100.0.53".parse().unwrap()];
        for id in ["{1}", "{2}", "{3}", "{4}"] {
            t.store.set(id, &[".".to_string()], &servers).unwrap();
        }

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

        assert_eq!(t.store.cleanup().unwrap(), 2);
        assert_eq!(t.get_ids(), ["{1}", "{3}"]);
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
    fn test_flush_cache() {
        flush_cache().unwrap();
    }
}
