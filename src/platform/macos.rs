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

use std::process::Command;
use std::time::Duration;

use ipnetwork::IpNetwork;
use system_configuration::core_foundation::array::CFArray;
use system_configuration::core_foundation::base::{CFType, TCFType};
use system_configuration::core_foundation::dictionary::CFDictionary;
use system_configuration::core_foundation::string::CFString;
use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::Handle;
use super::command::{Output, run_command};
use super::native::Interface;
use crate::config::{DNSConfig, ImplementationMode, NetworkConfig};
use crate::errors::{Error, Result};
use crate::tun::create_utun;

const UTUN_PREFIX: &str = "utun";

const IFCONFIG_PATH: &str = "/sbin/ifconfig";
const ROUTE_PATH: &str = "/sbin/route";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

const STORE_NAME: &str = "octelium";

const ROUTE_ERR_EXISTS: &str = "File exists";
const ROUTE_ERR_NOT_FOUND: &str = "not in table";
const IFCONFIG_ERR_NOT_FOUND: &str = "Can't assign requested address";

pub struct OSInterface {
    name: String,
    cancel: CancellationToken,
    store: Option<Store>,
}

// Store is the session of the keys that are removed by the OS once it is closed
// or once the process exits.
struct Store(SCDynamicStore);

// The session can be used from any thread as long as it is not used
// concurrently.
unsafe impl Send for Store {}

impl OSInterface {
    pub fn validate_name(name: &str) -> Result<()> {
        get_unit(name).map(|_| ())
    }

    pub fn create(
        name: &str,
        _mode: ImplementationMode,
        cancel: CancellationToken,
    ) -> Result<(Handle, OSInterface)> {
        let (fd, name) = create_utun(get_unit(name)?)?;

        Ok((
            Handle::Tun(fd),
            OSInterface {
                name,
                cancel,
                store: None,
            },
        ))
    }

    fn run_ifconfig(&self, args: &[&str]) -> Result<()> {
        run_command(
            Command::new(IFCONFIG_PATH).arg(&self.name).args(args),
            COMMAND_TIMEOUT,
            &self.cancel,
        )?;

        Ok(())
    }

    // run_route returns the error of the routing socket in the standard error
    // since route exits successfully regardless of it.
    fn run_route(&self, cmd: &str, route: &IpNetwork, args: &[&str]) -> Result<Output> {
        run_command(
            Command::new(ROUTE_PATH)
                .args(["-n", cmd, get_family(route), &route.to_string()])
                .args(args),
            COMMAND_TIMEOUT,
            &self.cancel,
        )
    }

    // get_route_device returns the name of the interface that currently has the
    // route.
    fn get_route_device(&self, route: &IpNetwork) -> Option<String> {
        let ret = self.run_route("get", route, &[]).ok()?;
        parse_route_device(&ret.stdout)
    }

    fn get_dns_key(&self) -> String {
        format!("State:/Network/Service/octelium-{}/DNS", self.name)
    }
}

impl Interface for OSInterface {
    fn name(&self) -> &str {
        &self.name
    }

    fn set_up(&mut self, cfg: &NetworkConfig) -> Result<()> {
        self.run_ifconfig(&["mtu", &cfg.mtu.to_string(), "up"])
            .map_err(|e| Error::platform(format!("Could not set the TUN device up: {e}")))
    }

    fn add_address(&mut self, addr: &IpNetwork) -> Result<()> {
        let prefix = addr.to_string();
        let ip = addr.ip().to_string();

        let ret = match addr {
            IpNetwork::V4(_) => self.run_ifconfig(&["inet", &prefix, &ip, "alias"]),
            IpNetwork::V6(_) => self.run_ifconfig(&["inet6", &prefix, "alias"]),
        };

        ret.map_err(|e| Error::platform(format!("Could not add the address: {addr}: {e}")))
    }

    fn delete_address(&mut self, addr: &IpNetwork) -> Result<()> {
        let family = match addr {
            IpNetwork::V4(_) => "inet",
            IpNetwork::V6(_) => "inet6",
        };

        match self.run_ifconfig(&[family, &addr.ip().to_string(), "-alias"]) {
            Err(err) if !err.message().contains(IFCONFIG_ERR_NOT_FOUND) => Err(Error::platform(
                format!("Could not delete the address: {addr}: {err}"),
            )),
            _ => Ok(()),
        }
    }

    fn add_route(&mut self, route: &IpNetwork) -> Result<()> {
        let get_err = |e: &dyn std::fmt::Display| {
            Error::platform(format!("Could not set route: {route}: {e}"))
        };

        let stderr = self
            .run_route("add", route, &["-interface", &self.name])
            .map_err(|e| get_err(&e))?
            .stderr;

        if stderr.is_empty() {
            return Ok(());
        }

        if !stderr.contains(ROUTE_ERR_EXISTS) {
            return Err(get_err(&stderr));
        }

        match self.get_route_device(route) {
            Some(name) if name != self.name => Err(get_err(&format!(
                "It already belongs to the device: {name}"
            ))),
            _ => Ok(()),
        }
    }

    fn delete_route(&mut self, route: &IpNetwork) -> Result<()> {
        let get_err = |e: &dyn std::fmt::Display| {
            Error::platform(format!("Could not delete the route: {route}: {e}"))
        };

        let stderr = self
            .run_route("delete", route, &["-interface", &self.name])
            .map_err(|e| get_err(&e))?
            .stderr;

        if stderr.is_empty() || stderr.contains(ROUTE_ERR_NOT_FOUND) {
            return Ok(());
        }

        Err(get_err(&stderr))
    }

    fn set_dns(&mut self, dns: &DNSConfig) -> Result<Option<Error>> {
        let key = self.get_dns_key();

        if self.store.is_none() {
            self.store = SCDynamicStoreBuilder::new(STORE_NAME)
                .session_keys(true)
                .build()
                .map(Store);
        }

        let Some(store) = &self.store else {
            return Err(Error::platform("Could not open the dynamic store"));
        };

        if !store
            .0
            .set(key.as_str(), get_dns_dict(&self.name, dns).to_untyped())
        {
            return Err(Error::platform(format!("Could not set the key: {key}")));
        }

        Ok(None)
    }

    fn unset_dns(&mut self) -> Result<()> {
        let Some(store) = self.store.take() else {
            return Ok(());
        };

        let key = self.get_dns_key();
        if !store.0.remove(key.as_str()) {
            debug!("Could not remove the key: {key}");
        }

        Ok(())
    }
}

fn parse_route_device(arg: &str) -> Option<String> {
    arg.lines()
        .find_map(|line| line.trim().strip_prefix("interface:"))
        .map(|name| name.trim().to_string())
}

fn get_family(arg: &IpNetwork) -> &'static str {
    match arg {
        IpNetwork::V4(_) => "-inet",
        IpNetwork::V6(_) => "-inet6",
    }
}

// get_unit returns None if the OS chooses the unit of the utun interface.
fn get_unit(name: &str) -> Result<Option<u32>> {
    let invalid_err = || {
        Error::invalid_argument(format!(
            "Invalid device name: {name}. It must be utun or utunN"
        ))
    };

    let unit = name.strip_prefix(UTUN_PREFIX).ok_or_else(invalid_err)?;
    if unit.is_empty() {
        return Ok(None);
    }

    if !unit.bytes().all(|c| c.is_ascii_digit()) || (unit.len() > 1 && unit.starts_with('0')) {
        return Err(invalid_err());
    }

    unit.parse::<u16>()
        .map(|unit| Some(unit.into()))
        .map_err(|_| invalid_err())
}

// get_match_domains returns the domains that are resolved by the DNS servers.
// An empty domain matches all the queries.
fn get_match_domains(dns: &DNSConfig) -> Vec<String> {
    if !dns.match_all_domains {
        return dns.match_domains.clone();
    }

    let mut ret = vec![String::new()];
    ret.extend(dns.search_domains.iter().cloned());
    ret
}

fn get_dns_dict(name: &str, dns: &DNSConfig) -> CFDictionary<CFString, CFType> {
    let servers: Vec<String> = dns.servers.iter().map(|s| s.to_string()).collect();

    CFDictionary::from_CFType_pairs(&[
        (
            CFString::from_static_string("InterfaceName"),
            CFString::new(name).as_CFType(),
        ),
        (
            CFString::from_static_string("ServerAddresses"),
            get_array(&servers),
        ),
        (
            CFString::from_static_string("SearchDomains"),
            get_array(&dns.search_domains),
        ),
        (
            CFString::from_static_string("SupplementalMatchDomains"),
            get_array(&get_match_domains(dns)),
        ),
    ])
}

fn get_array(lst: &[String]) -> CFType {
    let lst: Vec<CFString> = lst.iter().map(|s| CFString::new(s)).collect();
    CFArray::from_CFTypes(&lst).as_CFType()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_unit() {
        assert_eq!(get_unit("utun").unwrap(), None);
        assert_eq!(get_unit("utun0").unwrap(), Some(0));
        assert_eq!(get_unit("utun12").unwrap(), Some(12));

        for name in ["", "octelium", "utun-1", "utun01", "utunx", "utun99999"] {
            assert!(get_unit(name).is_err(), "{name}");
        }
    }

    #[test]
    fn test_parse_route_device() {
        let out = "   route to: 10.1.0.0\ndestination: 10.1.0.0\n       mask: 255.255.0.0\n  \
                   interface: utun5\n      flags: <UP,DONE,STATIC>\n";
        assert_eq!(parse_route_device(out).as_deref(), Some("utun5"));
        assert_eq!(parse_route_device("destination: 10.1.0.0"), None);
    }

    #[test]
    fn test_get_match_domains() {
        let mut dns = DNSConfig {
            servers: vec!["10.0.0.53".parse().unwrap()],
            search_domains: vec!["local.example.com".to_string()],
            match_domains: vec!["local.example.com".to_string()],
            match_all_domains: false,
        };
        assert_eq!(get_match_domains(&dns), ["local.example.com"]);

        dns.match_domains.clear();
        dns.match_all_domains = true;
        assert_eq!(get_match_domains(&dns), ["", "local.example.com"]);
    }

    #[test]
    fn test_get_dns_dict() {
        let dns = DNSConfig {
            servers: vec!["10.0.0.53".parse().unwrap()],
            search_domains: vec!["local.example.com".to_string()],
            match_domains: vec!["local.example.com".to_string()],
            match_all_domains: false,
        };

        let ret = get_dns_dict("utun7", &dns);
        assert_eq!(ret.len(), 4);

        let name = ret
            .find(CFString::from_static_string("InterfaceName"))
            .and_then(|v| v.downcast::<CFString>())
            .unwrap();
        assert_eq!(name.to_string(), "utun7");
    }
}
