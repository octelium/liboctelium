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

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::Hash;
use std::net::IpAddr;

use ipnetwork::IpNetwork;

// RouteTable maps the destination prefixes to their owners. The most specific
// prefix always wins. The first owner of a prefix keeps it.
pub struct RouteTable<T> {
    v4: Vec<(u32, HashMap<u32, T>)>,
    v6: Vec<(u128, HashMap<u128, T>)>,
}

impl<T> Default for RouteTable<T> {
    fn default() -> Self {
        RouteTable {
            v4: Vec::new(),
            v6: Vec::new(),
        }
    }
}

impl<T> RouteTable<T> {
    // insert returns false if the prefix already has an owner.
    pub fn insert(&mut self, cidr: &IpNetwork, v: T) -> bool {
        match cidr {
            IpNetwork::V4(cidr) => {
                let mask = u32::from(cidr.mask());
                let idx = get_index(&mut self.v4, mask);
                do_insert(&mut self.v4[idx].1, u32::from(cidr.ip()) & mask, v)
            }
            IpNetwork::V6(cidr) => {
                let mask = u128::from(cidr.mask());
                let idx = get_index(&mut self.v6, mask);
                do_insert(&mut self.v6[idx].1, u128::from(cidr.ip()) & mask, v)
            }
        }
    }

    pub fn get(&self, ip: &IpAddr) -> Option<&T> {
        match ip {
            IpAddr::V4(ip) => {
                let ip = u32::from(*ip);
                self.v4.iter().find_map(|(mask, m)| m.get(&(ip & mask)))
            }
            IpAddr::V6(ip) => {
                let ip = u128::from(*ip);
                self.v6.iter().find_map(|(mask, m)| m.get(&(ip & mask)))
            }
        }
    }
}

fn do_insert<K: Eq + Hash, T>(m: &mut HashMap<K, T>, key: K, v: T) -> bool {
    match m.entry(key) {
        Entry::Occupied(_) => false,
        Entry::Vacant(entry) => {
            entry.insert(v);
            true
        }
    }
}

fn get_index<M: Copy + Ord, T>(lst: &mut Vec<(M, HashMap<M, T>)>, mask: M) -> usize {
    match lst.binary_search_by(|(m, _)| mask.cmp(m)) {
        Ok(idx) => idx,
        Err(idx) => {
            lst.insert(idx, (mask, HashMap::new()));
            idx
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_route_table() {
        let mut t = RouteTable::default();
        for (cidr, v) in [
            ("10.0.0.0/8", 1),
            ("10.1.0.0/16", 2),
            ("10.1.2.0/24", 3),
            ("10.1.2.3/32", 4),
            ("10.1.0.0/16", 5),
            ("fdee::/64", 6),
            ("fdee::1/128", 7),
            ("fdee:0:0:1::/64", 8),
        ] {
            assert_eq!(t.insert(&cidr.parse().unwrap(), v), v != 5);
        }

        for (ip, v) in [
            ("10.9.9.9", Some(1)),
            ("10.1.9.9", Some(2)),
            ("10.1.2.9", Some(3)),
            ("10.1.2.3", Some(4)),
            ("11.0.0.1", None),
            ("fdee::2", Some(6)),
            ("fdee::1", Some(7)),
            ("fdee:0:0:1::1", Some(8)),
            ("fdef::1", None),
        ] {
            assert_eq!(t.get(&ip.parse().unwrap()).copied(), v, "{ip}");
        }

        let mut t = RouteTable::default();
        t.insert(&"0.0.0.0/0".parse().unwrap(), 1);
        assert_eq!(t.get(&"1.2.3.4".parse().unwrap()), Some(&1));
        assert_eq!(t.get(&"::1".parse().unwrap()), None);
    }
}
