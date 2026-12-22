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

use ring::hkdf;
use zeroize::Zeroizing;

use crate::errors::{Error, Result};

const KEY_LEN: usize = 32;

const INFO_PREFIX: &[u8] = b"octelium/wg-psk/v1/";

struct KeyLen;

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        KEY_LEN
    }
}

// get_preshared_key derives the WireGuard preshared key of a Gateway from the
// root key of the Connection.
pub fn get_preshared_key(
    root: &[u8; KEY_LEN],
    gateway_id: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if gateway_id.is_empty() {
        return Err(Error::invalid_argument("The Gateway ID is not set"));
    }

    let mut ret = Zeroizing::new([0u8; KEY_LEN]);

    hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
        .extract(root)
        .expand(&[INFO_PREFIX, gateway_id.as_bytes()], KeyLen)
        .and_then(|okm| okm.fill(&mut ret[..]))
        .map_err(|_| Error::internal("Could not derive the WireGuard preshared key"))?;

    Ok(ret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_preshared_key() {
        let root: [u8; KEY_LEN] = std::array::from_fn(|i| i as u8);

        let ret = get_preshared_key(&root, "a7k2m9qx").unwrap();
        let hex: String = ret.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "9e7ceff553a3aaf23261463c9299e7fcb8e6792083b8bb7ff6cab102b7102af6"
        );

        assert_ne!(*get_preshared_key(&root, "other").unwrap(), *ret);
        assert!(get_preshared_key(&root, "").is_err());
    }
}
