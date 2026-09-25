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
use std::sync::Mutex;

pub struct Handles<T: Clone> {
    inner: Mutex<HandlesInner<T>>,
}

struct HandlesInner<T> {
    next_id: u64,
    m: Option<HashMap<u64, T>>,
}

impl<T: Clone> Handles<T> {
    pub const fn new() -> Self {
        Handles {
            inner: Mutex::new(HandlesInner {
                next_id: 0,
                m: None,
            }),
        }
    }

    pub fn add(&self, v: T) -> u64 {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        inner.next_id += 1;
        let id = inner.next_id;
        inner.m.get_or_insert_with(HashMap::new).insert(id, v);

        id
    }

    pub fn get(&self, id: u64) -> Option<T> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        inner.m.as_ref()?.get(&id).cloned()
    }

    pub fn delete(&self, id: u64) -> Option<T> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        inner.m.as_mut()?.remove(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handles() {
        let h: Handles<String> = Handles::new();

        assert_eq!(h.get(0), None);

        let a = h.add("a".to_string());
        let b = h.add("b".to_string());
        assert_ne!(a, 0);
        assert_ne!(a, b);

        assert_eq!(h.get(a).as_deref(), Some("a"));
        assert_eq!(h.delete(a).as_deref(), Some("a"));
        assert_eq!(h.get(a), None);
        assert_eq!(h.delete(a), None);

        let c = h.add("c".to_string());
        assert_ne!(c, a);
        assert_eq!(h.get(b).as_deref(), Some("b"));
    }
}
