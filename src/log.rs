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

use std::fmt::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock, Weak};

use tracing_core::field::{Field, Visit};
use tracing_core::span::{Attributes, Id, Record};
use tracing_core::subscriber::Interest;
use tracing_core::{Event, Level, LevelFilter, Metadata, Subscriber};

use crate::host::{Host, LogLevel};

const OWN_TARGET: &str = "octelium";

struct Sink {
    id: u64,
    host: Weak<Host>,
    level: LogLevel,
}

struct Router {
    next_id: AtomicU64,
    sinks: RwLock<Vec<Sink>>,
}

static ROUTER: OnceLock<Arc<Router>> = OnceLock::new();

pub struct Registration {
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let Some(router) = ROUTER.get() else {
            return;
        };

        router
            .sinks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|s| s.id != self.id);

        tracing_core::callsite::rebuild_interest_cache();
    }
}

pub fn register(host: &Arc<Host>) -> Registration {
    let router = ROUTER.get_or_init(|| {
        let ret = Arc::new(Router {
            next_id: AtomicU64::new(0),
            sinks: RwLock::new(Vec::new()),
        });

        let _ = tracing::subscriber::set_global_default(RouterSubscriber { r: ret.clone() });

        ret
    });

    let id = router.next_id.fetch_add(1, Ordering::Relaxed) + 1;

    router
        .sinks
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .push(Sink {
            id,
            host: Arc::downgrade(host),
            level: host.get_log_level(),
        });

    tracing_core::callsite::rebuild_interest_cache();

    Registration { id }
}

struct RouterSubscriber {
    r: Arc<Router>,
}

fn is_enabled(meta: &Metadata<'_>, level: LogLevel) -> bool {
    let min = if meta.target().starts_with(OWN_TARGET) {
        level
    } else {
        level.max(LogLevel::Info)
    };

    match get_log_level(meta.level()) {
        Some(lvl) => lvl >= min,
        None => false,
    }
}

fn get_log_level(level: &Level) -> Option<LogLevel> {
    match *level {
        Level::ERROR => Some(LogLevel::Error),
        Level::WARN => Some(LogLevel::Warn),
        Level::INFO => Some(LogLevel::Info),
        Level::DEBUG => Some(LogLevel::Debug),
        _ => None,
    }
}

impl Subscriber for RouterSubscriber {
    fn register_callsite(&self, _meta: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        if meta.is_span() {
            return false;
        }

        self.r
            .sinks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|s| is_enabled(meta, s.level))
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        let sinks = self.r.sinks.read().unwrap_or_else(|e| e.into_inner());

        let ret = sinks
            .iter()
            .map(|s| s.level)
            .min()
            .map(|level| match level {
                LogLevel::Debug => LevelFilter::DEBUG,
                LogLevel::Info => LevelFilter::INFO,
                LogLevel::Warn => LevelFilter::WARN,
                LogLevel::Error => LevelFilter::ERROR,
            });

        Some(ret.unwrap_or(LevelFilter::OFF))
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        let Some(level) = get_log_level(meta.level()) else {
            return;
        };

        let mut message = None;

        let sinks = self.r.sinks.read().unwrap_or_else(|e| e.into_inner());
        for sink in sinks.iter() {
            if !is_enabled(meta, sink.level) {
                continue;
            }

            let Some(host) = sink.host.upgrade() else {
                continue;
            };

            let message = message.get_or_insert_with(|| format_event(event));
            host.send_log(level, message.clone());
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn format_event(event: &Event<'_>) -> String {
    let mut v = EventVisitor {
        message: String::new(),
        fields: String::new(),
    };

    event.record(&mut v);

    if v.fields.is_empty() {
        return v.message;
    }

    if v.message.is_empty() {
        return v.fields.trim_start().to_string();
    }

    v.message + &v.fields
}

struct EventVisitor {
    message: String,
    fields: String,
}

impl Visit for EventVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            let _ = write!(self.fields, " {}={}", field.name(), value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.fields, " {}={:?}", field.name(), value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_log_level() {
        assert_eq!(get_log_level(&Level::ERROR), Some(LogLevel::Error));
        assert_eq!(get_log_level(&Level::DEBUG), Some(LogLevel::Debug));
        assert_eq!(get_log_level(&Level::TRACE), None);
        assert!(LogLevel::Error > LogLevel::Warn);
        assert!(LogLevel::Info > LogLevel::Debug);
    }
}
