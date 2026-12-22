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

use std::cell::RefCell;
use std::fmt::{self, Write};
use std::sync::{Arc, Weak};

use tracing::dispatcher::{self, DefaultGuard, Dispatch};
use tracing_core::field::{Field, Visit};
use tracing_core::span::{Attributes, Id, Record};
use tracing_core::{Event, Level, LevelFilter, Metadata, Subscriber};

use crate::host::{Host, LogLevel};

const OWN_TARGET: &str = "octelium";

thread_local! {
    static GUARD: RefCell<Option<DefaultGuard>> = const { RefCell::new(None) };
}

// Logger sends the logs of a single tunnel to its host. It is only installed
// for the threads of the tunnel so that it never interferes with the logs of
// the process that embeds liboctelium.
#[derive(Clone)]
pub struct Logger {
    dispatch: Dispatch,
}

impl Logger {
    pub fn new(host: &Arc<Host>) -> Logger {
        Logger {
            dispatch: Dispatch::new(HostSubscriber {
                host: Arc::downgrade(host),
                level: host.get_log_level(),
            }),
        }
    }

    // install uses the logger until the current thread exits.
    pub fn install(&self) {
        let guard = dispatcher::set_default(&self.dispatch);
        GUARD.with(|g| *g.borrow_mut() = Some(guard));
    }

    // run uses the logger while f is running.
    pub fn run<T>(&self, f: impl FnOnce() -> T) -> T {
        dispatcher::with_default(&self.dispatch, f)
    }
}

struct HostSubscriber {
    host: Weak<Host>,
    level: LogLevel,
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

impl Subscriber for HostSubscriber {
    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        !meta.is_span() && is_enabled(meta, self.level)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(match self.level {
            LogLevel::Debug => LevelFilter::DEBUG,
            LogLevel::Info => LevelFilter::INFO,
            LogLevel::Warn => LevelFilter::WARN,
            LogLevel::Error => LevelFilter::ERROR,
        })
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if let Some(level) = get_log_level(event.metadata().level())
            && let Some(host) = self.host.upgrade()
        {
            host.send_log(level, format_event(event));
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
