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

//! liboctelium is the Octelium tunnel engine embedded by the Octelium client
//! applications. See `include/octelium.h` for its C ABI.

#[cfg(not(any(unix, windows)))]
compile_error!("liboctelium currently only supports Unix-like platforms and Windows");

pub mod abi;
pub mod capi;

mod clock;
mod config;
mod errors;
mod handles;
mod host;
mod log;
mod network;
mod platform;
mod profile;
mod quicv0;
mod resolve;
mod routes;
mod socket;
mod stats;
mod transport;
mod tun;
mod tunnel;
mod wg;
#[cfg(windows)]
mod windows;
