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

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Code {
    InvalidArgument = 1,
    InvalidState = 2,
    NotFound = 3,
    Unsupported = 4,
    Unauthenticated = 5,
    Unavailable = 6,
    Platform = 7,
    Transport = 8,
    Timeout = 9,
    Internal = 10,
}

impl Code {
    pub fn from_i32(arg: i32) -> Code {
        match arg {
            1 => Code::InvalidArgument,
            2 => Code::InvalidState,
            3 => Code::NotFound,
            4 => Code::Unsupported,
            5 => Code::Unauthenticated,
            6 => Code::Unavailable,
            7 => Code::Platform,
            8 => Code::Transport,
            9 => Code::Timeout,
            _ => Code::Internal,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    code: Code,
    msg: String,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(code: Code, msg: impl Into<String>) -> Error {
        Error {
            code,
            msg: msg.into(),
        }
    }

    pub fn invalid_argument(msg: impl Into<String>) -> Error {
        Error::new(Code::InvalidArgument, msg)
    }

    pub fn invalid_state(msg: impl Into<String>) -> Error {
        Error::new(Code::InvalidState, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Error {
        Error::new(Code::NotFound, msg)
    }

    pub fn unsupported(msg: impl Into<String>) -> Error {
        Error::new(Code::Unsupported, msg)
    }

    pub fn platform(msg: impl Into<String>) -> Error {
        Error::new(Code::Platform, msg)
    }

    pub fn transport(msg: impl Into<String>) -> Error {
        Error::new(Code::Transport, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Error {
        Error::new(Code::Internal, msg)
    }

    pub fn code(&self) -> Code {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.msg
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Error {}
