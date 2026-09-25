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

use std::os::fd::RawFd;

use crate::errors::{Error, Result};

const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";

const MAX_UTUN_FD: RawFd = 1024;

// find_utun_fd finds the file descriptor of the utun interface that is
// created by NEPacketTunnelProvider within the current process.
pub fn find_utun_fd() -> Result<RawFd> {
    let mut ctl_info: libc::ctl_info = unsafe { std::mem::zeroed() };
    for (i, c) in UTUN_CONTROL_NAME.iter().enumerate() {
        ctl_info.ctl_name[i] = *c as libc::c_char;
    }

    for fd in 0..MAX_UTUN_FD {
        let mut addr: libc::sockaddr_ctl = unsafe { std::mem::zeroed() };
        let mut addr_len = std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t;

        let ret = unsafe {
            libc::getpeername(
                fd,
                &mut addr as *mut libc::sockaddr_ctl as *mut libc::sockaddr,
                &mut addr_len,
            )
        };
        if ret != 0 || addr.sc_family as libc::c_int != libc::AF_SYSTEM {
            continue;
        }

        if ctl_info.ctl_id == 0 {
            let ret = unsafe { libc::ioctl(fd, libc::CTLIOCGINFO, &mut ctl_info) };
            if ret != 0 {
                continue;
            }
        }

        if addr.sc_id == ctl_info.ctl_id {
            return Ok(fd);
        }
    }

    Err(Error::platform("Could not find the utun file descriptor"))
}
