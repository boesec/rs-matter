/*
 *
 *    Copyright (c) 2026 Project CHIP Authors
 *
 *    Licensed under the Apache License, Version 2.0 (the "License");
 *    you may not use this file except in compliance with the License.
 *    You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 *
 *    Unless required by applicable law or agreed to in writing, software
 *    distributed under the License is distributed on an "AS IS" BASIS,
 *    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *    See the License for the specific language governing permissions and
 *    limitations under the License.
 */

//! Logging of payloads which can contain secrets.

use core::fmt::{self, Debug, Display};

/// A payload to log, e.g. the data of a command or of an attribute write.
///
/// Such data can be secret, e.g. the IPK in `AddNOC`, the epoch keys in `KeySetWrite`
/// or the credentials of a Wi-Fi network, and logs are often kept and shared. So it is
/// logged as `<hidden>`, at any level, unless the feature `log-tlv-payload` is enabled.
pub struct Payload<T>(pub T);

impl<T: Debug> Debug for Payload<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if cfg!(feature = "log-tlv-payload") {
            self.0.fmt(f)
        } else {
            f.write_str("<hidden>")
        }
    }
}

impl<T: Display> Display for Payload<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if cfg!(feature = "log-tlv-payload") {
            self.0.fmt(f)
        } else {
            f.write_str("<hidden>")
        }
    }
}

#[cfg(feature = "defmt")]
impl<T: defmt::Format> defmt::Format for Payload<T> {
    fn format(&self, f: defmt::Formatter<'_>) {
        if cfg!(feature = "log-tlv-payload") {
            self.0.format(f)
        } else {
            defmt::write!(f, "<hidden>")
        }
    }
}
