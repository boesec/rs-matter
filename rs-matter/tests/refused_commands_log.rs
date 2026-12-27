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

//! The log names each refused command of the commissioning clusters.
//!
//! A test binary of its own, because it installs the logger of the process.

#![cfg(all(feature = "std", feature = "async-io", feature = "log"))]

#[allow(dead_code)]
mod common;

use std::sync::Mutex;

use log::{Level, LevelFilter, Log, Metadata, Record};

use rs_matter::dm::clusters::gen_comm::{CommissioningErrorEnum, GeneralCommissioningClient as _};
use rs_matter::dm::clusters::noc::OperationalCredentialsClient as _;
use rs_matter::im::{invoke_cmd, CmdDataTag};
use rs_matter::tlv::{Octets, TLVTag, TLVWrite as _};
use rs_matter::utils::futures::{block_on, select, Coalesce};

use crate::common::e2e::new_default_runner;

/// Sent as the root certificate, to look for in the log.
const PAYLOAD: &[u8] = b"PAYLOAD-MARKER";

/// The lines of level `info` and above.
struct Lines(Mutex<Vec<String>>);

impl Log for Lines {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= Level::Info
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            self.0.lock().unwrap().push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

static LINES: Lines = Lines(Mutex::new(Vec::new()));

#[test]
fn refused_commissioning_commands_are_logged() {
    log::set_logger(&LINES).unwrap();
    log::set_max_level(LevelFilter::Info);

    let im = new_default_runner();
    im.add_default_acl();
    let handler = im.handler();

    block_on(
        select(im.run(handler), async {
            // Succeeds
            let handle = im
                .initiate_exchange()
                .await?
                .general_commissioning()
                .arm_fail_safe(0, |req| req.expiry_length_seconds(0)?.breadcrumb(0)?.end())
                .await?;
            handle.complete().await?;

            // The handler fails: there is no fail-safe
            im.initiate_exchange()
                .await?
                .operational_credentials()
                .add_trusted_root_certificate(0, |req| {
                    req.root_ca_certificate(Octets::new(PAYLOAD))?.end()
                })
                .await
                .unwrap_err();

            // The response has the status code: no such regulatory configuration
            let handle = im
                .initiate_exchange()
                .await?
                .general_commissioning()
                .commissioning_complete(0)
                .await?;
            assert_eq!(
                handle.response()?.error_code()?,
                CommissioningErrorEnum::NoFailSafe
            );
            handle.complete().await?;

            // Refused before the handler: no such command
            let exchange = im.initiate_exchange().await?;
            invoke_cmd(exchange, None, |req| {
                req.invoke_requests()?
                    .push()?
                    .path(0, 0x3e, 0x55)?
                    .data(|w| {
                        w.start_struct(&TLVTag::Context(CmdDataTag::Data as u8))?;
                        w.end_container()
                    })?
                    .end()?
                    .end()?
                    .end()
            })
            .await
            .unwrap_err();

            Ok(())
        })
        .coalesce(),
    )
    .unwrap();

    let lines = LINES.0.lock().unwrap();
    let refused = lines
        .iter()
        .filter(|line| line.contains("refused"))
        .map(String::as_str)
        .collect::<Vec<_>>();

    assert_eq!(
        refused,
        [
            "Command 0x0b of cluster 0x003e refused: \
             Status { status: Error(FailSafeRequired), cluster_status: None }",
            "Command 0x04 of cluster 0x0030 refused: status code 3 of the cluster",
            "Command 0x55 of cluster 0x003e refused: \
             Status { status: Error(UnsupportedCommand), cluster_status: None }",
        ]
    );

    let payload = format!("{PAYLOAD:?}");
    let payload = payload.trim_matches(['[', ']']);
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("PAYLOAD-MARKER") || line.contains(payload)),
        "{lines:#?}"
    );
}
