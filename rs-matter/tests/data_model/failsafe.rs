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

//! An administrator while the fail-safe belongs to another fabric.

use core::num::NonZeroU8;

use rs_matter::dm::clusters::gen_comm::{CommissioningErrorEnum, GeneralCommissioningClient as _};
use rs_matter::dm::clusters::noc::OperationalCredentialsClient as _;
use rs_matter::error::{Error, ErrorCode};
use rs_matter::tlv::Octets;
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::session::SessionMode;
use rs_matter::utils::futures::{block_on, select, Coalesce};

use crate::common::e2e::new_default_runner;
use crate::common::init_env_logger;

/// The fabric index of the administrator that arms the fail-safe. The commands
/// of the tests come from fabric 1.
const OTHER_FABRIC: u8 = 2;

const BREADCRUMB: u64 = 7;

/// Send `ArmFailSafe`, and return the error code of the response.
async fn arm(exchange: Exchange<'_>, secs: u16) -> Result<CommissioningErrorEnum, Error> {
    let handle = exchange
        .general_commissioning()
        .arm_fail_safe(0, |req| {
            req.expiry_length_seconds(secs)?.breadcrumb(1)?.end()
        })
        .await?;

    let code = handle.response()?.error_code()?;
    handle.complete().await?;

    Ok(code)
}

/// The fail-safe of another fabric can neither be used nor ended.
#[test]
fn the_failsafe_of_another_fabric_is_out_of_reach() {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();
    let handler = im.handler();

    im.matter.with_state(|state| {
        let case = SessionMode::Case {
            fab_idx: NonZeroU8::new(OTHER_FABRIC).unwrap(),
            cat_ids: Default::default(),
        };

        state.failsafe.arm(60, BREADCRUMB, &case, false).unwrap();
    });

    block_on(
        select(im.run(handler), async {
            // `ArmFailSafe`, also with 0 seconds, is refused as busy
            for secs in [60, 0] {
                assert_eq!(
                    arm(im.initiate_exchange().await?, secs).await?,
                    CommissioningErrorEnum::BusyWithOtherAdmin,
                    "{secs} seconds"
                );
            }

            im.matter.with_state(|state| {
                assert!(state.failsafe.is_armed_for(OTHER_FABRIC));
                assert_eq!(state.failsafe.breadcrumb(), BREADCRUMB);
            });

            // To the commands that need the fail-safe it is not armed
            let exchange = im.initiate_exchange().await?;
            let status = exchange
                .operational_credentials()
                .csr_request(0, |req| {
                    req.csr_nonce(Octets::new(&[1; 32]))?
                        .is_for_update_noc(None)?
                        .end()
                })
                .await?
                .response()
                .err()
                .map(|err| err.code());
            assert_eq!(status, Some(ErrorCode::FailSafeRequired));

            let exchange = im.initiate_exchange().await?;
            let status = exchange
                .operational_credentials()
                .add_trusted_root_certificate(0, |req| {
                    req.root_ca_certificate(Octets::new(&[1; 32]))?.end()
                })
                .await
                .err()
                .map(|err| err.code());
            assert_eq!(status, Some(ErrorCode::FailSafeRequired));

            // `CommissioningComplete` has an error code of its own for it
            let exchange = im.initiate_exchange().await?;
            let handle = exchange
                .general_commissioning()
                .commissioning_complete(0)
                .await?;
            let code = handle.response()?.error_code()?;
            handle.complete().await?;
            assert_eq!(code, CommissioningErrorEnum::InvalidAuthentication);

            assert!(im
                .matter
                .with_state(|state| state.failsafe.is_armed_for(OTHER_FABRIC)));

            Ok(())
        })
        .coalesce(),
    )
    .unwrap()
}

/// The fabric that armed the fail-safe ends it.
#[test]
fn the_own_failsafe_is_ended_with_zero_seconds() {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();
    let handler = im.handler();

    block_on(
        select(im.run(handler), async {
            // Without a fail-safe there is nothing to end
            for (secs, armed) in [(0, false), (60, true), (0, false)] {
                assert_eq!(
                    arm(im.initiate_exchange().await?, secs).await?,
                    CommissioningErrorEnum::OK
                );
                assert_eq!(
                    im.matter.with_state(|state| state.failsafe.is_armed_for(1)),
                    armed
                );
            }

            Ok(())
        })
        .coalesce(),
    )
    .unwrap()
}
