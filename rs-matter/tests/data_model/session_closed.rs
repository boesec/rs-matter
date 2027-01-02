/*
 *
 *    Copyright (c) 2027 Project CHIP Authors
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

//! A commissioner that closes its session.

use core::future::Future;

use rs_matter::crypto::{test_only_crypto, Crypto};
use rs_matter::dm::clusters::gen_comm::{CommissioningErrorEnum, GeneralCommissioningClient as _};
use rs_matter::error::Error;
use rs_matter::sc::{complete_with_status, SCStatusCodes};
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::network::Address;
use rs_matter::transport::session::{ReservedSession, SessionMode};
use rs_matter::utils::futures::{block_on, select, Coalesce};
use rs_matter::utils::timers::{Duration, Instant, Timer};
use rs_matter::Matter;

use crate::common::e2e::{new_default_btp_runner, new_default_runner, E2eRunner};
use crate::common::init_env_logger;

/// The longest an early end may take: far from the 60 seconds of the fail-safe.
const AT_ONCE: Duration = Duration::from_secs(5);
/// Long enough for a packet to arrive and be handled.
const SETTLE: Duration = Duration::from_millis(200);

/// Set up both ends of a passcode session, and return the unique ids of the
/// commissioner's and the node's end.
fn passcode_session<C: Crypto>(im: &E2eRunner<C>, number: u16, addr: Address) -> (u32, u32) {
    let end = |matter: &Matter<'_>| {
        let mut session =
            ReservedSession::reserve_now(matter.transport(), test_only_crypto()).unwrap();
        session
            .update(
                0,
                0,
                number,
                number,
                addr,
                SessionMode::Pase { fab_idx: 0 },
                None,
                None,
                None,
                None,
            )
            .unwrap();
        let id = session.id();
        session.complete();

        id
    };

    (end(im.matter_client()), end(&im.matter))
}

/// Arm the fail-safe of the node over its session `id`, as it does itself when
/// the session is set up.
fn arm_over(matter: &Matter<'_>, id: u32, addr: Address) {
    matter.with_state(|state| {
        state
            .failsafe
            .arm_over(
                id,
                addr.btp().map(|addr| addr.0),
                60,
                7,
                &SessionMode::Pase { fab_idx: 0 },
                true,
            )
            .unwrap()
    });
}

/// A new exchange over the session `id` of the commissioner.
fn exchange_over<C: Crypto>(im: &E2eRunner<C>, id: u32) -> Result<Exchange<'_>, Error> {
    Exchange::initiate_for_session(im.matter_client().transport(), test_only_crypto(), id)
}

/// Send a `CloseSession` over the session `id` of the commissioner.
async fn close<C: Crypto>(im: &E2eRunner<C>, id: u32) -> Result<(), Error> {
    let mut exchange = exchange_over(im, id)?;

    complete_with_status(&mut exchange, SCStatusCodes::CloseSession, &[]).await
}

fn is_armed(matter: &Matter<'_>) -> bool {
    matter.with_state(|state| state.failsafe.is_armed())
}

fn has_session(matter: &Matter<'_>, id: u32) -> bool {
    matter.with_state(|state| state.sessions.iter().any(|sess| sess.id == id))
}

async fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + AT_ONCE;
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        Timer::after(Duration::from_millis(10)).await;
    }
}

/// Send `ArmFailSafe`, and return the error code of the response.
async fn arm(exchange: Exchange<'_>) -> Result<CommissioningErrorEnum, Error> {
    let handle = exchange
        .general_commissioning()
        .arm_fail_safe(0, |req| req.expiry_length_seconds(60)?.breadcrumb(1)?.end())
        .await?;

    let code = handle.response()?.error_code()?;
    handle.complete().await?;

    Ok(code)
}

fn run<C: Crypto>(im: &E2eRunner<C>, test: impl Future<Output = Result<(), Error>>) {
    im.add_default_acl();

    block_on(select(im.run(im.handler()), test).coalesce()).unwrap()
}

fn makes_room_at_once<C: Crypto>(im: E2eRunner<C>, addr: Address) {
    run(&im, async {
        im.matter
            .open_basic_comm_window(900, test_only_crypto(), &())?;
        let (commissioner, node) = passcode_session(&im, 11, addr);
        arm_over(&im.matter, node, addr);

        assert_eq!(
            arm(im.initiate_exchange().await?).await?,
            CommissioningErrorEnum::BusyWithOtherAdmin
        );

        close(&im, commissioner).await?;

        wait_until("the fail-safe did not end", || !is_armed(&im.matter)).await;
        assert!(!has_session(&im.matter, node));
        assert_eq!(im.matter.with_state(|state| state.failsafe.breadcrumb()), 0);
        assert!(im
            .matter
            .with_state(|state| state.pase.comm_window().is_some()));

        // The window is still open, so the next commissioner is the one with the passcode
        let (next, _) = passcode_session(&im, 12, addr);
        assert_eq!(
            arm(exchange_over(&im, next)?).await?,
            CommissioningErrorEnum::OK
        );
        assert!(is_armed(&im.matter));

        Ok(())
    })
}

#[test]
fn a_closed_session_makes_room_at_once_over_the_network() {
    init_env_logger();

    let im = new_default_runner();
    let addr = im.peer_addr();
    makes_room_at_once(im, addr);
}

#[test]
fn a_closed_session_makes_room_at_once_over_ble() {
    init_env_logger();

    let im = new_default_btp_runner();
    let addr = im.peer_addr();
    makes_room_at_once(im, addr);
}

/// Neither another passcode session nor a CASE session ends the fail-safe.
#[test]
fn closing_another_session_keeps_the_fail_safe() {
    init_env_logger();

    let im = new_default_runner();
    let addr = im.peer_addr();

    run(&im, async {
        let (_, node) = passcode_session(&im, 11, addr);
        let (other, other_node) = passcode_session(&im, 12, addr);
        arm_over(&im.matter, node, addr);

        close(&im, other).await?;
        wait_until("the other session stayed", || {
            !has_session(&im.matter, other_node)
        })
        .await;

        // The CASE session of the runner
        let case = im.matter_client().with_state(|state| {
            state
                .sessions
                .iter()
                .find(|sess| matches!(sess.get_session_mode(), SessionMode::Case { .. }))
                .map(|sess| sess.id)
        });
        close(&im, case.unwrap()).await?;
        wait_until("the CASE session stayed", || {
            !im.matter.with_state(|state| {
                state
                    .sessions
                    .iter()
                    .any(|sess| matches!(sess.get_session_mode(), SessionMode::Case { .. }))
            })
        })
        .await;

        Timer::after(SETTLE).await;
        assert!(is_armed(&im.matter));
        assert!(has_session(&im.matter, node));
        assert_eq!(im.matter.with_state(|state| state.failsafe.breadcrumb()), 7);

        Ok(())
    })
}
