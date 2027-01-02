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

//! A commissioner whose BLE link is gone.

use rs_matter::crypto::test_only_crypto;
use rs_matter::dm::clusters::gen_comm::{CommissioningErrorEnum, GeneralCommissioningClient as _};
use rs_matter::error::Error;
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::network::{Address, BtAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use rs_matter::transport::session::{ReservedSession, SessionMode};
use rs_matter::utils::futures::{block_on, select, Coalesce};
use rs_matter::utils::timers::{Duration, Instant, Timer};
use rs_matter::Matter;

use crate::common::e2e::{new_default_btp_runner, new_default_runner, TEST_PEER_BTP_ADDR};
use crate::common::init_env_logger;

const LINK: BtAddr = BtAddr([6, 0, 0, 0, 0, 1]);
const NEXT_LINK: BtAddr = BtAddr([6, 0, 0, 0, 0, 2]);
const ON_NETWORK: Address =
    Address::Udp(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5541)));

/// The longest an early end may take: far from the 60 seconds of the fail-safe.
const AT_ONCE: Duration = Duration::from_secs(5);

/// Set up a PASE session of `matter` with the peer at `addr`, and arm the fail-safe
/// over it if `arm`.
fn passcode_session(matter: &Matter<'_>, number: u16, addr: Address, arm: bool) {
    let mode = SessionMode::Pase { fab_idx: 0 };

    let mut session = ReservedSession::reserve_now(matter.transport(), test_only_crypto()).unwrap();
    session
        .update(
            0,
            0,
            number,
            number,
            addr,
            mode.clone(),
            None,
            None,
            None,
            None,
        )
        .unwrap();
    let id = session.id();
    session.complete();

    if arm {
        matter.with_state(|state| {
            state
                .failsafe
                .arm_over(id, addr.btp().map(|addr| addr.0), 60, 7, &mode, false)
                .unwrap()
        });
    }
}

fn sessions_with(matter: &Matter<'_>, addr: Address) -> usize {
    matter.with_state(|state| {
        state
            .sessions
            .iter()
            .filter(|sess| sess.get_peer_addr() == addr)
            .count()
    })
}

fn is_armed(matter: &Matter<'_>) -> bool {
    matter.with_state(|state| state.failsafe.is_armed())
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

/// The next one that wants the fail-safe gets it at once, rather than when the time of the
/// abandoned attempt has run out.
#[test]
fn an_abandoned_attempt_makes_room_at_once() {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();
    let handler = im.handler();

    block_on(
        select(im.run(handler), async {
            passcode_session(&im.matter, 11, Address::Btp(LINK), true);

            assert_eq!(
                arm(im.initiate_exchange().await?).await?,
                CommissioningErrorEnum::BusyWithOtherAdmin
            );

            // The end of another link is not about it
            im.matter.link_lost(NEXT_LINK, false);
            Timer::after(Duration::from_millis(100)).await;
            assert!(is_armed(&im.matter));
            assert_eq!(sessions_with(&im.matter, Address::Btp(LINK)), 1);

            im.matter.link_lost(LINK, false);
            assert_eq!(sessions_with(&im.matter, Address::Btp(LINK)), 0);

            let deadline = Instant::now() + AT_ONCE;
            while is_armed(&im.matter) {
                assert!(Instant::now() < deadline, "the fail-safe did not end");
                Timer::after(Duration::from_millis(10)).await;
            }
            assert_eq!(im.matter.with_state(|state| state.failsafe.breadcrumb()), 0);

            assert_eq!(
                arm(im.initiate_exchange().await?).await?,
                CommissioningErrorEnum::OK
            );

            // Word of the old link that comes late does not end the new attempt
            im.matter.link_lost(LINK, false);
            Timer::after(Duration::from_millis(100)).await;
            assert!(is_armed(&im.matter));

            Ok(())
        })
        .coalesce(),
    )
    .unwrap()
}

/// The unsecured session of a handshake goes with its link, and only with its own.
#[test]
fn a_handshake_loses_its_session_with_its_link() {
    init_env_logger();

    let im = new_default_runner();

    for addr in [Address::Btp(LINK), Address::Btp(NEXT_LINK), ON_NETWORK] {
        let mut session =
            ReservedSession::reserve_now(im.matter.transport(), test_only_crypto()).unwrap();
        session
            .update(
                0,
                0,
                0,
                0,
                addr,
                SessionMode::PlainText,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        session.complete();
    }

    im.matter.link_lost(LINK, false);

    assert_eq!(sessions_with(&im.matter, Address::Btp(LINK)), 0);
    assert_eq!(sessions_with(&im.matter, Address::Btp(NEXT_LINK)), 1);
    assert_eq!(sessions_with(&im.matter, ON_NETWORK), 1);
}

/// As long as another PASE session may use the fail-safe, it stays.
#[test]
fn another_passcode_session_keeps_the_fail_safe() {
    init_env_logger();

    let im = new_default_runner();
    let handler = im.handler();

    block_on(
        select(im.run(handler), async {
            passcode_session(&im.matter, 11, Address::Btp(LINK), true);
            passcode_session(&im.matter, 12, ON_NETWORK, false);

            im.matter.link_lost(LINK, false);
            Timer::after(Duration::from_millis(100)).await;

            assert!(is_armed(&im.matter));
            assert_eq!(sessions_with(&im.matter, Address::Btp(LINK)), 0);
            assert_eq!(sessions_with(&im.matter, ON_NETWORK), 1);

            Ok(())
        })
        .coalesce(),
    )
    .unwrap()
}

/// A fail-safe that `ArmFailSafe` armed over CASE stays, also if that session ran over the link.
#[test]
fn a_fail_safe_armed_over_case_stays() {
    init_env_logger();

    let im = new_default_btp_runner();
    im.add_default_acl();
    let handler = im.handler();

    block_on(
        select(im.run(handler), async {
            assert_eq!(
                arm(im.initiate_exchange().await?).await?,
                CommissioningErrorEnum::OK
            );

            im.matter.link_lost(TEST_PEER_BTP_ADDR, false);
            Timer::after(Duration::from_millis(100)).await;

            assert!(is_armed(&im.matter));
            assert_eq!(
                sessions_with(&im.matter, Address::Btp(TEST_PEER_BTP_ADDR)),
                0
            );

            Ok(())
        })
        .coalesce(),
    )
    .unwrap()
}
