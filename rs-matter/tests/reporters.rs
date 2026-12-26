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

//! The reporters of the subscriptions, with the subscribers of one publisher
//! over an in-memory network.
//!
//! The publisher runs the e2e Interaction Model handler with several reporters
//! (`InteractionModel::run_with_reporters`), and has slow subscribers.
//!
//! What the tests prove:
//! - While the report to a subscriber that takes `SLOW_REPORT_SECS` for it is
//!   under way, a subscriber with a max interval shorter than that gets a change
//!   at once, gets its keep-alive reports within its max interval, and so keeps
//!   its subscription.
//! - While a report to one or the other of two slow subscribers is under way
//!   all the time and single attributes keep changing, every report carries the
//!   attributes which changed, and no others.

#![cfg(all(feature = "std", feature = "async-io"))]

use core::cell::RefCell;
use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use core::num::NonZeroU8;
use core::pin::pin;

use embassy_sync::channel::Channel as ChannelQueue;

use log::info;

use rs_matter::acl::{AclEntry, AuthMode};
use rs_matter::crypto::{test_only_crypto, Crypto};
use rs_matter::dm::clusters::app::on_off::{self, test::TestOnOffDeviceLogic};
use rs_matter::dm::clusters::basic_info::BasicInfoConfig;
use rs_matter::dm::devices::test::{TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter::dm::{AttrChangeNotifier, Dataver, Privilege};
use rs_matter::error::Error;
use rs_matter::im::{
    AttrPath, AttrResp, GenericPath, InteractionModel, InteractionModelState, OpCode,
    ReportDataResp, StatusResp, SubscribeResp, PROTO_ID_INTERACTION_MODEL,
};
use rs_matter::persist::DummyKvBlobStore;
use rs_matter::respond::DefaultResponder;
use rs_matter::sc::ExchangeInitiator as _;
use rs_matter::tlv::{FromTLV, TLVElement, TLVTag, ToTLV};
use rs_matter::transport::exchange::{Exchange, MessageMeta};
use rs_matter::transport::network::{
    Address, NetworkReceive, NetworkSend, NoNetwork, MAX_RX_PACKET_SIZE,
};
use rs_matter::transport::session::{NocCatIds, PeerMrpParams, ReservedSession, SessionMode};
use rs_matter::transport::MatterBuffers;
use rs_matter::utils::futures::{join_array, select, select3, Coalesce, Either, Either3};
use rs_matter::utils::storage::{self, WriteBuf};
use rs_matter::utils::sync::blocking::raw::MatterRawMutex;
use rs_matter::utils::timers::{Duration, Instant, Timer};
use rs_matter::{Matter, MATTER_PORT};

use crate::common::e2e::im::echo_cluster;
use crate::common::e2e::im::handler::E2eTestHandler;
use crate::common::e2e::im::{ReplyProcessor, TestReportDataMsg, TestSubscribeReq};
use crate::common::e2e::test::E2eTest;
use crate::common::e2e::tlv::TLVTest;
use crate::common::init_env_logger;

#[allow(dead_code)]
mod common;

/// Node ID of the publisher.
const PUBLISHER_NODE_ID: u64 = 123456;
/// Node ID of the first subscriber; the others follow.
const SUBSCRIBER_NODE_ID: u64 = 445566;

/// The subscribers: the fast one, the slow one, and another slow one.
const SUBSCRIBERS: usize = 3;
const FAST: usize = 0;
const SLOW: usize = 1;
const SLOW_TOO: usize = 2;

/// How long the slow subscriber takes to answer a report.
const SLOW_REPORT_SECS: u64 = 20;

/// The max interval of the fast subscriber's subscription: the shortest one the
/// publisher grants. The slow subscriber's report takes twice as long.
const SHORT_MAX_INT_SECS: u16 = 10;

/// The max interval of the slow subscriber's subscription: longer than its report takes.
const LONG_MAX_INT_SECS: u16 = 60;

/// Within which a change has to reach the fast subscriber. Far more than it takes
/// over the in-memory network, far less than the slow subscriber's report.
const PROMPT_SECS: u64 = 5;

/// Upper bound for the whole scenario.
const SCENARIO_TIMEOUT_SECS: u64 = 120;

/// `TEST_DEV_DET` with fast MRP intervals, granting max intervals from
/// `SHORT_MAX_INT_SECS` on.
const PUBLISHER_DEV_DET: BasicInfoConfig = BasicInfoConfig {
    sai: Some(50),
    sii: Some(50),
    min_subscription_max_interval_secs: SHORT_MAX_INT_SECS,
    ..TEST_DEV_DET
};

/// The address of the publisher.
const PUBLISHER_ADDR: Address = Address::Udp(SocketAddr::V4(SocketAddrV4::new(
    Ipv4Addr::new(10, 0, 0, 100),
    MATTER_PORT,
)));

/// The address of subscriber `index`.
fn subscriber_addr(index: usize) -> Address {
    Address::Udp(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(10, 0, 0, index as u8 + 1),
        MATTER_PORT,
    )))
}

/// A datagram and its sender.
type Datagram = (Address, storage::Vec<u8, MAX_RX_PACKET_SIZE>);

/// The datagrams a node has received and not read yet.
type Inbox = ChannelQueue<MatterRawMutex, Datagram, 32>;

/// Deliver `data` from `from` to `inbox`, unless the inbox is full.
fn post(inbox: &Inbox, from: Address, data: &[u8]) {
    let mut datagram = storage::Vec::new();
    datagram.extend_from_slice(data).unwrap();

    // Dropped if the inbox is full
    let _ = inbox.try_send((from, datagram));
}

/// The receiving end of a node: its inbox.
struct InboxRecv<'a>(&'a Inbox);

impl NetworkReceive for InboxRecv<'_> {
    async fn wait_available(&mut self) -> Result<(), Error> {
        self.0.ready_to_receive().await;

        Ok(())
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), Error> {
        let (from, datagram) = self.0.receive().await;

        buffer[..datagram.len()].copy_from_slice(&datagram);

        Ok((datagram.len(), from))
    }
}

/// The sending end of the publisher: into the inbox of the subscriber at the address.
struct ToSubscribers<'a>(&'a [Inbox; SUBSCRIBERS]);

impl NetworkSend for ToSubscribers<'_> {
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), Error> {
        let index = (0..SUBSCRIBERS)
            .find(|&index| subscriber_addr(index) == addr)
            .unwrap();

        post(&self.0[index], PUBLISHER_ADDR, data);

        Ok(())
    }
}

/// The sending end of a subscriber: into the inbox of the publisher.
struct ToPublisher<'a> {
    inbox: &'a Inbox,
    from: Address,
}

impl NetworkSend for ToPublisher<'_> {
    async fn send_to(&mut self, data: &[u8], _addr: Address) -> Result<(), Error> {
        post(self.inbox, self.from, data);

        Ok(())
    }
}

/// A `Matter` instance with a single fabric.
fn new_matter(dev_det: &'static BasicInfoConfig<'static>) -> Matter<'static> {
    let matter = Matter::new(dev_det, TEST_DEV_COMM, &TEST_DEV_ATT, MATTER_PORT);

    matter.with_state(|state| {
        state.fabrics.add_with_post_init(|_| Ok(())).unwrap();
    });

    matter.reset_transport().unwrap();

    matter
}

/// Add a keyless CASE-shaped session towards `remote_nodeid` at `peer_addr`, with
/// `sess_id` as its ID on both ends.
fn add_session(
    matter: &Matter<'_>,
    local_nodeid: u64,
    remote_nodeid: u64,
    sess_id: u16,
    peer_addr: Address,
) {
    let mut session = ReservedSession::reserve_now(matter.transport(), test_only_crypto()).unwrap();

    session
        .update(
            local_nodeid,
            remote_nodeid,
            sess_id,
            sess_id,
            peer_addr,
            SessionMode::Case {
                fab_idx: NonZeroU8::new(1).unwrap(),
                cat_ids: NocCatIds::default(),
            },
            None,
            None,
            None,
            None,
        )
        .unwrap();

    session
        .set_peer_mrp_params(&PeerMrpParams {
            sai: Some(50),
            sii: Some(50),
            sat: None,
        })
        .unwrap();

    session.complete();
}

/// The attribute which the subscribers subscribe to, and which the publisher
/// announces changes of.
const ATT1: u32 = echo_cluster::AttributesDiscriminants::Att1 as u32;

fn att1() -> GenericPath {
    GenericPath::new(Some(0), Some(echo_cluster::ID), Some(ATT1))
}

/// Send the test's input over `exchange` and validate the reply.
async fn run_im_test<T: E2eTest>(exchange: &mut Exchange<'_>, test: &T) -> Result<(), Error> {
    exchange
        .send_with(|_, wb| {
            let meta = test.fill_input(wb)?;

            Ok(Some(meta))
        })
        .await?;

    let rx = exchange.recv().await?;
    test.validate_result(rx.meta(), rx.payload())?;

    Ok(())
}

/// Open an exchange from `subscriber` to the publisher.
async fn initiate<'a>(subscriber: &'a Matter<'a>) -> Result<Exchange<'a>, Error> {
    Exchange::initiate(
        subscriber,
        test_only_crypto(),
        NonZeroU8::new(1).unwrap(),
        PUBLISHER_NODE_ID,
    )
    .await
}

/// Subscribe `subscriber` to the attribute, expecting the subscription to get the ID
/// `id` and the max interval `max_int_secs`.
async fn subscribe(
    subscriber: &Matter<'_>,
    id: u32,
    max_int_ceil: u16,
    max_int_secs: u16,
) -> Result<(), Error> {
    let input = [AttrPath::from_gp(&att1())];
    let expected = [attr_data_path!(att1(), Some(&0x1234u16))];

    let mut exchange = initiate(subscriber).await?;

    run_im_test(
        &mut exchange,
        &TLVTest::subscribe(
            TestSubscribeReq {
                min_int_floor: 0,
                max_int_ceil,
                ..TestSubscribeReq::reqs(&input)
            },
            TestReportDataMsg {
                subscription_id: Some(id),
                attr_reports: Some(&expected),
                ..Default::default()
            },
            ReplyProcessor::remove_attr_dataver,
        ),
    )
    .await?;

    run_im_test(
        &mut exchange,
        &TLVTest::subscribe_final(
            StatusResp::default(),
            SubscribeResp::new(id, max_int_secs),
            ReplyProcessor::none,
        ),
    )
    .await?;

    exchange.acknowledge().await
}

/// When the reports of a subscriber arrived, and of which subscription they were.
type Reports = RefCell<std::vec::Vec<(Instant, u32)>>;

/// Take the reports which the publisher sends to `subscriber`, one after the other,
/// and answer each with success, after `answer_after`.
async fn take_reports(
    subscriber: &Matter<'_>,
    answer_after: Duration,
    reports: &Reports,
) -> Result<(), Error> {
    loop {
        let mut exchange = Exchange::accept(subscriber.transport()).await?;

        {
            let rx = exchange.recv().await?;
            assert_eq!(rx.meta().proto_opcode, OpCode::ReportData as u8);

            // The subscription ID is the first field of a report
            let id = TLVElement::new(rx.payload())
                .structure()?
                .find_ctx(0)?
                .u32()?;

            reports.borrow_mut().push((Instant::now(), id));
        }

        // Acknowledged, but not answered yet
        exchange.acknowledge().await?;

        Timer::after(answer_after).await;

        let mut buf = [0; 16];
        let mut wb = WriteBuf::new(&mut buf);
        StatusResp::default().to_tlv(&TLVTag::Anonymous, &mut wb)?;

        exchange
            .send(
                MessageMeta::new(
                    PROTO_ID_INTERACTION_MODEL,
                    OpCode::StatusResponse as u8,
                    true,
                ),
                wb.as_slice(),
            )
            .await?;
    }
}

/// Wait until `subscriber` has got more than `seen` reports, and return when the
/// first of the new ones arrived.
async fn next_report(reports: &Reports, seen: usize) -> Instant {
    loop {
        if let Some((at, _)) = reports.borrow().get(seen) {
            break *at;
        }

        Timer::after(Duration::from_millis(10)).await;
    }
}

fn spawn_with_large_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

/// What a scenario works with: the subscribers, and the publisher's side of it.
struct Net<'a> {
    /// The subscribers, each with a session with the publisher.
    subscribers: &'a [Matter<'static>; SUBSCRIBERS],
    /// Tell the publisher that the attribute at `(endpoint, cluster, attribute)` changed.
    change: &'a dyn Fn(u16, u32, u32),
    /// Whether the publisher has a subscription of the subscriber, and is not
    /// reporting on it at this moment.
    has_subscription: &'a dyn Fn(usize) -> bool,
}

/// Run `scenario` with a publisher with `REPORTERS` reporters and the subscribers,
/// until it completes. Panics if it fails, or takes longer than
/// `SCENARIO_TIMEOUT_SECS`.
fn run_scenario<const REPORTERS: usize, F>(scenario: F)
where
    F: AsyncFnOnce(&Net<'_>) -> Result<(), Error> + Send + 'static,
{
    init_env_logger();

    spawn_with_large_stack(|| {
        let publisher = new_matter(&PUBLISHER_DEV_DET);
        let subscribers: [Matter<'static>; SUBSCRIBERS] =
            core::array::from_fn(|_| new_matter(&PUBLISHER_DEV_DET));

        for (index, subscriber) in subscribers.iter().enumerate() {
            let sess_id = index as u16 + 1;
            let subscriber_nodeid = SUBSCRIBER_NODE_ID + index as u64;

            add_session(
                &publisher,
                PUBLISHER_NODE_ID,
                subscriber_nodeid,
                sess_id,
                subscriber_addr(index),
            );
            add_session(
                subscriber,
                subscriber_nodeid,
                PUBLISHER_NODE_ID,
                sess_id,
                PUBLISHER_ADDR,
            );
        }

        // Admin rights for the subscribers
        let mut acl = AclEntry::new(None, Privilege::ADMIN, AuthMode::Case);
        for index in 0..SUBSCRIBERS {
            acl.add_subject(SUBSCRIBER_NODE_ID + index as u64).unwrap();
        }
        publisher.with_state(|state| {
            state
                .fabrics
                .fabric_mut(NonZeroU8::new(1).unwrap())
                .unwrap()
                .acl_add(acl)
                .unwrap();
        });

        let crypto = test_only_crypto();
        let buffers: MatterBuffers = MatterBuffers::new();
        let state = InteractionModelState::<SUBSCRIBERS, 0>::new();

        let mut rand = crypto.rand().unwrap();
        let on_off_handler = on_off::OnOffHandler::new_standalone(
            Dataver::new_rand(&mut rand),
            1,
            rs_matter::persist::VENDOR_KEYS_START + 0x10,
            TestOnOffDeviceLogic::new(false),
        );
        let handler = E2eTestHandler::new(&publisher, rand, on_off_handler);

        let kv = publisher.kv(DummyKvBlobStore);
        let im = InteractionModel::new(&publisher, &crypto, &buffers, &handler, &kv, &state);
        let responder = DefaultResponder::new(&im);

        let publisher_inbox = Inbox::new();
        let subscriber_inboxes: [Inbox; SUBSCRIBERS] = [const { Inbox::new() }; SUBSCRIBERS];

        let fab_idx = NonZeroU8::new(1).unwrap();
        let has_subscription = |index: usize| {
            state
                .subscriptions()
                .has_subscription_for(fab_idx, SUBSCRIBER_NODE_ID + index as u64)
        };
        let change = |endpoint, cluster, attr| im.notify_attr_changed(endpoint, cluster, attr);

        let net = Net {
            subscribers: &subscribers,
            change: &change,
            has_subscription: &has_subscription,
        };

        futures_lite::future::block_on(async {
            let publisher_run = publisher.run(
                &crypto,
                ToSubscribers(&subscriber_inboxes),
                InboxRecv(&publisher_inbox),
                NoNetwork,
            );
            let subscribers_run = join_array(core::array::from_fn::<_, SUBSCRIBERS, _>(|index| {
                subscribers[index].run(
                    &crypto,
                    ToPublisher {
                        inbox: &publisher_inbox,
                        from: subscriber_addr(index),
                    },
                    InboxRecv(&subscriber_inboxes[index]),
                    NoNetwork,
                )
            }));
            let publish = select(
                responder.run::<4, 1>(),
                im.run_with_reporters::<REPORTERS>(),
            )
            .coalesce();

            let mut nodes = pin!(select(select(publisher_run, subscribers_run), publish));
            let mut scenario = pin!(scenario(&net));
            let mut timeout = pin!(Timer::after(Duration::from_secs(SCENARIO_TIMEOUT_SECS)));

            match select3(&mut nodes, &mut scenario, &mut timeout).await {
                Either3::First(_) => panic!("A node or the publisher exited"),
                Either3::Second(result) => result.unwrap(),
                Either3::Third(_) => panic!("Scenario timed out after {SCENARIO_TIMEOUT_SECS}s"),
            }
        });
    });
}

/// A subscriber that takes `SLOW_REPORT_SECS` for a report holds up one reporter.
/// The subscriber with a max interval of half that time is reported to by the other
/// one meanwhile: it gets a change at once and its keep-alives in time, and still has
/// its subscription when the slow report is over.
///
/// With one reporter, the change and the keep-alives waited for the slow report, and
/// the subscription with the short max interval expired.
#[test]
fn test_slow_subscriber_does_not_hold_up_the_others() {
    // A reporter for the slow subscriber, and one for the fast one
    run_scenario::<2, _>(async |net: &Net<'_>| {
        let subscribers = net.subscribers;
        let change = || (net.change)(0, echo_cluster::ID, ATT1);

        let reports: [Reports; 2] = [const { RefCell::new(std::vec::Vec::new()) }; 2];

        let take_reports = select(
            take_reports(&subscribers[FAST], Duration::from_millis(0), &reports[FAST]),
            take_reports(
                &subscribers[SLOW],
                Duration::from_secs(SLOW_REPORT_SECS),
                &reports[SLOW],
            ),
        )
        .coalesce();

        let steps = async {
            subscribe(&subscribers[FAST], 1, 1, SHORT_MAX_INT_SECS).await?;
            subscribe(&subscribers[SLOW], 2, LONG_MAX_INT_SECS, LONG_MAX_INT_SECS).await?;

            info!("=== A change which the slow subscriber takes long for ===");
            change();

            let slow_since = next_report(&reports[SLOW], 0).await;
            next_report(&reports[FAST], 0).await;

            info!("=== A change while the report to the slow subscriber is under way ===");
            let seen = reports[FAST].borrow().len();
            let changed_at = Instant::now();
            change();

            let prompt = Duration::from_secs(PROMPT_SECS);
            let reported = select(next_report(&reports[FAST], seen), Timer::after(prompt));
            let Either::First(reported_at) = reported.await else {
                panic!("the change did not reach the fast subscriber within {PROMPT_SECS}s");
            };
            assert!(reported_at - changed_at < prompt);

            info!("=== Keep-alives while the report to the slow subscriber is under way ===");
            // Until the slow subscriber has answered, and the publisher has
            // begun its next report to it: of the second change
            next_report(&reports[SLOW], 1).await;

            assert!(
                Instant::now() - slow_since >= Duration::from_secs(SLOW_REPORT_SECS),
                "the slow subscriber was not slow"
            );
            // The subscription is in the publisher's table, but for the moments
            // in which it is being reported on
            let kept = async {
                while !(net.has_subscription)(FAST) {
                    Timer::after(Duration::from_millis(10)).await;
                }
            };
            let Either::First(()) = select(kept, Timer::after(prompt)).await else {
                panic!("the fast subscriber lost its subscription");
            };

            info!("=== A change after the slow report ===");
            let seen = reports[FAST].borrow().len();
            change();
            next_report(&reports[FAST], seen).await;

            Ok::<_, Error>(())
        };

        match select(steps, take_reports).await {
            Either::First(result) => result?,
            Either::Second(result) => panic!("a subscriber stopped taking reports: {result:?}"),
        }

        let fast = reports[FAST].borrow();

        assert!(
            fast.iter().all(|(_, id)| *id == 1),
            "the fast subscriber got reports of another subscription than its first: {fast:?}"
        );

        // No two reports to the fast subscriber are further apart than its max
        // interval: the keep-alives went out on time
        let longest = fast
            .windows(2)
            .map(|pair| pair[1].0 - pair[0].0)
            .max()
            .unwrap();

        assert!(
            longest < Duration::from_secs(SHORT_MAX_INT_SECS as u64),
            "the fast subscriber was without a report for {} ms",
            longest.as_millis()
        );

        // The change, and at least one keep-alive, during the slow report
        assert!(fast.len() >= 4, "reports to the fast subscriber: {fast:?}");

        Ok(())
    });
}

/// An attribute: its endpoint, its cluster and its ID.
type Attr = (u16, u32, u32);

/// The attributes of the reports of a subscriber, one list for each report.
type AttrReports = RefCell<std::vec::Vec<std::vec::Vec<Attr>>>;

/// Add the attributes of the report chunk `payload` to `attrs`, and return whether
/// more chunks follow.
fn report_attrs(payload: &[u8], attrs: &mut std::vec::Vec<Attr>) -> Result<bool, Error> {
    let report = ReportDataResp::from_tlv(&TLVElement::new(payload))?;

    if let Some(attr_reports) = report.attr_reports {
        for attr_report in attr_reports.iter() {
            let path = match attr_report? {
                AttrResp::Data(data) => data.path,
                AttrResp::Status(status) => status.path,
            };

            attrs.push((
                path.endpoint.unwrap(),
                path.cluster.unwrap(),
                path.attr.unwrap(),
            ));
        }
    }

    Ok(report.more_chunks.unwrap_or(false))
}

/// Answer what was received over `exchange` with success.
async fn send_success(exchange: &mut Exchange<'_>) -> Result<(), Error> {
    let mut buf = [0; 16];
    let mut wb = WriteBuf::new(&mut buf);
    StatusResp::default().to_tlv(&TLVTag::Anonymous, &mut wb)?;

    exchange
        .send(
            MessageMeta::new(
                PROTO_ID_INTERACTION_MODEL,
                OpCode::StatusResponse as u8,
                true,
            ),
            wb.as_slice(),
        )
        .await
}

/// Subscribe `subscriber` to all attributes of the publisher, and return the ones
/// of the priming report.
async fn subscribe_to_all(subscriber: &Matter<'_>) -> Result<std::vec::Vec<Attr>, Error> {
    let paths = [AttrPath::from_gp(&GenericPath::new(None, None, None))];
    let request = TestSubscribeReq {
        min_int_floor: 0,
        max_int_ceil: LONG_MAX_INT_SECS,
        ..TestSubscribeReq::reqs(&paths)
    };

    let mut exchange = initiate(subscriber).await?;

    exchange
        .send_with(|_, wb| {
            request.to_tlv(&TLVTag::Anonymous, &mut *wb)?;

            Ok(Some(MessageMeta::new(
                PROTO_ID_INTERACTION_MODEL,
                OpCode::SubscribeRequest as u8,
                true,
            )))
        })
        .await?;

    let mut attrs = std::vec::Vec::new();

    loop {
        {
            let rx = exchange.recv().await?;

            if rx.meta().proto_opcode == OpCode::SubscribeResponse as u8 {
                break;
            }

            assert_eq!(rx.meta().proto_opcode, OpCode::ReportData as u8);
            report_attrs(rx.payload(), &mut attrs)?;
        }

        send_success(&mut exchange).await?;
    }

    exchange.acknowledge().await?;

    Ok(attrs)
}

/// Take the reports which the publisher sends to `subscriber`, one after the other,
/// and note the attributes of each. The last chunk of a report is answered when
/// `hold` completes.
async fn take_attr_reports<H>(
    subscriber: &Matter<'_>,
    hold: H,
    reports: &AttrReports,
) -> Result<(), Error>
where
    H: AsyncFn(),
{
    loop {
        let mut exchange = Exchange::accept(subscriber.transport()).await?;
        let mut attrs = std::vec::Vec::new();

        loop {
            let more = {
                let rx = exchange.recv().await?;
                assert_eq!(rx.meta().proto_opcode, OpCode::ReportData as u8);

                report_attrs(rx.payload(), &mut attrs)?
            };

            if !more {
                break;
            }

            send_success(&mut exchange).await?;
        }

        reports.borrow_mut().push(attrs);

        // Acknowledged, but not answered yet
        exchange.acknowledge().await?;

        hold().await;

        send_success(&mut exchange).await?;
    }
}

/// How many attributes change in turn. More than the publisher remembers changes
/// of (`MAX_CHANGED_ATTRS`) before it starts to merge them into changes of whole
/// clusters and endpoints.
const CHANGING_ATTRS: usize = 21;

/// How often each of them changes.
const CHANGE_ROUNDS: usize = 4;

/// How many changes are made while the slow subscriber answers one report.
const SLOW_REPORT_CHANGES: usize = 4;

/// Single attributes of many clusters change one after the other, all the time.
/// One subscriber takes each report at once. The second one takes as long for a
/// report as `SLOW_REPORT_CHANGES` changes take. The third one answers a report when
/// the next report to the second one has begun. So a report to one of the two is
/// under way at any time.
///
/// Every report to every subscriber carries attributes which changed, and no others,
/// and a report to the fast subscriber carries the one that just changed.
///
/// When the publisher kept every change for as long as any report was under way, its
/// table of changes filled up, the changes were merged into changes of whole clusters,
/// and every report carried all attributes of those.
#[test]
fn test_slow_subscriber_does_not_turn_changes_into_full_reports() {
    // A reporter for each subscriber
    run_scenario::<SUBSCRIBERS, _>(async |net: &Net<'_>| {
        let subscribers = net.subscribers;

        let reports: [AttrReports; SUBSCRIBERS] =
            [const { RefCell::new(std::vec::Vec::new()) }; SUBSCRIBERS];
        let changes = core::cell::Cell::new(0);

        let at_once = async || ();
        let after_changes = async || {
            let until = changes.get() + SLOW_REPORT_CHANGES;

            while changes.get() < until {
                Timer::after(Duration::from_millis(5)).await;
            }
        };

        let after_slow_report = async || {
            let seen = reports[SLOW].borrow().len();

            while reports[SLOW].borrow().len() == seen {
                Timer::after(Duration::from_millis(5)).await;
            }
        };

        let take_reports = select3(
            take_attr_reports(&subscribers[FAST], at_once, &reports[FAST]),
            take_attr_reports(&subscribers[SLOW], after_changes, &reports[SLOW]),
            take_attr_reports(
                &subscribers[SLOW_TOO],
                after_slow_report,
                &reports[SLOW_TOO],
            ),
        )
        .coalesce();

        let steps = async {
            let mut all = std::vec::Vec::new();
            for subscriber in subscribers {
                all = subscribe_to_all(subscriber).await?;
            }

            // The first two attributes of every cluster, which all have more
            let mut changing = std::vec::Vec::<Attr>::new();
            for attr in &all {
                let of_cluster = |other: &&Attr| (other.0, other.1) == (attr.0, attr.1);

                if changing.iter().filter(of_cluster).count() < 2 {
                    assert!(all.iter().filter(of_cluster).count() > 2);
                    changing.push(*attr);
                }
            }
            changing.truncate(CHANGING_ATTRS);
            assert_eq!(changing.len(), CHANGING_ATTRS);

            let prompt = Duration::from_secs(PROMPT_SECS);

            for round in 0..CHANGE_ROUNDS {
                info!("=== Round {round} of the changes ===");

                for attr in &changing {
                    let seen = reports[FAST].borrow().len();

                    (net.change)(attr.0, attr.1, attr.2);
                    changes.set(changes.get() + 1);

                    // The fast subscriber has got it before the next one changes
                    let reported = async {
                        while !reports[FAST].borrow()[seen..]
                            .iter()
                            .any(|report| report.contains(attr))
                        {
                            Timer::after(Duration::from_millis(5)).await;
                        }
                    };
                    let Either::First(()) = select(reported, Timer::after(prompt)).await else {
                        panic!("the change of {attr:?} did not reach the fast subscriber");
                    };
                }
            }

            Ok::<_, Error>(changing)
        };

        let changing = match select(steps, take_reports).await {
            Either::First(result) => result?,
            Either::Second(result) => panic!("a subscriber stopped taking reports: {result:?}"),
        };

        for (index, reports) in reports.iter().enumerate() {
            let reports = reports.borrow();

            for report in reports.iter() {
                let unchanged = report
                    .iter()
                    .filter(|attr| !changing.contains(attr))
                    .collect::<std::vec::Vec<_>>();

                assert!(
                    unchanged.is_empty(),
                    "a report to subscriber {index} carries {} attributes, of which {} did not \
                     change: {unchanged:?}",
                    report.len(),
                    unchanged.len()
                );

                if index == FAST {
                    assert_eq!(
                        report.len(),
                        1,
                        "a report to subscriber {index}: {report:?}"
                    );
                }
            }
        }

        // The slow subscribers took their share of reports
        for index in [SLOW, SLOW_TOO] {
            let slow = reports[index].borrow();
            assert!(slow.len() >= 4, "reports to subscriber {index}: {slow:?}");
        }

        Ok(())
    });
}
