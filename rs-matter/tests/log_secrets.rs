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

//! Checks that the secrets which a node receives, sends and stores do not end up in its logs.
//!
//! A controller commissions an in-process device over loopback UDP, and then writes a group key
//! set and a node label and opens a commissioning window over CASE. Both log at `trace`, the
//! most verbose level. The secrets must be in the logs only with the feature `log-tlv-payload`.

#![cfg(all(feature = "std", feature = "async-io", target_os = "linux"))]

use core::future::Future;
use core::pin::pin;
use std::sync::Mutex;

use log::{LevelFilter, Log, Metadata, Record};

use rand_core::Rng;

use rs_matter::cert::gen::VALID_FOREVER;
use rs_matter::cert::{MAX_CERT_TLV_AND_ASN1_LEN, MAX_CERT_TLV_LEN};
use rs_matter::crypto::{
    test_only_crypto, CanonAeadKeyRef, CanonPkcSecretKey, Crypto, SecretKey, SigningSecretKey,
};
use rs_matter::dm::clusters::app::level_control::LevelControlHooks;
use rs_matter::dm::clusters::app::on_off::{self, test::TestOnOffDeviceLogic, OnOffHooks};
use rs_matter::dm::clusters::decl::administrator_commissioning::*;
use rs_matter::dm::clusters::decl::basic_information::*;
use rs_matter::dm::clusters::decl::group_key_management::*;
use rs_matter::dm::clusters::desc::{self, ClusterHandler as _};
use rs_matter::dm::devices::test::{TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter::dm::devices::DEV_TYPE_ON_OFF_LIGHT;
use rs_matter::dm::endpoints::ROOT_ENDPOINT_ID;
use rs_matter::dm::networks::SysNetifs;
use rs_matter::dm::{endpoints, Async, DataModel, Dataver, Endpoint, Node};
use rs_matter::error::Error;
use rs_matter::im::subscriptions::DEFAULT_MAX_SUBSCRIPTIONS;
use rs_matter::im::{ImClient as _, ImStatusCode, InteractionModel, InteractionModelState};
use rs_matter::onboard::cac::{IcacGenerator, RcacGenerator};
use rs_matter::onboard::noc::NocGenerator;
use rs_matter::onboard::{CommissionOptions, Commissioner};
use rs_matter::persist::DirKvBlobStore;
use rs_matter::respond::DefaultResponder;
use rs_matter::sc::pase::MAX_COMM_WINDOW_TIMEOUT_SECS;
use rs_matter::sc::ExchangeInitiator as _;
use rs_matter::tlv::{
    Nullable, OctetStr, Octets, OctetsArrayBuilder, OctetsBuilder, TLVTag, TLVWriteParent,
    TlvError, ToTLVArrayBuilder, ToTLVBuilder, Utf8StrArrayBuilder, Utf8StrBuilder,
};
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::network::{Address, NoNetwork, SocketAddr, SocketAddrV6};
use rs_matter::transport::MatterBuffers;
use rs_matter::utils::futures::{select, select3, Coalesce, Either};
use rs_matter::utils::storage::WriteBuf;
use rs_matter::utils::timers::{Duration, Timer};
use rs_matter::{clusters, devices, root_endpoint, Matter};

use crate::common::mdns::stub_mdns_resolver_txt;
use crate::common::{create_localhost_socket_pair, run_device_controller, run_with_transport};

#[allow(dead_code)]
mod common;

/// Passcode used by `TEST_DEV_COMM`
const TEST_PASSCODE: u32 = 20202021;

const FABRIC_ID: u64 = 1;
const CONTROLLER_NODE_ID: u64 = 112233;
const DEVICE_NODE_ID: u64 = 112234;
const ADMIN_VENDOR_ID: u16 = 0xFFF1;

const TIMEOUT_SECS: u64 = 30;

// The secrets, each with bytes that nothing else in the logs has in this order
const IPK: [u8; 16] = counting_from(0x61);
const EPOCH_KEY: [u8; 16] = counting_from(0x71);
const PAKE_VERIFIER: [u8; 97] = counting_from(0x81);
const BUILT_OCTETS: [u8; 16] = counting_from(0x91);
const BUILT_OCTETS_ARRAY: [u8; 16] = counting_from(0xa1);
const BUILT_VALUE: [u8; 16] = counting_from(0xb1);
const BUILT_VALUE_ARRAY: [u8; 16] = counting_from(0xc1);
const STORED: [u8; 16] = counting_from(0xd1);
const BUILT_UTF8: &str = "text-to-hide";
const BUILT_UTF8_ARRAY: &str = "text-in-array-to-hide";
/// Not a secret, but the data of an attribute write, which could be one.
const NODE_LABEL: &str = "label-to-hide";

type DeviceDmState = InteractionModelState<DEFAULT_MAX_SUBSCRIPTIONS, 0>;

/// `first`, `first + 1` and so on, starting over every 16 bytes.
const fn counting_from<const N: usize>(first: u8) -> [u8; N] {
    let mut bytes = [first; N];
    let mut i = 0;
    while i < N {
        bytes[i] = first + (i % 16) as u8;
        i += 1;
    }
    bytes
}

/// Collects all logs.
struct Logs(Mutex<String>);

impl Log for Logs {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &Record<'_>) {
        let line = format!("{}: {}\n", record.target(), record.args());
        self.0.lock().unwrap().push_str(&line);
    }

    fn flush(&self) {}
}

static LOGS: Logs = Logs(Mutex::new(String::new()));

/// The lines of `logs` with `bytes` in them, as decimal or hex numbers, whatever separates them.
/// The bytes of a pretty-printed slice are on lines of their own, so only the first line counts.
fn lines_with_bytes(logs: &str, bytes: &[u8]) -> Vec<String> {
    // Enough bytes to tell the secret, few enough for logs which wrap or shorten them
    let bytes = &bytes[..8];

    // All numbers in the logs, each with its line
    let numbers = logs
        .lines()
        .enumerate()
        .flat_map(|(line, text)| {
            text.split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|word| !word.is_empty())
                .map(move |word| (line, word.strip_prefix("0x").unwrap_or(word)))
        })
        .collect::<Vec<_>>();

    let decimal = bytes.iter().map(|b| b.to_string()).collect::<Vec<_>>();
    let hex = bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>();

    numbers
        .windows(bytes.len())
        .filter(|window| {
            [&decimal, &hex].iter().any(|secret| {
                window
                    .iter()
                    .zip(secret.iter())
                    .all(|((_, word), byte)| word.eq_ignore_ascii_case(byte))
            })
        })
        .map(|window| logs.lines().nth(window[0].0).unwrap().to_string())
        .collect()
}

const NODE: Node<'static> = Node {
    endpoints: &[
        root_endpoint!(eth),
        Endpoint::new(
            1,
            devices!(DEV_TYPE_ON_OFF_LIGHT),
            clusters!(desc::DescHandler::CLUSTER, TestOnOffDeviceLogic::CLUSTER),
        ),
    ],
};

fn data_model<'a, OH: OnOffHooks, LH: LevelControlHooks>(
    matter: &'a Matter<'a>,
    mut rand: impl Rng + Copy,
    on_off: &'a on_off::OnOffHandler<'a, OH, LH>,
) -> impl DataModel + 'a {
    (
        NODE,
        endpoints::EthSysHandlerBuilder::new()
            .netif_diag(&SysNetifs)
            .build(matter, rand)
            .chain(
                |e, c| e == 1 && c == desc::DescHandler::CLUSTER.id,
                Async(desc::DescHandler::new(Dataver::new_rand(&mut rand)).adapt()),
            )
            .chain(
                |e, c| e == 1 && c == TestOnOffDeviceLogic::CLUSTER.id,
                Async(on_off::HandlerAdaptor(on_off)),
            ),
    )
}

#[test]
fn test_secrets_are_not_logged() {
    log::set_logger(&LOGS).unwrap();
    log::set_max_level(LevelFilter::Trace);

    write_with_builders().unwrap();
    store_and_load();

    // A device plus a controller in one future need more than the default
    // 2 MiB stack.
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(|| futures_lite::future::block_on(run()).unwrap())
        .unwrap()
        .join()
        .unwrap();

    log::set_max_level(LevelFilter::Off);
    let logs = LOGS.0.lock().unwrap();

    // The commands themselves are in the logs, of the device and of the controller
    for command in ["AddNOC", "KeySetWrite", "OpenCommissioningWindow"] {
        assert!(logs.contains(command), "no log of {command}");
    }

    let logged = cfg!(feature = "log-tlv-payload");

    for (name, secret) in [
        ("IPK", &IPK[..]),
        ("epoch key", &EPOCH_KEY),
        ("PAKE verifier", &PAKE_VERIFIER),
        ("built octets", &BUILT_OCTETS),
        ("built array of octets", &BUILT_OCTETS_ARRAY),
        ("built value", &BUILT_VALUE),
        ("built array of values", &BUILT_VALUE_ARRAY),
        ("stored value", &STORED),
    ] {
        let lines = lines_with_bytes(&logs, secret);
        assert_eq!(!lines.is_empty(), logged, "{name} in the logs: {lines:#?}");
    }

    for text in [NODE_LABEL, BUILT_UTF8, BUILT_UTF8_ARRAY] {
        let lines = logs
            .lines()
            .filter(|line| line.contains(text))
            .collect::<Vec<_>>();
        assert_eq!(!lines.is_empty(), logged, "{text} in the logs: {lines:#?}");
    }
}

/// Write with each of the TLV builders for values, as a handler does for its reply.
fn write_with_builders() -> Result<(), TlvError> {
    let mut buf = [0; 256];
    let mut wb = WriteBuf::new(&mut buf);
    let parent = TLVWriteParent::new("Reply", &mut wb);
    let tag = &TLVTag::Anonymous;

    let parent = OctetsBuilder::new(parent, tag).set(Octets::new(&BUILT_OCTETS))?;
    let parent = OctetsArrayBuilder::new(parent, tag)?
        .push(Octets::new(&BUILT_OCTETS_ARRAY))?
        .end()?;
    let parent = Utf8StrBuilder::new(parent, tag).set(BUILT_UTF8)?;
    let parent = Utf8StrArrayBuilder::new(parent, tag)?
        .push(BUILT_UTF8_ARRAY)?
        .end()?;
    let parent = ToTLVBuilder::<_, [u8; 16]>::new(parent, tag).set(&BUILT_VALUE)?;
    ToTLVArrayBuilder::<_, [u8; 16]>::new(parent, tag)?
        .push(&BUILT_VALUE_ARRAY)?
        .end()?;

    Ok(())
}

fn store_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let store = DirKvBlobStore::new(dir.path().to_path_buf());

    store.store(1, &STORED).unwrap();
    // Check the logs of the load on their own
    let stored = std::mem::take(&mut *LOGS.0.lock().unwrap());
    store.load(1, &mut [0; 64]).unwrap();

    let mut logs = LOGS.0.lock().unwrap();
    assert_eq!(
        !lines_with_bytes(&logs, &STORED).is_empty(),
        cfg!(feature = "log-tlv-payload")
    );
    logs.insert_str(0, &stored);
}

async fn run() -> Result<(), Error> {
    let crypto = test_only_crypto();

    // ---- Device ----

    let device_matter = Matter::new(&TEST_DEV_DET, TEST_DEV_COMM, &TEST_DEV_ATT, 0);
    let mut rand = crypto.rand()?;
    let buffers: MatterBuffers = MatterBuffers::new();
    let state: DeviceDmState = InteractionModelState::new();
    let on_off_handler = on_off::OnOffHandler::new_standalone(
        Dataver::new_rand(&mut rand),
        1,
        rs_matter::persist::VENDOR_KEYS_START + 0x10,
        TestOnOffDeviceLogic::new(false),
    );
    // This store logs what it stores
    let dir = tempfile::tempdir().unwrap();
    let kv = device_matter.kv(DirKvBlobStore::new(dir.path().to_path_buf()));
    let dm = InteractionModel::new(
        &device_matter,
        &crypto,
        &buffers,
        data_model(&device_matter, rand, &on_off_handler),
        &kv,
        &state,
    );

    device_matter.open_basic_comm_window(MAX_COMM_WINDOW_TIMEOUT_SECS, &crypto, &())?;

    let responder = DefaultResponder::new(&dm);

    let (device_socket, ctrl_socket) = create_localhost_socket_pair();
    let SocketAddr::V6(device_addr) = device_socket.get_ref().local_addr()? else {
        panic!("expected an IPv6 device socket");
    };

    let device_fut = async {
        select3(
            device_matter.run(&crypto, &device_socket, &device_socket, NoNetwork),
            responder.run::<4, 4>(),
            dm.run(),
        )
        .coalesce()
        .await
    };

    // ---- Controller ----

    let ctrl_matter = Matter::new(&TEST_DEV_DET, TEST_DEV_COMM, &TEST_DEV_ATT, 0);
    let mdns_table = [(DEVICE_NODE_ID, device_addr)];

    let ctrl_fut = run_with_transport(
        ctrl_matter.run(&crypto, &ctrl_socket, &ctrl_socket, NoNetwork),
        async {
            match select(
                pin!(controller_flow(&ctrl_matter, &crypto, device_addr)),
                pin!(stub_mdns_resolver_txt(&ctrl_matter, &mdns_table, "")),
            )
            .await
            {
                Either::First(result) => result,
                Either::Second(_) => unreachable!("the stub resolver never returns"),
            }
        },
    );

    run_device_controller(device_fut, ctrl_fut).await
}

async fn controller_flow<C: Crypto>(
    matter: &Matter<'_>,
    crypto: &C,
    device_addr: SocketAddrV6,
) -> Result<(), Error> {
    // ---- Controller fabric: RCAC + ICAC chain, operational keypair, IPK ----

    let mut rcac_buf = [0u8; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut rcac_gen = RcacGenerator::new(&mut rcac_buf);
    let (rcac_priv, rcac) = rcac_gen.generate(crypto, FABRIC_ID, VALID_FOREVER)?;

    let mut icac_buf = [0u8; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut icac_gen = IcacGenerator::new(&mut icac_buf);
    let (icac_priv, icac) =
        icac_gen.generate(crypto, rcac_priv.reference(), rcac, VALID_FOREVER)?;
    drop(rcac_priv);

    let controller_secret_key = crypto.generate_secret_key()?;
    let mut controller_csr_buf = [0u8; 256];
    let controller_csr = controller_secret_key.csr(&mut controller_csr_buf)?;
    let mut controller_secret_key_canon = CanonPkcSecretKey::new();
    controller_secret_key.write_canon(&mut controller_secret_key_canon)?;

    let mut noc_buf = [0u8; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut noc_generator = NocGenerator::create(icac_priv.reference(), rcac, icac, &mut noc_buf)?;

    let controller_noc = noc_generator.generate(
        crypto,
        controller_csr,
        CONTROLLER_NODE_ID,
        &[],
        VALID_FOREVER,
    )?;

    let fab_idx = matter.with_state(|state| {
        state
            .fabrics
            .add(
                crypto,
                controller_secret_key_canon.reference(),
                rcac,
                controller_noc,
                icac,
                Some(CanonAeadKeyRef::new(&IPK)),
                ADMIN_VENDOR_ID,
                CONTROLLER_NODE_ID,
            )
            .map(|f| f.fab_idx())
    })?;

    // ---- AddNOC, with the IPK ----

    let mut commissioner_buf = [0u8; MAX_CERT_TLV_LEN];
    let mut commissioner = Commissioner::new(
        matter,
        crypto,
        fab_idx,
        &mut noc_generator,
        &mut commissioner_buf,
    );

    let opts = CommissionOptions {
        allow_test_attestation: true,
        ..Default::default()
    };

    let result = with_timeout(
        commissioner.commission(
            Address::Udp(SocketAddr::V6(device_addr)),
            TEST_PASSCODE,
            &opts,
            DEVICE_NODE_ID,
            VALID_FOREVER,
            &(),
        ),
        TIMEOUT_SECS,
        "commission()",
    )
    .await?;

    with_timeout(
        commissioner.complete_via_case(&result, &()),
        TIMEOUT_SECS,
        "complete_via_case()",
    )
    .await?;

    // ---- KeySetWrite, with an epoch key ----

    let exchange = Exchange::initiate(matter, crypto, fab_idx, DEVICE_NODE_ID).await?;

    with_timeout(
        async {
            exchange
                .group_key_management()
                .key_set_write(ROOT_ENDPOINT_ID, |req| {
                    req.group_key_set()?
                        .group_key_set_id(42)?
                        .group_key_security_policy(GroupKeySecurityPolicyEnum::TrustFirst)?
                        .epoch_key_0(Nullable::some(OctetStr::new(&EPOCH_KEY)))?
                        .epoch_start_time_0(Nullable::some(1))?
                        .epoch_key_1(Nullable::none())?
                        .epoch_start_time_1(Nullable::none())?
                        .epoch_key_2(Nullable::none())?
                        .epoch_start_time_2(Nullable::none())?
                        .group_key_multicast_policy(GroupKeyMulticastPolicyEnum::PerGroupID)?
                        .end()?
                        .end()
                })
                .await
        },
        TIMEOUT_SECS,
        "KeySetWrite",
    )
    .await?;

    // ---- A write of the node label ----

    let exchange = Exchange::initiate(matter, crypto, fab_idx, DEVICE_NODE_ID).await?;

    let handle = with_timeout(
        exchange.write_with(None, |req| {
            req.write_requests()?
                .basic_information_write()
                .node_label(ROOT_ENDPOINT_ID, NODE_LABEL)?
                .end()?
                .end()
        }),
        TIMEOUT_SECS,
        "write of NodeLabel",
    )
    .await?;
    for status in handle.response()?.write_responses.iter() {
        assert_eq!(status?.status.status, ImStatusCode::Success);
    }
    drop(handle);

    // ---- OpenCommissioningWindow, with a PAKE verifier ----

    let exchange = Exchange::initiate(matter, crypto, fab_idx, DEVICE_NODE_ID).await?;

    let chunk = with_timeout(
        exchange.invoke_with(Some(10_000), |req| {
            req.timed_request(true)?
                .invoke_requests()?
                .administrator_commissioning_inv()
                .open_commissioning_window(ROOT_ENDPOINT_ID)?
                .commissioning_timeout(300)?
                .pake_passcode_verifier(OctetStr::new(&PAKE_VERIFIER))?
                .discriminator(3840)?
                .iterations(1000)?
                .salt(OctetStr::new(&[0x55; 32]))?
                .end()?
                .end()?
                .end()?
                .end()
        }),
        TIMEOUT_SECS,
        "OpenCommissioningWindow",
    )
    .await?;
    chunk.complete().await?;

    Ok(())
}

async fn with_timeout<T, F>(fut: F, secs: u64, what: &str) -> Result<T, Error>
where
    F: Future<Output = Result<T, Error>>,
{
    let mut fut = pin!(fut);
    let mut timeout = pin!(Timer::after(Duration::from_secs(secs)));

    match select(&mut fut, &mut timeout).await {
        Either::First(result) => result,
        Either::Second(_) => panic!("{what} timed out after {secs}s"),
    }
}
