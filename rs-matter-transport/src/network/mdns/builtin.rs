/*
 *
 *    Copyright (c) 2025-2026 Project CHIP Authors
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

//! The built-in mDNS implementation of `rs-matter`.
//!
//! Can be used on any OS / platform, as long as the platform-specific mDNS implementation
//! (if there is one) is stopped and not running on the mDNS port 5353.

use core::future::{pending, Future};
use core::net::IpAddr;
use core::pin::pin;

use domain::base::Message;

use rand_core::Rng;

use crate::crypto::Crypto;
use crate::error::{Error, ErrorCode};
use crate::fabric::MAX_FABRICS;
use crate::network::mdns::{MDNS_IPV4_BROADCAST_ADDR, MDNS_IPV6_BROADCAST_ADDR, MDNS_PORT};
use crate::network::{
    Address, Ipv4Addr, NetworkReceive, NetworkSend, SocketAddr, SocketAddrV4, SocketAddrV6,
};
use crate::utils::futures::{select, select4, select_array, Coalesce, Either};
use crate::utils::init::{init, init_array_from_fn, Init};
use crate::utils::storage::pooled::Buffers;
use crate::utils::storage::{String, Vec};
use crate::utils::sync::{IfMultiMutex, IfMultiMutexGuard, IfMutex, Signal};
use crate::utils::timers::{Duration, Timer};
use crate::MdnsResponder;
use crate::TransportHost;

use super::{MatterLocalService, MdnsLocalService};

pub use query::{build_browse_query, build_resolve_query, parse_into_answer};
pub use respond::{Host, RespondMode};

use types::NameSlice;

mod query;
mod respond;
mod types;

const MAX_SERVICES: usize = MAX_FABRICS + 1;

/// The TTL of the records announced and answered with.
const TTL_SECS: u32 = 120;

/// Map the `domain` errors which mean that the buffer is too small
fn buffer_too_small<E>(_: E) -> Error {
    ErrorCode::BufferTooSmall.into()
}

/// Map the other `domain` errors
fn mdns_error<E>(_: E) -> Error {
    ErrorCode::MdnsError.into()
}

/// How many times the services are announced, at startup and on a change.
const ANNOUNCEMENTS: u8 = 2;

/// The interval between those announcements.
const ANNOUNCE_INTERVAL_SECS: u64 = 1;

/// A built-in mDNS responder for Matter, utilizing a custom mDNS protocol implementation.
///
/// `no_std` and `no-alloc` and thus suitable for MCUs as well when there is no running mDNS service as part of the OS,
///
/// It answers for one node; [`SharedBuiltinMdns`] answers for several nodes on the same host.
pub struct BuiltinMdns {
    services_cur: Services,
    services_new: Services,
}

impl BuiltinMdns {
    /// Create a new instance of the built-in mDNS responder.
    pub const fn new() -> Self {
        Self {
            services_cur: Vec::new(),
            services_new: Vec::new(),
        }
    }

    /// Return an in-place initializer for the built-in mDNS responder.
    pub fn init() -> impl Init<Self> {
        init!(Self {
            services_cur <- Vec::init(),
            services_new <- Vec::init(),
        })
    }

    /// Run the built-in mDNS responder + querier.
    ///
    /// On a single shared socket, this concurrently:
    /// - broadcasts the local Matter services and answers inbound queries about them,
    /// - services [`Transport::resolve`](crate::Transport::resolve) requests, and
    /// - services [`Transport::browse`](crate::Transport::browse)
    ///   requests,
    ///
    /// firing the corresponding mDNS query and depositing the parsed answers back
    /// for the awaiting caller.
    ///
    /// # Arguments
    /// * `send` - An object implementing the `NetworkSend` trait for sending mDNS packets.
    /// * `recv` - An object implementing the `NetworkReceive` trait for receiving mDNS packets.
    /// * `host` - A reference to the `Host` instance that provides basic mDNS host information.
    /// * `ipv4_interface` - An optional IPv4 address for the interface to use for mDNS broadcasts.
    /// * `ipv6_interface` - An optional IPv6 interface index for the interface to use for mDNS broadcasts.
    /// * `matter` - The Matter instance whose services to publish / whose resolve+browse to service.
    /// * `crypto` - The crypto backend (used for randomized send delays).
    #[allow(clippy::too_many_arguments)]
    pub async fn run<S, R, C>(
        &mut self,
        send: S,
        recv: R,
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        node: &dyn TransportHost,
        crypto: C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        R: NetworkReceive,
        C: Crypto,
    {
        load_services(node, &mut self.services_cur)?;
        self.services_new.clear();

        // Its waiters are the branches of the `select4` below, so they share one waker.
        let send = IfMutex::new((send, &mut self.services_new));

        let responder = node.transport().mdns_responder();

        let mut broadcast = pin!(Self::broadcast(
            &send,
            &mut self.services_cur,
            host,
            ipv4_interface,
            ipv6_interface,
            node,
            &crypto
        ));
        let mut respond = pin!(Self::respond(
            &send,
            recv,
            host,
            ipv4_interface,
            ipv6_interface,
            node,
            &crypto,
        ));
        let mut resolve = pin!(Self::resolve(
            &send,
            ipv4_interface,
            ipv6_interface,
            &responder,
            node,
            &crypto,
        ));
        let mut browse = pin!(Self::browse(
            &send,
            ipv4_interface,
            ipv6_interface,
            &responder,
            node,
            &crypto,
        ));

        select4(&mut broadcast, &mut respond, &mut resolve, &mut browse)
            .coalesce()
            .await
    }

    /// MdnsLocalService `Transport::resolve` requests: pick up a pending resolve request
    /// and emit the corresponding mDNS query on the shared socket.
    async fn resolve<S, C>(
        send: &IfMutex<(S, &mut Services)>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        responder: &MdnsResponder<'_>,
        node: &dyn TransportHost,
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        C: Crypto,
    {
        loop {
            let service = responder.wait_resolve_request().await;

            // Compose the instance name straight from labels (a tiny buffer for
            // the variable hex label; the rest are static `&str`s) - no full-name
            // buffer + re-parse.
            let mut label = String::<33>::new();
            let name = NameSlice::new(service.query_name_labels(&mut label));

            // A small random delay before sending, as per spec (collision avoidance).
            rand_delay(crypto)?.await;

            let mut send_guard = send.lock().await;
            let send = &mut send_guard.0;

            // Acquire the Matter transport TX buffer only for the duration of
            // this one query, so as not to starve the Matter send loop.
            let tx_buf = node.transport().tx_buffer();
            let mut tx_buf = tx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
            let buf = &mut *tx_buf;

            let len = build_resolve_query(&name, buf)?;

            for addr in broadcast_addrs(ipv4_interface, ipv6_interface) {
                if let Err(e) = send.send_to(&buf[..len], Address::Udp(addr)).await {
                    warn!("Failed to send mDNS query to {}: {}", addr, e);
                } else {
                    debug!("Sent mDNS resolve query {} to {}", name, addr);
                }
            }
        }
    }

    /// Serve browse requests: pick up a pending one and emit the corresponding
    /// mDNS query on the shared socket, narrowed to the most selective subtype
    /// (see [`MdnsBrowseQuery::service_type`](super::MdnsBrowseQuery::service_type));
    /// the responder then deposits the answers.
    async fn browse<S, C>(
        send: &IfMutex<(S, &mut Services)>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        responder: &MdnsResponder<'_>,
        node: &dyn TransportHost,
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        C: Crypto,
    {
        loop {
            let query = responder.wait_browse_request().await;

            // A small random delay before sending, as per spec (collision avoidance).
            rand_delay(crypto)?.await;

            let mut send_guard = send.lock().await;
            let send = &mut send_guard.0;

            let tx_buf = node.transport().tx_buffer();
            let mut tx_buf = tx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
            let buf = &mut *tx_buf;

            // Compose the browse name straight from labels: the most-selective
            // subtype (a tiny buffer) under `_sub.<service>.local`, or the bare
            // service type for an unfiltered browse - no full-name buffer.
            let [service, protocol] = query.base_service_labels();
            let mut sbuf = String::<24>::new();
            let len = if let Some(sub) = query.subtype(&mut sbuf) {
                build_browse_query(
                    NameSlice::new([sub, "_sub", service, protocol, "local"]),
                    buf,
                )?
            } else {
                build_browse_query(NameSlice::new([service, protocol, "local"]), buf)?
            };

            for addr in broadcast_addrs(ipv4_interface, ipv6_interface) {
                if let Err(e) = send.send_to(&buf[..len], Address::Udp(addr)).await {
                    warn!("Failed to send mDNS browse query to {}: {}", addr, e);
                } else {
                    debug!("Sent mDNS browse query to {}", addr);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn broadcast<S, C>(
        send: &IfMutex<(S, &mut Services)>,
        services_cur: &mut Services,
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        node: &dyn TransportHost,
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        C: Crypto,
    {
        // The services are announced at startup and whenever they change -
        // twice, a second apart (RFC 6762 section 8.3) - and not otherwise:
        // queriers refresh their caches by themselves, and a device that sleeps
        // is not woken up to re-announce.
        let mut announcements = ANNOUNCEMENTS;

        loop {
            announce(
                send,
                |services| &mut **services,
                services_cur,
                host,
                ipv4_interface,
                ipv6_interface,
                node,
                crypto,
            )
            .await?;

            announcements -= 1;

            if announcements > 0 {
                let changed = node.transport().wait_mdns();
                let next = Timer::after(Duration::from_secs(ANNOUNCE_INTERVAL_SECS));

                if let Either::First(()) = select(changed, next).await {
                    announcements = ANNOUNCEMENTS;
                }
            } else {
                node.transport().wait_mdns().await;
                announcements = ANNOUNCEMENTS;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn respond<S, R, C>(
        send: &IfMutex<(S, &mut Services)>,
        mut recv: R,
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        node: &dyn TransportHost,
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        R: NetworkReceive,
        C: Crypto,
    {
        loop {
            recv.wait_available().await?;

            let (addr, deferred) = {
                // NOTE: We only hold the Matter transport RX buffer for the
                // duration of the `recv_from` + per-service response
                // dispatch, and nothing in there waits for a random delay:
                // no Matter message is received meanwhile. The TX buffer is
                // taken per-send by `respond_one` so the Matter IM responder
                // can interleave with us. See the matching change in
                // `broadcast_one` for why this matters (TC_IDM_1_2 flake).
                let rx_buf = node.transport().rx_buffer();
                let mut rx_buf = rx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
                let rx_buf = &mut *rx_buf;

                let (len, addr) = recv.recv_from(rx_buf).await?;
                let packet = &rx_buf[..len];

                if deposit(packet, host, ipv6_interface, &[node]) {
                    continue;
                }

                let deferred = respond_services(
                    send,
                    |services| &mut **services,
                    addr,
                    packet,
                    true,
                    host,
                    ipv4_interface,
                    ipv6_interface,
                    node,
                )
                .await?;

                (addr, deferred)
            };

            if deferred {
                let mut query = [0; DNS_SD_QUERY_LEN];
                let query = delayed_dns_sd_query(&mut query, crypto).await?;

                respond_services(
                    send,
                    |services| &mut **services,
                    addr,
                    query,
                    false,
                    host,
                    ipv4_interface,
                    ipv6_interface,
                    node,
                )
                .await?;
            }
        }
    }
}

impl Default for BuiltinMdns {
    fn default() -> Self {
        Self::new()
    }
}

/// A built-in mDNS responder for up to `N` Matter nodes on the same host, such
/// as several bridges of one device.
///
/// The same as [`BuiltinMdns`], for all nodes, under the same host name and
/// addresses, on one socket. The nodes listen on different ports.
///
/// Each node calls [`Self::run`] with the same socket, and is served for as
/// long as it runs. One of them at a time operates the socket for all of them;
/// when it stops, another one takes over. As that one may still use a node
/// which has just left, the nodes outlive the responder (`'a`).
pub struct SharedBuiltinMdns<'a, const N: usize> {
    // Its only waiter is the node whose turn it is
    registry: Signal<Registry<'a, N>>,
    // Its waiters are the nodes, which may run in different tasks
    turn: IfMultiMutex<SlotServices<'a, N>>,
}

impl<'a, const N: usize> SharedBuiltinMdns<'a, N> {
    /// Create a new instance of the shared built-in mDNS responder.
    pub const fn new() -> Self {
        Self {
            registry: Signal::new(Registry::new()),
            turn: IfMultiMutex::new(SlotServices::new()),
        }
    }

    /// Return an in-place initializer for the shared built-in mDNS responder.
    pub fn init() -> impl Init<Self> {
        init!(Self {
            registry: Signal::new(Registry::new()),
            turn <- IfMultiMutex::init(SlotServices::init()),
        })
    }

    /// Run the built-in mDNS responder + querier for `node`, and when it is its
    /// turn, for all nodes.
    ///
    /// The same as [`BuiltinMdns::run`], with the same `send` and `recv` for all
    /// nodes. `node` is served for as long as this future runs.
    #[allow(clippy::too_many_arguments)]
    pub async fn run<S, R, C>(
        &self,
        send: S,
        recv: R,
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        node: &'a dyn TransportHost,
        crypto: C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        R: NetworkReceive,
        C: Crypto,
    {
        let mut turn = self.wait_turn(node).await?;

        turn.run(send, recv, host, ipv4_interface, ipv6_interface, crypto)
            .await
    }

    /// Register `node`, and wait until it is its turn to run the responder for
    /// all nodes.
    ///
    /// For callers that bind the socket only once it is their turn; the others
    /// use [`Self::run`]. `node` is served for as long as this future or the
    /// returned turn lives.
    pub async fn wait_turn(
        &self,
        node: &'a dyn TransportHost,
    ) -> Result<SharedBuiltinMdnsTurn<'_, 'a, N>, Error> {
        let registration = self.register(node)?;
        let services = self.turn.lock().await;

        Ok(SharedBuiltinMdnsTurn {
            registration,
            services,
            node,
        })
    }

    /// Register `node` in a free slot, until the returned registration is dropped
    fn register(&self, node: &'a dyn TransportHost) -> Result<Registration<'_, 'a, N>, Error> {
        let slot = self.registry.modify(|registry| {
            let slot = registry.nodes.iter().position(Option::is_none);

            if let Some(slot) = slot {
                registry.nodes[slot] = Some(node);
                registry.changed = true;
            }

            (slot.is_some(), slot)
        });

        let slot = slot.ok_or(ErrorCode::ResourceExhausted)?;

        Ok(Registration {
            registry: &self.registry,
            slot,
        })
    }
}

impl<const N: usize> Default for SharedBuiltinMdns<'_, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// The turn of a node to run a [`SharedBuiltinMdns`] responder for all nodes,
/// from [`SharedBuiltinMdns::wait_turn`].
pub struct SharedBuiltinMdnsTurn<'r, 'a, const N: usize> {
    // Dropped before `services`, so that the next turn does not find the node
    registration: Registration<'r, 'a, N>,
    services: IfMultiMutexGuard<'r, SlotServices<'a, N>>,
    node: &'a dyn TransportHost,
}

impl<'a, const N: usize> SharedBuiltinMdnsTurn<'_, 'a, N> {
    /// Run the responder + querier for all registered nodes.
    ///
    /// The same as [`BuiltinMdns::run`], for each of the nodes. The mDNS
    /// packets are received into the RX buffer of the node of this turn, and
    /// each node's own TX buffer sends what is about it.
    pub async fn run<S, R, C>(
        &mut self,
        mut send: S,
        mut recv: R,
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        crypto: C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        R: NetworkReceive,
        C: Crypto,
    {
        const { core::assert!(N > 0, "No nodes") };

        let registry = self.registration.registry;

        loop {
            // Serve the nodes registered now, until they change
            let nodes = registry.modify(|registry| {
                registry.changed = false;
                (false, registry.nodes)
            });

            self.services.assign(&nodes);

            let changed = registry.wait(|registry| registry.changed.then_some(()));

            let serve = Self::serve(
                &mut self.services,
                &mut send,
                &mut recv,
                host,
                ipv4_interface,
                ipv6_interface,
                self.node,
                &nodes,
                &crypto,
            );

            if let Either::Second(result) = select(changed, serve).await {
                break result;
            }
        }
    }

    /// Serve the `nodes` of the slots, receiving into the RX buffer of `rx_node`
    #[allow(clippy::too_many_arguments)]
    async fn serve<S, R, C>(
        services: &mut SlotServices<'a, N>,
        send: S,
        recv: R,
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        rx_node: &dyn TransportHost,
        nodes: &[Option<&dyn TransportHost>; N],
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        R: NetworkReceive,
        C: Crypto,
    {
        // Its waiters are the branches of the `select4` below, so they share one waker.
        let send = IfMutex::new((send, &mut services.new));

        let responders: [_; N] = core::array::from_fn(|index| {
            nodes[index].map(|node| node.transport().mdns_responder())
        });

        let mut broadcast = pin!(Self::broadcast(
            &send,
            &mut services.cur,
            host,
            ipv4_interface,
            ipv6_interface,
            nodes,
            crypto
        ));
        let mut respond = pin!(Self::respond(
            &send,
            recv,
            host,
            ipv4_interface,
            ipv6_interface,
            rx_node,
            nodes,
            crypto,
        ));
        let mut resolve = pin!(Self::resolve(
            &send,
            ipv4_interface,
            ipv6_interface,
            &responders,
            nodes,
            crypto,
        ));
        let mut browse = pin!(Self::browse(
            &send,
            ipv4_interface,
            ipv6_interface,
            &responders,
            nodes,
            crypto,
        ));

        select4(&mut broadcast, &mut respond, &mut resolve, &mut browse)
            .coalesce()
            .await
    }

    /// Serve the resolve requests of all nodes, as [`BuiltinMdns`] does.
    async fn resolve<S, C>(
        send: &IfMutex<(S, &mut [Services; N])>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        responders: &[Option<MdnsResponder<'_>>; N],
        nodes: &[Option<&dyn TransportHost>; N],
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        C: Crypto,
    {
        loop {
            let ((service, node), _) = select_array(core::array::from_fn::<_, N, _>(|index| {
                let slot = nodes[index].zip(responders[index].as_ref());

                async move {
                    match slot {
                        Some((node, responder)) => (responder.wait_resolve_request().await, node),
                        None => pending().await,
                    }
                }
            }))
            .await;

            // Compose the instance name straight from labels (a tiny buffer for
            // the variable hex label; the rest are static `&str`s) - no full-name
            // buffer + re-parse.
            let mut label = String::<33>::new();
            let name = NameSlice::new(service.query_name_labels(&mut label));

            // A small random delay before sending, as per spec (collision avoidance).
            rand_delay(crypto)?.await;

            let mut send_guard = send.lock().await;
            let send = &mut send_guard.0;

            // Acquire the Matter transport TX buffer only for the duration of
            // this one query, so as not to starve the Matter send loop.
            let tx_buf = node.transport().tx_buffer();
            let mut tx_buf = tx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
            let buf = &mut *tx_buf;

            let len = build_resolve_query(&name, buf)?;

            for addr in broadcast_addrs(ipv4_interface, ipv6_interface) {
                if let Err(e) = send.send_to(&buf[..len], Address::Udp(addr)).await {
                    warn!("Failed to send mDNS query to {}: {}", addr, e);
                } else {
                    debug!("Sent mDNS resolve query {} to {}", name, addr);
                }
            }
        }
    }

    /// Serve the browse requests of all nodes, as [`BuiltinMdns`] does.
    async fn browse<S, C>(
        send: &IfMutex<(S, &mut [Services; N])>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        responders: &[Option<MdnsResponder<'_>>; N],
        nodes: &[Option<&dyn TransportHost>; N],
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        C: Crypto,
    {
        loop {
            let ((query, node), _) = select_array(core::array::from_fn::<_, N, _>(|index| {
                let slot = nodes[index].zip(responders[index].as_ref());

                async move {
                    match slot {
                        Some((node, responder)) => (responder.wait_browse_request().await, node),
                        None => pending().await,
                    }
                }
            }))
            .await;

            // A small random delay before sending, as per spec (collision avoidance).
            rand_delay(crypto)?.await;

            let mut send_guard = send.lock().await;
            let send = &mut send_guard.0;

            let tx_buf = node.transport().tx_buffer();
            let mut tx_buf = tx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
            let buf = &mut *tx_buf;

            // Compose the browse name straight from labels: the most-selective
            // subtype (a tiny buffer) under `_sub.<service>.local`, or the bare
            // service type for an unfiltered browse - no full-name buffer.
            let [service, protocol] = query.base_service_labels();
            let mut sbuf = String::<24>::new();
            let len = if let Some(sub) = query.subtype(&mut sbuf) {
                build_browse_query(
                    NameSlice::new([sub, "_sub", service, protocol, "local"]),
                    buf,
                )?
            } else {
                build_browse_query(NameSlice::new([service, protocol, "local"]), buf)?
            };

            for addr in broadcast_addrs(ipv4_interface, ipv6_interface) {
                if let Err(e) = send.send_to(&buf[..len], Address::Udp(addr)).await {
                    warn!("Failed to send mDNS browse query to {}: {}", addr, e);
                } else {
                    debug!("Sent mDNS browse query to {}", addr);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn broadcast<S, C>(
        send: &IfMutex<(S, &mut [Services; N])>,
        services_cur: &mut [Services; N],
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        nodes: &[Option<&dyn TransportHost>; N],
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        C: Crypto,
    {
        // The services are announced at startup and whenever they change -
        // twice, a second apart (RFC 6762 section 8.3) - and not otherwise:
        // queriers refresh their caches by themselves, and a device that sleeps
        // is not woken up to re-announce.
        let mut announcements = ANNOUNCEMENTS;

        loop {
            // An index, as zipped iterators would take more room in the
            // future across the awaits below
            for index in 0..N {
                let Some(node) = nodes[index] else {
                    continue;
                };

                announce(
                    send,
                    |services| &mut services[index],
                    &mut services_cur[index],
                    host,
                    ipv4_interface,
                    ipv6_interface,
                    node,
                    crypto,
                )
                .await?;
            }

            announcements -= 1;

            if announcements > 0 {
                let changed = Self::wait_changed(nodes);
                let next = Timer::after(Duration::from_secs(ANNOUNCE_INTERVAL_SECS));

                if let Either::First(_) = select(changed, next).await {
                    announcements = ANNOUNCEMENTS;
                }
            } else {
                Self::wait_changed(nodes).await;
                announcements = ANNOUNCEMENTS;
            }
        }
    }

    /// Wait until the services of any of the nodes might have changed
    fn wait_changed<'n>(
        nodes: &[Option<&'n dyn TransportHost>; N],
    ) -> impl Future<Output = ((), usize)> + 'n {
        select_array(core::array::from_fn::<_, N, _>(|index| {
            let node = nodes[index];

            async move {
                match node {
                    Some(node) => node.transport().wait_mdns().await,
                    None => pending().await,
                }
            }
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn respond<S, R, C>(
        send: &IfMutex<(S, &mut [Services; N])>,
        mut recv: R,
        host: &Host<'_>,
        ipv4_interface: Option<Ipv4Addr>,
        ipv6_interface: Option<u32>,
        rx_node: &dyn TransportHost,
        nodes: &[Option<&dyn TransportHost>; N],
        crypto: &C,
    ) -> Result<(), Error>
    where
        S: NetworkSend,
        R: NetworkReceive,
        C: Crypto,
    {
        // The nodes to deposit the answers to their queries into
        let deposit_nodes = nodes.iter().flatten().copied().collect::<Vec<_, N>>();

        loop {
            recv.wait_available().await?;

            let (addr, deferred) = {
                // The RX buffer is held as in `BuiltinMdns::respond`
                let rx_buf = rx_node.transport().rx_buffer();
                let mut rx_buf = rx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
                let rx_buf = &mut *rx_buf;

                let (len, addr) = recv.recv_from(rx_buf).await?;
                let packet = &rx_buf[..len];

                if deposit(packet, host, ipv6_interface, &deposit_nodes) {
                    continue;
                }

                let mut deferred = false;

                // An index, as in `broadcast`
                for index in 0..N {
                    let Some(node) = nodes[index] else {
                        continue;
                    };

                    deferred |= respond_services(
                        send,
                        |services| &mut services[index],
                        addr,
                        packet,
                        true,
                        host,
                        ipv4_interface,
                        ipv6_interface,
                        node,
                    )
                    .await?;
                }

                (addr, deferred)
            };

            if deferred {
                let mut query = [0; DNS_SD_QUERY_LEN];
                let query = delayed_dns_sd_query(&mut query, crypto).await?;

                for index in 0..N {
                    let Some(node) = nodes[index] else {
                        continue;
                    };

                    respond_services(
                        send,
                        |services| &mut services[index],
                        addr,
                        query,
                        false,
                        host,
                        ipv4_interface,
                        ipv6_interface,
                        node,
                    )
                    .await?;
                }
            }
        }
    }
}

/// The live services of one node
type Services = Vec<MatterLocalService, MAX_SERVICES>;

/// The nodes registered with a [`SharedBuiltinMdns`], by slot
struct Registry<'a, const N: usize> {
    nodes: [Option<&'a dyn TransportHost>; N],
    /// Whether `nodes` changed since the node whose turn it is took them
    changed: bool,
}

impl<const N: usize> Registry<'_, N> {
    const fn new() -> Self {
        Self {
            nodes: [None; N],
            changed: false,
        }
    }
}

/// The slot of a node registered with a [`SharedBuiltinMdns`], freed when dropped
struct Registration<'r, 'a, const N: usize> {
    registry: &'r Signal<Registry<'a, N>>,
    slot: usize,
}

impl<const N: usize> Drop for Registration<'_, '_, N> {
    fn drop(&mut self) {
        self.registry.modify(|registry| {
            registry.nodes[self.slot] = None;
            registry.changed = true;

            (true, ())
        });
    }
}

/// The services of the nodes of a [`SharedBuiltinMdns`] by slot, last announced
/// and live
struct SlotServices<'a, const N: usize> {
    /// The node whose services `cur` holds
    owners: [Option<&'a dyn TransportHost>; N],
    cur: [Services; N],
    new: [Services; N],
}

impl<'a, const N: usize> SlotServices<'a, N> {
    const fn new() -> Self {
        Self {
            owners: [None; N],
            cur: [const { Vec::new() }; N],
            new: [const { Vec::new() }; N],
        }
    }

    fn init() -> impl Init<Self> {
        init!(Self {
            owners: [None; N],
            cur <- init_array_from_fn(|_| Vec::init()),
            new <- init_array_from_fn(|_| Vec::init()),
        })
    }

    /// Give the slots to `nodes`.
    ///
    /// A node still in its slot keeps what was last announced for it, so that
    /// the services it removed meanwhile are retired; a new one starts with none.
    fn assign(&mut self, nodes: &[Option<&'a dyn TransportHost>; N]) {
        for (((node, owner), cur), new) in nodes
            .iter()
            .zip(&mut self.owners)
            .zip(&mut self.cur)
            .zip(&mut self.new)
        {
            let stays = matches!(
                (node, &owner),
                (Some(node), Some(owner)) if core::ptr::addr_eq(*node, *owner)
            );

            if !stays {
                cur.clear();
            }

            new.clear();
            *owner = *node;
        }
    }
}

/// Replace `services` with the live services of `node`
fn load_services(node: &dyn TransportHost, services: &mut Services) -> Result<(), Error> {
    services.clear();

    node.mdns_services(&mut |s| {
        services
            .push(s)
            .map_err(|_| Error::from(ErrorCode::ResourceExhausted))
    })
}

/// Announce the live services of `node`, and retire those in `services_cur`,
/// the ones last announced, which are no longer live.
///
/// `send` is locked for each packet, and not while a packet waits for its random
/// delay: the responder waits for the same lock with the RX buffer in its hands.
/// `services_new` gives the place for the live services of the node, which is
/// not kept across packets either.
#[allow(clippy::too_many_arguments)]
async fn announce<S, T, F, C>(
    send: &IfMutex<(S, T)>,
    services_new: F,
    services_cur: &mut Services,
    host: &Host<'_>,
    ipv4_interface: Option<Ipv4Addr>,
    ipv6_interface: Option<u32>,
    node: &dyn TransportHost,
    crypto: &C,
) -> Result<(), Error>
where
    S: NetworkSend,
    F: Fn(&mut T) -> &mut Services,
    C: Crypto,
{
    loop {
        let retired = {
            let mut send_guard = send.lock().await;
            let services_new = services_new(&mut send_guard.1);

            load_services(node, services_new)?;

            let retired = services_cur
                .iter()
                .position(|service| !services_new.iter().any(|s| s == service));

            if retired.is_none() {
                services_cur.clear();
                services_cur
                    .extend_from_slice(services_new)
                    .map_err(|_| Error::from(ErrorCode::ResourceExhausted))?;
            }

            retired
        };

        let Some(retired) = retired else {
            break;
        };

        trace!(
            "MdnsLocalService {:?} is no longer live and will be retired",
            services_cur[retired]
        );

        broadcast_one(
            send,
            host,
            &services_cur[retired],
            true,
            ipv4_interface,
            ipv6_interface,
            node,
            crypto,
        )
        .await?;

        // Only now, so that it is retired by the next run if this one is dropped
        services_cur.swap_remove(retired);
    }

    for service in &*services_cur {
        trace!("Announcing service {:?}", service);

        broadcast_one(
            send,
            host,
            service,
            false,
            ipv4_interface,
            ipv6_interface,
            node,
            crypto,
        )
        .await?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn broadcast_one<S, T, C>(
    send: &IfMutex<(S, T)>,
    host: &Host<'_>,
    service: &MatterLocalService,
    service_remove: bool,
    ipv4_interface: Option<Ipv4Addr>,
    ipv6_interface: Option<u32>,
    node: &dyn TransportHost,
    crypto: &C,
) -> Result<(), Error>
where
    S: NetworkSend,
    C: Crypto,
{
    let ttl = if service_remove { 0 } else { TTL_SECS };

    for addr in Iterator::chain(
        ipv4_interface
            .map(|_| SocketAddr::V4(SocketAddrV4::new(MDNS_IPV4_BROADCAST_ADDR, MDNS_PORT)))
            .into_iter(),
        ipv6_interface.map(|interface| {
            SocketAddr::V6(SocketAddrV6::new(
                MDNS_IPV6_BROADCAST_ADDR,
                MDNS_PORT,
                0,
                interface,
            ))
        }),
    ) {
        rand_delay(crypto)?.await;

        let mut send_guard = send.lock().await;
        let send = &mut send_guard.0;

        // Acquire the Matter transport TX buffer *per send-target*
        // rather than across the whole broadcast iteration. Holding
        // it across the iteration would starve the Matter IM
        // responder of TX, especially during the post-`OpenCommissioningWindow`
        // announce burst.
        let tx_buf = node.transport().tx_buffer();
        let mut tx_buf = tx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
        let buf = &mut *tx_buf;

        let (service_dns, buf) = service.service(node, buf)?;
        let len = host.broadcast(&service_dns, buf, TTL_SECS, ttl)?;
        if len == 0 {
            continue;
        }

        if let Err(e) = send.send_to(&buf[..len], Address::Udp(addr)).await {
            warn!("Failed to send mDNS broadcast to {}: {}", addr, e);
        } else {
            debug!("Broadcasting mDNS entry to {}", addr);
        }
    }

    Ok(())
}

/// Deposit `packet` into the in-flight resolve and browse requests of `nodes`
/// if it is a response, and return whether it is.
///
/// Responses (QR=1) are answers to our own browse/resolve queries; queries
/// (QR=0) are questions about our services to be responded to.
fn deposit(
    packet: &[u8],
    host: &Host<'_>,
    ipv6_interface: Option<u32>,
    nodes: &[&dyn TransportHost],
) -> bool {
    let is_response = matches!(
        Message::from_octets(packet).map(|m| m.header().flags().qr),
        Ok(true)
    );

    if is_response {
        match parse_into_answer(packet, ipv6_interface) {
            Ok(Some(answer)) => {
                for node in nodes {
                    node.transport()
                        .try_deposit_mdns_resolve(&answer, host.ipv6);
                    node.transport().try_deposit_mdns_browse(&answer);
                }
            }
            Ok(None) => {}
            Err(e) => debug!("Failed to parse mDNS response: {:?}", e),
        }
    }

    is_response
}

/// The room for the query of [`delayed_dns_sd_query`].
const DNS_SD_QUERY_LEN: usize = 48;

/// Wait for the random delay of the answers which [`respond_one`] deferred, and
/// return the query to answer with them. It is composed anew, so that the one
/// received need not be kept for that time.
async fn delayed_dns_sd_query<'b, C: Crypto>(
    buf: &'b mut [u8; DNS_SD_QUERY_LEN],
    crypto: &C,
) -> Result<&'b [u8], Error> {
    rand_delay(crypto)?.await;

    let name = NameSlice::new(["_services", "_dns-sd", "_udp", "local"]);
    let len = build_browse_query(name, buf)?;

    Ok(&buf[..len])
}

/// Answer `query` for each of the live services of `node`, and return whether an
/// answer was deferred; see [`respond_one`].
///
/// `services` gives the place for the live services of the node.
#[allow(clippy::too_many_arguments)]
async fn respond_services<S, T, F>(
    send: &IfMutex<(S, T)>,
    services: F,
    addr: Address,
    query: &[u8],
    defer: bool,
    host: &Host<'_>,
    ipv4_interface: Option<Ipv4Addr>,
    ipv6_interface: Option<u32>,
    node: &dyn TransportHost,
) -> Result<bool, Error>
where
    S: NetworkSend,
    F: Fn(&mut T) -> &mut Services,
{
    let mut send_guard = send.lock().await;

    let send_guard = &mut *send_guard;
    let (send, services) = (&mut send_guard.0, services(&mut send_guard.1));

    load_services(node, services)?;

    let mut deferred = false;

    for service in &*services {
        trace!(
            "Considering mDNS query for service {:?} from {}",
            service,
            addr
        );

        deferred |= respond_one(
            &mut *send,
            addr,
            query,
            defer,
            host,
            service,
            ipv4_interface,
            ipv6_interface,
            node,
        )
        .await?;
    }

    Ok(deferred)
}

/// Answer `query` for `service`.
///
/// Does not wait for the random delay of an answer that needs one, as it holds
/// the TX buffer, and its caller may hold the RX buffer. With `defer`, such an
/// answer is not sent, and `true` is returned: the caller asks again after the
/// delay. A query with more questions than the one for the types of all services,
/// the only one whose answers need the delay, is answered at once.
#[allow(clippy::too_many_arguments)]
async fn respond_one<S>(
    send: &mut S,
    addr: Address,
    query: &[u8],
    defer: bool,
    host: &Host<'_>,
    service: &MatterLocalService,
    ipv4_interface: Option<Ipv4Addr>,
    ipv6_interface: Option<u32>,
    node: &dyn TransportHost,
) -> Result<bool, Error>
where
    S: NetworkSend,
{
    // Acquire the Matter transport TX buffer only for the
    // duration of this one response so as not to starve the Matter
    // send loop.
    let tx_buf = node.transport().tx_buffer();
    let mut tx_buf = tx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
    let buf = &mut *tx_buf;

    let (service, buf) = service.service(node, buf)?;

    // RFC 6762 §6.7: a query whose UDP source port is not 5353 comes from
    // a legacy unicast resolver and gets a unicast reply with the legacy
    // semantics (echoed question section, original query ID, capped TTL,
    // no cache-flush bit).
    let src_addr = unwrap!(addr.udp());
    let legacy_unicast = src_addr.port() != MDNS_PORT;

    let (len, mode) = match host.respond(&service, query, buf, TTL_SECS, legacy_unicast) {
        Ok(r) => r,
        Err(err) => {
            warn!("mDNS protocol error {} while replying to {}", err, addr);
            return Ok(false);
        }
    };

    if len == 0 || matches!(mode, RespondMode::Skip) {
        return Ok(false);
    }

    let reply_addr = match mode {
        RespondMode::Skip => return Ok(false),
        RespondMode::Unicast => Some(src_addr),
        RespondMode::Multicast { delay } => {
            let only_question = Message::from_octets(query)
                .is_ok_and(|message| message.header_counts().qdcount() == 1);

            if delay && defer && only_question {
                return Ok(true);
            }

            let ipv4 = matches!(src_addr.ip().to_canonical(), IpAddr::V4(_));
            if ipv4 {
                ipv4_interface
                    .map(|_| SocketAddr::V4(SocketAddrV4::new(MDNS_IPV4_BROADCAST_ADDR, MDNS_PORT)))
            } else {
                ipv6_interface.map(|interface| {
                    SocketAddr::V6(SocketAddrV6::new(
                        MDNS_IPV6_BROADCAST_ADDR,
                        MDNS_PORT,
                        0,
                        interface,
                    ))
                })
            }
        }
    };

    if let Some(reply_addr) = reply_addr {
        debug!("Replying to mDNS query from {} on {}", addr, reply_addr);

        if let Err(e) = send.send_to(&buf[..len], Address::Udp(reply_addr)).await {
            warn!("Failed to send mDNS response to {}: {}", reply_addr, e);
        }
    } else {
        debug!(
            "Cannot reply to mDNS query from {}: no suitable broadcast address found",
            addr
        );
    }

    Ok(false)
}

/// The mDNS multicast send targets for the configured interfaces.
fn broadcast_addrs(
    ipv4_interface: Option<Ipv4Addr>,
    ipv6_interface: Option<u32>,
) -> impl Iterator<Item = SocketAddr> {
    Iterator::chain(
        ipv4_interface
            .map(|_| SocketAddr::V4(SocketAddrV4::new(MDNS_IPV4_BROADCAST_ADDR, MDNS_PORT)))
            .into_iter(),
        ipv6_interface.map(|interface| {
            SocketAddr::V6(SocketAddrV6::new(
                MDNS_IPV6_BROADCAST_ADDR,
                MDNS_PORT,
                0,
                interface,
            ))
        }),
    )
}

fn rand_delay<C: Crypto>(crypto: &C) -> Result<Timer, Error> {
    let mut b = [0];

    let mut rand = crypto.weak_rand()?;

    rand.fill_bytes(&mut b);

    // Generate a delay between 20 and 120 ms, as per spec
    let delay_ms = 20 + (b[0] as u32 * 100 / 256);

    Ok(Timer::after(Duration::from_millis(delay_ms as _)))
}

#[cfg(all(test, feature = "std"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    extern crate std;

    use core::future::poll_fn;
    use core::pin::pin;
    use core::task::Poll;

    use domain::base::{Message, Rtype};

    use std::boxed::Box;
    use std::collections::VecDeque;
    use std::vec::Vec;

    use crate::basic_info::BasicInfoConfig;
    use crate::crypto::test_only_crypto;
    use crate::error::Error;
    use crate::fabric::Fabrics;
    use crate::network::mdns::MDNS_PORT;
    use crate::network::{
        Address, Ipv4Addr, MatterLocalService, NetworkReceive, NetworkSend, SocketAddr,
        SocketAddrV4,
    };
    use crate::session::Sessions;
    use crate::utils::futures::{block_on, select, select3, Either, Either3};
    use crate::utils::storage::pooled::Buffers;
    use crate::utils::sync::blocking::Mutex;
    use crate::utils::sync::Notification;
    use crate::utils::timers::{with_timeout, Duration, Timer};
    use crate::{Transport, TransportHost};

    use super::{
        build_browse_query, build_resolve_query, parse_into_answer, BuiltinMdns, Host, NameSlice,
        SharedBuiltinMdns,
    };

    const HOST_IPV4: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 10);

    /// A node open for commissioning, on its own port
    struct TestNode {
        transport: Transport,
        dev_det: BasicInfoConfig<'static>,
        id: u64,
        port: u16,
        /// Whether the node publishes its service
        live: Mutex<bool>,
        /// The ids of the services published next to it
        more: Mutex<Vec<u64>>,
        #[cfg(feature = "groups")]
        groupcast_testing: crate::groupcast::TestingBridge,
    }

    impl TestNode {
        fn new(id: u64, port: u16) -> Self {
            Self {
                transport: Transport::new(None),
                dev_det: BasicInfoConfig::new(),
                id,
                port,
                live: Mutex::new(true),
                more: Mutex::new(Vec::new()),
                #[cfg(feature = "groups")]
                groupcast_testing: crate::groupcast::TestingBridge::new(),
            }
        }
    }

    impl TransportHost for TestNode {
        fn transport(&self) -> &Transport {
            &self.transport
        }

        fn with_fabrics(&self, f: &mut dyn FnMut(&mut Sessions, &Fabrics)) {
            let fabrics = Fabrics::new();
            self.transport.with_sessions(|s| f(s, &fabrics));
        }

        fn mdns_services(
            &self,
            f: &mut dyn FnMut(MatterLocalService) -> Result<(), Error>,
        ) -> Result<(), Error> {
            if !self.live.lock(|live| *live) {
                return Ok(());
            }

            for id in core::iter::once(self.id).chain(self.more.lock(|more| more.clone())) {
                f(MatterLocalService::Commissionable {
                    id,
                    discriminator: 3840,
                    enhanced: false,
                })?;
            }

            Ok(())
        }

        fn dev_det(&self) -> &BasicInfoConfig<'static> {
            &self.dev_det
        }

        fn port(&self) -> u16 {
            self.port
        }

        fn icd_advertisement(&self) -> Option<crate::icd::IcdAdvertisement> {
            None
        }

        #[cfg(feature = "groups")]
        fn groupcast_testing(&self) -> &crate::groupcast::TestingBridge {
            &self.groupcast_testing
        }
    }

    /// The socket of the responder, on a network where everything it multicasts
    /// comes back to it
    struct Loopback {
        queue: Mutex<VecDeque<Vec<u8>>>,
        sent: Mutex<Vec<Vec<u8>>>,
        available: Notification,
    }

    impl Loopback {
        fn new() -> Self {
            Self {
                queue: Mutex::new(VecDeque::new()),
                sent: Mutex::new(Vec::new()),
                available: Notification::new(),
            }
        }

        /// Let another host send `packet`
        fn receive(&self, packet: &[u8]) {
            self.queue.lock(|queue| queue.push_back(packet.to_vec()));
            self.available.notify();
        }

        /// Wait until the responder has taken all packets off the socket.
        ///
        /// It is polled in the same task, before the test, so this is noticed in
        /// the very poll in which it takes the last one, and needs no waker.
        async fn wait_taken(&self) {
            poll_fn(|_| {
                if self.queue.lock(|queue| queue.is_empty()) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await
        }

        fn sent_count(&self) -> usize {
            self.sent.lock(|sent| sent.len())
        }
    }

    impl NetworkSend for &Loopback {
        async fn send_to(&mut self, data: &[u8], _addr: Address) -> Result<(), Error> {
            self.sent.lock(|sent| sent.push(data.to_vec()));
            self.queue.lock(|queue| queue.push_back(data.to_vec()));
            self.available.notify();

            Ok(())
        }
    }

    impl NetworkReceive for &Loopback {
        async fn wait_available(&mut self) -> Result<(), Error> {
            while self.queue.lock(|queue| queue.is_empty()) {
                self.available.wait().await;
            }

            Ok(())
        }

        async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), Error> {
            self.wait_available().await?;

            let packet = self.queue.lock(|queue| queue.pop_front()).unwrap();
            buffer[..packet.len()].copy_from_slice(&packet);

            let from = SocketAddr::V4(SocketAddrV4::new(HOST_IPV4, MDNS_PORT));

            Ok((packet.len(), Address::Udp(from)))
        }
    }

    /// Two nodes on one responder are both announced, each with its own port,
    /// and each resolves the other.
    #[test]
    fn one_responder_serves_two_nodes() {
        let nodes = [TestNode::new(1, 5540), TestNode::new(2, 5541)];
        let net = Loopback::new();
        let mdns = SharedBuiltinMdns::<2>::new();

        let host = Host {
            hostname: "TESTHOST",
            ip: HOST_IPV4,
            ipv6: &[],
        };

        block_on(async {
            // Both nodes run on the same socket; one of them operates it for both
            let run_1 = pin!(mdns.run(
                &net,
                &net,
                &host,
                Some(HOST_IPV4),
                None,
                &nodes[0],
                test_only_crypto(),
            ));
            let run_2 = pin!(mdns.run(
                &net,
                &net,
                &host,
                Some(HOST_IPV4),
                None,
                &nodes[1],
                test_only_crypto(),
            ));

            let test = pin!(async {
                assert_resolves(&nodes[1], &nodes[0]).await;
                assert_resolves(&nodes[0], &nodes[1]).await;
            });

            match select3(run_1, run_2, test).await {
                Either3::First(result) | Either3::Second(result) => {
                    panic!("A responder quit: {result:?}")
                }
                Either3::Third(()) => (),
            }
        });

        let ports = net.sent.lock(|sent| {
            sent.iter()
                .filter_map(|packet| parse_into_answer(packet, None).ok().flatten())
                .filter_map(|answer| answer.port)
                .collect::<Vec<_>>()
        });

        assert!(ports.contains(&5540) && ports.contains(&5541), "{ports:?}");
    }

    /// A node that starts later is served by the node running the responder,
    /// and takes over when that one stops.
    #[test]
    fn nodes_come_and_go() {
        let nodes = [TestNode::new(1, 5540), TestNode::new(2, 5541)];
        let net = Loopback::new();
        let mdns = SharedBuiltinMdns::<2>::new();

        let host = Host {
            hostname: "TESTHOST",
            ip: HOST_IPV4,
            ipv6: &[],
        };

        block_on(async {
            let mut run_1 = Box::pin(mdns.run(
                &net,
                &net,
                &host,
                Some(HOST_IPV4),
                None,
                &nodes[0],
                test_only_crypto(),
            ));

            // Node 1 runs the responder, and node 2 starts later
            let mut run_2 = pin!(async {
                Timer::after(Duration::from_millis(500)).await;

                mdns.run(
                    &net,
                    &net,
                    &host,
                    Some(HOST_IPV4),
                    None,
                    &nodes[1],
                    test_only_crypto(),
                )
                .await
            });

            let joined = pin!(async {
                assert_resolves(&nodes[1], &nodes[0]).await;
                assert_resolves(&nodes[0], &nodes[1]).await;
            });

            match select3(&mut run_1, &mut run_2, joined).await {
                Either3::First(result) | Either3::Second(result) => {
                    panic!("A responder quit: {result:?}")
                }
                Either3::Third(()) => (),
            }

            // Node 1 stops, so node 2 runs the responder from now on
            drop(run_1);

            let took_over = pin!(assert_resolves(&nodes[1], &nodes[1]));

            match select(&mut run_2, took_over).await {
                Either::First(result) => panic!("The responder quit: {result:?}"),
                Either::Second(()) => (),
            }
        });
    }

    /// A service that a node removes while the responder restarts for another
    /// node is still retired.
    #[test]
    fn service_removed_during_a_restart_is_retired() {
        let nodes = [TestNode::new(1, 5540), TestNode::new(2, 5541)];
        let net = Loopback::new();
        let mdns = SharedBuiltinMdns::<2>::new();

        let host = Host {
            hostname: "TESTHOST",
            ip: HOST_IPV4,
            ipv6: &[],
        };

        block_on(async {
            let run_1 = pin!(mdns.run(
                &net,
                &net,
                &host,
                Some(HOST_IPV4),
                None,
                &nodes[0],
                test_only_crypto(),
            ));

            let test = pin!(async {
                // Both announcements of node 1, after which only a change makes
                // the responder announce again
                wait_sent(&net, |sent| {
                    sent.iter()
                        .filter(|packet| port(packet) == Some(5540))
                        .count()
                        >= 2
                })
                .await;

                // Node 1 removes its service unheard, as if the responder had
                // restarted for node 2 before it heard of the change
                nodes[0].live.lock(|live| *live = false);

                let run_2 = pin!(mdns.run(
                    &net,
                    &net,
                    &host,
                    Some(HOST_IPV4),
                    None,
                    &nodes[1],
                    test_only_crypto(),
                ));

                let retired = pin!(wait_sent(&net, |sent| {
                    sent.iter().any(|packet| retires(packet))
                }));

                match select(run_2, retired).await {
                    Either::First(result) => panic!("A responder quit: {result:?}"),
                    Either::Second(()) => (),
                }
            });

            match select(run_1, test).await {
                Either::First(result) => panic!("A responder quit: {result:?}"),
                Either::Second(()) => (),
            }
        });
    }

    /// A query received during an announcement does not keep the RX buffer until
    /// the announcement is over: no Matter message would be received meanwhile.
    #[test]
    fn a_query_during_an_announcement_frees_the_rx_buffer() {
        async fn test(net: &Loopback, node: &TestNode) {
            net.receive(&googlecast_query());
            net.wait_taken().await;

            let rx_buf = node.transport().rx_buffer();
            let _rx = rx_buf.get().await.unwrap();

            // Three services over IPv4 and IPv6, each after 20 ms at least
            let sent = net.sent_count();
            assert!(sent < 6, "The RX buffer was held for {sent} packets");
        }

        with_responder(test);
        with_shared_responder(test);
    }

    /// The answer that waits for a random delay holds neither the RX nor the TX
    /// buffer meanwhile, and is sent after it.
    #[test]
    fn a_delayed_answer_holds_no_buffer() {
        async fn test(net: &Loopback, node: &TestNode) {
            wait_sent(net, |sent| sent.len() >= 12).await;
            net.wait_taken().await;

            net.receive(&dns_sd_query());
            net.wait_taken().await;

            {
                let rx_buf = node.transport().rx_buffer();
                let _rx = rx_buf.get().await.unwrap();
                let tx_buf = node.transport().tx_buffer();
                let _tx = tx_buf.get().await.unwrap();

                assert_eq!(net.sent_count(), 12, "The buffers were held for the delay");
            }

            wait_sent(net, |sent| sent.len() >= 15).await;

            net.sent.lock(|sent| {
                for answer in &sent[12..] {
                    assert_eq!(port(answer), Some(5540));
                }
            });
        }

        with_responder(test);
        with_shared_responder(test);
    }

    /// A query with more than the question whose answer waits for a random delay
    /// has all its questions answered.
    #[test]
    fn a_query_with_several_questions_is_answered() {
        async fn test(net: &Loopback, node: &TestNode) {
            wait_sent(net, |sent| sent.len() >= 12).await;
            net.wait_taken().await;

            // The question for the types of all services, and the one of a resolve
            let mut query = dns_sd_query();
            let label = std::format!("{:016X}", node.id);
            let name = NameSlice::new([label.as_str(), "_matterc", "_udp", "local"]);
            let mut buf = [0; 128];
            let len = build_resolve_query(&name, &mut buf).unwrap();
            query[5] = 2;
            query.extend_from_slice(&buf[12..len]);

            net.receive(&query);

            wait_sent(net, |sent| sent.len() >= 15).await;

            let instances = net.sent.lock(|sent| {
                let answer = parse_into_answer(&sent[12], None).unwrap().unwrap();

                // The SRV record is in the answer section only for the second question
                let message = Message::from_octets(sent[12].as_slice()).unwrap();
                let srv = message
                    .answer()
                    .unwrap()
                    .flatten()
                    .any(|record| record.rtype() == Rtype::SRV);

                (answer.port, srv)
            });

            assert_eq!(instances, (Some(5540), true));
        }

        with_responder(test);
        with_shared_responder(test);
    }

    /// All services that a node removes at a time are retired, and only what is
    /// left is announced from then on.
    #[test]
    fn several_removed_services_are_retired() {
        async fn test(net: &Loopback, node: &TestNode) {
            wait_sent(net, |sent| sent.len() >= 12).await;

            node.more.lock(|more| more.clear());
            node.transport().notify_mdns_changed();

            // Two retired and one announced, over IPv4 and IPv6, and announced again
            wait_sent(net, |sent| sent.len() >= 12 + 4 + 2 + 2).await;

            net.sent.lock(|sent| {
                let retired = sent.iter().map(|packet| retires(packet));

                assert!(
                    retired.eq((0..sent.len()).map(|index| (12..16).contains(&index))),
                    "Not only the two services were retired, or not right away"
                );
            });
        }

        with_responder(test);
        with_shared_responder(test);
    }

    const HOST: Host<'static> = Host {
        hostname: "TESTHOST",
        ip: HOST_IPV4,
        ipv6: &[],
    };

    /// A node with three services
    fn node_with_three_services() -> TestNode {
        let node = TestNode::new(1, 5540);
        node.more.lock(|more| more.extend([2, 3]));

        node
    }

    /// Run `test` with a node on a responder of its own, over IPv4 and IPv6
    fn with_responder(test: impl AsyncFnOnce(&Loopback, &TestNode)) {
        let node = node_with_three_services();
        let net = Loopback::new();
        let mut mdns = BuiltinMdns::new();

        block_on(async {
            let run = pin!(mdns.run(
                &net,
                &net,
                &HOST,
                Some(HOST_IPV4),
                Some(1),
                &node,
                test_only_crypto(),
            ));

            match select(run, pin!(test(&net, &node))).await {
                Either::First(result) => panic!("The responder quit: {result:?}"),
                Either::Second(()) => (),
            }
        });
    }

    /// Run `test` as [`with_responder`], on a responder for several nodes
    fn with_shared_responder(test: impl AsyncFnOnce(&Loopback, &TestNode)) {
        let node = node_with_three_services();
        let net = Loopback::new();
        let mdns = SharedBuiltinMdns::<2>::new();

        block_on(async {
            let run = pin!(mdns.run(
                &net,
                &net,
                &HOST,
                Some(HOST_IPV4),
                Some(1),
                &node,
                test_only_crypto(),
            ));

            match select(run, pin!(test(&net, &node))).await {
                Either::First(result) => panic!("The responder quit: {result:?}"),
                Either::Second(()) => (),
            }
        });
    }

    /// A query for something which is not here
    fn googlecast_query() -> Vec<u8> {
        browse_query(["_googlecast", "_tcp", "local"])
    }

    /// The query for the types of all services, whose answers need a random delay
    fn dns_sd_query() -> Vec<u8> {
        browse_query(["_services", "_dns-sd", "_udp", "local"])
    }

    fn browse_query<const N: usize>(name: [&str; N]) -> Vec<u8> {
        let mut buf = [0; 128];
        let len = build_browse_query(NameSlice::new(name), &mut buf).unwrap();

        buf[..len].to_vec()
    }

    /// Assert that node `from` resolves node `to` within 5 s
    async fn assert_resolves(from: &TestNode, to: &TestNode) {
        let resolve = from.transport().resolve_commissionable_addrs(to.id);
        let addrs = with_timeout(Duration::from_secs(5), resolve)
            .await
            .expect("The resolve timed out")
            .expect("The resolve failed");

        assert!(
            addrs
                .iter()
                .any(|addr| addr.udp().map(|addr| addr.port()) == Some(to.port)),
            "Node {} resolved node {} as {addrs:?}",
            from.id,
            to.id
        );
    }

    /// Wait up to 5 s until `f` holds for the packets sent on `net`
    async fn wait_sent(net: &Loopback, f: impl Fn(&[Vec<u8>]) -> bool) {
        let sent = async {
            while !net.sent.lock(|sent| f(sent)) {
                Timer::after(Duration::from_millis(20)).await;
            }
        };

        with_timeout(Duration::from_secs(5), sent)
            .await
            .expect("Not sent in time");
    }

    /// The port that `packet` answers with, if any
    fn port(packet: &[u8]) -> Option<u16> {
        parse_into_answer(packet, None)
            .ok()
            .flatten()
            .and_then(|answer| answer.port)
    }

    /// Whether `packet` retires a record (has an answer with TTL 0)
    fn retires(packet: &[u8]) -> bool {
        let Ok(message) = Message::from_octets(packet) else {
            return false;
        };

        let Ok(answers) = message.answer() else {
            return false;
        };

        answers.flatten().any(|record| record.ttl().as_secs() == 0)
    }
}
