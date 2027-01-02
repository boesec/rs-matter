/*
 *
 *    Copyright (c) 2025-2027 Project CHIP Authors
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
            {
                let mut send_guard = send.lock().await;

                let send_guard = &mut *send_guard;
                let (send, services_new) = (&mut send_guard.0, &mut *send_guard.1);

                load_services(node, services_new)?;

                for service in &*services_cur {
                    if !services_new.iter().any(|s| s == service) {
                        trace!(
                            "MdnsLocalService {:?} is no longer live and will be retired",
                            service
                        );

                        broadcast_one(
                            &mut *send,
                            host,
                            service,
                            true,
                            ipv4_interface,
                            ipv6_interface,
                            node,
                            crypto,
                        )
                        .await?;
                    }
                }

                for service in &*services_new {
                    trace!("Announcing service {:?}", service);

                    broadcast_one(
                        &mut *send,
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

                services_cur.clear();
                services_cur
                    .extend_from_slice(services_new)
                    .map_err(|_| Error::from(ErrorCode::ResourceExhausted))?;
            }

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

            {
                // NOTE: We only hold the Matter transport RX buffer for the
                // duration of the `recv_from` + `services_new` snapshot +
                // per-service response dispatch — the TX buffer is taken
                // per-send by `respond_one` so the Matter IM responder can
                // interleave with us. See the matching change in
                // `broadcast_one` for why this matters (TC_IDM_1_2 flake).
                let rx_buf = node.transport().rx_buffer();
                let mut rx_buf = rx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
                let rx_buf = &mut *rx_buf;

                let (len, addr) = recv.recv_from(rx_buf).await?;
                let packet = &rx_buf[..len];

                if deposit(packet, host, ipv6_interface, &[node]) || !is_readable(packet, addr) {
                    continue;
                }

                let mut send_guard = send.lock().await;

                let send_guard = &mut *send_guard;
                let (send, services_new) = (&mut send_guard.0, &mut *send_guard.1);

                load_services(node, services_new)?;

                for service in &*services_new {
                    trace!(
                        "Considering mDNS query for service {:?} from {}",
                        service,
                        addr
                    );

                    respond_one(
                        &mut *send,
                        addr,
                        packet,
                        host,
                        service,
                        ipv4_interface,
                        ipv6_interface,
                        node,
                        crypto,
                    )
                    .await?;
                }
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
            {
                let mut send_guard = send.lock().await;

                let send_guard = &mut *send_guard;
                let (send, services_new) = (&mut send_guard.0, &mut *send_guard.1);

                // An index, as zipped iterators would take more room in the
                // future across the awaits below
                for index in 0..N {
                    let Some(node) = nodes[index] else {
                        continue;
                    };

                    let services_cur = &mut services_cur[index];
                    let services_new = &mut services_new[index];

                    load_services(node, services_new)?;

                    for service in &*services_cur {
                        if !services_new.iter().any(|s| s == service) {
                            trace!(
                                "MdnsLocalService {:?} is no longer live and will be retired",
                                service
                            );

                            broadcast_one(
                                &mut *send,
                                host,
                                service,
                                true,
                                ipv4_interface,
                                ipv6_interface,
                                node,
                                crypto,
                            )
                            .await?;
                        }
                    }

                    for service in &*services_new {
                        trace!("Announcing service {:?}", service);

                        broadcast_one(
                            &mut *send,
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

                    services_cur.clear();
                    services_cur
                        .extend_from_slice(services_new)
                        .map_err(|_| Error::from(ErrorCode::ResourceExhausted))?;
                }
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

            {
                // The RX buffer is held as in `BuiltinMdns::respond`
                let rx_buf = rx_node.transport().rx_buffer();
                let mut rx_buf = rx_buf.get().await.ok_or(ErrorCode::ResourceExhausted)?;
                let rx_buf = &mut *rx_buf;

                let (len, addr) = recv.recv_from(rx_buf).await?;
                let packet = &rx_buf[..len];

                if deposit(packet, host, ipv6_interface, &deposit_nodes)
                    || !is_readable(packet, addr)
                {
                    continue;
                }

                let mut send_guard = send.lock().await;

                let send_guard = &mut *send_guard;
                let (send, services_new) = (&mut send_guard.0, &mut *send_guard.1);

                // An index, as in `broadcast`
                for index in 0..N {
                    let Some(node) = nodes[index] else {
                        continue;
                    };

                    let services_new = &mut services_new[index];

                    load_services(node, services_new)?;

                    for service in &*services_new {
                        trace!(
                            "Considering mDNS query for service {:?} from {}",
                            service,
                            addr
                        );

                        respond_one(
                            &mut *send,
                            addr,
                            packet,
                            host,
                            service,
                            ipv4_interface,
                            ipv6_interface,
                            node,
                            crypto,
                        )
                        .await?;
                    }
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

#[allow(clippy::too_many_arguments)]
async fn broadcast_one<S, C>(
    send: &mut S,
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

/// Whether the header and all the questions of the query `packet` from `addr`
/// can be read.
///
/// Checked once per packet, before it is answered for each service: a packet
/// which cannot be read is a fault of its sender, not of this responder, and so
/// is only worth a single `debug` line.
fn is_readable(packet: &[u8], addr: Address) -> bool {
    let readable = Message::from_octets(packet)
        .is_ok_and(|message| message.question().all(|question| question.is_ok()));

    if !readable {
        debug!(
            "Ignoring an unreadable mDNS query of {} bytes from {}",
            packet.len(),
            addr
        );
    }

    readable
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

#[allow(clippy::too_many_arguments)]
async fn respond_one<S, C>(
    send: &mut S,
    addr: Address,
    query: &[u8],
    host: &Host<'_>,
    service: &MatterLocalService,
    ipv4_interface: Option<Ipv4Addr>,
    ipv6_interface: Option<u32>,
    node: &dyn TransportHost,
    crypto: &C,
) -> Result<(), Error>
where
    S: NetworkSend,
    C: Crypto,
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
            return Ok(());
        }
    };

    if len == 0 || matches!(mode, RespondMode::Skip) {
        return Ok(());
    }

    let reply_addr = match mode {
        RespondMode::Skip => return Ok(()),
        RespondMode::Unicast => Some(src_addr),
        RespondMode::Multicast { delay } => {
            if delay {
                rand_delay(crypto)?.await;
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

    Ok(())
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

    use core::pin::pin;

    use domain::base::Message;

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
    use crate::utils::sync::blocking::Mutex;
    use crate::utils::sync::Notification;
    use crate::utils::timers::{with_timeout, Duration, Timer};
    use crate::{Transport, TransportHost};

    use super::{parse_into_answer, Host, SharedBuiltinMdns};

    const HOST_IPV4: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 10);

    /// What is logged about packets which cannot be read
    #[cfg(feature = "log")]
    mod unreadable {
        use super::*;

        use std::collections::VecDeque;
        use std::string::String;

        use crate::network::mdns::builtin::BuiltinMdns;

        /// Packets whose questions cannot be read
        const UNREADABLE: &[&[u8]] = &[
            // Shorter than a DNS header
            b"hello",
            // Not DNS at all
            b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n",
            // Announces a question which is not there
            &[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            // A compression pointer to itself
            &[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 12, 0, 1],
            // A label of a reserved type
            &[0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 12, 0, 1],
            // A first question which is fine, and a second one which is cut off
            &[
                0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 12, 0, 1, 5, b'a',
            ],
        ];

        /// The ID of [`QUERY`]
        const QUERY_ID: u16 = 0x1234;

        /// A query for `_matterc._udp.local. PTR`
        const QUERY: &[u8] =
            b"\x12\x34\0\0\0\x01\0\0\0\0\0\0\x08_matterc\x04_udp\x05local\0\0\x0c\0\x01";

        /// The first of the source ports of [`UNREADABLE`]
        const UNREADABLE_PORT: u16 = 40000;

        /// An unreadable packet is not answered, and is logged once at `debug`,
        /// not once per service. A query after it is answered for each service.
        #[test]
        fn unreadable_query_is_judged_once() {
            if !in_own_process("unreadable_query_is_judged_once") {
                return;
            }

            let logger = capture_log();

            let mut node = TestNode::new(1, 5540);
            node.more = Mutex::new(std::vec![101, 201]);
            let net = Loopback::new();
            let script = Script::new(&net, 3);
            let mut mdns = BuiltinMdns::new();

            let host = Host {
                hostname: "TESTHOST",
                ip: HOST_IPV4,
                ipv6: &[],
            };

            block_on(async {
                let run = pin!(mdns.run(
                    &net,
                    &script,
                    &host,
                    Some(HOST_IPV4),
                    None,
                    &node,
                    test_only_crypto(),
                ));

                match select(run, pin!(wait_answers(&net, 3))).await {
                    Either::First(result) => panic!("The responder quit: {result:?}"),
                    Either::Second(()) => (),
                }
            });

            assert_judged_once(logger);
        }

        /// As [`unreadable_query_is_judged_once`], with several nodes on one responder
        #[test]
        fn unreadable_query_is_judged_once_for_all_nodes() {
            if !in_own_process("unreadable_query_is_judged_once_for_all_nodes") {
                return;
            }

            let logger = capture_log();

            let mut nodes = [TestNode::new(1, 5540), TestNode::new(2, 5541)];
            for node in &mut nodes {
                node.more = Mutex::new(std::vec![101, 201]);
            }

            let net = Loopback::new();
            let (script_1, script_2) = (Script::new(&net, 6), Script::new(&net, 6));
            let mdns = SharedBuiltinMdns::<2>::new();

            let host = Host {
                hostname: "TESTHOST",
                ip: HOST_IPV4,
                ipv6: &[],
            };

            block_on(async {
                let run_1 = pin!(mdns.run(
                    &net,
                    &script_1,
                    &host,
                    Some(HOST_IPV4),
                    None,
                    &nodes[0],
                    test_only_crypto(),
                ));
                let run_2 = pin!(mdns.run(
                    &net,
                    &script_2,
                    &host,
                    Some(HOST_IPV4),
                    None,
                    &nodes[1],
                    test_only_crypto(),
                ));

                match select3(run_1, run_2, pin!(wait_answers(&net, 6))).await {
                    Either3::First(result) | Either3::Second(result) => {
                        panic!("A responder quit: {result:?}")
                    }
                    Either3::Third(()) => (),
                }
            });

            assert_judged_once(logger);
        }

        /// The socket that a querier sends to: every packet of [`UNREADABLE`],
        /// each from its own port, and then [`QUERY`], all of them once the
        /// responder has sent its announcements
        struct Script<'a> {
            net: &'a Loopback,
            announcements: usize,
            queue: Mutex<VecDeque<(&'static [u8], u16)>>,
        }

        impl<'a> Script<'a> {
            fn new(net: &'a Loopback, services: usize) -> Self {
                let unreadable = UNREADABLE.iter().copied().zip(UNREADABLE_PORT..);

                Self {
                    net,
                    // Each service is announced twice
                    announcements: 2 * services,
                    queue: Mutex::new(unreadable.chain([(QUERY, 50000)]).collect()),
                }
            }
        }

        impl NetworkReceive for &Script<'_> {
            async fn wait_available(&mut self) -> Result<(), Error> {
                let announcements = self.announcements;
                wait_sent(self.net, |sent| sent.len() >= announcements).await;

                if self.queue.lock(|queue| queue.is_empty()) {
                    core::future::pending::<()>().await;
                }

                Ok(())
            }

            async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), Error> {
                self.wait_available().await?;

                let (packet, port) = self.queue.lock(|queue| queue.pop_front()).unwrap();
                buffer[..packet.len()].copy_from_slice(packet);

                let from = SocketAddr::V4(SocketAddrV4::new(HOST_IPV4, port));

                Ok((packet.len(), Address::Udp(from)))
            }
        }

        /// Wait for the `services` answers to [`QUERY`], which comes after all of
        /// [`UNREADABLE`]
        async fn wait_answers(net: &Loopback, services: usize) {
            wait_sent(net, |sent| {
                sent.iter().filter(|packet| answers_query(packet)).count() >= services
            })
            .await;

            // Nothing but the answers to `QUERY` replied to a query
            net.sent.lock(|sent| {
                let replies = sent
                    .iter()
                    .filter(|packet| {
                        Message::from_octets(packet.as_slice())
                            .is_ok_and(|message| message.header().id() != 0)
                    })
                    .count();

                assert_eq!(replies, services);
            });
        }

        /// Whether `packet` is a reply to [`QUERY`] with answers
        fn answers_query(packet: &[u8]) -> bool {
            Message::from_octets(packet).is_ok_and(|message| {
                message.header().id() == QUERY_ID && message.header_counts().ancount() > 0
            })
        }

        /// Whether this is the process of its own for the test `name`; if not, run
        /// the test in one.
        ///
        /// The logger is global to a process, so a test which reads the log needs
        /// one with no other test in it.
        fn in_own_process(name: &str) -> bool {
            const VAR: &str = "RS_MATTER_TEST_OWN_PROCESS";

            if std::env::var_os(VAR).is_some() {
                return true;
            }

            let path = std::format!("{}::{name}", module_path!());
            // The test harness names tests without the crate name
            let (_, path) = path.split_once("::").unwrap();

            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", path, "--nocapture"])
                .env(VAR, "1")
                .output()
                .unwrap();

            let stdout = String::from_utf8_lossy(&output.stdout);

            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}{}",
                String::from_utf8_lossy(&output.stderr)
            );

            false
        }

        /// The records logged at `debug` or above
        struct Capture(std::sync::Mutex<Vec<(log::Level, String)>>);

        impl log::Log for Capture {
            fn enabled(&self, metadata: &log::Metadata) -> bool {
                metadata.level() <= log::Level::Debug
            }

            fn log(&self, record: &log::Record) {
                if self.enabled(record.metadata()) {
                    self.0
                        .lock()
                        .unwrap()
                        .push((record.level(), std::format!("{}", record.args())));
                }
            }

            fn flush(&self) {}
        }

        fn capture_log() -> &'static Capture {
            static CAPTURE: Capture = Capture(std::sync::Mutex::new(Vec::new()));

            log::set_logger(&CAPTURE).unwrap();
            log::set_max_level(log::LevelFilter::Debug);

            &CAPTURE
        }

        /// Assert that each packet of [`UNREADABLE`] was logged by one `debug` line
        /// with its length and sender, and that nothing was warned about
        fn assert_judged_once(logger: &Capture) {
            let records = logger.0.lock().unwrap();

            for (port, packet) in (UNREADABLE_PORT..).zip(UNREADABLE) {
                let sender = std::format!("{HOST_IPV4}:{port}");
                let lines = records
                    .iter()
                    .filter(|(_, line)| line.contains(&sender))
                    .collect::<Vec<_>>();

                let expected = std::format!(
                    "Ignoring an unreadable mDNS query of {} bytes from UDP {sender}",
                    packet.len()
                );

                assert_eq!(lines, [&(log::Level::Debug, expected)]);
            }

            assert!(
                records.iter().all(|(level, _)| *level > log::Level::Warn),
                "{records:?}"
            );
        }
    }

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
