use super::{Budget, Error, Reply, Run, cooperate, valid_server, zeroes};
use gnunet_dns::{
    Arena, Counts, Flags, HEADER_LEN, Header, Limits, MAX_WIRE_NAME_LENGTH, Name, Opt, Query,
    Reader, Type, class,
};
use gnunet_service_runtime::network::{DatagramRead, ReceivedDatagram};
use gnunet_types::{AbsoluteTime, Error as CoreError};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::Instant,
};

const EDNS_UDP_PAYLOAD: usize = 1232;
const TCP_LENGTH_BYTES: usize = size_of::<u16>();

#[derive(Clone, Copy)]
pub(super) struct QueryFlags {
    pub(super) recursion_desired: bool,
    pub(super) dnssec: bool,
}

struct WireQuestion<'a> {
    name: &'a [u8],
    kind: u16,
    id: [u8; 2],
}

struct EncodedQuestion(Vec<u8>);

impl EncodedQuestion {
    fn udp_bytes(&self) -> &[u8] {
        &self.0[TCP_LENGTH_BYTES..]
    }

    fn tcp_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl WireQuestion<'_> {
    fn encode(&self, flags: QueryFlags, limit: usize) -> Result<EncodedQuestion, Error> {
        let question = Query {
            name: Name::from_wire(self.name)?,
            kind: Type(self.kind),
            class: class::INTERNET,
        };
        let opt = if flags.dnssec {
            Some(Opt {
                udp_payload_size: u16::try_from(limit.min(EDNS_UDP_PAYLOAD))
                    .map_err(|_| CoreError::Overflow)?,
                extended_rcode: 0,
                version: 0,
                flags: Opt::DNSSEC_OK,
                options: &[],
            })
        } else {
            None
        };
        let end = HEADER_LEN + question.encoded_len();
        let len = end + opt.map_or(0, |_| Opt::HEADER_LEN);
        let mut framed = zeroes(TCP_LENGTH_BYTES + len)?;
        // Keep both transport views of the original query in one allocation.
        let (prefix, out) = framed.split_at_mut(TCP_LENGTH_BYTES);
        prefix.copy_from_slice(
            &u16::try_from(len)
                .map_err(|_| CoreError::TooLarge)?
                .to_be_bytes(),
        );
        Header {
            id: self.id,
            // CD asks a forwarder to return the evidence for local validation.
            flags: Flags::default()
                .with_recursion_desired(flags.recursion_desired)
                .with_checking_disabled(flags.dnssec),
            counts: Counts {
                queries: 1,
                additional: u16::from(opt.is_some()),
                ..Counts::ZERO
            },
        }
        .encode(out)?;
        question.encode(&mut out[HEADER_LEN..end])?;
        if let Some(opt) = opt {
            opt.encode(&mut out[end..])?;
        }
        Ok(EncodedQuestion(framed))
    }

    fn matching_header(&self, input: &[u8]) -> Option<Header> {
        let header = Header::decode(input).ok()?;
        if header.id != self.id
            || header.flags.bits() & 0xf800 != 0x8000
            || header.counts.queries != 1
        {
            return None;
        }
        let mut bytes = [0; MAX_WIRE_NAME_LENGTH];
        let mut arena = Arena::new(&mut bytes);
        let mut reader = Reader::at(input, HEADER_LEN, input.len(), Limits::DNS).ok()?;
        let question = reader.query_borrowed(&mut arena).ok()?;
        (question.class == class::INTERNET
            && question.kind.0 == self.kind
            && question.name.wire().eq_ignore_ascii_case(self.name))
        .then_some(header)
    }
}

enum UdpReply<'a> {
    Complete(ReceivedDatagram<'a>),
    Truncated,
}

enum Datagram<'a> {
    WouldBlock,
    Rejected,
    Accepted(UdpReply<'a>),
}

impl Run {
    pub(super) async fn exchange(
        &self,
        name: &[u8],
        kind: u16,
        server: SocketAddr,
        budget: &mut Budget,
        deadline: AbsoluteTime,
        flags: QueryFlags,
    ) -> Result<Reply, Error> {
        valid_server(server)?;
        budget.spend()?;
        cooperate().await;
        // UDP and TCP fallback share both the exchange cap and query bounds.
        let hard = Instant::now()
            .checked_add(Duration::from_micros(self.shared.limits.timeout_micros))
            .ok_or(CoreError::Overflow)?
            .min(self.bounds.hard());
        let now = self.now(deadline)?;
        let end = AbsoluteTime::from_micros(
            deadline
                .as_micros()
                .min(self.bounds.until().as_micros())
                .min(
                    now.as_micros()
                        .saturating_add(self.shared.limits.timeout_micros),
                ),
        );
        self.native(hard)?;
        let mut id = [0; 2];
        getrandom::fill(&mut id).map_err(Error::entropy)?;
        self.native(hard)?;
        self.state.trace.borrow_mut().exchanges += 1;

        let question = WireQuestion { name, kind, id };
        let query = question.encode(flags, self.shared.limits.bytes)?;
        let (reply, received) = self
            .bounded(
                end,
                hard,
                self.exchange_udp(server, &question, query.udp_bytes(), hard),
            )
            .await?;
        match reply {
            UdpReply::Complete(datagram) => self.parse(datagram.bytes(), received, flags.dnssec),
            UdpReply::Truncated => {
                budget.spend()?;
                cooperate().await;
                self.native(hard)?;
                let (data, received) = self
                    .bounded(
                        end,
                        hard,
                        self.exchange_tcp(server, &question, query.tcp_bytes(), hard),
                    )
                    .await?;
                self.parse(&data, received, flags.dnssec)
            }
        }
    }

    async fn exchange_udp(
        &self,
        server: SocketAddr,
        question: &WireQuestion<'_>,
        query: &[u8],
        hard: Instant,
    ) -> Result<UdpReply<'_>, Error> {
        let bind = if server.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        self.native(hard)?;
        let socket = self.shared.socket_policy.udp_bind(bind)?;
        self.state.trace.borrow_mut().udp_bindings += 1;
        self.native(hard)?;
        let sent = socket.send_to(query, server).await?;
        self.state.trace.borrow_mut().written_bytes += sent as u64;
        if sent != query.len() {
            return Err(
                io::Error::new(io::ErrorKind::WriteZero, "DNS UDP datagram incomplete").into(),
            );
        }
        let mut rejected = 0;
        loop {
            self.native(hard)?;
            socket.readable().await?;
            self.native(hard)?;
            match self.receive_datagram(&socket, server, question, hard)? {
                Datagram::WouldBlock => continue,
                Datagram::Accepted(reply) => return Ok(reply),
                Datagram::Rejected => {
                    rejected += 1;
                    self.state.trace.borrow_mut().rejected_datagrams += 1;
                    if rejected == self.shared.limits.rejected_packets {
                        return Err(CoreError::Malformed.into());
                    }
                    cooperate().await;
                }
            }
        }
    }

    // A lease spans a nonblocking receive and the synchronous decode of a
    // matching complete datagram. It is returned before polling any socket again.
    fn receive_datagram(
        &self,
        socket: &UdpSocket,
        server: SocketAddr,
        question: &WireQuestion<'_>,
        hard: Instant,
    ) -> Result<Datagram<'_>, Error> {
        let input = self.shared.datagrams.lease().map_err(Error::allocation)?;
        self.native(hard)?;
        let datagram = match input.try_recv_from(socket) {
            Ok(received) => received,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Ok(Datagram::WouldBlock);
            }
            Err(error) => return Err(error.into()),
        };
        self.state.trace.borrow_mut().read_bytes += datagram.received_len() as u64;
        self.native(hard)?;
        if let DatagramRead::Complete(packet) = datagram
            && packet.source() == server
            && let Some(header) = question.matching_header(packet.bytes())
        {
            let reply = if header.flags.message_truncated() {
                UdpReply::Truncated
            } else {
                UdpReply::Complete(packet)
            };
            return Ok(Datagram::Accepted(reply));
        }
        Ok(Datagram::Rejected)
    }

    async fn exchange_tcp(
        &self,
        server: SocketAddr,
        question: &WireQuestion<'_>,
        framed_query: &[u8],
        hard: Instant,
    ) -> Result<Vec<u8>, Error> {
        self.native(hard)?;
        let socket = self.shared.socket_policy.tcp_socket(server)?;
        self.native(hard)?;
        let mut socket = socket.connect(server).await?;
        self.state.trace.borrow_mut().tcp_connections += 1;
        self.native(hard)?;
        self.write(&mut socket, framed_query, hard).await?;
        let mut prefix = [0; TCP_LENGTH_BYTES];
        self.read(&mut socket, &mut prefix, hard).await?;
        let n = usize::from(u16::from_be_bytes(prefix));
        if !(HEADER_LEN..=self.shared.limits.bytes).contains(&n) {
            return Err(CoreError::Capacity.into());
        }
        let mut bytes = zeroes(n)?;
        self.read(&mut socket, &mut bytes, hard).await?;
        if question
            .matching_header(&bytes)
            .is_none_or(|header| header.flags.message_truncated())
        {
            return Err(CoreError::Malformed.into());
        }
        Ok(bytes)
    }

    async fn write(
        &self,
        socket: &mut TcpStream,
        mut input: &[u8],
        hard: Instant,
    ) -> Result<(), Error> {
        while !input.is_empty() {
            self.native(hard)?;
            let n = socket.write(input).await?;
            self.state.trace.borrow_mut().written_bytes += n as u64;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero).into());
            }
            input = &input[n..];
            cooperate().await;
        }
        self.native(hard)
    }

    async fn read(
        &self,
        socket: &mut TcpStream,
        mut output: &mut [u8],
        hard: Instant,
    ) -> Result<(), Error> {
        while !output.is_empty() {
            self.native(hard)?;
            let n = socket.read(output).await?;
            self.state.trace.borrow_mut().read_bytes += n as u64;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            let (_, tail) = output.split_at_mut(n);
            output = tail;
            cooperate().await;
        }
        self.native(hard)
    }
}
