//! Messages and their bytes: a length, a kind, the number of an exchange, and fields.

use std::io::{self, Read};
use std::num::NonZeroUsize;
use std::time::Duration;

use gwz_connect::{
    Choice, Failure, FailureKind, IdentityKind, Proxy, Redirects, Report, Service, Shape,
};

use crate::PIECE;

/// Changes with any change to this file.
pub(crate) const WIRE: u32 = 1;
const MAGIC: &[u8] = b"gwz-wire";
/// The most bytes of a message about a call as a whole.
const MOST: usize = 256 * 1024 * 1024;

const SERVICES: [Service; 4] = [
    Service::UploadPackList,
    Service::UploadPack,
    Service::ReceivePackList,
    Service::ReceivePack,
];
const IDENTITIES: [IdentityKind; 5] = [
    IdentityKind::Agent,
    IdentityKind::KeyFile,
    IdentityKind::Password,
    IdentityKind::Helper,
    IdentityKind::Session,
];
const KINDS: [FailureKind; 12] = [
    FailureKind::Unreachable,
    FailureKind::TimedOut,
    FailureKind::ConnectionLost,
    FailureKind::SignInRefused,
    FailureKind::ProxyRefused,
    FailureKind::BadSetting,
    FailureKind::ServerIdentity,
    FailureKind::UnknownServer,
    FailureKind::ServerRefused,
    FailureKind::Protocol,
    FailureKind::Cancelled,
    FailureKind::Busy,
];
const SHAPES: [Shape; 2] = [Shape::Conversation, Shape::Requests];

/// The shapes of addresses over SSH, HTTPS and HTTP, where the client serves them.
pub(crate) type Shapes = [Option<Shape>; 3];

/// What either side says.
pub(crate) enum Message {
    /// First, from both sides: who speaks.
    Hello { wire: u32, version: String },
    /// From the client, once: the call.
    Call {
        shapes: Shapes,
        method: String,
        request: Vec<u8>,
    },
    /// From the client: stop, and answer with what was done.
    Cancel,
    /// From the core.
    Event(Vec<u8>),
    /// From the core, last.
    Answer(Vec<u8>),
    /// From the core, about exchange `.0`.
    Ask(u32, Ask),
    /// From the client, to the last [`Ask`] about exchange `.0`.
    Reply(u32, Result<Done, Failure>),
}

/// What the core wants done with an exchange.
pub(crate) enum Ask {
    Open {
        address: String,
        service: Service,
        choice: Choice,
    },
    Read,
    Write(Vec<u8>),
    Finish,
    /// The core has given it up. This one gets no reply.
    Drop,
}

/// What the client has done.
pub(crate) enum Done {
    Opened(Report),
    /// For a read: nothing means that the answer is complete.
    Data(Vec<u8>),
    /// A write or a finish.
    Ready,
}

impl Message {
    /// Whether it may wait behind messages without data.
    pub(crate) fn is_bulk(&self) -> bool {
        matches!(
            self,
            Self::Event(_)
                | Self::Answer(_)
                | Self::Ask(_, Ask::Write(_))
                | Self::Reply(_, Ok(Done::Data(_)))
        )
    }

    /// The exchange that may take this back while it waits: what it is about is then over.
    pub(crate) fn can_be_taken_back(&self) -> Option<u32> {
        match self {
            Self::Ask(id, Ask::Write(_)) | Self::Reply(id, _) => Some(*id),
            _ => None,
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Writer(vec![0; 4]);
        match self {
            Self::Hello { wire, version } => {
                out.head(0, 0);
                out.0.extend_from_slice(MAGIC);
                out.number(u64::from(*wire));
                out.bytes(version.as_bytes());
            }
            Self::Call {
                shapes,
                method,
                request,
            } => {
                out.head(1, 0);
                for shape in shapes {
                    out.maybe(&SHAPES, *shape);
                }
                out.bytes(method.as_bytes());
                out.0.extend_from_slice(request);
            }
            Self::Cancel => out.head(2, 0),
            Self::Event(bytes) => {
                out.head(3, 0);
                out.0.extend_from_slice(bytes);
            }
            Self::Answer(bytes) => {
                out.head(4, 0);
                out.0.extend_from_slice(bytes);
            }
            Self::Ask(id, ask) => match ask {
                Ask::Open {
                    address,
                    service,
                    choice,
                } => {
                    out.head(5, *id);
                    out.bytes(address.as_bytes());
                    out.maybe(&SERVICES, Some(*service));
                    out.choice(choice);
                }
                Ask::Read => out.head(6, *id),
                Ask::Write(data) => {
                    out.head(7, *id);
                    out.0.extend_from_slice(data);
                }
                Ask::Finish => out.head(8, *id),
                Ask::Drop => out.head(9, *id),
            },
            Self::Reply(id, Ok(done)) => match done {
                Done::Opened(report) => {
                    out.head(10, *id);
                    out.report(report);
                }
                Done::Data(data) => {
                    out.head(11, *id);
                    out.0.extend_from_slice(data);
                }
                Done::Ready => out.head(12, *id),
            },
            Self::Reply(id, Err(failure)) => {
                out.head(13, *id);
                out.maybe(&KINDS, Some(failure.kind()));
                out.bytes(failure.text().as_bytes());
                out.optional(failure.server_words().map(str::as_bytes));
                out.0.push(u8::from(failure.report().is_some()));
                if let Some(report) = failure.report() {
                    out.report(report);
                }
            }
        }
        let length = u32::try_from(out.0.len() - 4).unwrap_or(u32::MAX);
        out.0[..4].copy_from_slice(&length.to_le_bytes());
        out.0
    }

    /// The next message, or `None` at the end of the stream.
    pub(crate) fn read(input: &mut impl Read) -> io::Result<Option<Self>> {
        // A signal may interrupt a plain read.
        let mut head = Vec::new();
        if input.by_ref().take(9).read_to_end(&mut head)? == 0 {
            return Ok(None);
        }
        let head = <[u8; 9]>::try_from(head).map_err(|_| io::ErrorKind::UnexpectedEof)?;
        let [a, b, c, d, kind, id @ ..] = head;
        let length = u32::from_le_bytes([a, b, c, d]) as usize;
        // Fields beside the data of an exchange are far shorter than a piece.
        let most = if matches!(kind, 1 | 3 | 4) {
            MOST
        } else {
            PIECE
        };
        let length = length.checked_sub(5).filter(|length| *length <= most);
        let length = length.ok_or_else(broken)?;
        // Not more memory than what arrives, whatever the length says.
        let mut body = Vec::new();
        if input.take(length as u64).read_to_end(&mut body)? < length {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut body = Reader(&body);
        let message = Self::decode(kind, u32::from_le_bytes(id), &mut body);
        let whole = message.filter(|_| body.0.is_empty());
        whole.ok_or_else(broken).map(Some)
    }

    fn decode(kind: u8, id: u32, body: &mut Reader<'_>) -> Option<Self> {
        Some(match kind {
            0 => {
                body.0 = body.0.strip_prefix(MAGIC)?;
                let wire = u32::try_from(body.number()?).ok()?;
                // What another version says after this is for that one to know.
                let version = body.text()?;
                body.rest();
                Self::Hello { wire, version }
            }
            1 => {
                let mut shapes = Shapes::default();
                for shape in &mut shapes {
                    *shape = body.maybe(&SHAPES)?;
                }
                let (method, request) = (body.text()?, body.rest());
                Self::Call {
                    shapes,
                    method,
                    request,
                }
            }
            2 => Self::Cancel,
            3 => Self::Event(body.rest()),
            4 => Self::Answer(body.rest()),
            5 => {
                let (address, service) = (body.text()?, body.maybe(&SERVICES)??);
                let choice = body.choice()?;
                Self::Ask(
                    id,
                    Ask::Open {
                        address,
                        service,
                        choice,
                    },
                )
            }
            6 => Self::Ask(id, Ask::Read),
            7 => Self::Ask(id, Ask::Write(body.rest())),
            8 => Self::Ask(id, Ask::Finish),
            9 => Self::Ask(id, Ask::Drop),
            10 => Self::Reply(id, Ok(Done::Opened(body.report()?))),
            11 => Self::Reply(id, Ok(Done::Data(body.rest()))),
            12 => Self::Reply(id, Ok(Done::Ready)),
            13 => {
                let mut failure = Failure::new(body.maybe(&KINDS)??, body.text()?);
                if let Some(words) = body.optional()? {
                    failure = failure.with_server_words(words);
                }
                if body.byte()? == 1 {
                    failure = failure.with_report(body.report()?);
                }
                Self::Reply(id, Err(failure))
            }
            _ => return None,
        })
    }
}

fn broken() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "not a message of gwz")
}

struct Writer(Vec<u8>);

impl Writer {
    fn head(&mut self, kind: u8, id: u32) {
        self.0.push(kind);
        self.0.extend_from_slice(&id.to_le_bytes());
    }

    fn number(&mut self, number: u64) {
        self.0.extend_from_slice(&number.to_le_bytes());
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.number(bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }

    fn optional(&mut self, bytes: Option<&[u8]>) {
        self.0.push(u8::from(bytes.is_some()));
        if let Some(bytes) = bytes {
            self.bytes(bytes);
        }
    }

    /// The place of `one` in `all` from 1, or 0 for none.
    fn maybe<T: PartialEq>(&mut self, all: &[T], one: Option<T>) {
        let place = one.and_then(|one| all.iter().position(|each| *each == one));
        self.0.push(place.map_or(0, |place| place as u8 + 1));
    }

    fn choice(&mut self, choice: &Choice) {
        let identity = choice.identity.as_ref();
        // `encode` is not asked for another one: see `Remote::open`.
        self.optional(identity.and_then(|path| path.to_str()).map(str::as_bytes));
        self.number(choice.per_host.map_or(0, NonZeroUsize::get) as u64);
        self.optional(choice.proxy.as_ref().map(|proxy| proxy.0.as_bytes()));
        self.0.push(u8::from(choice.redirects == Redirects::Refuse));
    }

    fn report(&mut self, report: &Report) {
        self.0.push(u8::from(report.reused));
        self.number(u64::from(report.attempts));
        self.maybe(&IDENTITIES, report.identity);
        for time in [report.waiting, report.connecting, report.signing_in] {
            self.number(u64::try_from(time.as_nanos()).unwrap_or(u64::MAX));
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|byte| byte[0])
    }

    fn number(&mut self) -> Option<u64> {
        let bytes = self.take(8)?.try_into().ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let length = self.number()?;
        self.take(usize::try_from(length).ok()?)
    }

    fn text(&mut self) -> Option<String> {
        String::from_utf8(self.bytes()?.to_vec()).ok()
    }

    fn optional(&mut self) -> Option<Option<&'a [u8]>> {
        match self.byte()? {
            0 => Some(None),
            _ => self.bytes().map(Some),
        }
    }

    fn optional_text(&mut self) -> Option<Option<String>> {
        let bytes = self.optional()?.map(<[u8]>::to_vec);
        bytes.map(String::from_utf8).transpose().ok()
    }

    fn maybe<T: Copy>(&mut self, all: &[T]) -> Option<Option<T>> {
        match self.byte()? {
            0 => Some(None),
            place => all.get(usize::from(place) - 1).copied().map(Some),
        }
    }

    fn rest(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0).to_vec()
    }

    fn choice(&mut self) -> Option<Choice> {
        Some(Choice {
            identity: self.optional_text()?.map(Into::into),
            per_host: NonZeroUsize::new(usize::try_from(self.number()?).ok()?),
            proxy: self.optional_text()?.map(Proxy),
            redirects: match self.byte()? {
                0 => Redirects::Follow,
                _ => Redirects::Refuse,
            },
        })
    }

    fn report(&mut self) -> Option<Report> {
        let reused = self.byte()? == 1;
        let attempts = u32::try_from(self.number()?).ok()?;
        let identity = self.maybe(&IDENTITIES)?;
        let mut time = || self.number().map(Duration::from_nanos);
        Some(Report {
            reused,
            attempts,
            identity,
            waiting: time()?,
            connecting: time()?,
            signing_in: time()?,
            transferring: Duration::ZERO,
        })
    }
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
