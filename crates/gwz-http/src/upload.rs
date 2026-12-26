//! A request that is too long to hold: it is sent in chunks while the caller writes it.
//! It is sent once, so before it a request of nothing shows that the server takes it,
//! and signs in if it asks.

use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::task::Poll;

use bytes::{Bytes, BytesMut};
use gwz_connect::{CallContext, Failure, FailureKind};
use hyper::Response;
use hyper::body::Incoming;

use crate::body::{Body, Feed, Taking};
use crate::dial::LATE;
use crate::exchange::{Answer, HELD, Started, cut_off, lost, over};
use crate::link::drive;

/// What a request of nothing is, as Git's.
pub(crate) const NOTHING: &[u8] = b"0000";
/// How much is gathered before it is handed to the connection, as one chunk.
const PART: usize = 64 * 1024;

type Head = Pin<Box<dyn Future<Output = Result<Response<Incoming>, hyper::Error>> + Send>>;

pub(crate) struct Upload {
    pub(crate) feed: Feed,
    head: Head,
    /// A head that came before the whole request was sent.
    early: Option<Response<Incoming>>,
    /// Written and not yet handed on.
    pending: BytesMut,
}

impl Started {
    /// Takes the next part of a request.
    pub(crate) fn put(&mut self, context: &CallContext, data: &[u8]) -> Result<(), Failure> {
        if !matches!(self.answer, Answer::Unasked) {
            let text = "a request was written after it had been sent";
            return Err(Failure::new(FailureKind::Protocol, text));
        }
        if self.upload.is_none() {
            if data.len() <= HELD - self.request.len() {
                self.request.extend_from_slice(data);
                return Ok(());
            }
            self.start(context)?;
        }
        let mut data = data;
        while !data.is_empty() {
            let upload = self.upload.as_mut().ok_or_else(over)?;
            let count = data.len().min(PART.saturating_sub(upload.pending.len()));
            upload.pending.extend_from_slice(&data[..count]);
            data = &data[count..];
            if upload.pending.len() >= PART {
                let part = upload.pending.split().freeze();
                self.hand(context, part)?;
            }
        }
        Ok(())
    }

    /// Shows that the server takes such a request, starts one, and hands on what is held.
    fn start(&mut self, context: &CallContext) -> Result<(), Failure> {
        let probe = Bytes::from_static(NOTHING);
        let response = self.ask(context, Some(&probe), true)?;
        if response.status() != 200 {
            return Err(self.refuse(context, response)?);
        }
        self.words(context, response)?;
        self.sent = self.token();
        if let Some(response) = self.ready(context)? {
            return Err(self.turned_away(context, response)?);
        }
        let feed = Feed::default();
        let body = Body::Fed(Taking(feed.clone()));
        let authorization = self.authorization(context)?;
        let request = self.request(false, body, authorization)?;
        let conn = self.lease.as_deref_mut().ok_or_else(over)?;
        let head = conn.sender.try_send_request(request);
        let head = Box::pin(async move { head.await.map_err(|error| error.into_error()) });
        self.long = true;
        self.upload = Some(Upload {
            feed,
            head,
            early: None,
            pending: BytesMut::new(),
        });
        let held = std::mem::take(&mut self.request);
        self.hand(context, held.into())
    }

    /// Gives the connection the next part and runs it until it has taken it. A server
    /// that refuses before it has the whole request is told as such. One that has begun
    /// a good answer and closes gets no more, and what it says is there to be read.
    fn hand(&mut self, context: &CallContext, part: Bytes) -> Result<(), Failure> {
        let upload = self.upload.as_mut().ok_or_else(over)?;
        upload.feed.put(part);
        let conn = self.lease.as_deref_mut().ok_or_else(over)?;
        conn.stall.turn(self.limits.silence, LATE);
        loop {
            let (head, early, feed) = (&mut upload.head, &upload.early, &upload.feed);
            let deaf = &conn.deaf;
            let step = std::future::poll_fn(|task| {
                if early.is_none()
                    && let Poll::Ready(head) = head.as_mut().poll(task)
                {
                    return Poll::Ready(Some(head));
                }
                let closed = early.is_some() && deaf.load(Ordering::Relaxed);
                if feed.taken() || feed.gone() || closed {
                    return Poll::Ready(None);
                }
                Poll::Pending
            });
            match drive(&mut conn.link, context, &conn.stall, step)? {
                Some(Ok(response)) if response.status() == 200 => upload.early = Some(response),
                Some(Ok(response)) => return Err(self.turned_away(context, response)?),
                Some(Err(error)) => return Err(lost(error)),
                None if upload.feed.taken() || upload.early.is_some() => return Ok(()),
                None => return Err(cut_off()),
            }
        }
    }

    /// The failure for a server that answered a long request with no.
    fn turned_away(
        &mut self,
        context: &CallContext,
        response: Response<Incoming>,
    ) -> Result<Failure, Failure> {
        match &self.sent {
            Some(sent) if response.status() == 401 => Ok(self.refused(sent)),
            _ => self.refuse(context, response),
        }
    }

    /// Ends the request and takes the head of the answer.
    pub(crate) fn complete(&mut self, context: &CallContext) -> Result<(), Failure> {
        let upload = self.upload.as_mut().ok_or_else(over)?;
        if !upload.pending.is_empty() {
            let part = upload.pending.split().freeze();
            self.hand(context, part)?;
        }
        let upload = self.upload.as_mut().ok_or_else(over)?;
        upload.feed.end();
        let conn = self.lease.as_deref_mut().ok_or_else(over)?;
        conn.stall.turn(self.limits.silence, LATE);
        let response = match upload.early.take() {
            Some(response) => response,
            None => {
                let head = &mut upload.head;
                drive(&mut conn.link, context, &conn.stall, head)?.map_err(lost)?
            }
        };
        if response.status() != 200 {
            return Err(self.turned_away(context, response)?);
        }
        self.answer = Answer::Unjudged(response);
        Ok(())
    }
}
