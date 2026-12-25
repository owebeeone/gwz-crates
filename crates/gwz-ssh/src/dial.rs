use std::path::Path;

use gwz_connect::{CallContext, Failure, FailureKind, IdentityKind, Report};
use gwz_pool::{Key, Opener, Place};

use crate::engine::Engine;
use crate::known_hosts::KnownHosts;
use crate::session::{self, Session};
use crate::{Settings, timed};

/// Opens and closes the connections of a pool.
#[derive(Debug)]
pub(crate) struct Dial(pub(crate) Settings);

impl Settings {
    /// Where the agent is, or what to tell the user.
    pub(crate) fn agent(&self) -> Result<&Path, Failure> {
        self.agent.as_deref().ok_or_else(|| {
            let text = "no SSH agent is set; start one and set SSH_AUTH_SOCK";
            Failure::new(FailureKind::SignInRefused, text)
        })
    }
}

impl Dial {
    fn dial(
        &self,
        engine: Engine,
        key: &Key,
        context: &CallContext,
        spent: &mut Report,
    ) -> Result<Session, Failure> {
        let Self(settings) = self;
        let mut session = timed(&mut spent.connecting, || {
            let file = settings.home.join(".ssh").join("known_hosts");
            let known = KnownHosts::read(&file, &key.host, key.port)?;
            session::connect(engine, context, settings.connect_limit, key, known)
        })?;
        timed(&mut spent.signing_in, || {
            let user = key.user.as_deref().unwrap_or_default();
            session.sign_in(context, user, settings.agent()?)
        })?;
        spent.identity = Some(IdentityKind::Agent);
        Ok(session)
    }
}

impl Opener for Dial {
    type Connection = Session;

    /// `TimedOut` comes only from a host that did not answer, and a loss before the
    /// sign-in is `Busy`, as the pool wants it.
    fn open(&self, key: &Key, context: &CallContext) -> Result<Session, Failure> {
        let mut spent = Report::default();
        let (engine, over) = Engine::start()?;
        match self.dial(engine, key, context, &mut spent) {
            Ok(mut session) => {
                session.spent = spent;
                Ok(session)
            }
            Err(failure) => {
                // The place goes to the next once this returns.
                over.wait();
                Err(failure.with_report(spent))
            }
        }
    }

    fn close(&self, session: Session, place: Place) {
        session.close(place);
    }
}
