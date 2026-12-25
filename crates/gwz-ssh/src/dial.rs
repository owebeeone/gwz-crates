use gwz_connect::{CallContext, Failure, Report};
use gwz_pool::{Key, Opener, Place};

use crate::engine::Engine;
use crate::known_hosts::KnownHosts;
use crate::session::{self, Proof, Session};
use crate::{Settings, timed};

/// Opens and closes the connections of a pool.
#[derive(Debug)]
pub(crate) struct Dial(pub(crate) Settings);

impl Dial {
    fn dial(
        &self,
        engine: Engine,
        key: &Key,
        proof: &Proof,
        context: &CallContext,
        spent: &mut Report,
    ) -> Result<Session, Failure> {
        let Self(settings) = self;
        let (mut session, socket) = timed(&mut spent.connecting, || {
            let file = settings.home.join(".ssh").join("known_hosts");
            let known = KnownHosts::read(&file, &key.host, key.port)?;
            session::connect(engine, context, settings.limits, key, known)
        })?;
        let signed_in = timed(&mut spent.signing_in, || {
            let user = key.user.as_deref().unwrap_or_default();
            session.sign_in(context, socket, user, proof, &settings.agent)
        });
        spent.identity = session.spent.identity;
        signed_in.map(|()| session)
    }
}

impl Opener for Dial {
    type Connection = Session;
    type Proof = Proof;

    /// A loss before the sign-in is `Busy`, as the pool wants it.
    fn open(&self, key: &Key, proof: &Proof, context: &CallContext) -> Result<Session, Failure> {
        let mut spent = Report::default();
        let (engine, over) = Engine::start()?;
        match self.dial(engine, key, proof, context, &mut spent) {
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
